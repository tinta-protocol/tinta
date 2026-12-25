import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain, SandboxContract, TreasuryContract } from '@ton/sandbox';
import { Address, beginCell, Cell } from '@ton/core';
import {
  ALL_MARKETS,
  ErrorCodes,
  MarketConfig,
  MARKET_TON_USDT,
  MARKET_TSTON_TON,
  MARKET_TSTON_USDT,
  RAY,
  WAD,
} from '../wrappers/MarketConfigs';
import { computeMsgHashForAddress, XmssKeypair } from '../wrappers/WotsC256';
import {
  OracleMerkleTree,
  OraclePriceLeaf,
  packDualOracleProofCell,
} from '../wrappers/OracleMerkle';
import {
  hashOracleEpochPayloadWithInlinePools,
  OracleEpoch,
} from '../wrappers/OracleEpoch';
import {
  DEFAULT_TIMELOCK_DELAY,
  GuardianTimelock,
  PENDING_EXEC_TIMEOUT_SEC,
  hashGovPausePayload,
  hashGovQueuePayload,
  hashGovUnpausePayload,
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
  packPoolUpdateParams,
  packSupplyForwardPayload,
  packRepayForwardPayload,
  packLiquidateForwardPayload,
} from '../wrappers/IsolatedPool';
import {
  addrHashBigInt,
  bufToUint256,
  hashBorrowPayload,
  hashEmergencyExitPayload,
  hashRotateRootPayload,
  hashWithdrawColPayload,
  hashWithdrawSupPayload,
  UserPosition,
} from '../wrappers/UserPosition';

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

function txGas(txs: any[], addr: Address, op?: number): bigint {
  const h = BigInt('0x' + addr.hash.toString('hex'));
  for (const tx of txs) {
    if (tx.address !== h) continue;
    if (op !== undefined) {
      const body = tx.inMessage?.body;
      if (!body) continue;
      const s = body.beginParse();
      if (s.remainingBits < 32 || s.loadUint(32) !== op) continue;
    }
    return (tx.description?.computePhase?.gasUsed ?? 0n) as bigint;
  }
  return 0n;
}

function findExitCode(txs: any[], addr: Address, op?: number): number | null {
  const h = BigInt('0x' + addr.hash.toString('hex'));
  for (const tx of txs) {
    if (tx.address !== h) continue;
    if (op !== undefined) {
      const body = tx.inMessage?.body;
      if (!body) continue;
      const s = body.beginParse();
      if (s.remainingBits < 32 || s.loadUint(32) !== op) continue;
    }
    return tx.description?.computePhase?.exitCode ?? null;
  }
  return null;
}

function makeSeed(label: string): Buffer {
  return createHash('sha256').update(label).digest();
}

function pow10(d: number): bigint {
  return 10n ** BigInt(d);
}

function mulDivFloor(a: bigint, b: bigint, c: bigint): bigint {
  return (a * b) / c;
}

function mulDivCeil(a: bigint, b: bigint, c: bigint): bigint {
  return (a * b + c - 1n) / c;
}

async function getJettonBalance(
  bc: Blockchain,
  master: SandboxContract<MockJettonMaster>,
  walletCode: Cell,
  owner: Address
): Promise<bigint> {
  const wAddr = deriveMockJettonWalletAddress(owner, master.address, walletCode);
  const st = await bc.getContract(wAddr);
  if (st.accountState?.type !== 'active') return 0n;
  const jw = bc.openContract(MockJettonWallet.createFromAddress(wAddr));
  return (await jw.getWalletData()).balance;
}

function pade33M6(xRay: bigint): bigint {
  if (xRay <= 0n) return RAY;
  const x = xRay > 4n * RAY ? 4n * RAY : xRay;
  const y = x >> 6n;
  const y2 = (y * y) / RAY;
  const y3 = (y2 * y) / RAY;
  const num = 120n * RAY + 60n * y + 12n * y2 + y3;
  const den = 120n * RAY - 60n * y + 12n * y2 - y3;
  let r = (num * RAY) / den;
  for (let i = 0; i < 6; i++) r = (r * r) / RAY;
  return r < RAY + x ? RAY + x : r;
}

function computeConservativeBand(priceWad: bigint, sigmaWad: bigint, ageSec: number, gammaWad: bigint, alphaWad: bigint) {
  const xRay = gammaWad * 1_000_000_000n * BigInt(Math.max(0, ageSec));
  const mult = pade33M6(xRay);
  const sigmaEff = (sigmaWad * mult) / RAY;
  const low = priceWad > (alphaWad * sigmaEff) / WAD ? priceWad - (alphaWad * sigmaEff) / WAD : 1n;
  const high = priceWad + mulDivCeil(alphaWad, sigmaEff, WAD);
  return { low, high };
}

interface Codes {
  pool: Cell;
  pos: Cell;
  oracle: Cell;
  guardian: Cell;
  jettonMaster: Cell;
  jettonWallet: Cell;
}

interface MarketEnv {
  market: MarketConfig;
  pool: SandboxContract<IsolatedPool>;
  loanMaster: SandboxContract<MockJettonMaster>;
  colMaster: SandboxContract<MockJettonMaster>;
  poolLoanJW: Address;
  poolColJW: Address;
  alicePos: SandboxContract<UserPosition>;
  bobPos: SandboxContract<UserPosition>;
  alicePq: ReturnType<typeof XmssKeypair.createFastForTesting>;
  bobPq: ReturnType<typeof XmssKeypair.createFastForTesting>;
  alicePkSeed: Buffer;
  bobPkSeed: Buffer;
}

describe('Aegis TON-PQ End-to-End Lifecycle Across All 3 Markets (TVM v12)', () => {
  jest.setTimeout(60_000);

  let codes: Codes;

  beforeAll(async () => {
    const [pool, pos, oracle, guardian, jettonMaster, jettonWallet] = await Promise.all([
      compileTolk('contracts/isolated_pool.tolk'),
      compileTolk('contracts/user_position.tolk'),
      compileTolk('contracts/oracle_epoch.tolk'),
      compileTolk('contracts/guardian_timelock.tolk'),
      compileTolk('contracts/test/mock_jetton_master.tolk'),
      compileTolk('contracts/test/mock_jetton_wallet.tolk'),
    ]);
    codes = { pool, pos, oracle, guardian, jettonMaster, jettonWallet };
  });

  async function setupWorld() {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('deployer');
    const supplier = await bc.treasury('supplier');
    const alice = await bc.treasury('alice');
    const bob = await bc.treasury('bob');
    const liq = await bc.treasury('liquidator');
    const exitRecipient = await bc.treasury('exitRecipient');

    const height = 12;
    const gLeaves = [0, 1, 2, 3, 4, 5, 1024];
    const gSeeds = [0, 1, 2].map((i) => ({
      master: makeSeed(`g-master-${i}`),
      pk: makeSeed(`g-pk-${i}`),
    }));
    const gKeys = gSeeds.map((s) =>
      XmssKeypair.createFastForTesting(s.master, s.pk, height, gLeaves)
    );
    const guardian = bc.openContract(
      GuardianTimelock.createFromConfig(
        {
          networkId: -239,
          threshold: 2,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: gKeys.map((k, i) => ({
            signerId: i,
            xmssRoot: k.root,
            pkSeed: gSeeds[i].pk,
            height,
          })),
        },
        codes.guardian
      )
    );
    await guardian.sendDeploy(deployer.getSender(), 500_000_000n);

    const oLeaves = [0, 1, 2, 3, 4, 5, 6, 7];
    const oSeeds = [0, 1, 2].map((i) => ({
      master: makeSeed(`o-master-${i}`),
      pk: makeSeed(`o-pk-${i}`),
    }));
    const oKeys = oSeeds.map((s) =>
      XmssKeypair.createFastForTesting(s.master, s.pk, height, oLeaves)
    );
    const oracle = bc.openContract(
      OracleEpoch.createFromConfig(
        {
          guardianAddr: guardian.address,
          networkId: -239,
          threshold: 2,
          signers: oKeys.map((k, i) => ({
            signerId: i,
            xmssRoot: k.root,
            pkSeed: oSeeds[i].pk,
            height,
          })),
        },
        codes.oracle
      )
    );
    await oracle.sendDeploy(deployer.getSender(), 500_000_000n);

    // 3 Jetton masters with distinct content metadata: TON (0), USDT (1), tsTON (2)
    const wTON = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('wTON').endCell(), walletCode: codes.jettonWallet },
        codes.jettonMaster
      )
    );
    const usdt = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('USDT').endCell(), walletCode: codes.jettonWallet },
        codes.jettonMaster
      )
    );
    const tsTON = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('tsTON').endCell(), walletCode: codes.jettonWallet },
        codes.jettonMaster
      )
    );
    await wTON.sendDeploy(deployer.getSender(), 200_000_000n);
    await usdt.sendDeploy(deployer.getSender(), 200_000_000n);
    await tsTON.sendDeploy(deployer.getSender(), 200_000_000n);

    const makeMarketEnv = async (
      market: MarketConfig,
      colMaster: SandboxContract<MockJettonMaster>,
      loanMaster: SandboxContract<MockJettonMaster>,
      cbGammaOverride?: bigint
    ): Promise<MarketEnv> => {
      const mCfg = cbGammaOverride ? { ...market, cbGammaWad: cbGammaOverride } : market;
      const pool = bc.openContract(
        IsolatedPool.createFromConfig(
          {
            market: mCfg,
            guardianAddr: guardian.address,
            oracleAddr: oracle.address,
            deployerAddr: deployer.address,
            userPosCode: codes.pos,
            initialLastAccrualTs: bc.now!,
            initialRStarWad: 100_000_000_000_000_000n, // 10% base rStar
          },
          codes.pool
        )
      );
      await pool.sendDeploy(deployer.getSender(), 300_000_000n);
      const poolLoanJW = deriveMockJettonWalletAddress(pool.address, loanMaster.address, codes.jettonWallet);
      const poolColJW = deriveMockJettonWalletAddress(pool.address, colMaster.address, codes.jettonWallet);
      await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
        opId: BigInt(100 + market.marketId),
        loanJettonWallet: poolLoanJW,
        colJettonWallet: poolColJW,
        derivation: packJettonDerivation({
          loanJettonMaster: loanMaster.address,
          colJettonMaster: colMaster.address,
          loanWalletCode: codes.jettonWallet,
          colWalletCode: codes.jettonWallet,
          hasSilentBounceFlag: true,
        }),
      });

      const alicePkSeed = makeSeed(`alice-pk-${market.marketId}`);
      const alicePq = XmssKeypair.createFastForTesting(
        makeSeed(`alice-ms-${market.marketId}`),
        alicePkSeed,
        height,
        [0, 1, 2, 3, 4, 1024, 2048, 3072]
      );
      const bobPkSeed = makeSeed(`bob-pk-${market.marketId}`);
      const bobPq = XmssKeypair.createFastForTesting(
        makeSeed(`bob-ms-${market.marketId}`),
        bobPkSeed,
        height,
        [0, 1, 2, 1024]
      );

      const alicePos = bc.openContract(
        UserPosition.createFromConfig(
          { poolAddr: pool.address, ownerHash: addrHashBigInt(alice.address) },
          codes.pos
        )
      );
      const bobPos = bc.openContract(
        UserPosition.createFromConfig(
          { poolAddr: pool.address, ownerHash: addrHashBigInt(bob.address) },
          codes.pos
        )
      );

      return { market: mCfg, pool, loanMaster, colMaster, poolLoanJW, poolColJW, alicePos, bobPos, alicePq, bobPq, alicePkSeed, bobPkSeed };
    };

    const m0 = await makeMarketEnv(MARKET_TON_USDT, wTON, usdt);
    const m1 = await makeMarketEnv(MARKET_TSTON_USDT, tsTON, usdt);
    const m2 = await makeMarketEnv(MARKET_TSTON_TON, tsTON, wTON);

    const pushOracleEpoch = async (
      epochId: bigint,
      leaves: OraclePriceLeaf[],
      leafIdx: number,
      inlinePools: Address[]
    ) => {
      const tree = new OracleMerkleTree(leaves);
      const ts = bc.now!;
      const pHash = hashOracleEpochPayloadWithInlinePools(epochId, ts, tree.root, inlinePools);
      const sigs = [0, 1].map((id) => ({
        signerId: id,
        signature: oKeys[id].sign(
          leafIdx,
          ts + 300,
          computeMsgHashForAddress(oracle.address, -239, leafIdx, ts + 300, pHash)
        ),
      }));
      const res = await oracle.sendUpdateEpoch(deployer.getSender(), 600_000_000n, {
        opId: 1000n + epochId,
        newEpoch: epochId,
        epochTs: ts,
        epochPriceRoot: tree.root,
        sigs,
        inlinePools,
      });
      expect(findExitCode(res.transactions, oracle.address)).toBe(0);
      return tree;
    };

    const assertCashCoverage = async (env: MarketEnv) => {
      const st = await env.pool.getPoolState();
      const actualL = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, env.pool.address);
      const actualC = await getJettonBalance(bc, env.colMaster, codes.jettonWallet, env.pool.address);
      expect(st.sTotal).toBeGreaterThanOrEqual(st.bTotal);
      expect(actualL).toBeGreaterThanOrEqual(st.sTotal - st.bTotal + st.rReserve + st.accountedLExtra);
      expect(actualC).toBeGreaterThanOrEqual(st.cTotal + st.accountedCExtra);
    };

    return {
      bc,
      deployer,
      supplier,
      alice,
      bob,
      liq,
      exitRecipient,
      guardian,
      gKeys,
      oracle,
      oKeys,
      wTON,
      usdt,
      tsTON,
      m0,
      m1,
      m2,
      pushOracleEpoch,
      assertCashCoverage,
    };
  }

  it('runs full lifecycle across all 3 markets (Supply, DepositCol, Borrow 2PC, IRM, Repay, Withdraw, 4-slot PQ, RotateRoot, EmergencyExit)', async () => {
    const w = await setupWorld();
    const { bc, deployer, supplier, alice, exitRecipient, m0, m1, m2, pushOracleEpoch, assertCashCoverage } = w;

    // 1. Push fresh oracle epoch to ALL 3 isolated pools simultaneously
    const baseLeaves: OraclePriceLeaf[] = [
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! }, // TON = $5.00
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },  // USDT = $1.00
      { feedId: 2, priceWad: 5_400_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! }, // tsTON = $5.40
      { feedId: 3, priceWad: 1_080_000_000_000_000_000n, sigmaWad: 2_000_000_000_000_000n, sampleTs: bc.now! },
    ];
    const tree1 = await pushOracleEpoch(1n, baseLeaves, 0, [m0.pool.address, m1.pool.address, m2.pool.address]);
    for (const env of [m0, m1, m2]) {
      const os = await env.pool.getOracleState();
      expect(os.epochId).toBe(1n);
      expect(os.epochPriceRoot).toBe(bufToUint256(tree1.root));
    }

    // 2. Test Supply -> Borrow -> IRM accrual -> Repay -> Withdraw across ALL 3 markets!
    let opCounter = 1n;
    const marketCases = [
      {
        env: m0,
        supplyAmt: 100_000n * pow10(6), // 100,000 USDT
        colAmt: 1_000n * pow10(9),      // 1,000 TON (~$5,000, max borrow ~$3,819)
        borrowAmt: 2_000n * pow10(6),   // 2,000 USDT (safe HF > 1.8)
        repayPart: 500n * pow10(6),     // 500 USDT
      },
      {
        env: m1,
        supplyAmt: 100_000n * pow10(6), // 100,000 USDT
        colAmt: 1_000n * pow10(9),      // 1,000 tsTON (~$5,400, 75% LLTV)
        borrowAmt: 2_500n * pow10(6),   // 2,500 USDT
        repayPart: 600n * pow10(6),     // 600 USDT
      },
      {
        env: m2,
        supplyAmt: 20_000n * pow10(9),  // 20,000 TON
        colAmt: 1_000n * pow10(9),      // 1,000 tsTON (1.08 TON/tsTON, 94% LLTV)
        borrowAmt: 800n * pow10(9),     // 800 TON
        repayPart: 200n * pow10(9),     // 200 TON
      },
    ];

    for (let mi = 0; mi < marketCases.length; mi++) {
      const tc = marketCases[mi];
      const { env } = tc;
      // Push fresh oracle epoch for this market (previous market advanced bc.now by 1 day!)
      const freshLeaves: OraclePriceLeaf[] = baseLeaves.map((l) => ({ ...l, sampleTs: bc.now! }));
      const marketTree = await pushOracleEpoch(BigInt(2 + mi), freshLeaves, mi + 1, [env.pool.address]);
      // Verify StateInit address matches Pool derivation
      const derivedPos = await env.pool.getUserPositionAddress(addrHashBigInt(alice.address));
      expect(derivedPos.equals(env.alicePos.address)).toBe(true);

      // Mint loan to supplier and collateral to alice
      await env.loanMaster.sendMint(deployer.getSender(), 100_000_000n, {
        queryId: opCounter++,
        toAddress: supplier.address,
        jettonAmount: tc.supplyAmt,
      });
      await env.colMaster.sendMint(deployer.getSender(), 100_000_000n, {
        queryId: opCounter++,
        toAddress: alice.address,
        jettonAmount: tc.colAmt,
      });

      // Supply L (auto-deploys supplier UserPosition)
      const supJW = bc.openContract(
        MockJettonWallet.createFromAddress(
          deriveMockJettonWalletAddress(supplier.address, env.loanMaster.address, codes.jettonWallet)
        )
      );
      const supOp = opCounter++;
      await supJW.sendTransfer(supplier.getSender(), 250_000_000n, {
        queryId: supOp,
        amount: tc.supplyAmt,
        destination: env.pool.address,
        responseDestination: supplier.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packSupplyForwardPayload(supOp, supplier.address),
      });

      // DepositCol C (auto-deploys Alice's UserPosition BEFORE OP_POS_INIT!)
      const colJW = bc.openContract(
        MockJettonWallet.createFromAddress(
          deriveMockJettonWalletAddress(alice.address, env.colMaster.address, codes.jettonWallet)
        )
      );
      const depOp = opCounter++;
      await colJW.sendTransfer(alice.getSender(), 250_000_000n, {
        queryId: depOp,
        amount: tc.colAmt,
        destination: env.pool.address,
        responseDestination: alice.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packDepositColForwardPayload(depOp, alice.address),
      });

      const stAfterDep = await env.pool.getPoolState();
      // Virtual shares (10^6, 1): first deposit sShares = floor(amount * 10^6 / 1)
      expect(stAfterDep.sShares).toBe(tc.supplyAmt * 1_000_000n);
      expect(stAfterDep.cShares).toBe(tc.colAmt * 1_000_000n);
      expect((await env.pool.getEscrowCounts()).escrowIn).toBe(0);
      await assertCashCoverage(env);

      // Initialize Alice's PQ root AFTER auto-deploy (preserves colShares!)
      const tep911 = BigInt('0x' + makeSeed(`tep911-${env.market.marketId}`).toString('hex'));
      await env.alicePos.sendInit(alice.getSender(), 80_000_000n, {
        opId: opCounter++,
        xmssRoot: bufToUint256(env.alicePq.root),
        pkSeed: bufToUint256(env.alicePkSeed),
        height: 12,
        networkId: -239,
        tep911BackupHash: tep911,
      });
      const psInit = await env.alicePos.getPositionState();
      expect(psInit.initialized).toBe(true);
      expect(psInit.colShares).toBe(tc.colAmt * 1_000_000n);

      // External message MUST be rejected unconditionally with ERR_EXTERNAL_FORBIDDEN = 107
      await expect(
        bc.sendMessage({
          info: { type: 'external-in', dest: env.alicePos.address, importFee: 0n },
          body: beginCell().storeUint(0xae100012, 32).storeUint(1, 64).endCell(),
        })
      ).rejects.toThrow();

      // 2PC Borrow using device slot 0 (leaf 0)
      const loanBalBeforeBrw = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, alice.address);
      const brwOp = opCounter++;
      const dualProof = packDualOracleProofCell(
        marketTree.proofForFeed(env.market.colFeedId),
        marketTree.proofForFeed(env.market.loanFeedId)
      );
      const brwHash = hashBorrowPayload(brwOp, tc.borrowAmt, alice.address, 0n);
      const brwSig = env.alicePq.sign(
        0,
        bc.now! + 120,
        computeMsgHashForAddress(env.alicePos.address, -239, 0, bc.now! + 120, brwHash)
      );
      const brwRes = await env.alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
        opId: brwOp,
        amount: tc.borrowAmt,
        recipient: alice.address,
        maxDebtShares: 0n,
        sig: brwSig,
        oracleDualProof: dualProof,
      });
      expect(findExitCode(brwRes.transactions, env.alicePos.address, 0xae100012)).toBe(0);
      if (env.market.marketId === 0) {
        console.log(
          `[GAS BENCH] Market0 UserPos OP_POS_BORROW (WOTS+C-256 H=12) = ${txGas(brwRes.transactions, env.alicePos.address, 0xae100012)} gas`
        );
        console.log(
          `[GAS BENCH] Market0 Pool OP_BRW_REQ = ${txGas(brwRes.transactions, env.pool.address, 0xae200020)} gas`
        );
        console.log(
          `[GAS BENCH] Market0 Pool OP_BRW_RELEASE = ${txGas(brwRes.transactions, env.pool.address, 0xae200023)} gas`
        );
      }
      expect(await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, alice.address)).toBe(
        loanBalBeforeBrw + tc.borrowAmt
      );
      expect((await env.alicePos.getPendingReleaseCount())).toBe(0);
      expect((await env.pool.getEscrowCounts()).escrowOut).toBe(0);
      await assertCashCoverage(env);

      // Replayed leaf 0 MUST fail with ERR_PQ_LEAF_REUSED = 105
      const replayRes = await env.alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
        opId: opCounter++,
        amount: tc.borrowAmt,
        recipient: alice.address,
        maxDebtShares: 0n,
        sig: brwSig,
        oracleDualProof: dualProof,
      });
      expect(findExitCode(replayRes.transactions, env.alicePos.address, 0xae100012)).toBe(
        ErrorCodes.ERR_PQ_LEAF_REUSED
      );

      // Advance time 1 day -> direct compounding interest accrual via Pade33_m6 + reserveFactor
      bc.now! += 86_400;
      const stBeforeAcc = await env.pool.getPoolState();
      const aliceLoanJW = bc.openContract(
        MockJettonWallet.createFromAddress(
          deriveMockJettonWalletAddress(alice.address, env.loanMaster.address, codes.jettonWallet)
        )
      );
      const repOp1 = opCounter++;
      await aliceLoanJW.sendTransfer(alice.getSender(), 250_000_000n, {
        queryId: repOp1,
        amount: tc.repayPart,
        destination: env.pool.address,
        responseDestination: alice.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packRepayForwardPayload(repOp1, alice.address),
      });
      const stAfterAcc = await env.pool.getPoolState();
      expect(stAfterAcc.rReserve).toBeGreaterThan(stBeforeAcc.rReserve);
      expect(stAfterAcc.bTotal).toBeGreaterThan(stBeforeAcc.bTotal - tc.repayPart);
      await assertCashCoverage(env);

      // Mint buffer to cover accrued interest, then FULL Repay with excess refund!
      const extraLoan = tc.borrowAmt; // generous buffer
      await env.loanMaster.sendMint(deployer.getSender(), 100_000_000n, {
        queryId: opCounter++,
        toAddress: alice.address,
        jettonAmount: extraLoan,
      });
      const repOp2 = opCounter++;
      await aliceLoanJW.sendTransfer(alice.getSender(), 250_000_000n, {
        queryId: repOp2,
        amount: tc.borrowAmt, // larger than remaining debt -> exact full payoff + refund!
        destination: env.pool.address,
        responseDestination: alice.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packRepayForwardPayload(repOp2, alice.address),
      });
      const psAfterFullRep = await env.alicePos.getPositionState();
      expect(psAfterFullRep.debtShares).toBe(0n);
      const aliceRef = await env.pool.getRefundBalances(addrHashBigInt(alice.address));
      expect(aliceRef.refundL).toBeGreaterThan(0n);
      await env.pool.sendClaimRefund(alice.getSender(), 150_000_000n, opCounter++, false);
      expect((await env.pool.getRefundBalances(addrHashBigInt(alice.address))).refundL).toBe(0n);
      await assertCashCoverage(env);

      // WithdrawCol using device SLOT 1 (leaf 1024 — disjoint multi-device!)
      const wdShares = psAfterFullRep.colShares / 10n; // 10% (under 15% CB cap!)
      const wdOp = opCounter++;
      const wdHash = hashWithdrawColPayload(wdOp, wdShares, alice.address, 0n);
      const wdSig = env.alicePq.sign(
        1024,
        bc.now! + 120,
        computeMsgHashForAddress(env.alicePos.address, -239, 1024, bc.now! + 120, wdHash)
      );
      const wdRes = await env.alicePos.sendWithdrawCol(alice.getSender(), 400_000_000n, {
        opId: wdOp,
        shares: wdShares,
        recipient: alice.address,
        minAssetsOut: 0n,
        sig: wdSig,
      });
      expect(findExitCode(wdRes.transactions, env.alicePos.address, 0xae100010)).toBe(0);
      expect((await env.alicePos.getPositionState()).colShares).toBe(psAfterFullRep.colShares - wdShares);
      await assertCashCoverage(env);
    }

    // 3. Test Supplier WithdrawSup on Market 0 (10% of TVL <= 15% CB cap)
    const supPos = bc.openContract(
      UserPosition.createFromConfig(
        { poolAddr: m0.pool.address, ownerHash: addrHashBigInt(supplier.address) },
        codes.pos
      )
    );
    const supPk = makeSeed('sup-pk-0');
    const supPq = XmssKeypair.createFastForTesting(makeSeed('sup-ms-0'), supPk, 12, [0, 1024]);
    await supPos.sendInit(supplier.getSender(), 80_000_000n, {
      opId: opCounter++,
      xmssRoot: bufToUint256(supPq.root),
      pkSeed: bufToUint256(supPk),
      height: 12,
      networkId: -239,
    });
    const supBefore = await supPos.getPositionState();
    const wsShares = supBefore.supShares / 20n; // 5%
    const wsOp = opCounter++;
    const wsHash = hashWithdrawSupPayload(wsOp, wsShares, supplier.address, 0n);
    const wsSig = supPq.sign(0, bc.now! + 120, computeMsgHashForAddress(supPos.address, -239, 0, bc.now! + 120, wsHash));
    const wsRes = await supPos.sendWithdrawSup(supplier.getSender(), 400_000_000n, {
      opId: wsOp,
      shares: wsShares,
      recipient: supplier.address,
      minAssetsOut: 0n,
      sig: wsSig,
    });
    expect(findExitCode(wsRes.transactions, supPos.address, 0xae100011)).toBe(0);
    expect(await getJettonBalance(bc, m0.loanMaster, codes.jettonWallet, supplier.address)).toBeGreaterThan(0n);
    await assertCashCoverage(m0);

    // 4. Test EmergencyExit to a brand-new PQ-specified recipient address (slot 2 = leaf 2048)
    const aPosBeforeExit = await m0.alicePos.getPositionState();
    const exitShares = aPosBeforeExit.colShares / 10n;
    const exitOp = opCounter++;
    const exitHash = hashEmergencyExitPayload(exitOp, true, exitShares, exitRecipient.address, 0n);
    const exitSig = m0.alicePq.sign(
      2048,
      bc.now! + 120,
      computeMsgHashForAddress(m0.alicePos.address, -239, 2048, bc.now! + 120, exitHash)
    );
    const exitRes = await m0.alicePos.sendEmergencyExit(alice.getSender(), 400_000_000n, {
      opId: exitOp,
      isCol: true,
      shares: exitShares,
      recipient: exitRecipient.address,
      minAssetsOut: 0n,
      sig: exitSig,
    });
    expect(findExitCode(exitRes.transactions, m0.alicePos.address, 0xae100014)).toBe(0);
    expect(await getJettonBalance(bc, m0.colMaster, codes.jettonWallet, exitRecipient.address)).toBeGreaterThan(0n);

    // 5. Test RotateRoot (slot 3 = leaf 3072) resetting ALL 4 device slots!
    const newPk = makeSeed('alice-rotated-pk');
    const newPq = XmssKeypair.createFastForTesting(makeSeed('alice-rotated-ms'), newPk, 12, [0]);
    const rotOp = opCounter++;
    const newTep = BigInt('0x' + makeSeed('new-tep911').toString('hex'));
    const rotHash = hashRotateRootPayload(
      rotOp,
      bufToUint256(newPq.root),
      bufToUint256(newPk),
      12,
      newTep
    );
    const rotSig = m0.alicePq.sign(
      3072,
      bc.now! + 120,
      computeMsgHashForAddress(m0.alicePos.address, -239, 3072, bc.now! + 120, rotHash)
    );
    const rotRes = await m0.alicePos.sendRotateRoot(alice.getSender(), 400_000_000n, {
      opId: rotOp,
      newXmssRoot: bufToUint256(newPq.root),
      newPkSeed: bufToUint256(newPk),
      newHeight: 12,
      newTep911BackupHash: newTep,
      sig: rotSig,
    });
    expect(findExitCode(rotRes.transactions, m0.alicePos.address, 0xae100013)).toBe(0);
    const pqAfterRot = await m0.alicePos.getPqState();
    expect(pqAfterRot.xmssRoot).toBe(bufToUint256(newPq.root));
    expect(pqAfterRot.tep911BackupHash).toBe(newTep);
    for (const sl of pqAfterRot.slots) {
      expect(sl.nextLeaf).toBe(0);
      expect(sl.bitmap).toBe(0n);
    }
  });

  it('R-6: calibrates gammaOracleWad so liquidations at age = tMaxLiq - 1 succeed for Markets 0, 1, 2 at realistic sigma0', async () => {
    const w = await setupWorld();
    const { bc, deployer, supplier, alice, liq, m0, m1, m2, pushOracleEpoch } = w;
    const markets = [
      { env: m0, supplyAmt: 100_000n * pow10(6), colAmt: 1_000n * pow10(9), borrowAmt: 3_500n * pow10(6), payAmt: 4_000n * pow10(6) },
      { env: m1, supplyAmt: 100_000n * pow10(6), colAmt: 1_000n * pow10(9), borrowAmt: 3_500n * pow10(6), payAmt: 4_000n * pow10(6) },
      { env: m2, supplyAmt: 20_000n * pow10(9), colAmt: 1_000n * pow10(9), borrowAmt: 1_000n * pow10(9), payAmt: 1_100n * pow10(9) },
    ];

    let leafIdx = 0;
    let epochId = 50n;
    for (let mi = 0; mi < markets.length; mi++) {
      const tc = markets[mi];
      const env = tc.env;
      const market = env.market;
      const t0 = bc.now!;
      const healthyLeaves: OraclePriceLeaf[] = [
        { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: t0 },
        { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: t0 },
        { feedId: 2, priceWad: 5_400_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: t0 },
      ];
      const healthyTree = await pushOracleEpoch(epochId++, healthyLeaves, leafIdx++, [env.pool.address]);
      const healthyProof = packDualOracleProofCell(
        healthyTree.proofForFeed(market.colFeedId),
        healthyTree.proofForFeed(market.loanFeedId)
      );

      const opBase = BigInt(1000 + mi * 100);
      await env.loanMaster.sendMint(deployer.getSender(), 100_000_000n, {
        queryId: opBase,
        toAddress: supplier.address,
        jettonAmount: tc.supplyAmt,
      });
      await env.colMaster.sendMint(deployer.getSender(), 100_000_000n, {
        queryId: opBase + 1n,
        toAddress: alice.address,
        jettonAmount: tc.colAmt,
      });
      const supJW = bc.openContract(
        MockJettonWallet.createFromAddress(
          deriveMockJettonWalletAddress(supplier.address, env.loanMaster.address, codes.jettonWallet)
        )
      );
      await supJW.sendTransfer(supplier.getSender(), 250_000_000n, {
        queryId: opBase + 2n,
        amount: tc.supplyAmt,
        destination: env.pool.address,
        responseDestination: supplier.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packSupplyForwardPayload(opBase + 2n, supplier.address),
      });
      const colJW = bc.openContract(
        MockJettonWallet.createFromAddress(
          deriveMockJettonWalletAddress(alice.address, env.colMaster.address, codes.jettonWallet)
        )
      );
      await colJW.sendTransfer(alice.getSender(), 250_000_000n, {
        queryId: opBase + 3n,
        amount: tc.colAmt,
        destination: env.pool.address,
        responseDestination: alice.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packDepositColForwardPayload(opBase + 3n, alice.address),
      });
      await env.alicePos.sendInit(alice.getSender(), 80_000_000n, {
        opId: opBase + 4n,
        xmssRoot: bufToUint256(env.alicePq.root),
        pkSeed: bufToUint256(env.alicePkSeed),
        height: 12,
        networkId: -239,
        tep911BackupHash: 0n,
      });
      const brwOp = opBase + 5n;
      const brwRes = await env.alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
        opId: brwOp,
        amount: tc.borrowAmt,
        recipient: alice.address,
        maxDebtShares: 0n,
        sig: env.alicePq.sign(
          0,
          bc.now! + 120,
          computeMsgHashForAddress(
            env.alicePos.address,
            -239,
            0,
            bc.now! + 120,
            hashBorrowPayload(brwOp, tc.borrowAmt, alice.address, 0n)
          )
        ),
        oracleDualProof: healthyProof,
      });
      expect(findExitCode(brwRes.transactions, env.alicePos.address, 0xae100012)).toBe(0);

      // Crash epoch with the SAME epochTs/sampleTs (t0), then advance to age = tMaxLiq - 1.
      const crashLeaves: OraclePriceLeaf[] = [
        { feedId: 0, priceWad: 4n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: t0 },
        { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: t0 },
        { feedId: 2, priceWad: 4n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: t0 },
      ];
      const crashTree = await pushOracleEpoch(epochId++, crashLeaves, leafIdx++, [env.pool.address]);
      const crashProof = packDualOracleProofCell(
        crashTree.proofForFeed(market.colFeedId),
        crashTree.proofForFeed(market.loanFeedId)
      );
      bc.now! = t0 + market.tMaxLiq - 1; // 119s

      await env.loanMaster.sendMint(deployer.getSender(), 100_000_000n, {
        queryId: opBase + 6n,
        toAddress: liq.address,
        jettonAmount: tc.payAmt,
      });
      const liqJW = bc.openContract(
        MockJettonWallet.createFromAddress(
          deriveMockJettonWalletAddress(liq.address, env.loanMaster.address, codes.jettonWallet)
        )
      );
      const liqOp = opBase + 7n;
      const liqRes = await liqJW.sendTransfer(liq.getSender(), 300_000_000n, {
        queryId: liqOp,
        amount: tc.payAmt,
        destination: env.pool.address,
        responseDestination: liq.address,
        forwardTonAmount: 200_000_000n,
        forwardPayload: packLiquidateForwardPayload(liqOp, alice.address, 1n, crashProof),
      });
      expect(findExitCode(liqRes.transactions, env.pool.address, 0xae200041)).toBe(0);
      expect((await env.pool.getEscrowCounts()).escrowLiq).toBe(0);
    }
  });

  it('executes exact-to-target-HF partial liquidation, full insolvency + 2-tier bad debt shield, guardian pause, timelocked params, and EWMA CB', async () => {
    const w = await setupWorld();
    const { bc, deployer, supplier, alice, bob, liq, guardian, gKeys, m0, m1, pushOracleEpoch, assertCashCoverage } = w;

    // Seed Market 0 (TON/USDT) and Market 1 (tsTON/USDT) for isolation verification
    const initLeaves: OraclePriceLeaf[] = [
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 2, priceWad: 5_400_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
    ];
    const tree1 = await pushOracleEpoch(1n, initLeaves, 0, [m0.pool.address, m1.pool.address]);

    // Supply 20,000 USDT to m0 and 20,000 USDT to m1
    await m0.loanMaster.sendMint(deployer.getSender(), 100_000_000n, {
      queryId: 1n, toAddress: supplier.address, jettonAmount: 40_000n * pow10(6),
    });
    const supUsdtJW = bc.openContract(MockJettonWallet.createFromAddress(
      deriveMockJettonWalletAddress(supplier.address, m0.loanMaster.address, codes.jettonWallet)
    ));
    await supUsdtJW.sendTransfer(supplier.getSender(), 250_000_000n, {
      queryId: 2n, amount: 20_000n * pow10(6), destination: m0.pool.address,
      responseDestination: supplier.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(2n, supplier.address),
    });
    await supUsdtJW.sendTransfer(supplier.getSender(), 250_000_000n, {
      queryId: 3n, amount: 20_000n * pow10(6), destination: m1.pool.address,
      responseDestination: supplier.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(3n, supplier.address),
    });
    const m1BeforeBadDebt = await m1.pool.getPoolState();

    // Alice deposits 1,000 TON ($5,000), borrows 2,500 USDT (HF ~ 1.54)
    // Bob deposits 1,000 TON ($5,000), borrows 2,500 USDT (will crash into insolvency!)
    await m0.colMaster.sendMint(deployer.getSender(), 100_000_000n, {
      queryId: 4n, toAddress: alice.address, jettonAmount: 1_000n * pow10(9),
    });
    await m0.colMaster.sendMint(deployer.getSender(), 100_000_000n, {
      queryId: 5n, toAddress: bob.address, jettonAmount: 1_000n * pow10(9),
    });
    const aliceColJW = bc.openContract(MockJettonWallet.createFromAddress(
      deriveMockJettonWalletAddress(alice.address, m0.colMaster.address, codes.jettonWallet)
    ));
    const bobColJW = bc.openContract(MockJettonWallet.createFromAddress(
      deriveMockJettonWalletAddress(bob.address, m0.colMaster.address, codes.jettonWallet)
    ));
    await aliceColJW.sendTransfer(alice.getSender(), 250_000_000n, {
      queryId: 6n, amount: 1_000n * pow10(9), destination: m0.pool.address,
      responseDestination: alice.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(6n, alice.address),
    });
    await bobColJW.sendTransfer(bob.getSender(), 250_000_000n, {
      queryId: 7n, amount: 1_000n * pow10(9), destination: m0.pool.address,
      responseDestination: bob.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(7n, bob.address),
    });
    await m0.alicePos.sendInit(alice.getSender(), 80_000_000n, {
      opId: 8n, xmssRoot: bufToUint256(m0.alicePq.root), pkSeed: bufToUint256(m0.alicePkSeed), height: 12,
    });
    await m0.bobPos.sendInit(bob.getSender(), 80_000_000n, {
      opId: 9n, xmssRoot: bufToUint256(m0.bobPq.root), pkSeed: bufToUint256(m0.bobPkSeed), height: 12,
    });

    const proof1 = packDualOracleProofCell(tree1.proofForFeed(0), tree1.proofForFeed(1));
    await m0.alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: 10n, amount: 2_500n * pow10(6), recipient: alice.address, maxDebtShares: 0n,
      sig: m0.alicePq.sign(0, bc.now! + 120, computeMsgHashForAddress(m0.alicePos.address, -239, 0, bc.now! + 120, hashBorrowPayload(10n, 2_500n * pow10(6), alice.address, 0n))),
      oracleDualProof: proof1,
    });
    await m0.bobPos.sendBorrow(bob.getSender(), 400_000_000n, {
      opId: 11n, amount: 2_500n * pow10(6), recipient: bob.address, maxDebtShares: 0n,
      sig: m0.bobPq.sign(0, bc.now! + 120, computeMsgHashForAddress(m0.bobPos.address, -239, 0, bc.now! + 120, hashBorrowPayload(11n, 2_500n * pow10(6), bob.address, 0n))),
      oracleDualProof: proof1,
    });
    // Note: 2,500 + 2,500 = 5,000 USDT borrowed out of 20,000 (wait: 15% CB = 3,000 USDT!).
    // So Bob's borrow of 2,500 USDT trips the EWMA Circuit Breaker! Let's verify Bob was NACKed (205)!
    expect((await m0.bobPos.getPositionState()).debtShares).toBe(0n);
    expect((await m0.pool.getCircuitBreakerState()).outflowEwma).toBe(2_500n * pow10(6));

    // Wait 1 hour so EWMA decays, then Bob borrows 2,000 USDT (succeeds!)
    bc.now! += 3600;
    const tree2 = await pushOracleEpoch(2n, [
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 2, priceWad: 5_400_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
    ], 1, [m0.pool.address, m1.pool.address]);
    const proof2 = packDualOracleProofCell(tree2.proofForFeed(0), tree2.proofForFeed(1));
    await m0.bobPos.sendBorrow(bob.getSender(), 400_000_000n, {
      opId: 12n, amount: 2_000n * pow10(6), recipient: bob.address, maxDebtShares: 0n,
      sig: m0.bobPq.sign(1, bc.now! + 120, computeMsgHashForAddress(m0.bobPos.address, -239, 1, bc.now! + 120, hashBorrowPayload(12n, 2_000n * pow10(6), bob.address, 0n))),
      oracleDualProof: proof2,
    });
    expect((await m0.bobPos.getPositionState()).debtShares).toBeGreaterThan(0n);

    // 1. Guardian INSTANT PAUSE (zero delay)
    const pHash = hashGovPausePayload(20n, m0.pool.address);
    const pauseRes = await guardian.sendPauseNow(
      deployer.getSender(),
      500_000_000n,
      20n,
      m0.pool.address,
      [0, 1].map((id) => ({
        signerId: id,
        signature: gKeys[id].sign(0, bc.now! + 120, computeMsgHashForAddress(guardian.address, -239, 0, bc.now! + 120, pHash)),
      }))
    );
    expect(findExitCode(pauseRes.transactions, guardian.address)).toBe(0);
    expect((await m0.pool.getPoolState()).paused).toBe(true);

    // While PAUSED: Borrow NACKed cleanly!
    const bobDebtBefore = (await m0.bobPos.getPositionState()).debtShares;
    await m0.bobPos.sendBorrow(bob.getSender(), 400_000_000n, {
      opId: 21n, amount: 100n * pow10(6), recipient: bob.address, maxDebtShares: 0n,
      sig: m0.bobPq.sign(2, bc.now! + 120, computeMsgHashForAddress(m0.bobPos.address, -239, 2, bc.now! + 120, hashBorrowPayload(21n, 100n * pow10(6), bob.address, 0n))),
      oracleDualProof: proof2,
    });
    expect((await m0.bobPos.getPositionState()).debtShares).toBe(bobDebtBefore);

    // While PAUSED: Drop TON price to $3.18 -> Alice HF ~ 0.98 (partial Exact-to-Target-HF liq!), STILL SUCCEEDS!
    const tree3 = await pushOracleEpoch(3n, [
      { feedId: 0, priceWad: 3_180_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 2, priceWad: 5_400_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
    ], 2, [m0.pool.address]);
    const proof3 = packDualOracleProofCell(tree3.proofForFeed(0), tree3.proofForFeed(1));

    await m0.loanMaster.sendMint(deployer.getSender(), 100_000_000n, {
      queryId: 30n, toAddress: liq.address, jettonAmount: 10_000n * pow10(6),
    });
    const liqJW = bc.openContract(MockJettonWallet.createFromAddress(
      deriveMockJettonWalletAddress(liq.address, m0.loanMaster.address, codes.jettonWallet)
    ));
    const liqRes1 = await liqJW.sendTransfer(liq.getSender(), 300_000_000n, {
      queryId: 31n, amount: 2_500n * pow10(6), destination: m0.pool.address,
      responseDestination: liq.address, forwardTonAmount: 200_000_000n,
      forwardPayload: packLiquidateForwardPayload(31n, alice.address, 1n, proof3),
    });
    expect(findExitCode(liqRes1.transactions, m0.pool.address, 0xae200041)).toBe(0);
    console.log(
      `[GAS BENCH] Market0 Pool OP_LIQ_SETTLE = ${txGas(liqRes1.transactions, m0.pool.address, 0xae200041)} gas`
    );

    const aliceAfterLiq = await m0.alicePos.getPositionState();
    // Partial liquidation: Alice retains BOTH collateral AND reduced debt with HF >= HF_target (1.05)!
    expect(aliceAfterLiq.colShares).toBeGreaterThan(0n);
    expect(aliceAfterLiq.debtShares).toBeGreaterThan(0n);
    const poolStAfterPartial = await m0.pool.getPoolState();
    const { low: pLow3, high: pHigh3 } = computeConservativeBand(
      3_180_000_000_000_000_000n, 10_000_000_000_000_000n, 0, m0.market.gammaOracleWad, m0.market.alphaLiqWad
    );
    const { high: loanHigh3 } = computeConservativeBand(
      1n * WAD, 1_000_000_000_000_000n, 0, m0.market.gammaOracleWad, m0.market.alphaLiqWad
    );
    void pHigh3;
    const remColAmt = (aliceAfterLiq.colShares * (poolStAfterPartial.cTotal + 1n)) / (poolStAfterPartial.cShares + 1_000_000n);
    const remDebtAmt = mulDivCeil(aliceAfterLiq.debtShares, poolStAfterPartial.bTotal + 1n, poolStAfterPartial.bShares + 1_000_000n);
    const hfAfter = mulDivFloor(
      mulDivFloor(mulDivFloor(remColAmt, pLow3, pow10(9)), m0.market.lltvWad, WAD),
      WAD,
      mulDivFloor(remDebtAmt, loanHigh3, pow10(6))
    );
    expect(hfAfter).toBeGreaterThanOrEqual(m0.market.hfTargetWad);
    // Protocol bonus cut phi_liq went to Guardian pull-claimable refundC!
    expect((await m0.pool.getRefundBalances(addrHashBigInt(guardian.address))).refundC).toBeGreaterThan(0n);
    await assertCashCoverage(m0);

    // 2. Crash TON to $1.20 -> BOTH Bob and Alice insolvent! Liquidate Bob completely -> ZERO 1-wei col dust + 2-Tier Bad Debt Shield!
    const tree4 = await pushOracleEpoch(4n, [
      { feedId: 0, priceWad: 1_200_000_000_000_000_000n, sigmaWad: 5_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 500_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 2, priceWad: 5_400_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
    ], 3, [m0.pool.address]);
    const proof4 = packDualOracleProofCell(tree4.proofForFeed(0), tree4.proofForFeed(1));

    const stPreBadDebt = await m0.pool.getPoolState();
    await liqJW.sendTransfer(liq.getSender(), 300_000_000n, {
      queryId: 32n, amount: 3_000n * pow10(6), destination: m0.pool.address,
      responseDestination: liq.address, forwardTonAmount: 200_000_000n,
      forwardPayload: packLiquidateForwardPayload(32n, bob.address, 1n, proof4),
    });
    const bobAfterCrash = await m0.bobPos.getPositionState();
    // Insolvency dust fix: colShares == 0 AND debtShares == 0!
    expect(bobAfterCrash.colShares).toBe(0n);
    expect(bobAfterCrash.debtShares).toBe(0n);
    const stPostBadDebt = await m0.pool.getPoolState();
    // Tier 1 drained R_reserve; Tier 2 socialized into S_total; S_shares PRESERVED!
    expect(stPostBadDebt.rReserve).toBe(0n);
    expect(stPostBadDebt.badDebtSocialized).toBeGreaterThan(0n);
    expect(stPostBadDebt.sTotal).toBeLessThan(stPreBadDebt.sTotal);
    expect(stPostBadDebt.sShares).toBe(stPreBadDebt.sShares);
    await assertCashCoverage(m0);

    // Market 1 (tsTON/USDT) completely unaffected by Market 0's bad debt!
    const m1After = await m1.pool.getPoolState();
    expect(m1After.sTotal).toBeGreaterThanOrEqual(m1BeforeBadDebt.sTotal);
    expect(m1After.badDebtSocialized).toBe(0n);

    // 3. Timelocked unpause & bounded OP_POOL_UPDATE_PARAMS via GuardianTimelock
    const unpauseHash = hashGovUnpausePayload(40n, m0.pool.address);
    await guardian.sendUnpause(
      deployer.getSender(), 500_000_000n, 40n, m0.pool.address,
      [0, 1].map((id) => ({
        signerId: id,
        signature: gKeys[id].sign(1, bc.now! + 120, computeMsgHashForAddress(guardian.address, -239, 1, bc.now! + 120, unpauseHash)),
      }))
    );
    const updatePayload = packPoolUpdateParams({
      opId: 41n,
      lltvWad: 760_000_000_000_000_000n,
      hfTargetWad: 1_060_000_000_000_000_000n,
      hfCritWad: 940_000_000_000_000_000n,
      lifMinWad: 1_030_000_000_000_000_000n,
      lifMaxWad: 1_090_000_000_000_000_000n,
      reserveFactorWad: 120_000_000_000_000_000n,
    });
    const qHash = hashGovQueuePayload({
      opId: 42n, target: m0.pool.address, valueCoins: 100_000_000n, delayOverride: 0, opPayload: updatePayload,
    });
    await guardian.sendQueue(deployer.getSender(), 500_000_000n, {
      opId: 42n, target: m0.pool.address, valueCoins: 100_000_000n, opPayload: updatePayload,
      sigs: [0, 1].map((id) => ({
        signerId: id,
        signature: gKeys[id].sign(2, bc.now! + 120, computeMsgHashForAddress(guardian.address, -239, 2, bc.now! + 120, qHash)),
      })),
    });

    bc.now! += DEFAULT_TIMELOCK_DELAY + 1;
    await guardian.sendExecute(deployer.getSender(), 200_000_000n, 43n, 1n); // unpause txId=1
    // Let the bounded external RichBounce correlation window expire before the
    // next external governance execution (txId=2 updateParams).
    bc.now! += PENDING_EXEC_TIMEOUT_SEC + 1;
    await guardian.sendExecute(deployer.getSender(), 200_000_000n, 44n, 2n); // updateParams txId=2
    expect((await m0.pool.getPoolState()).paused).toBe(false);
    expect((await m0.pool.getRiskParams()).lltvWad).toBe(760_000_000_000_000_000n);
    expect((await m0.pool.getIrmState()).reserveFactorWad).toBe(120_000_000_000_000_000n);

    // Ensure all 3 markets exist in MarketConfigs
    expect(ALL_MARKETS.length).toBe(3);
  });
});
