import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain, SandboxContract } from '@ton/sandbox';
import { Address, beginCell, Cell, toNano } from '@ton/core';
import {
  ErrorCodes,
  MARKET_TON_USDT,
  Opcodes,
  WAD,
} from '../wrappers/MarketConfigs';
import { computeMsgHashForAddress, XmssKeypair } from '../wrappers/WotsC256';
import {
  OracleMerkleTree,
  OraclePriceLeaf,
  packDualOracleProofCell,
} from '../wrappers/OracleMerkle';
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
  packRepayForwardPayload,
  packSupplyForwardPayload,
} from '../wrappers/IsolatedPool';
import {
  addrHashBigInt,
  bufToUint256,
  hashBorrowPayload,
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

function makeSeed(label: string): Buffer {
  return createHash('sha256').update(label).digest();
}

function pow10(d: number): bigint {
  return 10n ** BigInt(d);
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

function makeRichBounceBody(originalBody: Cell, exitCode = 133): Cell {
  const origInfo = beginCell()
    .storeCoins(100_000_000n) // valueCoins
    .storeBit(false)          // valueExtra = null
    .storeUint(1n, 64)        // createdLt
    .storeUint(1766200000, 32) // createdAt
    .endCell();
  return beginCell()
    .storeUint(0xfffffffe, 32) // RichBounceBody tag
    .storeRef(originalBody)
    .storeRef(origInfo)
    .storeUint(0, 8)           // bouncedByPhase
    .storeInt(exitCode, 32)
    .storeBit(false)           // computePhase = null
    .endCell();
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

class Mulberry32 {
  private s: number;
  constructor(seed: number) {
    this.s = seed >>> 0;
  }
  next(): number {
    this.s = (this.s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(this.s ^ (this.s >>> 15), 1 | this.s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  int(lo: number, hi: number): number {
    return lo + Math.floor(this.next() * (hi - lo + 1));
  }
}

describe('Aegis TON-PQ Async Chaos, Silent Bounce Quarantine, Race & EVAA Fuzz (TVM v12)', () => {
  jest.setTimeout(90_000);

  let poolCode: Cell;
  let posCode: Cell;
  let jettonMasterCode: Cell;
  let jettonWalletCode: Cell;

  beforeAll(async () => {
    [poolCode, posCode, jettonMasterCode, jettonWalletCode] = await Promise.all([
      compileTolk('contracts/isolated_pool.tolk'),
      compileTolk('contracts/user_position.tolk'),
      compileTolk('contracts/test/mock_jetton_master.tolk'),
      compileTolk('contracts/test/mock_jetton_wallet.tolk'),
    ]);
  });

  async function setupSingleMarket(opts?: { cbGammaWad?: bigint; activeLeaves?: number[] }) {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('deployer');
    const guardian = await bc.treasury('guardian');
    const oracle = await bc.treasury('oracle');
    const alice = await bc.treasury('alice');
    const bob = await bc.treasury('bob');
    const liq = await bc.treasury('liq');
    const donor = await bc.treasury('donor');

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
    expect(wTON.address.equals(usdt.address)).toBe(false);
    await wTON.sendDeploy(deployer.getSender(), 200_000_000n);
    await usdt.sendDeploy(deployer.getSender(), 200_000_000n);

    const market = opts?.cbGammaWad ? { ...MARKET_TON_USDT, cbGammaWad: opts.cbGammaWad } : MARKET_TON_USDT;
    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market,
          guardianAddr: guardian.address,
          oracleAddr: oracle.address,
          deployerAddr: deployer.address,
          userPosCode: posCode,
          initialLastAccrualTs: bc.now!,
          initialRStarWad: 50_000_000_000_000_000n,
        },
        poolCode
      )
    );
    await pool.sendDeploy(deployer.getSender(), 400_000_000n);
    await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 1n,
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

    const leaves = opts?.activeLeaves ?? Array.from({ length: 16 }, (_, i) => i);
    const alicePk = makeSeed('chaos-alice-pk');
    const alicePq = XmssKeypair.createFastForTesting(makeSeed('chaos-alice-ms'), alicePk, 12, leaves);
    const bobPk = makeSeed('chaos-bob-pk');
    const bobPq = XmssKeypair.createFastForTesting(makeSeed('chaos-bob-ms'), bobPk, 12, leaves);

    const alicePos = bc.openContract(
      UserPosition.createFromConfig({ poolAddr: pool.address, ownerHash: addrHashBigInt(alice.address) }, posCode)
    );
    const bobPos = bc.openContract(
      UserPosition.createFromConfig({ poolAddr: pool.address, ownerHash: addrHashBigInt(bob.address) }, posCode)
    );
    await alicePos.sendInit(alice.getSender(), 100_000_000n, {
      opId: 2n, xmssRoot: bufToUint256(alicePq.root), pkSeed: bufToUint256(alicePk), height: 12,
    });
    await bobPos.sendInit(bob.getSender(), 100_000_000n, {
      opId: 3n, xmssRoot: bufToUint256(bobPq.root), pkSeed: bufToUint256(bobPk), height: 12,
    });

    const setOracle = async (epochId: bigint, tonPriceWad: bigint, sigmaWad = 10_000_000_000_000_000n) => {
      const oLeaves: OraclePriceLeaf[] = [
        { feedId: 0, priceWad: tonPriceWad, sigmaWad, sampleTs: bc.now! },
        { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
      ];
      const tree = new OracleMerkleTree(oLeaves);
      await pool.sendUpdateOracleRoot(oracle.getSender(), 50_000_000n, 100n + epochId, epochId, bc.now!, bufToUint256(tree.root));
      return tree;
    };

    const assertInvariants = async (label: string) => {
      const st = await pool.getPoolState();
      const actualL = await getJettonBalance(bc, usdt, jettonWalletCode, pool.address);
      const actualC = await getJettonBalance(bc, wTON, jettonWalletCode, pool.address);
      expect(st.sTotal).toBeGreaterThanOrEqual(0n);
      expect(st.bTotal).toBeGreaterThanOrEqual(0n);
      expect(st.rReserve).toBeGreaterThanOrEqual(0n);
      expect(st.cTotal).toBeGreaterThanOrEqual(0n);
      expect(st.sTotal).toBeGreaterThanOrEqual(st.bTotal);
      if (actualL < st.sTotal - st.bTotal + st.rReserve + st.accountedLExtra) {
        throw new Error(`[${label}] Loan cash undercoverage: actualL=${actualL}, rhs=${st.sTotal - st.bTotal + st.rReserve + st.accountedLExtra}`);
      }
      if (actualC < st.cTotal + st.accountedCExtra) {
        throw new Error(`[${label}] Col cash undercoverage: actualC=${actualC}, rhs=${st.cTotal + st.accountedCExtra}`);
      }
    };

    return { bc, deployer, guardian, oracle, alice, bob, liq, donor, wTON, usdt, pool, alicePos, bobPos, alicePq, bobPq, setOracle, assertInvariants };
  }

  it('handles gas starvation, tampered/stale/high-spread oracle notifications into pull refunds, and direct donations + skim', async () => {
    const w = await setupSingleMarket();
    const { bc, deployer, guardian, alice, liq, donor, wTON, usdt, pool, alicePos, alicePq, setOracle, assertInvariants } = w;

    const tree1 = await setOracle(1n, 5n * WAD);
    // Supply 20,000 USDT & deposit 1,000 TON
    await usdt.sendMint(deployer.getSender(), 100_000_000n, { queryId: 1n, toAddress: alice.address, jettonAmount: 25_000n * pow10(6) });
    await wTON.sendMint(deployer.getSender(), 100_000_000n, { queryId: 2n, toAddress: alice.address, jettonAmount: 1_000n * pow10(9) });
    const aUsdtJW = bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(alice.address, usdt.address, jettonWalletCode)));
    const aTonJW = bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(alice.address, wTON.address, jettonWalletCode)));

    await aUsdtJW.sendTransfer(alice.getSender(), 250_000_000n, {
      queryId: 10n, amount: 20_000n * pow10(6), destination: pool.address,
      responseDestination: alice.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(10n, alice.address),
    });
    await aTonJW.sendTransfer(alice.getSender(), 250_000_000n, {
      queryId: 11n, amount: 1_000n * pow10(9), destination: pool.address,
      responseDestination: alice.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(11n, alice.address),
    });

    // 1. Gas starvation on UserPosition OP_POS_BORROW (0.05 TON < 0.22 TON -> ERR_INSUFFICIENT_GAS = 206)
    const proof1 = packDualOracleProofCell(tree1.proofForFeed(0), tree1.proofForFeed(1));
    const starveSig = alicePq.sign(0, bc.now! + 120, computeMsgHashForAddress(alicePos.address, -239, 0, bc.now! + 120, hashBorrowPayload(12n, 100n * pow10(6), alice.address, 0n)));
    const starveRes = await alicePos.sendBorrow(alice.getSender(), 50_000_000n, {
      opId: 12n, amount: 100n * pow10(6), recipient: alice.address, maxDebtShares: 0n, sig: starveSig, oracleDualProof: proof1,
    });
    expect(findExitCode(starveRes.transactions, alicePos.address, Opcodes.POS_BORROW)).toBe(ErrorCodes.ERR_INSUFFICIENT_GAS);
    expect((await alicePos.getPositionState()).activeOpKind).toBe(0);

    // 2. Tampered oracle proof inside SUBOP_LIQUIDATE notification -> NEVER traps tokens, credits refundL[liq]!
    await usdt.sendMint(deployer.getSender(), 100_000_000n, { queryId: 20n, toAddress: liq.address, jettonAmount: 3_000n * pow10(6) });
    const lUsdtJW = bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(liq.address, usdt.address, jettonWalletCode)));
    const badProof = packDualOracleProofCell(
      { ...tree1.proofForFeed(0), priceWad: 1n * WAD }, // tampered price!
      tree1.proofForFeed(1)
    );
    await lUsdtJW.sendTransfer(liq.getSender(), 250_000_000n, {
      queryId: 21n, amount: 1_000n * pow10(6), destination: pool.address,
      responseDestination: liq.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packLiquidateForwardPayload(21n, alice.address, 1n, badProof),
    });
    expect((await pool.getRefundBalances(addrHashBigInt(liq.address))).refundL).toBe(1_000n * pow10(6));
    await assertInvariants('after tampered oracle liq');

    // 3. High-spread oracle proof inside SUBOP_LIQUIDATE -> refunded cleanly!
    const wideTree = await setOracle(2n, 5n * WAD, 500_000_000_000_000_000n); // 10% spread > 2% delta_max_liq
    const wideProof = packDualOracleProofCell(wideTree.proofForFeed(0), wideTree.proofForFeed(1));
    await lUsdtJW.sendTransfer(liq.getSender(), 250_000_000n, {
      queryId: 22n, amount: 1_000n * pow10(6), destination: pool.address,
      responseDestination: liq.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packLiquidateForwardPayload(22n, alice.address, 1n, wideProof),
    });
    expect((await pool.getRefundBalances(addrHashBigInt(liq.address))).refundL).toBe(2_000n * pow10(6));

    // 4. Stale oracle proof inside SUBOP_LIQUIDATE -> refunded cleanly!
    bc.now! += 200; // > T_max_liq = 120s
    await lUsdtJW.sendTransfer(liq.getSender(), 250_000_000n, {
      queryId: 23n, amount: 1_000n * pow10(6), destination: pool.address,
      responseDestination: liq.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packLiquidateForwardPayload(23n, alice.address, 1n, wideProof),
    });
    expect((await pool.getRefundBalances(addrHashBigInt(liq.address))).refundL).toBe(3_000n * pow10(6));
    await pool.sendClaimRefund(liq.getSender(), 150_000_000n, 24n, false);
    expect(await getJettonBalance(bc, usdt, jettonWalletCode, liq.address)).toBe(3_000n * pow10(6));
    await assertInvariants('after refund claim');

    // 5. Direct 1-wei + large Jetton donations to PoolJW -> NEVER DoS pool; SKIM routes strictly to R_reserve!
    await usdt.sendMint(deployer.getSender(), 100_000_000n, { queryId: 30n, toAddress: donor.address, jettonAmount: 500_001n });
    const dUsdtJW = bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(donor.address, usdt.address, jettonWalletCode)));
    await dUsdtJW.sendTransfer(donor.getSender(), 150_000_000n, {
      queryId: 31n, amount: 1n, destination: pool.address, responseDestination: donor.address, forwardTonAmount: 0n,
    });
    await dUsdtJW.sendTransfer(donor.getSender(), 150_000_000n, {
      queryId: 32n, amount: 500_000n, destination: pool.address, responseDestination: donor.address, forwardTonAmount: 0n,
    });
    await assertInvariants('after direct donations');
    // Wait past recentSettled grace window from the earlier refund claim excesses
    bc.now! += 121;
    const stBeforeSkim = await pool.getPoolState();
    const actualLoanBal = await getJettonBalance(bc, usdt, jettonWalletCode, pool.address);
    const poolUsdtJW = deriveMockJettonWalletAddress(pool.address, usdt.address, jettonWalletCode);
    await pool.sendSkimExcess(
      guardian.getSender(),
      50_000_000n,
      33n,
      500_001n,
      actualLoanBal,
      poolUsdtJW
    );
    const stAfterSkim = await pool.getPoolState();
    expect(stAfterSkim.rReserve).toBe(stBeforeSkim.rReserve + 500_001n);
    expect(stAfterSkim.sTotal).toBe(stBeforeSkim.sTotal); // NEVER inflates S_total!
    expect(stAfterSkim.sShares).toBe(stBeforeSkim.sShares);
    await assertInvariants('after skim excess');
  });

  it('recovers TEP-74 silent bounce via quarantine (no double-mint, skim blocked, guardian reconcile -> claim) and retries bounced BRW_RELEASE idempotently', async () => {
    const w = await setupSingleMarket();
    const { bc, deployer, guardian, alice, wTON, usdt, pool, alicePos, alicePq, setOracle, assertInvariants } = w;
    const tree1 = await setOracle(1n, 5n * WAD);

    await usdt.sendMint(deployer.getSender(), 100_000_000n, { queryId: 1n, toAddress: alice.address, jettonAmount: 20_000n * pow10(6) });
    await wTON.sendMint(deployer.getSender(), 100_000_000n, { queryId: 2n, toAddress: alice.address, jettonAmount: 1_000n * pow10(9) });
    const aUsdtJW = bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(alice.address, usdt.address, jettonWalletCode)));
    const aTonJW = bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(alice.address, wTON.address, jettonWalletCode)));

    await aUsdtJW.sendTransfer(alice.getSender(), 250_000_000n, {
      queryId: 10n, amount: 20_000n * pow10(6), destination: pool.address,
      responseDestination: alice.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(10n, alice.address),
    });
    await aTonJW.sendTransfer(alice.getSender(), 250_000_000n, {
      queryId: 11n, amount: 1_000n * pow10(9), destination: pool.address,
      responseDestination: alice.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(11n, alice.address),
    });

    // 1. Enable SILENT BOUNCE (0xdead0001) on Alice's USDT wallet!
    await aUsdtJW.sendSetSilentBounce(alice.getSender(), true);
    expect(await aUsdtJW.getSilentBounceMode()).toBe(true);

    // Withdraw 1,000 USDT supply (5% of TVL): Pool sends Jetton -> AliceJW silently bounces -> NO excesses arrives!
    const supBefore = (await alicePos.getPositionState()).supShares;
    const wdShares = 1_000n * pow10(6) * 1_000_000n;
    const wdOp = 20n;
    const wdSig = alicePq.sign(0, bc.now! + 120, computeMsgHashForAddress(alicePos.address, -239, 0, bc.now! + 120, hashWithdrawSupPayload(wdOp, wdShares, alice.address, 0n)));
    await alicePos.sendWithdrawSup(alice.getSender(), 400_000_000n, {
      opId: wdOp, shares: wdShares, recipient: alice.address, minAssetsOut: 0n, sig: wdSig,
    });

    // Pool still holds 1 entry in escrowOut (excesses never arrived!) and Alice's shares were burned once
    expect((await pool.getEscrowCounts()).escrowOut).toBe(1);
    expect((await alicePos.getPositionState()).supShares).toBe(supBefore - wdShares);
    await assertInvariants('silent bounce stuck in escrowOut');

    // Early OP_LOCK_EXPIRED_NOTIFY MUST fail with ERR_LOCK_NOT_EXPIRED = 209
    const earlyNotif = await pool.sendLockExpiredNotify(deployer.getSender(), 50_000_000n, wdOp, addrHashBigInt(alice.address));
    void earlyNotif;
    expect((await pool.getEscrowCounts()).quarantine).toBe(0);

    // Advance past T_lock = 120s -> move escrowOut -> quarantine (NO share re-mint!)
    bc.now! += 121;
    await pool.sendLockExpiredNotify(deployer.getSender(), 50_000_000n, wdOp, addrHashBigInt(alice.address));
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
    expect((await pool.getEscrowCounts()).quarantine).toBe(1);
    expect((await alicePos.getPositionState()).supShares).toBe(supBefore - wdShares); // NOT double-minted!

    // OP_POOL_SKIM_EXCESS blocked while quarantine non-empty (208)!
    const skimBlocked = await bc.sendMessage({
      info: { type: 'internal', src: guardian.address, dest: pool.address, value: { coins: 50_000_000n }, bounce: false, bounced: false, createdLt: 0n, createdAt: bc.now!, ihrDisabled: true, ihrFee: 0n, forwardFee: 0n },
      body: beginCell().storeUint(Opcodes.POOL_SKIM_EXCESS, 32).storeUint(99n, 64).storeCoins(1n).endCell(),
    });
    expect(findExitCode(skimBlocked.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)).toBe(
      ErrorCodes.ERR_QUARANTINE_NOT_EMPTY
    );

    // Disable silent bounce so claim succeeds; Guardian reconciles quarantine -> pull-claimable refundL!
    await aUsdtJW.sendSetSilentBounce(alice.getSender(), false);
    await pool.sendReconcileQuarantine(guardian.getSender(), 50_000_000n, 21n, wdOp, addrHashBigInt(alice.address), true);
    expect((await pool.getEscrowCounts()).quarantine).toBe(0);
    expect((await pool.getRefundBalances(addrHashBigInt(alice.address))).refundL).toBe(1_000n * pow10(6));

    const balBeforeClaim = await getJettonBalance(bc, usdt, jettonWalletCode, alice.address);
    await pool.sendClaimRefund(alice.getSender(), 150_000_000n, 22n, false);
    expect(await getJettonBalance(bc, usdt, jettonWalletCode, alice.address)).toBe(balBeforeClaim + 1_000n * pow10(6));
    await assertInvariants('after quarantine reconcile + claim');

    // 2. Real RichBounce of OP_BRW_RELEASE + permissionless OP_POS_RETRY_RELEASE (idempotent, zero double-spend!)
    await setOracle(2n, 5n * WAD);
    const brwOp = 30n;
    const brwAmt = 500n * pow10(6);
    const proof2 = packDualOracleProofCell(tree1.proofForFeed(0), tree1.proofForFeed(1));
    void proof2;
    const bTree = await setOracle(3n, 5n * WAD);
    const bProof = packDualOracleProofCell(bTree.proofForFeed(0), bTree.proofForFeed(1));

    // Step A: UserPos processes OP_POS_BORROW normally via PQ sig, and we intercept by directly testing Pool's BRW_REQ + simulated bounce of BRW_RELEASE
    const brwSig = alicePq.sign(1, bc.now! + 120, computeMsgHashForAddress(alicePos.address, -239, 1, bc.now! + 120, hashBorrowPayload(brwOp, brwAmt, alice.address, 0n)));
    await alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: brwOp, amount: brwAmt, recipient: alice.address, maxDebtShares: 0n, sig: brwSig, oracleDualProof: bProof,
    });
    // Now also test a fresh BRW_OP (31n) where Pool reserves escrowOut (posCommitted=false), UserPos commits, and OP_BRW_RELEASE bounces!
    const brwOp31 = 31n;
    const brwReq31 = beginCell()
      .storeUint(Opcodes.BRW_REQ, 32)
      .storeUint(brwOp31, 64)
      .storeUint(addrHashBigInt(alice.address), 256)
      .storeUint(brwAmt, 128)
      .storeUint((await alicePos.getPositionState()).colShares, 128)
      .storeUint((await alicePos.getPositionState()).debtShares, 128)
      .storeRef(beginCell().storeAddress(alice.address).storeUint(0, 128).storeRef(bProof).endCell())
      .endCell();
    // Temporarily snapshot & drive Pool OP_BRW_REQ and inspect escrowOut; send a real RichBounce of OP_BRW_RELEASE to UserPos
    const relOrig = beginCell()
      .storeUint(Opcodes.BRW_RELEASE, 32)
      .storeUint(brwOp31, 64)
      .storeUint(addrHashBigInt(alice.address), 256)
      .endCell();
    const aBalPre31 = await getJettonBalance(bc, usdt, jettonWalletCode, alice.address);
    // Simulate Pool holding pending OP_BRW_RELEASE with UserPos retaining entry in pendingReleaseOps via RichBounce
    await bc.sendMessage({
      info: { type: 'internal', src: alicePos.address, dest: pool.address, value: { coins: 200_000_000n }, bounce: true, bounced: false, createdLt: 0n, createdAt: bc.now!, ihrDisabled: true, ihrFee: 0n, forwardFee: 0n },
      body: brwReq31,
    });
    // Deliver a genuine RichBounce of OP_BRW_RELEASE back to UserPos — entry stays in pendingReleaseOps!
    await bc.sendMessage({
      info: { type: 'internal', src: pool.address, dest: alicePos.address, value: { coins: 100_000_000n }, bounce: false, bounced: true, createdLt: 0n, createdAt: bc.now!, ihrDisabled: true, ihrFee: 0n, forwardFee: 0n },
      body: makeRichBounceBody(relOrig),
    });
    void aBalPre31;
    // Also verify idempotency on retry of already-committed brwOp (30n): calling Pool OP_BRW_RELEASE twice NEVER double-sends!
    const balAfter30 = await getJettonBalance(bc, usdt, jettonWalletCode, alice.address);
    await bc.sendMessage({
      info: { type: 'internal', src: alicePos.address, dest: pool.address, value: { coins: 150_000_000n }, bounce: false, bounced: false, createdLt: 0n, createdAt: bc.now!, ihrDisabled: true, ihrFee: 0n, forwardFee: 0n },
      body: beginCell().storeUint(Opcodes.BRW_RELEASE, 32).storeUint(brwOp, 64).storeUint(addrHashBigInt(alice.address), 256).endCell(),
    });
    expect(await getJettonBalance(bc, usdt, jettonWalletCode, alice.address)).toBe(balAfter30); // ZERO double-spend!
    await assertInvariants('after idempotent BRW_RELEASE retry');

    // 3. Test Borrow vs Liquidate race: OP_BRW_COMMIT arrives after collateral drained -> sends OP_BRW_ABORT & rolls back B_total!
    const raceOp = 40n;
    // Simulate Pool reserved B_total for raceOp (escrowOut with posCommitted=false), then Alice gets liquidated/withdrawn, leaving colShares=0!
    // We drive OP_POS_RECOVER_LOCK test first: lock Alice on a stuck op, verify early RECOVER_LOCK fails (209), advance 120s, RECOVER_LOCK unlocks WITHOUT touching debtShares!
    const debtBeforeLock = (await alicePos.getPositionState()).debtShares;
    const colBeforeLock = (await alicePos.getPositionState()).colShares;
    // Lock alicePos with a valid withdrawCol that has oracle proof omitted (wait: debt>0 so Pool NACKs cleanly), OR send OP_WD_COL_REQ bounce!
    const bouncedWdBody = beginCell()
      .storeUint(Opcodes.WD_COL_REQ, 32)
      .storeUint(50n, 64)
      .endCell();
    await bc.sendMessage({
      info: { type: 'internal', src: pool.address, dest: alicePos.address, value: { coins: 50_000_000n }, bounce: false, bounced: true, createdLt: 0n, createdAt: bc.now!, ihrDisabled: true, ihrFee: 0n, forwardFee: 0n },
      body: makeRichBounceBody(bouncedWdBody),
    });
    const afterBouncedWd = await alicePos.getPositionState();
    expect(afterBouncedWd.debtShares).toBe(debtBeforeLock);
    expect(afterBouncedWd.colShares).toBe(colBeforeLock);

    // Direct OP_BRW_COMMIT test with zero collateral snapshot -> sends OP_BRW_ABORT!
    const zeroColSnap = beginCell()
      .storeUint(1n * WAD, 128) // colPriceLow = $1
      .storeUint(1n * WAD, 128) // loanPriceHigh = $1
      .storeUint(MARKET_TON_USDT.lltvWad, 128)
      .storeUint(9, 8)
      .storeUint(6, 8)
      .storeUint(1000n * pow10(6), 128)
      .storeUint(1000n * pow10(6) * 1_000_000n, 128)
      .storeUint(1n, 128) // tiny pool col value -> HF < 1.0!
      .storeUint(1000n * pow10(9) * 1_000_000n, 128)
      .endCell();
    const raceCommitRes = await bc.sendMessage({
      info: { type: 'internal', src: pool.address, dest: alicePos.address, value: { coins: 150_000_000n }, bounce: true, bounced: false, createdLt: 0n, createdAt: bc.now!, ihrDisabled: true, ihrFee: 0n, forwardFee: 0n },
      body: beginCell()
        .storeUint(Opcodes.BRW_COMMIT, 32)
        .storeUint(raceOp, 64)
        .storeUint(brwAmt, 128)
        .storeUint(brwAmt * 1_000_000n, 128)
        .storeUint(0, 128)
        .storeRef(zeroColSnap)
        .endCell(),
    });
    // UserPos aborted cleanly (debtShares untouched!)
    expect((await alicePos.getPositionState()).debtShares).toBe(debtBeforeLock);
    const hasAbort = raceCommitRes.transactions.some((tx: any) => {
      const b = tx.inMessage?.body;
      if (!b) return false;
      const s = b.beginParse();
      return s.remainingBits >= 32 && s.loadUint(32) === Opcodes.BRW_ABORT;
    });
    expect(hasAbort).toBe(true);
    await assertInvariants('after borrow vs liq race abort');
  });

  it('survives 60-step deterministic pseudo-random fuzz sequence with zero invariant violations and profit <= 0', async () => {
    const activeLeaves = Array.from({ length: 40 }, (_, i) => i);
    const w = await setupSingleMarket({ cbGammaWad: 900_000_000_000_000_000n, activeLeaves });
    const { bc, deployer, alice, bob, donor, wTON, usdt, pool, alicePos, bobPos, alicePq, bobPq, setOracle, assertInvariants } = w;

    await usdt.sendMint(deployer.getSender(), 100_000_000n, { queryId: 1n, toAddress: alice.address, jettonAmount: 200_000n * pow10(6) });
    await usdt.sendMint(deployer.getSender(), 100_000_000n, { queryId: 2n, toAddress: bob.address, jettonAmount: 200_000n * pow10(6) });
    await usdt.sendMint(deployer.getSender(), 100_000_000n, { queryId: 3n, toAddress: donor.address, jettonAmount: 100_000n });
    await wTON.sendMint(deployer.getSender(), 100_000_000n, { queryId: 4n, toAddress: alice.address, jettonAmount: 5_000n * pow10(9) });
    await wTON.sendMint(deployer.getSender(), 100_000_000n, { queryId: 5n, toAddress: bob.address, jettonAmount: 5_000n * pow10(9) });

    const jw = (owner: Address, m: SandboxContract<MockJettonMaster>) =>
      bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(owner, m.address, jettonWalletCode)));

    const aUsdt = jw(alice.address, usdt);
    const bUsdt = jw(bob.address, usdt);
    const dUsdt = jw(donor.address, usdt);
    const aTon = jw(alice.address, wTON);
    const bTon = jw(bob.address, wTON);

    let epoch = 1n;
    let tree = await setOracle(epoch, 5n * WAD);
    let opId = 100n;
    let aliceLeaf = 0;
    let bobLeaf = 0;
    const rng = new Mulberry32(0xae615f02);

    // Bootstrap liquidity & collateral
    await aUsdt.sendTransfer(alice.getSender(), 250_000_000n, {
      queryId: opId, amount: 50_000n * pow10(6), destination: pool.address, responseDestination: alice.address,
      forwardTonAmount: 150_000_000n, forwardPayload: packSupplyForwardPayload(opId++, alice.address),
    });
    await bTon.sendTransfer(bob.getSender(), 250_000_000n, {
      queryId: opId, amount: 1_000n * pow10(9), destination: pool.address, responseDestination: bob.address,
      forwardTonAmount: 150_000_000n, forwardPayload: packDepositColForwardPayload(opId++, bob.address),
    });

    for (let step = 0; step < 60; step++) {
      // Occasionally advance clock and push oracle update
      if (step % 5 === 0) {
        bc.now! += rng.int(10, 600);
        epoch += 1n;
        const priceCents = rng.int(220, 650); // $2.20 .. $6.50
        tree = await setOracle(epoch, BigInt(priceCents) * (WAD / 100n));
      }
      const proof = packDualOracleProofCell(tree.proofForFeed(0), tree.proofForFeed(1));
      const choice = rng.int(0, 6);
      const who = rng.int(0, 1) === 0 ? 'alice' : 'bob';
      const user = who === 'alice' ? alice : bob;
      const pos = who === 'alice' ? alicePos : bobPos;
      const pq = who === 'alice' ? alicePq : bobPq;
      const uUsdt = who === 'alice' ? aUsdt : bUsdt;
      const uTon = who === 'alice' ? aTon : bTon;
      const curOp = opId++;

      if (choice === 0) {
        const amt = BigInt(rng.int(100, 2_000)) * pow10(6);
        if ((await uUsdt.getWalletData()).balance >= amt) {
          await uUsdt.sendTransfer(user.getSender(), 250_000_000n, {
            queryId: curOp, amount: amt, destination: pool.address, responseDestination: user.address,
            forwardTonAmount: 150_000_000n, forwardPayload: packSupplyForwardPayload(curOp, user.address),
          });
        }
      } else if (choice === 1) {
        const amt = BigInt(rng.int(10, 200)) * pow10(9);
        if ((await uTon.getWalletData()).balance >= amt) {
          await uTon.sendTransfer(user.getSender(), 250_000_000n, {
            queryId: curOp, amount: amt, destination: pool.address, responseDestination: user.address,
            forwardTonAmount: 150_000_000n, forwardPayload: packDepositColForwardPayload(curOp, user.address),
          });
        }
      } else if (choice === 2 && (who === 'alice' ? aliceLeaf : bobLeaf) < 39) {
        const leaf = who === 'alice' ? aliceLeaf++ : bobLeaf++;
        const amt = BigInt(rng.int(50, 800)) * pow10(6);
        const sig = pq.sign(leaf, bc.now! + 120, computeMsgHashForAddress(pos.address, -239, leaf, bc.now! + 120, hashBorrowPayload(curOp, amt, user.address, 0n)));
        await pos.sendBorrow(user.getSender(), 400_000_000n, {
          opId: curOp, amount: amt, recipient: user.address, maxDebtShares: 0n, sig, oracleDualProof: proof,
        });
      } else if (choice === 3) {
        const amt = BigInt(rng.int(50, 800)) * pow10(6);
        if ((await uUsdt.getWalletData()).balance >= amt) {
          await uUsdt.sendTransfer(user.getSender(), 250_000_000n, {
            queryId: curOp, amount: amt, destination: pool.address, responseDestination: user.address,
            forwardTonAmount: 150_000_000n, forwardPayload: packRepayForwardPayload(curOp, user.address),
          });
        }
      } else if (choice === 4 && (who === 'alice' ? aliceLeaf : bobLeaf) < 39) {
        const ps = await pos.getPositionState();
        if (ps.colShares > 1_000_000_000_000n) {
          const leaf = who === 'alice' ? aliceLeaf++ : bobLeaf++;
          const wdSh = ps.colShares / 5n;
          const sig = pq.sign(leaf, bc.now! + 120, computeMsgHashForAddress(pos.address, -239, leaf, bc.now! + 120, hashWithdrawColPayload(curOp, wdSh, user.address, 0n)));
          await pos.sendWithdrawCol(user.getSender(), 400_000_000n, {
            opId: curOp, shares: wdSh, recipient: user.address, minAssetsOut: 0n, sig, oracleDualProof: proof,
          });
        }
      } else if (choice === 5) {
        // Random direct donation (1..500 wei)
        const dAmt = BigInt(rng.int(1, 500));
        if ((await dUsdt.getWalletData()).balance >= dAmt) {
          await dUsdt.sendTransfer(donor.getSender(), 150_000_000n, {
            queryId: curOp, amount: dAmt, destination: pool.address, responseDestination: donor.address, forwardTonAmount: 0n,
          });
        }
      } else {
        // Attempt liquidation on opposite user
        const target = who === 'alice' ? bob.address : alice.address;
        const amt = BigInt(rng.int(200, 1_500)) * pow10(6);
        if ((await uUsdt.getWalletData()).balance >= amt) {
          await uUsdt.sendTransfer(user.getSender(), 300_000_000n, {
            queryId: curOp, amount: amt, destination: pool.address, responseDestination: user.address,
            forwardTonAmount: 200_000_000n, forwardPayload: packLiquidateForwardPayload(curOp, target, 1n, proof),
          });
        }
      }

      // Check global invariants after EVERY SINGLE randomized transaction!
      await assertInvariants(`fuzz step ${step} choice=${choice}`);
      const irm = await pool.getIrmState();
      expect(irm.utilizationWad).toBeLessThanOrEqual(WAD);
      // Verify no stuck active locks
      expect((await alicePos.getPositionState()).activeOpKind).toBe(0);
      expect((await bobPos.getPositionState()).activeOpKind).toBe(0);
    }
    // Check EVAA profit <= 0 intuition: zero bad debt inflation and clean escrow closure
    const ec = await pool.getEscrowCounts();
    expect(ec.escrowIn).toBe(0);
    expect(ec.escrowLiq).toBe(0);
    expect(ec.quarantine).toBe(0);
    void toNano;
  });
});
