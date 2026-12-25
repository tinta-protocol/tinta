import { createHash } from 'crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain, SandboxContract, TreasuryContract } from '@ton/sandbox';
import { Address, beginCell, Cell, Dictionary, contractAddress } from '@ton/core';
import {
  DEFAULT_TIMELOCK_DELAY,
  GuardianTimelock,
  hashGovQueuePayload,
} from '../wrappers/GuardianTimelock';
import {
  ErrorCodes,
  MARKET_TON_USDT,
  MARKET_TSTON_TON,
  Opcodes,
  WAD,
} from '../wrappers/MarketConfigs';
import {
  deriveMockJettonV2WalletAddress,
  deriveMockJettonWalletAddress,
  MockJettonMaster,
  MockJettonV2Master,
  MockJettonWallet,
  buildJettonTransferBody,
} from '../wrappers/MockJetton';
import { OracleMerkleTree, OraclePriceLeaf, packDualOracleProofCell } from '../wrappers/OracleMerkle';
import {
  IsolatedPool,
  deriveJettonWalletAddress,
  packDepositColForwardPayload,
  packJettonDerivation,
  packLiquidateForwardPayload,
  packPoolSetCaps,
  packRepayForwardPayload,
  packSupplyForwardPayload,
} from '../wrappers/IsolatedPool';
import { WtonMaster, buildWtonBurnNotificationBody, buildWtonMasterContentCell } from '../wrappers/WtonMaster';
import { deriveWtonWalletAddress } from '../wrappers/WtonWallet';
import {
  UserPosition,
  addrHashBigInt,
  bufToUint256,
  hashBorrowPayload,
  hashEmergencyExitPayload,
  hashWithdrawColPayload,
  hashWithdrawSupPayload,
} from '../wrappers/UserPosition';
import { computeMsgHashForAddress, XmssKeypair } from '../wrappers/WotsC256';
import {
  computeManifestChecksum,
  fingerprintForSigner,
  loadDeploymentManifest,
  resolveMarketCaps,
  validateDeploymentManifest,
  buildDeploymentPlan,
} from '../scripts/deployTestnet';

jest.setTimeout(120_000);

async function compileTolk(entry: string): Promise<Cell> {
  const res = await runTolkCompiler({
    entrypointFileName: entry,
    fsReadCallback: (p) => require('fs').readFileSync(join(__dirname, '..', p), 'utf8'),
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

function findTx(txs: any[], addr: Address, op?: number): any | undefined {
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
  return undefined;
}

function makeInternalRaw(src: Address, dest: Address, value: bigint, body: Cell, bounced = false) {
  return {
    info: {
      type: 'internal' as const,
      src,
      dest,
      value: { coins: value },
      bounce: false,
      bounced,
      createdLt: 0n,
      createdAt: 1_766_200_000,
      ihrDisabled: true,
      ihrFee: 0n,
      forwardFee: 0n,
    },
    body,
  };
}

function makeRichBounceBody(originalBody: Cell, exitCode = 133): Cell {
  const origInfo = beginCell()
    .storeCoins(100_000_000n)
    .storeBit(false)
    .storeUint(1n, 64)
    .storeUint(1_766_200_000, 32)
    .endCell();
  return beginCell()
    .storeUint(0xfffffffe, 32)
    .storeRef(originalBody)
    .storeRef(origInfo)
    .storeUint(0, 8)
    .storeInt(exitCode, 32)
    .storeBit(false)
    .endCell();
}

async function getWalletBalance(bc: Blockchain, walletAddr: Address): Promise<bigint> {
  const st = await bc.getContract(walletAddr);
  if (st.accountState?.type !== 'active') return 0n;
  const w = bc.openContract(MockJettonWallet.createFromAddress(walletAddr));
  return (await w.getWalletData()).balance;
}

async function sendWalletTransfer(
  bc: Blockchain,
  walletAddr: Address,
  sender: SandboxContract<TreasuryContract>,
  params: Parameters<typeof buildJettonTransferBody>[0],
  value = 300_000_000n
) {
  const w = bc.openContract(MockJettonWallet.createFromAddress(walletAddr));
  return w.sendTransfer(sender.getSender(), value, params);
}

interface Codes {
  pool: Cell;
  pos: Cell;
  oracle: Cell;
  guardian: Cell;
  jettonMaster: Cell;
  jettonWallet: Cell;
  jettonV2Master: Cell;
  jettonV2Wallet: Cell;
  wtonMaster: Cell;
  wtonWallet: Cell;
}

describe('Production Completion: Jetton v2, Guarded Caps/Sunset, wTON, Deploy Manifests', () => {
  let codes: Codes;

  beforeAll(async () => {
    const [
      pool,
      pos,
      oracle,
      guardian,
      jettonMaster,
      jettonWallet,
      jettonV2Master,
      jettonV2Wallet,
      wtonMaster,
      wtonWallet,
    ] = await Promise.all([
      compileTolk('contracts/isolated_pool.tolk'),
      compileTolk('contracts/user_position.tolk'),
      compileTolk('contracts/oracle_epoch.tolk'),
      compileTolk('contracts/guardian_timelock.tolk'),
      compileTolk('contracts/test/mock_jetton_master.tolk'),
      compileTolk('contracts/test/mock_jetton_wallet.tolk'),
      compileTolk('contracts/test/mock_jetton_v2_master.tolk'),
      compileTolk('contracts/test/mock_jetton_v2_wallet.tolk'),
      compileTolk('contracts/wton_master.tolk'),
      compileTolk('contracts/wton_wallet.tolk'),
    ]);
    codes = {
      pool,
      pos,
      oracle,
      guardian,
      jettonMaster,
      jettonWallet,
      jettonV2Master,
      jettonV2Wallet,
      wtonMaster,
      wtonWallet,
    };
  });

  it('supports Jetton v2 (TON USDT) derivation and full Supply/Deposit/Borrow/Repay/Withdraw/Liquidate lifecycle', async () => {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('deployer');
    const oracleTreasury = await bc.treasury('oracleAdmin');
    const supplier = await bc.treasury('supplier');
    const alice = await bc.treasury('alice');
    const bob = await bc.treasury('bob');
    const liquidator = await bc.treasury('liq');

    // Jetton v2 USDT loan master + standard TEP-74 TON collateral master
    const usdtV2 = bc.openContract(
      MockJettonV2Master.createFromConfig(
        {
          admin: deployer.address,
          content: beginCell().storeStringTail('USDT-JettonV2').endCell(),
          walletCode: codes.jettonV2Wallet,
        },
        codes.jettonV2Master
      )
    );
    const tonCol = bc.openContract(
      MockJettonMaster.createFromConfig(
        {
          admin: deployer.address,
          content: beginCell().storeStringTail('TON').endCell(),
          walletCode: codes.jettonWallet,
        },
        codes.jettonMaster
      )
    );
    await usdtV2.sendDeploy(deployer.getSender(), 200_000_000n);
    await tonCol.sendDeploy(deployer.getSender(), 200_000_000n);

    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market: MARKET_TON_USDT,
          guardianAddr: deployer.address,
          oracleAddr: oracleTreasury.address,
          deployerAddr: deployer.address,
          userPosCode: codes.pos,
          initialLastAccrualTs: bc.now!,
          initialRStarWad: 100_000_000_000_000_000n,
        },
        codes.pool
      )
    );
    await pool.sendDeploy(deployer.getSender(), 300_000_000n);

    // Default layouts/caps before initialization
    expect(await pool.getJettonLayouts()).toEqual({ loanLayout: 0, colLayout: 0 });
    expect(await pool.getCapState()).toEqual({ maxSupplyCap: 0n, maxColCap: 0n, sunsetMode: false });

    const poolLoanJW = deriveMockJettonV2WalletAddress(pool.address, usdtV2.address, codes.jettonV2Wallet);
    const expectedV2 = deriveJettonWalletAddress({
      owner: pool.address,
      master: usdtV2.address,
      walletCode: codes.jettonV2Wallet,
      layout: 1,
    });
    expect(poolLoanJW.equals(expectedV2)).toBe(true);
    expect((await usdtV2.getWalletAddress(pool.address)).equals(poolLoanJW)).toBe(true);
    const layout0WouldBe = deriveJettonWalletAddress({
      owner: pool.address,
      master: usdtV2.address,
      walletCode: codes.jettonV2Wallet,
      layout: 0,
    });
    expect(layout0WouldBe.equals(poolLoanJW)).toBe(false);

    const poolColJW = deriveMockJettonWalletAddress(pool.address, tonCol.address, codes.jettonWallet);

    // Mismatched layout (0 vs 1) must be rejected without locking wallets
    const badSet = await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 900n,
      loanJettonWallet: poolLoanJW,
      colJettonWallet: poolColJW,
      derivation: packJettonDerivation({
        loanJettonMaster: usdtV2.address,
        colJettonMaster: tonCol.address,
        loanWalletCode: codes.jettonV2Wallet,
        colWalletCode: codes.jettonWallet,
        hasSilentBounceFlag: true,
        loanLayout: 0,
        colLayout: 0,
      }),
    });
    expect(findExitCode(badSet.transactions, pool.address, Opcodes.POOL_SET_JETTON_WALLETS)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );
    expect((await pool.getJettonWallets()).walletsLocked).toBe(false);

    // Valid per-side layouts: loan Jetton v2 (1), collateral Standard TEP-74 (0)
    await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 901n,
      loanJettonWallet: poolLoanJW,
      colJettonWallet: poolColJW,
      derivation: packJettonDerivation({
        loanJettonMaster: usdtV2.address,
        colJettonMaster: tonCol.address,
        loanWalletCode: codes.jettonV2Wallet,
        colWalletCode: codes.jettonWallet,
        hasSilentBounceFlag: true,
        loanLayout: 1,
        colLayout: 0,
      }),
    });
    expect(await pool.getJettonLayouts()).toEqual({ loanLayout: 1, colLayout: 0 });
    expect((await pool.getJettonWallets()).walletsLocked).toBe(true);

    let opCounter = 1000n;

    // Mint and Supply USDT v2
    await usdtV2.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: supplier.address,
      jettonAmount: 100_000n * pow10(6),
    });
    const supplierV2JW = deriveMockJettonV2WalletAddress(supplier.address, usdtV2.address, codes.jettonV2Wallet);
    const supplyOp = opCounter++;
    await sendWalletTransfer(bc, supplierV2JW, supplier, {
      queryId: supplyOp,
      amount: 100_000n * pow10(6),
      destination: pool.address,
      responseDestination: supplier.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(supplyOp, supplier.address),
    });
    let st = await pool.getPoolState();
    expect(st.sTotal).toBe(100_000n * pow10(6));
    expect(st.sShares).toBe(100_000n * pow10(6) * 1_000_000n);

    // Deposit collateral (standard wallet) into the mixed-layout market
    await tonCol.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: alice.address,
      jettonAmount: 1_000n * pow10(9),
    });
    const aliceColJW = deriveMockJettonWalletAddress(alice.address, tonCol.address, codes.jettonWallet);
    const depOp = opCounter++;
    await sendWalletTransfer(bc, aliceColJW, alice, {
      queryId: depOp,
      amount: 1_000n * pow10(9),
      destination: pool.address,
      responseDestination: alice.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(depOp, alice.address),
    });
    st = await pool.getPoolState();
    expect(st.cTotal).toBe(1_000n * pow10(9));
    expect(st.cShares).toBe(1_000n * pow10(9) * 1_000_000n);

    // Init Alice position PQ root
    const alicePkSeed = makeSeed('v2-alice-pk');
    const alicePq = XmssKeypair.createFastForTesting(makeSeed('v2-alice-ms'), alicePkSeed, 12, [0, 1, 1024]);
    const alicePos = bc.openContract(
      UserPosition.createFromConfig(
        { poolAddr: pool.address, ownerHash: addrHashBigInt(alice.address) },
        codes.pos
      )
    );
    await alicePos.sendInit(alice.getSender(), 80_000_000n, {
      opId: opCounter++,
      xmssRoot: bufToUint256(alicePq.root),
      pkSeed: bufToUint256(alicePkSeed),
      height: 12,
      networkId: -239,
      tep911BackupHash: bufToUint256(makeSeed('v2-alice-tep911')),
    });
    expect((await alicePos.getPositionState()).initialized).toBe(true);

    // Push oracle epoch root directly
    const leaves1: OraclePriceLeaf[] = [
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ];
    const tree1 = new OracleMerkleTree(leaves1);
    await pool.sendUpdateOracleRoot(
      oracleTreasury.getSender(),
      50_000_000n,
      opCounter++,
      1n,
      bc.now!,
      bufToUint256(tree1.root)
    );
    const proof1 = packDualOracleProofCell(tree1.proofForFeed(0), tree1.proofForFeed(1));

    // Alice borrows USDT v2
    const aliceV2JW = deriveMockJettonV2WalletAddress(alice.address, usdtV2.address, codes.jettonV2Wallet);
    const borrowOp = opCounter++;
    const borrowAmt = 2_000n * pow10(6);
    const borrowSig = alicePq.sign(
      0,
      bc.now! + 120,
      computeMsgHashForAddress(
        alicePos.address,
        -239,
        0,
        bc.now! + 120,
        hashBorrowPayload(borrowOp, borrowAmt, alice.address, 0n)
      )
    );
    const borrowRes = await alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: borrowOp,
      amount: borrowAmt,
      recipient: alice.address,
      maxDebtShares: 0n,
      sig: borrowSig,
      oracleDualProof: proof1,
    });
    expect(findExitCode(borrowRes.transactions, alicePos.address, Opcodes.POS_BORROW)).toBe(0);
    expect((await alicePos.getPositionState()).debtShares).toBeGreaterThan(0n);
    expect(await getWalletBalance(bc, aliceV2JW)).toBe(borrowAmt);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);

    // Repay with overpayment + pull-claimable refund through Jetton v2 wallets
    bc.now! += 3600;
    await usdtV2.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: alice.address,
      jettonAmount: 5_000n * pow10(6),
    });
    const repayOp = opCounter++;
    await sendWalletTransfer(bc, aliceV2JW, alice, {
      queryId: repayOp,
      amount: 3_000n * pow10(6),
      destination: pool.address,
      responseDestination: alice.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packRepayForwardPayload(repayOp, alice.address),
    });
    expect((await alicePos.getPositionState()).debtShares).toBe(0n);
    const refundLBeforeClaim = (await pool.getRefundBalances(addrHashBigInt(alice.address))).refundL;
    expect(refundLBeforeClaim).toBeGreaterThan(900n * pow10(6));
    await pool.sendClaimRefund(alice.getSender(), 150_000_000n, opCounter++, false);
    expect((await pool.getRefundBalances(addrHashBigInt(alice.address))).refundL).toBe(0n);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);

    // Withdraw collateral to Alice's standard wallet (Jetton v1)
    const alicePosState = await alicePos.getPositionState();
    const wdShares = alicePosState.colShares / 10n;
    const wdOp = opCounter++;
    const wdSig = alicePq.sign(
      1024,
      bc.now! + 120,
      computeMsgHashForAddress(
        alicePos.address,
        -239,
        1024,
        bc.now! + 120,
        hashWithdrawColPayload(wdOp, wdShares, alice.address, 0n)
      )
    );
    const wdRes = await alicePos.sendWithdrawCol(alice.getSender(), 400_000_000n, {
      opId: wdOp,
      shares: wdShares,
      recipient: alice.address,
      minAssetsOut: 0n,
      sig: wdSig,
    });
    expect(findExitCode(wdRes.transactions, alicePos.address, Opcodes.POS_WITHDRAW_COL)).toBe(0);
    expect((await alicePos.getPositionState()).colShares).toBe(alicePosState.colShares - wdShares);
    expect(await getWalletBalance(bc, aliceColJW)).toBeGreaterThan(90n * pow10(9));
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);

    // Bob deposits collateral + borrows USDT v2; then price crash -> liquidation via Jetton v2 repayment
    await tonCol.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: bob.address,
      jettonAmount: 1_000n * pow10(9),
    });
    const bobColJW = deriveMockJettonWalletAddress(bob.address, tonCol.address, codes.jettonWallet);
    const bobDepOp = opCounter++;
    await sendWalletTransfer(bc, bobColJW, bob, {
      queryId: bobDepOp,
      amount: 1_000n * pow10(9),
      destination: pool.address,
      responseDestination: bob.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(bobDepOp, bob.address),
    });
    const bobPkSeed = makeSeed('v2-bob-pk');
    const bobPq = XmssKeypair.createFastForTesting(makeSeed('v2-bob-ms'), bobPkSeed, 12, [0, 1]);
    const bobPos = bc.openContract(
      UserPosition.createFromConfig(
        { poolAddr: pool.address, ownerHash: addrHashBigInt(bob.address) },
        codes.pos
      )
    );
    await bobPos.sendInit(bob.getSender(), 80_000_000n, {
      opId: opCounter++,
      xmssRoot: bufToUint256(bobPq.root),
      pkSeed: bufToUint256(bobPkSeed),
      height: 12,
      networkId: -239,
      tep911BackupHash: bufToUint256(makeSeed('v2-bob-tep911')),
    });
    // Push fresh oracle epoch after the 1-hour time jump (age <= tMaxBw = 60s)
    const treeBob = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(
      oracleTreasury.getSender(),
      50_000_000n,
      opCounter++,
      2n,
      bc.now!,
      bufToUint256(treeBob.root)
    );
    const proofBob = packDualOracleProofCell(treeBob.proofForFeed(0), treeBob.proofForFeed(1));
    const bobBorrowOp = opCounter++;
    const bobBorrowAmt = 2_000n * pow10(6);
    const bobSig = bobPq.sign(
      0,
      bc.now! + 120,
      computeMsgHashForAddress(
        bobPos.address,
        -239,
        0,
        bc.now! + 120,
        hashBorrowPayload(bobBorrowOp, bobBorrowAmt, bob.address, 0n)
      )
    );
    await bobPos.sendBorrow(bob.getSender(), 400_000_000n, {
      opId: bobBorrowOp,
      amount: bobBorrowAmt,
      recipient: bob.address,
      maxDebtShares: 0n,
      sig: bobSig,
      oracleDualProof: proofBob,
    });
    expect((await bobPos.getPositionState()).debtShares).toBeGreaterThan(0n);

    // TON price crash to $1.20 -> liquidate Bob using Jetton v2 USDT transfer
    const tree2 = new OracleMerkleTree([
      { feedId: 0, priceWad: 1_200_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(
      oracleTreasury.getSender(),
      50_000_000n,
      opCounter++,
      3n,
      bc.now!,
      bufToUint256(tree2.root)
    );
    const proof2 = packDualOracleProofCell(tree2.proofForFeed(0), tree2.proofForFeed(1));
    await usdtV2.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: liquidator.address,
      jettonAmount: 5_000n * pow10(6),
    });
    const liqV2JW = deriveMockJettonV2WalletAddress(liquidator.address, usdtV2.address, codes.jettonV2Wallet);
    const liqColJW = deriveMockJettonWalletAddress(liquidator.address, tonCol.address, codes.jettonWallet);
    const liqOp = opCounter++;
    await sendWalletTransfer(bc, liqV2JW, liquidator, {
      queryId: liqOp,
      amount: 3_000n * pow10(6),
      destination: pool.address,
      responseDestination: liquidator.address,
      forwardTonAmount: 200_000_000n,
      forwardPayload: packLiquidateForwardPayload(liqOp, bob.address, 1n, proof2),
    });
    const bobAfterLiq = await bobPos.getPositionState();
    expect(bobAfterLiq.colShares < 1_000n * pow10(9) * 1_000_000n).toBe(true);
    expect(await getWalletBalance(bc, liqColJW)).toBeGreaterThan(0n);
    expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);

    // Cash coverage invariant with Jetton v2 loan wallet + standard col wallet
    st = await pool.getPoolState();
    const ex = await pool.getEscrowCounts();
    expect(ex.escrowIn).toBe(0);
    expect(ex.escrowOut).toBe(0);
    const actualLoan = await getWalletBalance(bc, poolLoanJW);
    const actualCol = await getWalletBalance(bc, poolColJW);
    expect(actualLoan).toBeGreaterThanOrEqual(st.sTotal - st.bTotal + st.rReserve);
    expect(actualCol).toBeGreaterThanOrEqual(st.cTotal);
  });

  it('enforces guarded TVL caps, safe refunds, sunset/wind-down mode, and immutable caps governance', async () => {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('deployer');
    const oracleTreasury = await bc.treasury('oracleAdmin');
    const supplier = await bc.treasury('supplier');
    const alice = await bc.treasury('alice');
    const bob = await bc.treasury('bob');
    const liquidator = await bc.treasury('liq');
    const exitRecipient = await bc.treasury('exitRecipient');

    // GuardianTimelock with real WOTS+C-256 quorum
    const height = 12;
    const gSeeds = [0, 1, 2].map((i) => ({ master: makeSeed(`caps-g-master-${i}`), pk: makeSeed(`caps-g-pk-${i}`) }));
    const gKeys = gSeeds.map((s) =>
      XmssKeypair.createFastForTesting(s.master, s.pk, height, [0, 1, 2, 3])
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
    await guardian.sendDeploy(deployer.getSender(), 800_000_000n);

    const loanMaster = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('USDT').endCell(), walletCode: codes.jettonWallet },
        codes.jettonMaster
      )
    );
    const colMaster = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('TON').endCell(), walletCode: codes.jettonWallet },
        codes.jettonMaster
      )
    );
    await loanMaster.sendDeploy(deployer.getSender(), 200_000_000n);
    await colMaster.sendDeploy(deployer.getSender(), 200_000_000n);

    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market: MARKET_TON_USDT,
          guardianAddr: guardian.address,
          oracleAddr: oracleTreasury.address,
          deployerAddr: deployer.address,
          userPosCode: codes.pos,
          initialLastAccrualTs: bc.now!,
          initialRStarWad: 100_000_000_000_000_000n,
        },
        codes.pool
      )
    );
    await pool.sendDeploy(deployer.getSender(), 300_000_000n);

    // Wrapper initial caps/sunset tail serialization must round-trip through storage
    const initCapsPool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market: MARKET_TON_USDT,
          guardianAddr: guardian.address,
          oracleAddr: oracleTreasury.address,
          deployerAddr: deployer.address,
          userPosCode: codes.pos,
          initialLastAccrualTs: bc.now!,
          initialRStarWad: 100_000_000_000_000_000n,
          initialMaxSupplyCap: 123_456n,
          initialMaxColCap: 654_321n,
          initialSunsetMode: true,
        },
        codes.pool
      )
    );
    await initCapsPool.sendDeploy(deployer.getSender(), 200_000_000n);
    expect(await initCapsPool.getCapState()).toEqual({
      maxSupplyCap: 123_456n,
      maxColCap: 654_321n,
      sunsetMode: true,
    });
    expect((await initCapsPool.getPoolState()).marketId).toBe(0);

    const poolLoanJW = deriveMockJettonWalletAddress(pool.address, loanMaster.address, codes.jettonWallet);
    const poolColJW = deriveMockJettonWalletAddress(pool.address, colMaster.address, codes.jettonWallet);
    await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 1n,
      loanJettonWallet: poolLoanJW,
      colJettonWallet: poolColJW,
      derivation: packJettonDerivation({
        loanJettonMaster: loanMaster.address,
        colJettonMaster: colMaster.address,
        loanWalletCode: codes.jettonWallet,
        colWalletCode: codes.jettonWallet,
        hasSilentBounceFlag: true,
        layout: 0,
      }),
    });

    const setCapsViaTimelock = async (
      baseOpId: bigint,
      caps: { maxSupplyCap: bigint; maxColCap: bigint; sunsetMode: boolean },
      leafIdx: number
    ) => {
      const payload = packPoolSetCaps({
        opId: baseOpId + 1n,
        maxSupplyCap: caps.maxSupplyCap,
        maxColCap: caps.maxColCap,
        sunsetMode: caps.sunsetMode,
      });
      const qHash = hashGovQueuePayload({
        opId: baseOpId,
        target: pool.address,
        valueCoins: 100_000_000n,
        delayOverride: 0,
        opPayload: payload,
      });
      const validUntil = bc.now! + 300;
      const sigs = [0, 1].map((id) => ({
        signerId: id,
        signature: gKeys[id].sign(
          leafIdx,
          validUntil,
          computeMsgHashForAddress(guardian.address, -239, leafIdx, validUntil, qHash)
        ),
      }));
      const before = await guardian.getGovState();
      const txId = before.nextTxId;
      await guardian.sendQueue(deployer.getSender(), 500_000_000n, {
        opId: baseOpId,
        target: pool.address,
        valueCoins: 100_000_000n,
        opPayload: payload,
        sigs,
      });
      bc.now! += DEFAULT_TIMELOCK_DELAY + 10;
      const execRes = await guardian.sendExecute(deployer.getSender(), 200_000_000n, baseOpId + 2n, txId);
      return { execRes, txId };
    };

    // Unauthorized caller cannot set caps
    const unauth = await pool.sendSetCaps(deployer.getSender(), 50_000_000n, {
      opId: 2n,
      maxSupplyCap: 1n,
      maxColCap: 1n,
      sunsetMode: false,
    });
    expect(findExitCode(unauth.transactions, pool.address, Opcodes.POOL_SET_CAPS)).toBe(
      ErrorCodes.ERR_UNAUTHORIZED
    );
    expect(await pool.getCapState()).toEqual({ maxSupplyCap: 0n, maxColCap: 0n, sunsetMode: false });

    // Authorized caps via timelock
    const maxSupplyCap = 10_000n * pow10(6);
    const maxColCap = 5_000n * pow10(9);
    await setCapsViaTimelock(
      10n,
      { maxSupplyCap, maxColCap, sunsetMode: false },
      0
    );
    expect(await pool.getCapState()).toEqual({ maxSupplyCap, maxColCap, sunsetMode: false });

    let opCounter = 100n;
    const supplierJW = deriveMockJettonWalletAddress(supplier.address, loanMaster.address, codes.jettonWallet);
    const aliceColJW = deriveMockJettonWalletAddress(alice.address, colMaster.address, codes.jettonWallet);
    const bobColJW = deriveMockJettonWalletAddress(bob.address, colMaster.address, codes.jettonWallet);

    // Under-cap Supply succeeds
    await loanMaster.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: supplier.address,
      jettonAmount: 12_000n * pow10(6),
    });
    const supOp = opCounter++;
    await sendWalletTransfer(bc, supplierJW, supplier, {
      queryId: supOp,
      amount: 8_000n * pow10(6),
      destination: pool.address,
      responseDestination: supplier.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(supOp, supplier.address),
    });
    let st = await pool.getPoolState();
    expect(st.sTotal).toBe(8_000n * pow10(6));
    const sSharesAfterUnderCap = st.sShares;

    // Over-cap Supply safely refunds amount with zero state corruption
    const overSupOp = opCounter++;
    await sendWalletTransfer(bc, supplierJW, supplier, {
      queryId: overSupOp,
      amount: 3_000n * pow10(6),
      destination: pool.address,
      responseDestination: supplier.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(overSupOp, supplier.address),
    });
    st = await pool.getPoolState();
    expect(st.sTotal).toBe(8_000n * pow10(6));
    expect(st.sShares).toBe(sSharesAfterUnderCap);
    expect((await pool.getEscrowCounts()).escrowIn).toBe(0);
    expect((await pool.getRefundBalances(addrHashBigInt(supplier.address))).refundL).toBe(
      3_000n * pow10(6)
    );
    await pool.sendClaimRefund(supplier.getSender(), 150_000_000n, opCounter++, false);
    expect((await pool.getRefundBalances(addrHashBigInt(supplier.address))).refundL).toBe(0n);

    // Under-cap DepositCol succeeds
    await colMaster.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: alice.address,
      jettonAmount: 8_000n * pow10(9),
    });
    await colMaster.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: bob.address,
      jettonAmount: 1_000n * pow10(9),
    });
    const depUnder = opCounter++;
    await sendWalletTransfer(bc, aliceColJW, alice, {
      queryId: depUnder,
      amount: 4_000n * pow10(9),
      destination: pool.address,
      responseDestination: alice.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(depUnder, alice.address),
    });
    st = await pool.getPoolState();
    expect(st.cTotal).toBe(4_000n * pow10(9));
    const cSharesAfterUnderCap = st.cShares;

    // Over-cap DepositCol safely refunds amount
    const depOver = opCounter++;
    await sendWalletTransfer(bc, aliceColJW, alice, {
      queryId: depOver,
      amount: 3_000n * pow10(9),
      destination: pool.address,
      responseDestination: alice.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(depOver, alice.address),
    });
    st = await pool.getPoolState();
    expect(st.cTotal).toBe(4_000n * pow10(9));
    expect(st.cShares).toBe(cSharesAfterUnderCap);
    expect((await pool.getRefundBalances(addrHashBigInt(alice.address))).refundC).toBe(
      3_000n * pow10(9)
    );
    await pool.sendClaimRefund(alice.getSender(), 150_000_000n, opCounter++, true);
    expect((await pool.getRefundBalances(addrHashBigInt(alice.address))).refundC).toBe(0n);

    // Bob deposits collateral under remaining cap
    const bobDep = opCounter++;
    await sendWalletTransfer(bc, bobColJW, bob, {
      queryId: bobDep,
      amount: 1_000n * pow10(9),
      destination: pool.address,
      responseDestination: bob.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(bobDep, bob.address),
    });
    st = await pool.getPoolState();
    expect(st.cTotal).toBe(5_000n * pow10(9));

    // Init PQ roots & oracle root
    const supplierPk = makeSeed('caps-sup-pk');
    const supplierPq = XmssKeypair.createFastForTesting(makeSeed('caps-sup-ms'), supplierPk, 12, [0, 1]);
    const supplierPos = bc.openContract(
      UserPosition.createFromConfig({ poolAddr: pool.address, ownerHash: addrHashBigInt(supplier.address) }, codes.pos)
    );
    await supplierPos.sendInit(supplier.getSender(), 80_000_000n, {
      opId: opCounter++,
      xmssRoot: bufToUint256(supplierPq.root),
      pkSeed: bufToUint256(supplierPk),
      height: 12,
      networkId: -239,
      tep911BackupHash: bufToUint256(makeSeed('caps-sup-tep')),
    });

    const alicePk = makeSeed('caps-alice-pk');
    const alicePq = XmssKeypair.createFastForTesting(makeSeed('caps-alice-ms'), alicePk, 12, [0, 1, 2, 3]);
    const alicePos = bc.openContract(
      UserPosition.createFromConfig({ poolAddr: pool.address, ownerHash: addrHashBigInt(alice.address) }, codes.pos)
    );
    await alicePos.sendInit(alice.getSender(), 80_000_000n, {
      opId: opCounter++,
      xmssRoot: bufToUint256(alicePq.root),
      pkSeed: bufToUint256(alicePk),
      height: 12,
      networkId: -239,
      tep911BackupHash: bufToUint256(makeSeed('caps-alice-tep')),
    });

    const bobPk = makeSeed('caps-bob-pk');
    const bobPq = XmssKeypair.createFastForTesting(makeSeed('caps-bob-ms'), bobPk, 12, [0, 1]);
    const bobPos = bc.openContract(
      UserPosition.createFromConfig({ poolAddr: pool.address, ownerHash: addrHashBigInt(bob.address) }, codes.pos)
    );
    await bobPos.sendInit(bob.getSender(), 80_000_000n, {
      opId: opCounter++,
      xmssRoot: bufToUint256(bobPq.root),
      pkSeed: bufToUint256(bobPk),
      height: 12,
      networkId: -239,
      tep911BackupHash: bufToUint256(makeSeed('caps-bob-tep')),
    });

    const tree1 = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(
      oracleTreasury.getSender(),
      50_000_000n,
      opCounter++,
      1n,
      bc.now!,
      bufToUint256(tree1.root)
    );
    const proof1 = packDualOracleProofCell(tree1.proofForFeed(0), tree1.proofForFeed(1));

    // Alice & Bob borrow pre-sunset
    const aliceBorrowOp = opCounter++;
    const aliceBorrowAmt = 200n * pow10(6);
    await alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: aliceBorrowOp,
      amount: aliceBorrowAmt,
      recipient: alice.address,
      maxDebtShares: 0n,
      sig: alicePq.sign(
        0,
        bc.now! + 120,
        computeMsgHashForAddress(
          alicePos.address,
          -239,
          0,
          bc.now! + 120,
          hashBorrowPayload(aliceBorrowOp, aliceBorrowAmt, alice.address, 0n)
        )
      ),
      oracleDualProof: proof1,
    });
    const bobBorrowOp = opCounter++;
    const bobBorrowAmt = 500n * pow10(6);
    await bobPos.sendBorrow(bob.getSender(), 400_000_000n, {
      opId: bobBorrowOp,
      amount: bobBorrowAmt,
      recipient: bob.address,
      maxDebtShares: 0n,
      sig: bobPq.sign(
        0,
        bc.now! + 120,
        computeMsgHashForAddress(
          bobPos.address,
          -239,
          0,
          bc.now! + 120,
          hashBorrowPayload(bobBorrowOp, bobBorrowAmt, bob.address, 0n)
        )
      ),
      oracleDualProof: proof1,
    });
    expect((await alicePos.getPositionState()).debtShares).toBeGreaterThan(0n);
    expect((await bobPos.getPositionState()).debtShares).toBeGreaterThan(0n);

    // Enable immutable sunset/wind-down mode
    await setCapsViaTimelock(
      20n,
      { maxSupplyCap, maxColCap, sunsetMode: true },
      1
    );
    expect(await pool.getCapState()).toEqual({ maxSupplyCap, maxColCap, sunsetMode: true });

    // Sunset blocks new Supply + DepositCol (clean refunds)
    const preSunsetSup = await pool.getPoolState();
    const sunsetSupOp = opCounter++;
    await sendWalletTransfer(bc, supplierJW, supplier, {
      queryId: sunsetSupOp,
      amount: 100n * pow10(6),
      destination: pool.address,
      responseDestination: supplier.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(sunsetSupOp, supplier.address),
    });
    const postSunsetSup = await pool.getPoolState();
    expect(postSunsetSup.sTotal).toBe(preSunsetSup.sTotal);
    expect(postSunsetSup.sShares).toBe(preSunsetSup.sShares);
    expect((await pool.getRefundBalances(addrHashBigInt(supplier.address))).refundL).toBe(
      100n * pow10(6)
    );

    const sunsetDepOp = opCounter++;
    await sendWalletTransfer(bc, aliceColJW, alice, {
      queryId: sunsetDepOp,
      amount: 10n * pow10(9),
      destination: pool.address,
      responseDestination: alice.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(sunsetDepOp, alice.address),
    });
    const postSunsetDep = await pool.getPoolState();
    expect(postSunsetDep.cTotal).toBe(preSunsetSup.cTotal);
    expect(postSunsetDep.cShares).toBe(preSunsetSup.cShares);
    expect((await pool.getRefundBalances(addrHashBigInt(alice.address))).refundC).toBe(
      10n * pow10(9)
    );

    // Sunset blocks Borrow cleanly (NACK, no debt opened, no locked escrow)
    const aliceDebtBefore = (await alicePos.getPositionState()).debtShares;
    const sunsetBorrowOp = opCounter++;
    await alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: sunsetBorrowOp,
      amount: 100n * pow10(6),
      recipient: alice.address,
      maxDebtShares: 0n,
      sig: alicePq.sign(
        1,
        bc.now! + 120,
        computeMsgHashForAddress(
          alicePos.address,
          -239,
          1,
          bc.now! + 120,
          hashBorrowPayload(sunsetBorrowOp, 100n * pow10(6), alice.address, 0n)
        )
      ),
      oracleDualProof: proof1,
    });
    expect((await alicePos.getPositionState()).debtShares).toBe(aliceDebtBefore);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);

    // Sunset keeps Repay open
    await loanMaster.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: alice.address,
      jettonAmount: 2_000n * pow10(6),
    });
    const aliceLoanJW = deriveMockJettonWalletAddress(alice.address, loanMaster.address, codes.jettonWallet);
    const repayOp = opCounter++;
    await sendWalletTransfer(bc, aliceLoanJW, alice, {
      queryId: repayOp,
      amount: 500n * pow10(6),
      destination: pool.address,
      responseDestination: alice.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packRepayForwardPayload(repayOp, alice.address),
    });
    expect((await alicePos.getPositionState()).debtShares).toBe(0n);

    // Sunset keeps WithdrawSup open
    const supPosBefore = await supplierPos.getPositionState();
    const wsShares = supPosBefore.supShares / 20n;
    const wsOp = opCounter++;
    const wsRes = await supplierPos.sendWithdrawSup(supplier.getSender(), 400_000_000n, {
      opId: wsOp,
      shares: wsShares,
      recipient: supplier.address,
      minAssetsOut: 0n,
      sig: supplierPq.sign(
        0,
        bc.now! + 120,
        computeMsgHashForAddress(
          supplierPos.address,
          -239,
          0,
          bc.now! + 120,
          hashWithdrawSupPayload(wsOp, wsShares, supplier.address, 0n)
        )
      ),
    });
    expect(findExitCode(wsRes.transactions, supplierPos.address, Opcodes.POS_WITHDRAW_SUP)).toBe(0);
    expect((await supplierPos.getPositionState()).supShares).toBe(supPosBefore.supShares - wsShares);

    // Sunset keeps WithdrawCol open
    const aPosBeforeWd = await alicePos.getPositionState();
    const wcShares = aPosBeforeWd.colShares / 10n;
    const wcOp = opCounter++;
    const wcRes = await alicePos.sendWithdrawCol(alice.getSender(), 400_000_000n, {
      opId: wcOp,
      shares: wcShares,
      recipient: alice.address,
      minAssetsOut: 0n,
      sig: alicePq.sign(
        2,
        bc.now! + 120,
        computeMsgHashForAddress(
          alicePos.address,
          -239,
          2,
          bc.now! + 120,
          hashWithdrawColPayload(wcOp, wcShares, alice.address, 0n)
        )
      ),
    });
    expect(findExitCode(wcRes.transactions, alicePos.address, Opcodes.POS_WITHDRAW_COL)).toBe(0);
    expect((await alicePos.getPositionState()).colShares).toBe(aPosBeforeWd.colShares - wcShares);

    // Sunset keeps Liquidate open (crash price, liquidator repays Bob's debt)
    const tree2 = new OracleMerkleTree([
      { feedId: 0, priceWad: 500_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(
      oracleTreasury.getSender(),
      50_000_000n,
      opCounter++,
      2n,
      bc.now!,
      bufToUint256(tree2.root)
    );
    const proof2 = packDualOracleProofCell(tree2.proofForFeed(0), tree2.proofForFeed(1));
    await loanMaster.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: liquidator.address,
      jettonAmount: 2_000n * pow10(6),
    });
    const liqLoanJW = deriveMockJettonWalletAddress(liquidator.address, loanMaster.address, codes.jettonWallet);
    const liqColJW = deriveMockJettonWalletAddress(liquidator.address, colMaster.address, codes.jettonWallet);
    const liqOp = opCounter++;
    await sendWalletTransfer(bc, liqLoanJW, liquidator, {
      queryId: liqOp,
      amount: 1_000n * pow10(6),
      destination: pool.address,
      responseDestination: liquidator.address,
      forwardTonAmount: 200_000_000n,
      forwardPayload: packLiquidateForwardPayload(liqOp, bob.address, 1n, proof2),
    });
    const bobAfterLiq = await bobPos.getPositionState();
    expect(bobAfterLiq.debtShares).toBe(0n);
    expect(await getWalletBalance(bc, liqColJW)).toBeGreaterThan(0n);

    // Sunset keeps EmergencyExit open
    const aPosBeforeExit = await alicePos.getPositionState();
    const exitShares = aPosBeforeExit.colShares / 20n;
    const exitOp = opCounter++;
    const exitRes = await alicePos.sendEmergencyExit(alice.getSender(), 400_000_000n, {
      opId: exitOp,
      isCol: true,
      shares: exitShares,
      recipient: exitRecipient.address,
      minAssetsOut: 0n,
      sig: alicePq.sign(
        3,
        bc.now! + 120,
        computeMsgHashForAddress(
          alicePos.address,
          -239,
          3,
          bc.now! + 120,
          hashEmergencyExitPayload(exitOp, true, exitShares, exitRecipient.address, 0n)
        )
      ),
    });
    expect(findExitCode(exitRes.transactions, alicePos.address, Opcodes.POS_EMERGENCY_EXIT)).toBe(0);
    const exitColJW = deriveMockJettonWalletAddress(exitRecipient.address, colMaster.address, codes.jettonWallet);
    expect(await getWalletBalance(bc, exitColJW)).toBeGreaterThan(0n);

    // Sunset mode is immutable: cannot be turned back off
    const { execRes } = await setCapsViaTimelock(
      30n,
      { maxSupplyCap, maxColCap, sunsetMode: false },
      2
    );
    const failedSet = findTx(execRes.transactions, pool.address, Opcodes.POOL_SET_CAPS);
    expect(failedSet).toBeDefined();
    expect(failedSet!.description.computePhase.exitCode).toBe(ErrorCodes.ERR_INVALID_PARAM);
    expect(await pool.getCapState()).toEqual({ maxSupplyCap, maxColCap, sunsetMode: true });
  });

  it('publishes TEP-64 on-chain wTON metadata with name, symbol, decimals, and description', async () => {
    const bc = await Blockchain.create();
    const deployer = await bc.treasury('deployer');
    const content = buildWtonMasterContentCell();
    const wton = bc.openContract(
      WtonMaster.createFromConfig({ content, walletCode: codes.wtonWallet }, codes.wtonMaster)
    );
    await wton.sendDeploy(deployer.getSender(), 100_000_000n);

    const jd = await wton.getJettonData();
    expect(jd.totalSupply).toBe(0n);
    expect(jd.adminAddress).toBeNull();
    expect(jd.content.equals(content)).toBe(true);

    const contentSlice = jd.content.beginParse();
    expect(contentSlice.loadUint(8)).toBe(0); // TEP-64 on-chain prefix 0x00
    const dict = contentSlice.loadDict(Dictionary.Keys.Buffer(32), Dictionary.Values.Cell());
    const decodeField = (field: string): string => {
      const key = createHash('sha256').update(field).digest();
      const valueCell = dict.get(key);
      expect(valueCell).toBeDefined();
      const s = valueCell!.beginParse();
      expect(s.loadUint(8)).toBe(0); // snake-format 0x00 + UTF-8 value
      return s.loadStringTail();
    };
    expect(decodeField('name')).toBe('Wrapped GRAM (Tinta)');
    expect(decodeField('symbol')).toBe('wTON');
    expect(decodeField('decimals')).toBe('9');
    expect(decodeField('description')).toBe('1:1 native TON/GRAM wrapper for Tinta Protocol');
  });

  it('runs the immutable 1:1 wTON wrapper: wrap, 1-click forward supply/repay, borrow/withdraw, burn unlock, zero unbacked mint & no prefund sweep', async () => {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('deployer');
    const oracleTreasury = await bc.treasury('oracleAdmin');
    const supplier = await bc.treasury('supplier');
    const alice = await bc.treasury('alice');
    const burnRecipient = await bc.treasury('burnRecipient');

    // Deploy wTON 1:1 wrapper master + wallet code
    const wtonMaster = bc.openContract(
      WtonMaster.createFromConfig(
        { content: beginCell().storeStringTail('wTON').endCell(), walletCode: codes.wtonWallet },
        codes.wtonMaster
      )
    );
    await wtonMaster.sendDeploy(deployer.getSender(), 100_000_000n);
    // Pre-funded surplus TON (must NOT be swept by burns)
    await deployer.send({ to: wtonMaster.address, value: 5n * pow10(9) });

    // Standard TEP-74 tsTON collateral master
    const tsTon = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('tsTON').endCell(), walletCode: codes.jettonWallet },
        codes.jettonMaster
      )
    );
    await tsTon.sendDeploy(deployer.getSender(), 200_000_000n);

    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market: MARKET_TSTON_TON,
          guardianAddr: deployer.address,
          oracleAddr: oracleTreasury.address,
          deployerAddr: deployer.address,
          userPosCode: codes.pos,
          initialLastAccrualTs: bc.now!,
          initialRStarWad: 100_000_000_000_000_000n,
        },
        codes.pool
      )
    );
    await pool.sendDeploy(deployer.getSender(), 300_000_000n);

    const poolWtonJW = deriveWtonWalletAddress(pool.address, wtonMaster.address, codes.wtonWallet);
    const expectedWtonPool = await wtonMaster.getWalletAddress(pool.address);
    expect(poolWtonJW.equals(expectedWtonPool)).toBe(true);
    const poolTsTonJW = deriveMockJettonWalletAddress(pool.address, tsTon.address, codes.jettonWallet);

    await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 1n,
      loanJettonWallet: poolWtonJW,
      colJettonWallet: poolTsTonJW,
      derivation: packJettonDerivation({
        loanJettonMaster: wtonMaster.address,
        colJettonMaster: tsTon.address,
        loanWalletCode: codes.wtonWallet,
        colWalletCode: codes.jettonWallet,
        hasSilentBounceFlag: true,
        loanLayout: 0,
        colLayout: 0,
      }),
    });
    expect(await pool.getJettonLayouts()).toEqual({ loanLayout: 0, colLayout: 0 });

    let opCounter = 100n;
    const supplierWtonJW = deriveWtonWalletAddress(supplier.address, wtonMaster.address, codes.wtonWallet);
    const aliceWtonJW = deriveWtonWalletAddress(alice.address, wtonMaster.address, codes.wtonWallet);

    // Plain wrap: 10 TON -> exact 1:1 wTON, backing invariant
    const wrapAmt = 10n * pow10(9);
    await wtonMaster.sendWrap(supplier.getSender(), wrapAmt + 40_000_000n, {
      queryId: opCounter++,
      recipient: supplier.address,
      mintAmount: wrapAmt,
    });
    expect(await getWalletBalance(bc, supplierWtonJW)).toBe(wrapAmt);
    let jd = await wtonMaster.getJettonData();
    expect(jd.totalSupply).toBe(wrapAmt);
    let masterBal = (await bc.getContract(wtonMaster.address)).balance;
    expect(masterBal >= jd.totalSupply + 50_000_000n).toBe(true);

    // Unbacked mint / zero mint rejected
    const zeroMint = await wtonMaster.sendWrap(supplier.getSender(), 100_000_000n, {
      queryId: opCounter++,
      recipient: supplier.address,
      mintAmount: 0n,
    });
    expect(findExitCode(zeroMint.transactions, wtonMaster.address, Opcodes.WTON_WRAP)).toBe(
      ErrorCodes.ERR_ZERO_AMOUNT
    );
    const unbacked = await wtonMaster.sendWrap(supplier.getSender(), 500_000_000n, {
      queryId: opCounter++,
      recipient: supplier.address,
      mintAmount: 2_000_000_000n,
    });
    expect(findExitCode(unbacked.transactions, wtonMaster.address, Opcodes.WTON_WRAP)).toBe(
      ErrorCodes.ERR_INSUFFICIENT_GAS
    );
    expect((await wtonMaster.getJettonData()).totalSupply).toBe(wrapAmt);

    // 1-click wrap + forward SUBOP_SUPPLY directly to IsolatedPool
    const supplyAmt = 20n * pow10(9);
    const supplyForward = 150_000_000n;
    const oneClickSupplyOp = opCounter++;
    await wtonMaster.sendWrap(
      supplier.getSender(),
      supplyAmt + supplyForward + 40_000_000n,
      {
        queryId: oneClickSupplyOp,
        recipient: pool.address,
        mintAmount: supplyAmt,
        forwardTonAmount: supplyForward,
        forwardPayload: packSupplyForwardPayload(oneClickSupplyOp, supplier.address),
      }
    );
    let st = await pool.getPoolState();
    expect(st.sTotal).toBe(supplyAmt);
    expect(await getWalletBalance(bc, poolWtonJW)).toBe(supplyAmt);
    const supplierPos = bc.openContract(
      UserPosition.createFromConfig({ poolAddr: pool.address, ownerHash: addrHashBigInt(supplier.address) }, codes.pos)
    );
    expect((await supplierPos.getPositionState()).supShares).toBe(supplyAmt * 1_000_000n);
    jd = await wtonMaster.getJettonData();
    expect(jd.totalSupply).toBe(wrapAmt + supplyAmt);
    masterBal = (await bc.getContract(wtonMaster.address)).balance;
    expect(masterBal >= jd.totalSupply + 50_000_000n).toBe(true);

    // Collateral deposit + Alice borrows WTON
    await tsTon.sendMint(deployer.getSender(), 120_000_000n, {
      queryId: opCounter++,
      toAddress: alice.address,
      jettonAmount: 1_000n * pow10(9),
    });
    const aliceColJW = deriveMockJettonWalletAddress(alice.address, tsTon.address, codes.jettonWallet);
    const depOp = opCounter++;
    await sendWalletTransfer(bc, aliceColJW, alice, {
      queryId: depOp,
      amount: 1_000n * pow10(9),
      destination: pool.address,
      responseDestination: alice.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(depOp, alice.address),
    });

    const alicePk = makeSeed('wton-alice-pk');
    const alicePq = XmssKeypair.createFastForTesting(makeSeed('wton-alice-ms'), alicePk, 12, [0, 1]);
    const alicePos = bc.openContract(
      UserPosition.createFromConfig({ poolAddr: pool.address, ownerHash: addrHashBigInt(alice.address) }, codes.pos)
    );
    await alicePos.sendInit(alice.getSender(), 80_000_000n, {
      opId: opCounter++,
      xmssRoot: bufToUint256(alicePq.root),
      pkSeed: bufToUint256(alicePk),
      height: 12,
      networkId: -239,
      tep911BackupHash: bufToUint256(makeSeed('wton-alice-tep')),
    });

    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 2, priceWad: 5_400_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(
      oracleTreasury.getSender(),
      50_000_000n,
      opCounter++,
      1n,
      bc.now!,
      bufToUint256(tree.root)
    );
    const proof = packDualOracleProofCell(tree.proofForFeed(2), tree.proofForFeed(0));

    const borrowOp = opCounter++;
    const borrowAmt = 2n * pow10(9);
    const borrowRes = await alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: borrowOp,
      amount: borrowAmt,
      recipient: alice.address,
      maxDebtShares: 0n,
      sig: alicePq.sign(
        0,
        bc.now! + 120,
        computeMsgHashForAddress(
          alicePos.address,
          -239,
          0,
          bc.now! + 120,
          hashBorrowPayload(borrowOp, borrowAmt, alice.address, 0n)
        )
      ),
      oracleDualProof: proof,
    });
    expect(findExitCode(borrowRes.transactions, alicePos.address, Opcodes.POS_BORROW)).toBe(0);
    expect(await getWalletBalance(bc, aliceWtonJW)).toBe(borrowAmt);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);

    // 1-click wrap + forward SUBOP_REPAY directly into IsolatedPool
    const repayAmt = 3n * pow10(9);
    const repayForward = 150_000_000n;
    const oneClickRepayOp = opCounter++;
    await wtonMaster.sendWrap(alice.getSender(), repayAmt + repayForward + 40_000_000n, {
      queryId: oneClickRepayOp,
      recipient: pool.address,
      mintAmount: repayAmt,
      forwardTonAmount: repayForward,
      forwardPayload: packRepayForwardPayload(oneClickRepayOp, alice.address),
    });
    expect((await alicePos.getPositionState()).debtShares).toBe(0n);
    expect((await pool.getRefundBalances(addrHashBigInt(alice.address))).refundL).toBeGreaterThan(0n);

    // Withdraw supplier WTON supply to supplier's WTON wallet
    const supPk = makeSeed('wton-sup-pk');
    const supPq = XmssKeypair.createFastForTesting(makeSeed('wton-sup-ms'), supPk, 12, [0, 1]);
    await supplierPos.sendInit(supplier.getSender(), 80_000_000n, {
      opId: opCounter++,
      xmssRoot: bufToUint256(supPq.root),
      pkSeed: bufToUint256(supPk),
      height: 12,
      networkId: -239,
      tep911BackupHash: bufToUint256(makeSeed('wton-sup-tep')),
    });
    const supBefore = await supplierPos.getPositionState();
    const wdShares = supBefore.supShares / 10n;
    const wdOp = opCounter++;
    const wdRes = await supplierPos.sendWithdrawSup(supplier.getSender(), 400_000_000n, {
      opId: wdOp,
      shares: wdShares,
      recipient: supplier.address,
      minAssetsOut: 0n,
      sig: supPq.sign(
        0,
        bc.now! + 120,
        computeMsgHashForAddress(
          supplierPos.address,
          -239,
          0,
          bc.now! + 120,
          hashWithdrawSupPayload(wdOp, wdShares, supplier.address, 0n)
        )
      ),
    });
    expect(findExitCode(wdRes.transactions, supplierPos.address, Opcodes.POS_WITHDRAW_SUP)).toBe(0);
    const supplierWtonAfterWd = await getWalletBalance(bc, supplierWtonJW);
    expect(supplierWtonAfterWd).toBeGreaterThan(wrapAmt);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);

    // Unwrap: burn wTON -> exact 1:1 native TON returned; remaining backing + pre-fund protected
    const burnAmt = 4n * pow10(9);
    const { WtonWallet } = require('../wrappers/WtonWallet');
    const burnWallet = bc.openContract(WtonWallet.createFromAddress(supplierWtonJW));
    const burnRes = await burnWallet.sendBurn(supplier.getSender(), 100_000_000n, {
      queryId: opCounter++,
      amount: burnAmt,
      responseDestination: burnRecipient.address,
    });
    const burnDestHash = BigInt('0x' + burnRecipient.address.hash.toString('hex'));
    const burnRecipientTx = burnRes.transactions.find((tx: any) => tx.address === burnDestHash);
    expect(burnRecipientTx).toBeDefined();
    expect(burnRecipientTx!.inMessage.info.value.coins).toBe(burnAmt);

    jd = await wtonMaster.getJettonData();
    masterBal = (await bc.getContract(wtonMaster.address)).balance;
    expect(masterBal >= jd.totalSupply + 50_000_000n).toBe(true);
    // Pre-funded 5 TON surplus remains on master (not swept to burner)
    expect(masterBal - (jd.totalSupply + 50_000_000n)).toBeGreaterThan(4n * pow10(9));
    expect((await burnWallet.getWalletData()).balance).toBeLessThan(supplierWtonAfterWd);

    // Fake burn_notification rejected; totalSupply and backing untouched
    const supplyBeforeFake = jd.totalSupply;
    const attackerBefore = (await bc.getContract(deployer.address)).balance;
    const fakeRes = await deployer.send({
      to: wtonMaster.address,
      value: 60_000_000n,
      body: buildWtonBurnNotificationBody({
        queryId: 777n,
        amount: 1n * pow10(9),
        senderAddress: supplier.address,
        responseDestination: deployer.address,
      }),
      bounce: false,
    });
    const masterFakeTx = findTx(fakeRes.transactions, wtonMaster.address, Opcodes.JETTON_BURN_NOTIFICATION);
    expect(masterFakeTx).toBeDefined();
    expect(masterFakeTx!.description.computePhase.exitCode).toBe(ErrorCodes.ERR_UNAUTHORIZED);
    expect((await wtonMaster.getJettonData()).totalSupply).toBe(supplyBeforeFake);
    expect((await wtonMaster.getJettonData()).adminAddress).toBeNull();
    const attackerAfter = (await bc.getContract(deployer.address)).balance;
    expect(attackerAfter).toBeLessThan(attackerBefore); // only paid gas/value, no unlocked TON
  });

  it('R-10: wTON wallet reinternal_transfer bounce validates RichBounce sender against deterministic destination wallet', async () => {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('r10-deployer');
    const alice = await bc.treasury('r10-alice');
    const bob = await bc.treasury('r10-bob');
    const attacker = await bc.treasury('r10-attacker');
    const walletCode = codes.wtonWallet;
    const wtonMaster = bc.openContract(
      WtonMaster.createFromConfig(
        { content: beginCell().storeStringTail('wTON').endCell(), walletCode },
        codes.wtonMaster
      )
    );
    await wtonMaster.sendDeploy(deployer.getSender(), 100_000_000n);
    const aliceWalletAddr = deriveWtonWalletAddress(alice.address, wtonMaster.address, walletCode);
    const bobWalletAddr = deriveWtonWalletAddress(bob.address, wtonMaster.address, walletCode);
    await wtonMaster.sendWrap(alice.getSender(), 10n * pow10(9) + 40_000_000n, {
      queryId: 1n,
      recipient: alice.address,
      mintAmount: 10n * pow10(9),
    });
    await wtonMaster.sendWrap(bob.getSender(), 1n * pow10(9) + 40_000_000n, {
      queryId: 2n,
      recipient: bob.address,
      mintAmount: 1n * pow10(9),
    });
    const { WtonWallet } = require('../wrappers/WtonWallet');
    const aliceWallet = bc.openContract(WtonWallet.createFromAddress(aliceWalletAddr));
    const before = (await aliceWallet.getWalletData()).balance;
    expect(before).toBe(10n * pow10(9));

    const bounceAmount = 1n * pow10(9);
    const intBody = beginCell()
      .storeUint(Opcodes.JETTON_INTERNAL_TRANSFER, 32)
      .storeUint(77n, 64)
      .storeCoins(bounceAmount)
      .storeAddress(alice.address)
      .storeAddress(alice.address)
      .storeCoins(0n)
      .storeBit(false)
      .storeRef(beginCell().storeAddress(bob.address).endCell())
      .endCell();

    // Wrong sender (attacker) ignored.
    const fake = await bc.sendMessage(
      makeInternalRaw(attacker.address, aliceWalletAddr, 50_000_000n, makeRichBounceBody(intBody), true) as any
    );
    expect(findExitCode(fake.transactions, aliceWalletAddr)).toBe(0);
    expect((await aliceWallet.getWalletData()).balance).toBe(before);

    // Wrong original fromAddr (not this wallet's owner) ignored even from destination wallet.
    const wrongFromBody = beginCell()
      .storeUint(Opcodes.JETTON_INTERNAL_TRANSFER, 32)
      .storeUint(77n, 64)
      .storeCoins(bounceAmount)
      .storeAddress(attacker.address)
      .storeAddress(alice.address)
      .storeCoins(0n)
      .storeBit(false)
      .storeRef(beginCell().storeAddress(bob.address).endCell())
      .endCell();
    const wrongFrom = await bc.sendMessage(
      makeInternalRaw(bobWalletAddr, aliceWalletAddr, 50_000_000n, makeRichBounceBody(wrongFromBody), true) as any
    );
    expect(findExitCode(wrongFrom.transactions, aliceWalletAddr)).toBe(0);
    expect((await aliceWallet.getWalletData()).balance).toBe(before);

    // Authentic RichBounce from deterministic destination wallet restores balance once.
    const good = await bc.sendMessage(
      makeInternalRaw(bobWalletAddr, aliceWalletAddr, 50_000_000n, makeRichBounceBody(intBody), true) as any
    );
    expect(findExitCode(good.transactions, aliceWalletAddr)).toBe(0);
    expect((await aliceWallet.getWalletData()).balance).toBe(before + bounceAmount);
  });

  it('AUD1-M4/L2: wTON mint/burn bounce recovery, exact 0.05 reserve burn, bounded forward payload, and addr_none admin', async () => {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('wton2-deployer');
    const user = await bc.treasury('wton2-user');
    const recipient = await bc.treasury('wton2-recipient');
    const walletCode = codes.wtonWallet;
    const content = beginCell().storeStringTail('wTON').endCell();

    const wtonMaster = bc.openContract(
      WtonMaster.createFromConfig({ content, walletCode }, codes.wtonMaster)
    );
    await wtonMaster.sendDeploy(deployer.getSender(), 100_000_000n);
    expect((await wtonMaster.getJettonData()).adminAddress).toBeNull();

    // ---- Mint bounce recovery ----
    const wrapAmt = 5n * pow10(9);
    await wtonMaster.sendWrap(deployer.getSender(), wrapAmt + 40_000_000n, {
      queryId: 1n,
      recipient: user.address,
      mintAmount: wrapAmt,
    });
    expect((await wtonMaster.getJettonData()).totalSupply).toBe(wrapAmt);
    const expectedUserWallet = deriveWtonWalletAddress(user.address, wtonMaster.address, walletCode);
    const mintBody = beginCell()
      .storeUint(Opcodes.JETTON_INTERNAL_TRANSFER, 32)
      .storeUint(1n, 64)
      .storeCoins(wrapAmt)
      .storeAddress(user.address)
      .storeAddress(user.address)
      .storeCoins(0n)
      .storeBit(false)
      .storeRef(beginCell().storeAddress(user.address).endCell())
      .endCell();
    // Wrong-sender bounce is ignored.
    const fakeBounce = await bc.sendMessage(
      makeInternalRaw(deployer.address, wtonMaster.address, 50_000_000n, makeRichBounceBody(mintBody), true) as any
    );
    expect(findTx(fakeBounce.transactions, wtonMaster.address)?.description.computePhase.exitCode).toBe(0);
    expect((await wtonMaster.getJettonData()).totalSupply).toBe(wrapAmt);
    // Authentic deterministic wallet bounce decrements totalSupply and refunds native TON.
    const mintBounce = await bc.sendMessage(
      makeInternalRaw(expectedUserWallet, wtonMaster.address, 50_000_000n, makeRichBounceBody(mintBody), true) as any
    );
    expect(findTx(mintBounce.transactions, wtonMaster.address)?.description.computePhase.exitCode).toBe(0);
    expect((await wtonMaster.getJettonData()).totalSupply).toBe(0n);
    const masterAfterMintBounce = (await bc.getContract(wtonMaster.address)).balance;
    expect(masterAfterMintBounce >= 50_000_000n).toBe(true);
    const userRefundTx = mintBounce.transactions.find(
      (tx: any) => tx.address === addrHashBigInt(user.address)
    );
    expect(userRefundTx).toBeDefined();
    expect((userRefundTx as any).inMessage.info.value.coins).toBe(wrapAmt);

    // ---- Burn bounce recovery (wallet restores balance on RichBounce from master) ----
    const wtonMaster2 = bc.openContract(
      WtonMaster.createFromConfig(
        { content: beginCell().storeStringTail('wTON-2').endCell(), walletCode },
        codes.wtonMaster
      )
    );
    await wtonMaster2.sendDeploy(deployer.getSender(), 100_000_000n);
    await wtonMaster2.sendWrap(deployer.getSender(), wrapAmt + 40_000_000n, {
      queryId: 2n,
      recipient: user.address,
      mintAmount: wrapAmt,
    });
    const userWallet2 = deriveWtonWalletAddress(user.address, wtonMaster2.address, walletCode);
    const { WtonWallet } = require('../wrappers/WtonWallet');
    const wallet2 = bc.openContract(WtonWallet.createFromAddress(userWallet2));
    expect((await wallet2.getWalletData()).balance).toBe(wrapAmt);
    const burnNotifBody = beginCell()
      .storeUint(Opcodes.JETTON_BURN_NOTIFICATION, 32)
      .storeUint(7n, 64)
      .storeCoins(2n * pow10(9))
      .storeAddress(user.address)
      .storeAddress(recipient.address)
      .endCell();
    // Wrong sender (not master) ignored.
    await bc.sendMessage(
      makeInternalRaw(deployer.address, userWallet2, 20_000_000n, makeRichBounceBody(burnNotifBody), true) as any
    );
    expect((await wallet2.getWalletData()).balance).toBe(wrapAmt);
    // Authentic bounce from master restores burned balance.
    const burnBounce = await bc.sendMessage(
      makeInternalRaw(wtonMaster2.address, userWallet2, 20_000_000n, makeRichBounceBody(burnNotifBody), true) as any
    );
    expect(findTx(burnBounce.transactions, userWallet2)?.description.computePhase.exitCode).toBe(0);
    expect((await wallet2.getWalletData()).balance).toBe(wrapAmt + 2n * pow10(9));

    // ---- Burn succeeds at exact totalSupply + 0.05 TON reserve ----
    const exactSupply = 10n * pow10(9);
    const exactData = beginCell()
      .storeCoins(exactSupply)
      .storeRef(content)
      .storeRef(walletCode)
      .endCell();
    const exactMasterAddr = contractAddress(0, { code: codes.wtonMaster, data: exactData });
    await deployer.send({ to: exactMasterAddr, value: 100_000_000n, init: { code: codes.wtonMaster, data: exactData } });
    const exactMaster = bc.openContract(WtonMaster.createFromAddress(exactMasterAddr));
    const balAfterDeploy = (await bc.getContract(exactMasterAddr)).balance;
    const exactTarget = exactSupply + 50_000_000n; // documented invariant: supply + 0.05 TON
    await deployer.send({ to: exactMasterAddr, value: exactTarget - balAfterDeploy });
    const storedBeforeBurn = (await bc.getContract(exactMasterAddr)).balance;
    expect(storedBeforeBurn).toBeGreaterThanOrEqual(exactTarget - 100_000n);
    expect(storedBeforeBurn).toBeLessThanOrEqual(exactTarget + 100_000n);
    const burnAmt = 2n * pow10(9);
    const exactWalletAddr = deriveWtonWalletAddress(user.address, exactMasterAddr, walletCode);
    const exactBurnBody = beginCell()
      .storeUint(Opcodes.JETTON_BURN_NOTIFICATION, 32)
      .storeUint(8n, 64)
      .storeCoins(burnAmt)
      .storeAddress(user.address)
      .storeAddress(recipient.address)
      .endCell();
    // Inbound value 0.002 TON (< old 0.005 WTON_BURN_FEE_RESERVE requirement,
    // >> actual fee headroom) proves the check is aligned to 0.05 reserve only.
    const exactBurnRes = await bc.sendMessage(
      makeInternalRaw(exactWalletAddr, exactMasterAddr, 2_000_000n, exactBurnBody, false) as any
    );
    const exactBurnTx = findTx(exactBurnRes.transactions, exactMasterAddr, Opcodes.JETTON_BURN_NOTIFICATION);
    expect(exactBurnTx).toBeDefined();
    expect(exactBurnTx!.description.computePhase.exitCode).toBe(0);
    expect(exactBurnTx!.description.computePhase.success).toBe(true);
    expect(exactBurnTx!.description.actionPhase?.success).toBe(true);
    expect((await exactMaster.getJettonData()).totalSupply).toBe(exactSupply - burnAmt);
    const masterAfterExactBurn = (await bc.getContract(exactMasterAddr)).balance;
    expect(masterAfterExactBurn >= exactSupply - burnAmt + 50_000_000n).toBe(true);

    // ---- Bounded forward payload: oversized/deep payload rejected; bounded payload preserves backing ----
    const wtonMaster3 = bc.openContract(
      WtonMaster.createFromConfig(
        { content: beginCell().storeStringTail('wTON-3').endCell(), walletCode },
        codes.wtonMaster
      )
    );
    await wtonMaster3.sendDeploy(deployer.getSender(), 100_000_000n);
    let deepPayload = beginCell().storeUint(1, 8).endCell();
    for (let i = 0; i < 6; i++) {
      deepPayload = beginCell().storeRef(deepPayload).endCell();
    }
    const mint3 = 5n * pow10(9);
    const rejectedWrap = await wtonMaster3.sendWrap(deployer.getSender(), mint3 + 40_000_000n, {
      queryId: 3n,
      recipient: user.address,
      mintAmount: mint3,
      forwardPayload: deepPayload,
    });
    expect(findExitCode(rejectedWrap.transactions, wtonMaster3.address, Opcodes.WTON_WRAP)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );
    expect((await wtonMaster3.getJettonData()).totalSupply).toBe(0n);
    const boundedPayload = beginCell().storeUint(1, 8).storeUint(2, 8).endCell();
    const okWrap = await wtonMaster3.sendWrap(deployer.getSender(), mint3 + 150_000_000n + 40_000_000n, {
      queryId: 4n,
      recipient: user.address,
      mintAmount: mint3,
      forwardTonAmount: 150_000_000n,
      forwardPayload: boundedPayload,
    });
    expect(findExitCode(okWrap.transactions, wtonMaster3.address, Opcodes.WTON_WRAP)).toBe(0);
    const jd3 = await wtonMaster3.getJettonData();
    expect(jd3.totalSupply).toBe(mint3);
    expect((await bc.getContract(wtonMaster3.address)).balance >= jd3.totalSupply + 50_000_000n).toBe(true);
  });

  it('validates cli-rs deployment manifests offline (schema, checksum, distinct roots/seeds, threshold >= 2)', () => {
    const makeManifest = (role: 'oracle' | 'guardian', n = 3, k = 2) => {
      const signers = Array.from({ length: n }, (_, i) => {
        const root = makeSeed(`manifest-${role}-root-${i}`).toString('hex');
        const seed = makeSeed(`manifest-${role}-seed-${i}`).toString('hex');
        return {
          signer_id: String(i),
          role,
          height: 12,
          root_hex: root,
          pk_seed_hex: seed,
          fingerprint_sha256: fingerprintForSigner(root, seed, 12),
        };
      });
      const manifest: any = {
        format: 'aegis-pq-deployment-manifest',
        version: 1,
        scheme: 'WOTS+C-256-Fast',
        role,
        threshold: k,
        total_signers: n,
        height: 12,
        signers,
        checksum_sha256: '',
      };
      manifest.checksum_sha256 = computeManifestChecksum(manifest);
      return manifest;
    };

    const valid = makeManifest('oracle', 3, 2);
    expect(validateDeploymentManifest(valid, 'oracle').threshold).toBe(2);

    // threshold 1-of-2 rejected
    const badK = makeManifest('oracle', 2, 1);
    badK.checksum_sha256 = computeManifestChecksum(badK);
    expect(() => validateDeploymentManifest(badK, 'oracle')).toThrow(/threshold/);

    // duplicate root rejected
    const dupRoot = makeManifest('guardian', 3, 2);
    dupRoot.signers[1].root_hex = dupRoot.signers[0].root_hex;
    dupRoot.signers[1].fingerprint_sha256 = fingerprintForSigner(
      dupRoot.signers[1].root_hex,
      dupRoot.signers[1].pk_seed_hex,
      12
    );
    dupRoot.checksum_sha256 = computeManifestChecksum(dupRoot);
    expect(() => validateDeploymentManifest(dupRoot, 'guardian')).toThrow(/duplicate root_hex/);

    // duplicate pk_seed rejected
    const dupSeed = makeManifest('oracle', 3, 2);
    dupSeed.signers[2].pk_seed_hex = dupSeed.signers[0].pk_seed_hex;
    dupSeed.signers[2].fingerprint_sha256 = fingerprintForSigner(
      dupSeed.signers[2].root_hex,
      dupSeed.signers[2].pk_seed_hex,
      12
    );
    dupSeed.checksum_sha256 = computeManifestChecksum(dupSeed);
    expect(() => validateDeploymentManifest(dupSeed, 'oracle')).toThrow(/duplicate pk_seed_hex/);

    // bad checksum rejected
    const badChecksum = makeManifest('oracle', 3, 2);
    badChecksum.checksum_sha256 = 'a'.repeat(64);
    expect(() => validateDeploymentManifest(badChecksum, 'oracle')).toThrow(/checksum_sha256 mismatch/);

    // placeholder zero root/seed rejected
    const placeholder = makeManifest('oracle', 2, 2);
    placeholder.signers[0].root_hex = '0'.repeat(64);
    placeholder.signers[0].fingerprint_sha256 = fingerprintForSigner(
      placeholder.signers[0].root_hex,
      placeholder.signers[0].pk_seed_hex,
      12
    );
    placeholder.checksum_sha256 = computeManifestChecksum(placeholder);
    expect(() => validateDeploymentManifest(placeholder, 'oracle')).toThrow(/placeholder/);

    // wrong role rejected
    expect(() => validateDeploymentManifest(valid, 'guardian')).toThrow(/role/);

    // File loader + offline dry-run deployment plan
    const dir = mkdtempSync(join(__dirname, '.manifest-test-'));
    try {
      const oraclePath = join(dir, 'oracle.json');
      const guardianPath = join(dir, 'guardian.json');
      writeFileSync(oraclePath, JSON.stringify(valid), 'utf8');
      writeFileSync(guardianPath, JSON.stringify(makeManifest('guardian', 3, 2)), 'utf8');
      expect(loadDeploymentManifest(oraclePath, 'oracle').role).toBe('oracle');
      const plan = buildDeploymentPlan({
        ORACLE_MANIFEST_PATH: oraclePath,
        GUARDIAN_MANIFEST_PATH: guardianPath,
      } as NodeJS.ProcessEnv);
      expect(plan.markets.length).toBe(3);
      expect(plan.markets[0].loanLayout).toBe(1);
      expect(plan.markets[0].colLayout).toBe(0);
      expect(plan.markets[2].loanLayout).toBe(0);
      expect(plan.markets[2].colLayout).toBe(0);
      expect(BigInt(plan.markets[0].maxSupplyCap)).toBe(10_000n * pow10(6));
      // Pilot caps can be overridden via env
      expect(
        resolveMarketCaps(MARKET_TON_USDT, {
          AEGIS_MAX_SUPPLY_CAP: '123456789',
          AEGIS_MARKET_0_MAX_COL_CAP: '999999999',
          AEGIS_MARKET_0_SUNSET_MODE: 'true',
        } as NodeJS.ProcessEnv)
      ).toEqual({ maxSupplyCap: 123456789n, maxColCap: 999999999n, sunsetMode: true });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('H-1: OP_JETTON_TRANSFER and OP_WTON_WRAP never leak trailing destination/recipient ref into OP_JETTON_TRANSFER_NOTIFICATION', async () => {
    const bc = await Blockchain.create();
    const deployer = await bc.treasury('h1-deployer');
    const alice = await bc.treasury('h1-alice');
    const bob = await bc.treasury('h1-bob');
    const walletCode = await compileTolk('contracts/wton_wallet.tolk');
    const masterCode = await compileTolk('contracts/wton_master.tolk');
    const master = bc.openContract(
      WtonMaster.createFromConfig(
        { content: buildWtonMasterContentCell(), walletCode },
        masterCode
      )
    );
    await master.sendDeploy(deployer.getSender(), 100_000_000n);

    const bobWalletAddr = deriveWtonWalletAddress(bob.address, master.address, walletCode);
    const aliceWalletAddr = deriveWtonWalletAddress(alice.address, master.address, walletCode);

    const extractBobNotif = (txs: any[]) => {
      const bobHash = BigInt('0x' + bob.address.hash.toString('hex'));
      for (const tx of txs) {
        if (tx.address !== bobHash) continue;
        const body = tx.inMessage?.body;
        if (!body) continue;
        const s = body.beginParse();
        if (s.remainingBits < 32) continue;
        if (s.loadUint(32) !== Opcodes.JETTON_TRANSFER_NOTIFICATION) continue;
        const _qid = s.loadUintBig(64);
        const _amt = s.loadCoins();
        const _from = s.loadAddress();
        return s;
      }
      throw new Error('OP_JETTON_TRANSFER_NOTIFICATION to bob not found');
    };

    const nestedRefPayload = beginCell()
      .storeUint(0xaa, 8)
      .storeRef(beginCell().storeUint(0xbbcc, 16).endCell())
      .endCell();
    const inlinePayloadCell = beginCell().storeUint(0x42, 8).storeUint(0xdeadbeef, 32).endCell();

    // --- Part A: OP_WTON_WRAP (empty, small/inline cell, ref cell with nested ref) ---
    {
      const amt = 1n * pow10(9);
      const wrapEmpty = await master.sendWrap(alice.getSender(), amt + 50_000_000n + 40_000_000n, {
        queryId: 101n,
        recipient: bob.address,
        mintAmount: amt,
        forwardTonAmount: 50_000_000n,
      });
      expect(findExitCode(wrapEmpty.transactions, master.address, Opcodes.WTON_WRAP)).toBe(0);
      const ns = extractBobNotif(wrapEmpty.transactions);
      expect(ns.loadBit()).toBe(false);
      expect(ns.remainingBits).toBe(0);
      expect(ns.remainingRefs).toBe(0);
    }
    {
      const amt = 1n * pow10(9);
      const wrapInline = await master.sendWrap(alice.getSender(), amt + 50_000_000n + 40_000_000n, {
        queryId: 102n,
        recipient: bob.address,
        mintAmount: amt,
        forwardTonAmount: 50_000_000n,
        forwardPayload: inlinePayloadCell,
      });
      expect(findExitCode(wrapInline.transactions, master.address, Opcodes.WTON_WRAP)).toBe(0);
      const ns = extractBobNotif(wrapInline.transactions);
      expect(ns.loadBit()).toBe(true);
      expect(ns.loadRef().hash().equals(inlinePayloadCell.hash())).toBe(true);
      expect(ns.remainingBits).toBe(0);
      expect(ns.remainingRefs).toBe(0);
    }
    {
      const amt = 1n * pow10(9);
      const wrapRef = await master.sendWrap(alice.getSender(), amt + 50_000_000n + 40_000_000n, {
        queryId: 103n,
        recipient: bob.address,
        mintAmount: amt,
        forwardTonAmount: 50_000_000n,
        forwardPayload: nestedRefPayload,
      });
      expect(findExitCode(wrapRef.transactions, master.address, Opcodes.WTON_WRAP)).toBe(0);
      const ns = extractBobNotif(wrapRef.transactions);
      expect(ns.loadBit()).toBe(true);
      expect(ns.loadRef().hash().equals(nestedRefPayload.hash())).toBe(true);
      expect(ns.remainingBits).toBe(0);
      expect(ns.remainingRefs).toBe(0);
    }

    // --- Part B: OP_JETTON_TRANSFER (empty, inline, ref) ---
    await master.sendWrap(alice.getSender(), 10n * pow10(9) + 40_000_000n, {
      queryId: 200n,
      recipient: alice.address,
      mintAmount: 10n * pow10(9),
      forwardTonAmount: 0n,
    });
    const sendAliceTransfer = async (queryId: bigint, bodyTail: (b: ReturnType<typeof beginCell>) => Cell) => {
      const b = beginCell()
        .storeUint(Opcodes.JETTON_TRANSFER, 32)
        .storeUint(queryId, 64)
        .storeCoins(1n * pow10(9))
        .storeAddress(bob.address)
        .storeAddress(alice.address)
        .storeBit(false) // custom_payload = null
        .storeCoins(50_000_000n);
      const body = bodyTail(b);
      return alice.send({ to: aliceWalletAddr, value: 150_000_000n, body });
    };

    // (a) empty payload (no Either bit at all)
    {
      const res = await sendAliceTransfer(201n, (b) => b.endCell());
      expect(findExitCode(res.transactions, aliceWalletAddr, Opcodes.JETTON_TRANSFER)).toBe(0);
      const ns = extractBobNotif(res.transactions);
      expect(ns.loadBit()).toBe(false);
      expect(ns.remainingBits).toBe(0);
      expect(ns.remainingRefs).toBe(0);
    }
    // (a2) explicit Either.left empty (b{0})
    {
      const res = await sendAliceTransfer(202n, (b) => b.storeBit(false).endCell());
      expect(findExitCode(res.transactions, aliceWalletAddr, Opcodes.JETTON_TRANSFER)).toBe(0);
      const ns = extractBobNotif(res.transactions);
      expect(ns.loadBit()).toBe(false);
      expect(ns.remainingBits).toBe(0);
      expect(ns.remainingRefs).toBe(0);
    }
    // (b) inline payload
    {
      const res = await sendAliceTransfer(203n, (b) =>
        b.storeBit(false).storeUint(0x11, 8).storeUint(42n, 64).endCell()
      );
      expect(findExitCode(res.transactions, aliceWalletAddr, Opcodes.JETTON_TRANSFER)).toBe(0);
      const ns = extractBobNotif(res.transactions);
      expect(ns.loadBit()).toBe(true);
      const pSlice = ns.loadRef().beginParse();
      expect(pSlice.loadUint(8)).toBe(0x11);
      expect(pSlice.loadUintBig(64)).toBe(42n);
      expect(pSlice.remainingBits).toBe(0);
      expect(pSlice.remainingRefs).toBe(0);
      expect(ns.remainingBits).toBe(0);
      expect(ns.remainingRefs).toBe(0);
    }
    // (c) ref payload (with nested ref)
    {
      const res = await sendAliceTransfer(204n, (b) =>
        b.storeBit(true).storeRef(nestedRefPayload).endCell()
      );
      expect(findExitCode(res.transactions, aliceWalletAddr, Opcodes.JETTON_TRANSFER)).toBe(0);
      const ns = extractBobNotif(res.transactions);
      expect(ns.loadBit()).toBe(true);
      expect(ns.loadRef().hash().equals(nestedRefPayload.hash())).toBe(true);
      expect(ns.remainingBits).toBe(0);
      expect(ns.remainingRefs).toBe(0);
    }
    expect((await bc.openContract(WtonMaster.createFromAddress(master.address)).getWalletAddress(bob.address)).equals(bobWalletAddr)).toBe(true);
  });
});
