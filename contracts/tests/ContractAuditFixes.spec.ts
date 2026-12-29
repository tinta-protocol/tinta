import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain, SandboxContract, TreasuryContract } from '@ton/sandbox';
import {
  Address,
  beginCell,
  Cell,
  Contract,
  ContractProvider,
  contractAddress,
} from '@ton/core';
import {
  ErrorCodes,
  MARKET_TON_USDT,
  Opcodes,
  SubOps,
  WAD,
} from '../wrappers/MarketConfigs';
import {
  computeMsgHashForAddress,
  packWotsSignatureCell,
  XmssKeypair,
} from '../wrappers/WotsC256';
import {
  OracleMerkleTree,
  packDualOracleProofCell,
  packOracleProofCell,
} from '../wrappers/OracleMerkle';
import {
  IsolatedPool,
  packJettonDerivation,
  packSupplyForwardPayload,
} from '../wrappers/IsolatedPool';
import {
  MockJettonMaster,
  MockJettonWallet,
  deriveMockJettonWalletAddress,
} from '../wrappers/MockJetton';
import {
  UserPosition,
  addrHashBigInt,
  bufToUint256,
  hashBorrowPayload,
  packPosBorrow,
} from '../wrappers/UserPosition';
import {
  WtonMaster,
  buildWtonMasterContentCell,
  buildWtonWrapBody,
} from '../wrappers/WtonMaster';
import {
  WtonWallet,
  buildWtonBurnBody,
  deriveWtonWalletAddress,
} from '../wrappers/WtonWallet';

jest.setTimeout(180_000);

const BASE_NOW = 1_766_200_000;
const NETWORK_ID = -239;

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

function makeKey(label: string, height = 4, leaves?: number[]) {
  const masterSeed = makeSeed(`${label}-master`);
  const pkSeed = makeSeed(`${label}-pk`);
  const leafList =
    leaves ?? Array.from({ length: Math.min(1 << height, 16) }, (_, i) => i);
  const kp = XmssKeypair.createFastForTesting(masterSeed, pkSeed, height, leafList);
  return { ...kp, pkSeed, height };
}

function toAssetsCeil(shares: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (shares <= 0n) return 0n;
  return (shares * (totalAssets + 1n) + (totalShares + 1_000_000n) - 1n) / (totalShares + 1_000_000n);
}

function exitCodeOf(tx: any): number {
  return (tx?.description?.computePhase?.exitCode ?? -1) as number;
}

function findTx(txs: any[], addr: Address, op?: number): any | undefined {
  const h = addrHashBigInt(addr);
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

function findTxAt(txs: any[], addr: Address): any | undefined {
  const h = addrHashBigInt(addr);
  return txs.find((tx) => tx.address === h);
}

function makeInternalMsg(
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell,
  opts?: { bounced?: boolean; bounce?: boolean }
) {
  return {
    info: {
      type: 'internal' as const,
      src,
      dest,
      value: { coins: value },
      bounce: opts?.bounce ?? false,
      bounced: opts?.bounced ?? false,
      createdLt: 0n,
      createdAt: BASE_NOW,
      ihrDisabled: true,
      ihrFee: 0n,
      forwardFee: 0n,
    },
    body,
  };
}

async function sendRawIsolated(
  bc: Blockchain,
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell,
  opts?: { bounced?: boolean; bounce?: boolean }
) {
  const iter = await bc.sendMessageIter(makeInternalMsg(src, dest, value, body, opts), {
    allowParallel: true,
  });
  const transactions: any[] = [];
  for await (const tx of iter) transactions.push(tx);
  return { transactions };
}

async function sendFirstTxAndStop(
  bc: Blockchain,
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell
): Promise<any> {
  const iter = await bc.sendMessageIter(makeInternalMsg(src, dest, value, body), {
    allowParallel: true,
  });
  const first = await iter.next();
  if (first.done) throw new Error('no transaction produced');
  return first.value;
}

function makeRichBounceBody(originalBody: Cell, exitCode = 133): Cell {
  const origInfo = beginCell()
    .storeCoins(100_000_000n)
    .storeBit(false)
    .storeUint(1n, 64)
    .storeUint(BASE_NOW, 32)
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

function packNotification(queryId: bigint, amount: bigint, fromAddr: Address, fwd: Cell): Cell {
  return beginCell()
    .storeUint(Opcodes.JETTON_TRANSFER_NOTIFICATION, 32)
    .storeUint(queryId, 64)
    .storeCoins(amount)
    .storeAddress(fromAddr)
    .storeBit(true)
    .storeRef(fwd)
    .endCell();
}

function appendTrailingBitToChain(cell: Cell, targetDepth: number): Cell {
  const s = cell.beginParse();
  const bits = s.loadBits(s.remainingBits);
  const refs: Cell[] = [];
  while (s.remainingRefs > 0) refs.push(s.loadRef());
  const b = beginCell().storeBits(bits);
  if (targetDepth === 0) {
    b.storeBit(true);
    for (const r of refs) b.storeRef(r);
  } else {
    b.storeRef(appendTrailingBitToChain(refs[0], targetDepth - 1));
    for (let i = 1; i < refs.length; i++) b.storeRef(refs[i]);
  }
  return b.endCell();
}

class BenchView implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}
  async getVerifyOracle(provider: ContractProvider, proof: Cell, root: bigint) {
    const res = await provider.get('getVerifyOracle', [
      { type: 'cell', cell: proof },
      { type: 'int', value: root },
    ]);
    return res.stack.readBigNumber();
  }
}

describe('Contract audit fixes — SC-1, SC-4, W1B B8, CW-4', () => {
  let poolCode: Cell;
  let posCode: Cell;
  let jettonMasterCode: Cell;
  let jettonWalletCode: Cell;
  let wtonMasterCode: Cell;
  let wtonWalletCode: Cell;
  let benchCode: Cell;

  beforeAll(async () => {
    [
      poolCode,
      posCode,
      jettonMasterCode,
      jettonWalletCode,
      wtonMasterCode,
      wtonWalletCode,
      benchCode,
    ] = await Promise.all([
      compileTolk('contracts/isolated_pool.tolk'),
      compileTolk('contracts/user_position.tolk'),
      compileTolk('contracts/test/mock_jetton_master.tolk'),
      compileTolk('contracts/test/mock_jetton_wallet.tolk'),
      compileTolk('contracts/wton_master.tolk'),
      compileTolk('contracts/wton_wallet.tolk'),
      compileTolk('contracts/bench_harness.tolk'),
    ]);
  });

  async function setupSingleBorrowerPool(borrowAmt = 20_000n * pow10(6)) {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('sc1-deployer');
    const guardian = await bc.treasury('sc1-guardian');
    const oracleT = await bc.treasury('sc1-oracle');
    const supplier = await bc.treasury('sc1-supplier');
    const alice = await bc.treasury('sc1-alice');
    const market = { ...MARKET_TON_USDT, cbGammaWad: 10n * WAD };

    const loanMaster = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('LOAN').endCell(), walletCode: jettonWalletCode },
        jettonMasterCode
      )
    );
    const colMaster = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('COL').endCell(), walletCode: jettonWalletCode },
        jettonMasterCode
      )
    );
    await loanMaster.sendDeploy(deployer.getSender(), 200_000_000n);
    await colMaster.sendDeploy(deployer.getSender(), 200_000_000n);

    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market,
          guardianAddr: guardian.address,
          oracleAddr: oracleT.address,
          deployerAddr: deployer.address,
          userPosCode: posCode,
          initialLastAccrualTs: BASE_NOW,
          initialRStarWad: 100_000_000_000_000_000n,
        },
        poolCode
      )
    );
    await pool.sendDeploy(deployer.getSender(), 500_000_000n);
    const poolLoanJW = deriveMockJettonWalletAddress(pool.address, loanMaster.address, jettonWalletCode);
    const poolColJW = deriveMockJettonWalletAddress(pool.address, colMaster.address, jettonWalletCode);
    await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 1n,
      loanJettonWallet: poolLoanJW,
      colJettonWallet: poolColJW,
      derivation: packJettonDerivation({
        loanJettonMaster: loanMaster.address,
        colJettonMaster: colMaster.address,
        loanWalletCode: jettonWalletCode,
        colWalletCode: jettonWalletCode,
        hasSilentBounceFlag: true,
      }),
    });

    await loanMaster.sendMint(deployer.getSender(), 150_000_000n, {
      queryId: 1n,
      toAddress: supplier.address,
      jettonAmount: 50_000n * pow10(6),
    });
    const supJw = bc.openContract(
      MockJettonWallet.createFromAddress(
        deriveMockJettonWalletAddress(supplier.address, loanMaster.address, jettonWalletCode)
      )
    );
    await supJw.sendTransfer(supplier.getSender(), 250_000_000n, {
      queryId: 10n,
      amount: 50_000n * pow10(6),
      destination: pool.address,
      responseDestination: supplier.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(10n, supplier.address),
    });

    const aliceKey = makeKey('sc1-alice-key', 4, [0, 1, 2, 3]);
    const alicePos = bc.openContract(
      UserPosition.createFromConfig(
        {
          poolAddr: pool.address,
          ownerHash: addrHashBigInt(alice.address),
        },
        posCode
      )
    );
    await alicePos.sendInit(alice.getSender(), 100_000_000n, {
      opId: 20n,
      xmssRoot: bufToUint256(aliceKey.root),
      pkSeed: bufToUint256(aliceKey.pkSeed),
      height: aliceKey.height,
      networkId: NETWORK_ID,
      tep911BackupHash: 0n,
    });

    await colMaster.sendMint(deployer.getSender(), 150_000_000n, {
      queryId: 2n,
      toAddress: alice.address,
      jettonAmount: 10_000n * pow10(9),
    });
    const aliceColJw = bc.openContract(
      MockJettonWallet.createFromAddress(
        deriveMockJettonWalletAddress(alice.address, colMaster.address, jettonWalletCode)
      )
    );
    await aliceColJw.sendTransfer(alice.getSender(), 250_000_000n, {
      queryId: 11n,
      amount: 10_000n * pow10(9),
      destination: pool.address,
      responseDestination: alice.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: beginCell()
        .storeUint(SubOps.DEPOSIT_COL, 8)
        .storeUint(11n, 64)
        .storeAddress(alice.address)
        .endCell(),
    });

    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(oracleT.getSender(), 50_000_000n, 101n, 1n, bc.now!, bufToUint256(tree.root));

    const validUntil = bc.now! + 600;
    const payloadHash = hashBorrowPayload(200n, borrowAmt, alice.address, 0n);
    const msgHash = computeMsgHashForAddress(alicePos.address, NETWORK_ID, 0, validUntil, payloadHash);
    const sig = aliceKey.sign(0, validUntil, msgHash);
    const brwRes = await alicePos.sendBorrow(alice.getSender(), 450_000_000n, {
      opId: 200n,
      amount: borrowAmt,
      recipient: alice.address,
      maxDebtShares: 0n,
      sig,
      oracleDualProof: packDualOracleProofCell(tree.proofForFeed(0), tree.proofForFeed(1)),
    });
    expect(exitCodeOf(findTx(brwRes.transactions, pool.address, Opcodes.BRW_REQ))).toBe(0);

    return { bc, deployer, oracleT, supplier, alice, pool, alicePos, aliceKey, loanMaster, poolLoanJW };
  }

  it('SC-1a: last borrower cross-block full repay with excess == 0 clears ghost bTotal', async () => {
    const env = await setupSingleBorrowerPool();
    const { bc, deployer, alice, pool, alicePos, loanMaster, poolLoanJW } = env;
    const debtShares = (await alicePos.getPositionState()).debtShares;
    // Compute exact full debt at the SAME timestamp as SUBOP_REPAY (zero pre-notif accrual delta),
    // then advance time BEFORE OP_REP_SETTLE so live bTotal > snapFullDebt with excess == 0.
    const stBefore = await pool.getPoolState();
    const snapFullDebt = toAssetsCeil(debtShares, stBefore.bTotal, stBefore.bShares);

    await loanMaster.sendMint(deployer.getSender(), 150_000_000n, {
      queryId: 3n,
      toAddress: pool.address,
      jettonAmount: snapFullDebt,
    });
    const opId = 301n;
    const notifTx = await sendFirstTxAndStop(
      bc,
      poolLoanJW,
      pool.address,
      300_000_000n,
      packNotification(
        opId,
        snapFullDebt,
        alice.address,
        beginCell().storeUint(SubOps.REPAY, 8).storeUint(opId, 64).storeAddress(alice.address).endCell()
      )
    );
    expect(exitCodeOf(notifTx)).toBe(0);
    const snap = await pool.getPoolState();
    expect(toAssetsCeil(debtShares, snap.bTotal, snap.bShares)).toBe(snapFullDebt);

    // Cross-block accrual between notification and OP_REP_SETTLE makes snapFullDebt < live bTotal!
    bc.now! += 86_400;
    const execRes = await sendRawIsolated(
      bc,
      pool.address,
      alicePos.address,
      300_000_000n,
      beginCell()
        .storeUint(Opcodes.REP_EXEC, 32)
        .storeUint(opId, 64)
        .storeUint(snapFullDebt, 128)
        .storeUint(snap.bTotal, 128)
        .storeUint(snap.bShares, 128)
        .endCell()
    );
    expect(exitCodeOf(findTx(execRes.transactions, pool.address, Opcodes.REP_SETTLE))).toBe(0);

    const stAfter = await pool.getPoolState();
    expect(stAfter.bShares).toBe(0n);
    expect(stAfter.bTotal).toBe(0n);
    expect(stAfter.bTotal).toBeLessThanOrEqual(stAfter.sTotal);
  });

  it('SC-1b: last borrower cross-block full repay with excess > 0 uses excess to cover residual before refund', async () => {
    const env = await setupSingleBorrowerPool();
    const { bc, deployer, alice, pool, alicePos, loanMaster, poolLoanJW } = env;
    const debtShares = (await alicePos.getPositionState()).debtShares;
    bc.now! += 86_400;
    const stBefore = await pool.getPoolState();
    const snapFullDebt = toAssetsCeil(debtShares, stBefore.bTotal, stBefore.bShares);
    const overpay = snapFullDebt + 1_000n * pow10(6);

    await loanMaster.sendMint(deployer.getSender(), 150_000_000n, {
      queryId: 4n,
      toAddress: pool.address,
      jettonAmount: overpay,
    });
    const opId = 302n;
    const notifTx = await sendFirstTxAndStop(
      bc,
      poolLoanJW,
      pool.address,
      300_000_000n,
      packNotification(
        opId,
        overpay,
        alice.address,
        beginCell().storeUint(SubOps.REPAY, 8).storeUint(opId, 64).storeAddress(alice.address).endCell()
      )
    );
    expect(exitCodeOf(notifTx)).toBe(0);
    const snap = await pool.getPoolState();

    bc.now! += 3600;
    const execRes = await sendRawIsolated(
      bc,
      pool.address,
      alicePos.address,
      300_000_000n,
      beginCell()
        .storeUint(Opcodes.REP_EXEC, 32)
        .storeUint(opId, 64)
        .storeUint(overpay, 128)
        .storeUint(snap.bTotal, 128)
        .storeUint(snap.bShares, 128)
        .endCell()
    );
    expect(exitCodeOf(findTx(execRes.transactions, pool.address, Opcodes.REP_SETTLE))).toBe(0);

    const stAfter = await pool.getPoolState();
    expect(stAfter.bShares).toBe(0n);
    expect(stAfter.bTotal).toBe(0n);
    const refund = (await pool.getRefundBalances(addrHashBigInt(alice.address))).refundL;
    expect(refund).toBeGreaterThan(0n);
    expect(refund).toBeLessThan(overpay - snapFullDebt);
  });

  it('SC-1c: last borrower cross-block OP_LIQ_SETTLE (badDebtShares == 0) clears ghost bTotal', async () => {
    const env = await setupSingleBorrowerPool();
    const { bc, deployer, alice, pool, alicePos, loanMaster, poolLoanJW } = env;
    const liq = await bc.treasury('sc1-liq');
    const stBefore = await pool.getPoolState();
    const debtShares = (await alicePos.getPositionState()).debtShares;
    const payAmt = stBefore.bTotal + 5_000n * pow10(6);

    await loanMaster.sendMint(deployer.getSender(), 150_000_000n, {
      queryId: 5n,
      toAddress: pool.address,
      jettonAmount: payAmt,
    });
    const opId = 303n;
    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 2n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(env.oracleT.getSender(), 50_000_000n, 102n, 2n, bc.now!, bufToUint256(tree.root));
    const notifTx = await sendFirstTxAndStop(
      bc,
      poolLoanJW,
      pool.address,
      300_000_000n,
      packNotification(
        opId,
        payAmt,
        liq.address,
        beginCell()
          .storeUint(SubOps.LIQUIDATE, 8)
          .storeUint(opId, 64)
          .storeAddress(alice.address)
          .storeCoins(1n)
          .storeRef(packDualOracleProofCell(tree.proofForFeed(0), tree.proofForFeed(1)))
          .endCell()
      )
    );
    expect(exitCodeOf(notifTx)).toBe(0);
    const snap = await pool.getPoolState();

    // Advance time so live bTotal accrues above actualRepay before OP_LIQ_SETTLE arrives.
    bc.now! += 86_400;
    const ex = beginCell().storeUint(0n, 128).storeUint(0n, 128).endCell();
    const settleRes = await sendRawIsolated(
      bc,
      alicePos.address,
      pool.address,
      300_000_000n,
      beginCell()
        .storeUint(Opcodes.LIQ_SETTLE, 32)
        .storeUint(opId, 64)
        .storeUint(addrHashBigInt(alice.address), 256)
        .storeUint(debtShares, 128)
        .storeUint(snap.bTotal, 128)
        .storeUint(0n, 128)
        .storeUint(0n, 128)
        .storeUint(0n, 128)
        .storeRef(ex)
        .endCell()
    );
    expect(exitCodeOf(findTx(settleRes.transactions, pool.address, Opcodes.LIQ_SETTLE))).toBe(0);
    const stAfter = await pool.getPoolState();
    expect(stAfter.bShares).toBe(0n);
    expect(stAfter.bTotal).toBe(0n);
  });

  it('SC-1d: OP_BRW_COMMIT bounce and OP_BRW_ABORT clear ghost bTotal when bShares hits 0', async () => {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('sc1d-deployer');
    const guardian = await bc.treasury('sc1d-guardian');
    const oracleT = await bc.treasury('sc1d-oracle');
    const supplier = await bc.treasury('sc1d-supplier');
    const alice = await bc.treasury('sc1d-alice');
    const market = { ...MARKET_TON_USDT, cbGammaWad: 10n * WAD };
    const loanMaster = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('LOAN').endCell(), walletCode: jettonWalletCode },
        jettonMasterCode
      )
    );
    const colMaster = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('COL').endCell(), walletCode: jettonWalletCode },
        jettonMasterCode
      )
    );
    await loanMaster.sendDeploy(deployer.getSender(), 200_000_000n);
    await colMaster.sendDeploy(deployer.getSender(), 200_000_000n);
    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market,
          guardianAddr: guardian.address,
          oracleAddr: oracleT.address,
          deployerAddr: deployer.address,
          userPosCode: posCode,
          initialLastAccrualTs: BASE_NOW,
          initialRStarWad: 100_000_000_000_000_000n,
        },
        poolCode
      )
    );
    await pool.sendDeploy(deployer.getSender(), 500_000_000n);
    const poolLoanJW = deriveMockJettonWalletAddress(pool.address, loanMaster.address, jettonWalletCode);
    const poolColJW = deriveMockJettonWalletAddress(pool.address, colMaster.address, jettonWalletCode);
    await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 1n,
      loanJettonWallet: poolLoanJW,
      colJettonWallet: poolColJW,
      derivation: packJettonDerivation({
        loanJettonMaster: loanMaster.address,
        colJettonMaster: colMaster.address,
        loanWalletCode: jettonWalletCode,
        colWalletCode: jettonWalletCode,
        hasSilentBounceFlag: true,
      }),
    });
    await loanMaster.sendMint(deployer.getSender(), 150_000_000n, {
      queryId: 1n,
      toAddress: supplier.address,
      jettonAmount: 50_010n * pow10(6),
    });
    const supJw = bc.openContract(
      MockJettonWallet.createFromAddress(
        deriveMockJettonWalletAddress(supplier.address, loanMaster.address, jettonWalletCode)
      )
    );
    await supJw.sendTransfer(supplier.getSender(), 250_000_000n, {
      queryId: 10n,
      amount: 50_000n * pow10(6),
      destination: pool.address,
      responseDestination: supplier.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(10n, supplier.address),
    });
    const aliceHash = addrHashBigInt(alice.address);
    const aliceKey = makeKey('sc1d-alice-key', 4, [0, 1, 2, 3]);
    const alicePos = bc.openContract(
      UserPosition.createFromConfig({ poolAddr: pool.address, ownerHash: aliceHash }, posCode)
    );
    const alicePosAddr = alicePos.address;
    await alicePos.sendInit(alice.getSender(), 100_000_000n, {
      opId: 20n,
      xmssRoot: bufToUint256(aliceKey.root),
      pkSeed: bufToUint256(aliceKey.pkSeed),
      height: aliceKey.height,
      networkId: NETWORK_ID,
      tep911BackupHash: 0n,
    });
    await colMaster.sendMint(deployer.getSender(), 150_000_000n, {
      queryId: 2n,
      toAddress: alice.address,
      jettonAmount: 10_000n * pow10(9),
    });
    const aliceColJw = bc.openContract(
      MockJettonWallet.createFromAddress(
        deriveMockJettonWalletAddress(alice.address, colMaster.address, jettonWalletCode)
      )
    );
    await aliceColJw.sendTransfer(alice.getSender(), 250_000_000n, {
      queryId: 11n,
      amount: 10_000n * pow10(9),
      destination: pool.address,
      responseDestination: alice.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: beginCell()
        .storeUint(SubOps.DEPOSIT_COL, 8)
        .storeUint(11n, 64)
        .storeAddress(alice.address)
        .endCell(),
    });
    const colShares = (await pool.getPoolState()).cShares;
    expect(colShares).toBeGreaterThan(0n);

    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(oracleT.getSender(), 50_000_000n, 101n, 1n, bc.now!, bufToUint256(tree.root));

    const brwAmt = 10_000n * pow10(6);
    const buildBrwReq = (opId: bigint, oracleTree: OracleMerkleTree) =>
      beginCell()
        .storeUint(Opcodes.BRW_REQ, 32)
        .storeUint(opId, 64)
        .storeUint(aliceHash, 256)
        .storeUint(brwAmt, 128)
        .storeUint(colShares, 128)
        .storeUint(0n, 128) // current debtShares
        .storeRef(
          beginCell()
            .storeAddress(alice.address)
            .storeUint(0n, 128) // maxDebtShares
            .storeRef(packDualOracleProofCell(oracleTree.proofForFeed(0), oracleTree.proofForFeed(1)))
            .endCell()
        )
        .endCell();

    // (1) OP_BRW_ABORT path with accrued ghost bTotal
    const opAbort = 401n;
    const req1 = await sendFirstTxAndStop(
      bc,
      alicePosAddr,
      pool.address,
      300_000_000n,
      buildBrwReq(opAbort, tree)
    );
    expect(exitCodeOf(req1)).toBe(0);
    expect((await pool.getPoolState()).bShares).toBeGreaterThan(0n);

    // Advance clock and trigger IRM accrual via a tiny supply so live bTotal > e.amount!
    bc.now! += 86_400;
    await supJw.sendTransfer(supplier.getSender(), 250_000_000n, {
      queryId: 12n,
      amount: 1_000_000n,
      destination: pool.address,
      responseDestination: supplier.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(12n, supplier.address),
    });
    const stBeforeAbort = await pool.getPoolState();
    expect(stBeforeAbort.bShares).toBeGreaterThan(0n);
    expect(stBeforeAbort.bTotal).toBeGreaterThan(brwAmt);

    const abortRes = await sendRawIsolated(
      bc,
      alicePosAddr,
      pool.address,
      100_000_000n,
      beginCell()
        .storeUint(Opcodes.BRW_ABORT, 32)
        .storeUint(opAbort, 64)
        .storeUint(aliceHash, 256)
        .endCell()
    );
    expect(exitCodeOf(findTx(abortRes.transactions, pool.address, Opcodes.BRW_ABORT))).toBe(0);
    expect((await pool.getPoolState()).bShares).toBe(0n);
    expect((await pool.getPoolState()).bTotal).toBe(0n);

    // (2) OP_BRW_COMMIT bounce path with accrued ghost bTotal
    const tree2 = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(oracleT.getSender(), 50_000_000n, 102n, 2n, bc.now!, bufToUint256(tree2.root));

    const opBounce = 402n;
    const req2 = await sendFirstTxAndStop(
      bc,
      alicePosAddr,
      pool.address,
      300_000_000n,
      buildBrwReq(opBounce, tree2)
    );
    expect(exitCodeOf(req2)).toBe(0);
    const stReq2 = await pool.getPoolState();
    expect(stReq2.bShares).toBeGreaterThan(0n);

    bc.now! += 86_400;
    await supJw.sendTransfer(supplier.getSender(), 250_000_000n, {
      queryId: 13n,
      amount: 1_000_000n,
      destination: pool.address,
      responseDestination: supplier.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(13n, supplier.address),
    });
    expect((await pool.getPoolState()).bTotal).toBeGreaterThan(brwAmt);

    const origCommit = beginCell()
      .storeUint(Opcodes.BRW_COMMIT, 32)
      .storeUint(opBounce, 64)
      .storeUint(brwAmt, 128)
      .storeUint(stReq2.bShares, 128)
      .storeUint(0n, 128)
      .storeUint(aliceHash, 256)
      .endCell();
    const bounceRes = await sendRawIsolated(
      bc,
      alicePosAddr,
      pool.address,
      50_000_000n,
      makeRichBounceBody(origCommit),
      { bounced: true }
    );
    expect(exitCodeOf(findTxAt(bounceRes.transactions, pool.address))).toBe(0);
    expect((await pool.getPoolState()).bShares).toBe(0n);
    expect((await pool.getPoolState()).bTotal).toBe(0n);
  });

  it('SC-4: wton_wallet rejects underfunded burn (<0.01 TON outbound) and restores balance on RichBounce', async () => {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('sc4-deployer');
    const user = await bc.treasury('sc4-user');
    const master = bc.openContract(
      WtonMaster.createFromConfig(
        { content: buildWtonMasterContentCell(), walletCode: wtonWalletCode },
        wtonMasterCode
      )
    );
    await master.sendDeploy(deployer.getSender(), 100_000_000n);
    const mintAmt = 200_000_000n;
    const wrapRes = await master.sendWrap(user.getSender(), 350_000_000n, {
      queryId: 1n,
      recipient: user.address,
      mintAmount: mintAmt,
    });
    expect(exitCodeOf(findTx(wrapRes.transactions, master.address, Opcodes.WTON_WRAP))).toBe(0);

    const walletAddr = deriveWtonWalletAddress(user.address, master.address, wtonWalletCode);
    const wallet = bc.openContract(WtonWallet.createFromAddress(walletAddr));
    const balBefore = (await wallet.getWalletData()).balance;
    expect(balBefore).toBe(mintAmt);

    // 0.016 TON attach leaves ~0.001 TON after 0.015 TON gas consumption -> below 0.01 TON outbound floor!
    const lowBurn = await wallet.sendBurn(user.getSender(), 16_000_000n, {
      queryId: 2n,
      amount: mintAmt,
      responseDestination: user.address,
    });
    expect(exitCodeOf(findTx(lowBurn.transactions, walletAddr, Opcodes.JETTON_BURN))).toBe(709);
    expect((await wallet.getWalletData()).balance).toBe(balBefore);

    // Funded burn (0.05 TON) succeeds in wallet and RichBounce restores full balance.
    const firstTx = await sendFirstTxAndStop(
      bc,
      user.address,
      walletAddr,
      50_000_000n,
      buildWtonBurnBody({ queryId: 3n, amount: mintAmt, responseDestination: user.address })
    );
    expect(exitCodeOf(firstTx)).toBe(0);
    expect((await wallet.getWalletData()).balance).toBe(0n);

    const notifBody = beginCell()
      .storeUint(Opcodes.JETTON_BURN_NOTIFICATION, 32)
      .storeUint(3n, 64)
      .storeCoins(mintAmt)
      .storeAddress(user.address)
      .storeAddress(user.address)
      .endCell();
    const bounceRes = await sendRawIsolated(
      bc,
      master.address,
      walletAddr,
      10_000_000n,
      makeRichBounceBody(notifBody),
      { bounced: true }
    );
    expect(exitCodeOf(findTxAt(bounceRes.transactions, walletAddr))).toBe(0);
    expect((await wallet.getWalletData()).balance).toBe(balBefore);
  });

  it('W1B B8 & CW-4: rejects trailing bits in WOTS sig/chunks/authCell and rejects oracle feedId 0xffff', async () => {
    const masterSeed = makeSeed('b8-master');
    const pkSeed = makeSeed('b8-pk');
    const height = 4;
    const fast = XmssKeypair.createFastForTesting(masterSeed, pkSeed, height, [0]);
    const oracleTree = new OracleMerkleTree([
      { feedId: 0xffff, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: BASE_NOW },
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
    const addr = contractAddress(0, { code: benchCode, data });
    const bc = await Blockchain.create();
    const sender = await bc.treasury('b8-sender');
    await sender.send({ to: addr, value: 1_000_000_000n, init: { code: benchCode, data } });

    const payloadHash = makeSeed('b8-payload');
    const msgHash = computeMsgHashForAddress(addr, NETWORK_ID, 0, BASE_NOW + 600, payloadHash);
    const sigCell = packWotsSignatureCell(fast.sign(0, BASE_NOW + 600, msgHash));
    const sendSig = async (sCell: Cell) => {
      const body = beginCell()
        .storeUint(0x01, 32)
        .storeUint(0, 32)
        .storeUint(BASE_NOW + 600, 32)
        .storeUint(BigInt('0x' + payloadHash.toString('hex')), 256)
        .storeRef(sCell)
        .endCell();
      const res = await sender.send({ to: addr, value: 200_000_000n, body });
      return exitCodeOf(findTxAt(res.transactions, addr));
    };

    // Mutate root sigCell trailing bit
    expect(await sendSig(appendTrailingBitToChain(sigCell, 0))).not.toBe(0);

    // Mutate chunk cell 0 trailing bit
    const rs0 = sigCell.beginParse();
    const counter = rs0.loadUint(32);
    const chunk0 = rs0.loadRef();
    const auth = rs0.loadRef();
    const badChunk0Sig = beginCell()
      .storeUint(counter, 32)
      .storeRef(appendTrailingBitToChain(chunk0, 0))
      .storeRef(auth)
      .endCell();
    expect(await sendSig(badChunk0Sig)).not.toBe(0);

    // Mutate chunk cell 45 (deepest chunk cell) trailing bit
    const badChunk45Sig = beginCell()
      .storeUint(counter, 32)
      .storeRef(appendTrailingBitToChain(chunk0, 45))
      .storeRef(auth)
      .endCell();
    expect(await sendSig(badChunk45Sig)).not.toBe(0);

    // Mutate Merkle authCell (first cell and final cell) trailing bit
    const badAuth0Sig = beginCell()
      .storeUint(counter, 32)
      .storeRef(chunk0)
      .storeRef(appendTrailingBitToChain(auth, 0))
      .endCell();
    expect(await sendSig(badAuth0Sig)).not.toBe(0);

    const badAuth1Sig = beginCell()
      .storeUint(counter, 32)
      .storeRef(chunk0)
      .storeRef(appendTrailingBitToChain(auth, 1))
      .endCell();
    expect(await sendSig(badAuth1Sig)).not.toBe(0);

    // CW-4: feedId 0xffff rejected by verifyOracleProof
    const bench = bc.openContract(new BenchView(addr, { code: benchCode, data }));
    const proof = packOracleProofCell(oracleTree.proofForFeed(0xffff));
    await expect(
      bench.getVerifyOracle(proof, BigInt('0x' + oracleTree.root.toString('hex')))
    ).rejects.toThrow();
  });
});
