import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain, SandboxContract, TreasuryContract } from '@ton/sandbox';
import { Address, beginCell, Cell, Contract, ContractProvider, contractAddress } from '@ton/core';
import {
  ErrorCodes,
  MARKET_TON_USDT,
  MarketConfig,
  Opcodes,
  RAY,
  SubOps,
  WAD,
} from '../wrappers/MarketConfigs';
import { computeMsgHashForAddress, packWotsSignatureCell, XmssKeypair } from '../wrappers/WotsC256';
import {
  OracleMerkleTree,
  OraclePriceLeaf,
  hashOracleEpochPayload,
  hashOracleLeaf,
  hashOracleNode,
  packDualOracleProofCell,
} from '../wrappers/OracleMerkle';
import {
  OracleEpoch,
  buildOracleRotateSetSignerBody,
  buildOracleRotateSetThresholdBody,
  buildOracleUpdateEpochBody,
  hashOracleEpochPayloadWithInlinePools,
  sha256OracleEpochPayload,
} from '../wrappers/OracleEpoch';
import {
  DEFAULT_TIMELOCK_DELAY,
  GOV_ROTATE_SUBOP,
  GuardianTimelock,
  TIMELOCK_GRACE_PERIOD,
  buildGovExecuteBody,
  buildGovPauseNowBody,
  buildGovRotateGuardianBody,
  buildGovRotateSetSignerPayload,
  buildGovRotateSetThresholdPayload,
  hashGovPausePayload,
  hashGovRotateGuardianPayload,
} from '../wrappers/GuardianTimelock';
import {
  IsolatedPool,
  buildIsolatedPoolData,
  packDepositColForwardPayload,
  packJettonDerivation,
  packLiquidateForwardPayload,
  packPoolSkimExcess,
  packPoolUpdateParams,
  packRepayForwardPayload,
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
  hashEmergencyExitPayload,
  hashRotateRootPayload,
  hashWithdrawColPayload,
  packPosRecoverLock,
  packPosRetryRelease,
} from '../wrappers/UserPosition';
import {
  DEFAULT_MARKET_CAPS,
  resolveInitialSecurityGuards,
} from '../scripts/deployTestnet';

const BASE_NOW = 1_766_200_000;
const NETWORK_ID = -239;
const MAX_UINT128 = (1n << 128n) - 1n;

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

function makeKey(label: string, height = 4, leaves: number[] = [0, 1, 2, 3, 4, 5, 6, 7]) {
  const masterSeed = makeSeed(`${label}-master`);
  const pkSeed = makeSeed(`${label}-pk`);
  const kp = XmssKeypair.createFastForTesting(masterSeed, pkSeed, height, leaves);
  return { masterSeed, pkSeed, height, root: kp.root, sign: kp.sign, authPath: kp.authPath };
}

function pow10(d: number): bigint {
  return 10n ** BigInt(d);
}

function toSharesFloor(assets: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (assets <= 0n) return 0n;
  return (assets * (totalShares + 1_000_000n)) / (totalAssets + 1n);
}

function toAssetsFloor(shares: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (shares <= 0n) return 0n;
  return (shares * (totalAssets + 1n)) / (totalShares + 1_000_000n);
}

function toAssetsCeil(shares: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (shares <= 0n) return 0n;
  return (shares * (totalAssets + 1n) + (totalShares + 1_000_000n) - 1n) / (totalShares + 1_000_000n);
}

function addrHash(addr: Address): bigint {
  return BigInt('0x' + addr.hash.toString('hex'));
}

function exitCodeOf(tx: any): number {
  return (tx.description?.computePhase?.exitCode ?? 0) as number;
}

function findTx(txs: any[], addr: Address, op?: number): any | undefined {
  const h = addrHash(addr);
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

function findTxByBodyOp(txs: any[], op: number): any | undefined {
  for (const tx of txs) {
    const body = tx.inMessage?.body;
    if (!body) continue;
    const s = body.beginParse();
    if (s.remainingBits < 32 || s.loadUint(32) !== op) continue;
    return tx;
  }
  return undefined;
}

function makeInternalMsg(src: Address, dest: Address, value: bigint, body: Cell, opts?: { bounced?: boolean; bounce?: boolean }) {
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

async function sendRaw(bc: Blockchain, src: Address, dest: Address, value: bigint, body: Cell) {
  return bc.sendMessage(makeInternalMsg(src, dest, value, body));
}

async function sendRawIsolated(
  bc: Blockchain,
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell,
  opts?: { bounced?: boolean; bounce?: boolean }
) {
  const iter = await bc.sendMessageIter(makeInternalMsg(src, dest, value, body, opts), { allowParallel: true });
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
  const iter = await bc.sendMessageIter(makeInternalMsg(src, dest, value, body), { allowParallel: true });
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

function packSupplyFwd(opId: bigint, onBehalf: Address): Cell {
  return beginCell()
    .storeUint(SubOps.SUPPLY, 8)
    .storeUint(opId, 64)
    .storeAddress(onBehalf)
    .endCell();
}

function packRepayFwd(opId: bigint, target: Address): Cell {
  return beginCell()
    .storeUint(SubOps.REPAY, 8)
    .storeUint(opId, 64)
    .storeAddress(target)
    .endCell();
}

function packLiquidateFwd(opId: bigint, target: Address, minSeize: bigint, dualProof: Cell): Cell {
  return beginCell()
    .storeUint(SubOps.LIQUIDATE, 8)
    .storeUint(opId, 64)
    .storeAddress(target)
    .storeCoins(minSeize)
    .storeRef(dualProof)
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

interface Codes {
  pool: Cell;
  pos: Cell;
  oracle: Cell;
  guardian: Cell;
  jettonMaster: Cell;
  jettonWallet: Cell;
  bench: Cell;
}

class IrmBench implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}
  async getIrm(provider: ContractProvider, args: bigint[]) {
    const r = await provider.get(
      'getIrmAccrual',
      args.map((v) => ({ type: 'int' as const, value: v }))
    );
    return [
      r.stack.readBigNumber(),
      r.stack.readBigNumber(),
      r.stack.readBigNumber(),
      r.stack.readBigNumber(),
      r.stack.readBigNumber(),
    ];
  }
}

describe('Security Remediations — AEGIS C1–C3, H1–H4, M1–M7, L1/L3/L4', () => {
  jest.setTimeout(180_000);
  let codes: Codes;

  beforeAll(async () => {
    const [pool, pos, oracle, guardian, jettonMaster, jettonWallet, bench] = await Promise.all([
      compileTolk('contracts/isolated_pool.tolk'),
      compileTolk('contracts/user_position.tolk'),
      compileTolk('contracts/oracle_epoch.tolk'),
      compileTolk('contracts/guardian_timelock.tolk'),
      compileTolk('contracts/test/mock_jetton_master.tolk'),
      compileTolk('contracts/test/mock_jetton_wallet.tolk'),
      compileTolk('contracts/bench_harness.tolk'),
    ]);
    codes = { pool, pos, oracle, guardian, jettonMaster, jettonWallet, bench };
  });

  async function setupPoolWorld(opts?: {
    paused?: boolean;
    market?: MarketConfig;
    setWallets?: boolean;
    initialLastAccrualTs?: number;
    initialRStarWad?: bigint;
    deployValue?: bigint;
  }) {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('deployer');
    const guardian = await bc.treasury('guardian');
    const oracle = await bc.treasury('oracle');
    const market = opts?.market ?? MARKET_TON_USDT;
    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market,
          guardianAddr: guardian.address,
          oracleAddr: oracle.address,
          deployerAddr: deployer.address,
          userPosCode: codes.pos,
          paused: opts?.paused ?? false,
          initialLastAccrualTs: opts?.initialLastAccrualTs ?? bc.now!,
          initialRStarWad: opts?.initialRStarWad ?? 100_000_000_000_000_000n,
        },
        codes.pool
      )
    );
    await pool.sendDeploy(deployer.getSender(), opts?.deployValue ?? 500_000_000n);

    const colMaster = bc.openContract(
      MockJettonMaster.createFromConfig(
        {
          admin: deployer.address,
          content: beginCell().storeStringTail(`COL-${market.marketId}-${bc.now}`).endCell(),
          walletCode: codes.jettonWallet,
        },
        codes.jettonMaster
      )
    );
    const loanMaster = bc.openContract(
      MockJettonMaster.createFromConfig(
        {
          admin: deployer.address,
          content: beginCell().storeStringTail(`LOAN-${market.marketId}-${bc.now}`).endCell(),
          walletCode: codes.jettonWallet,
        },
        codes.jettonMaster
      )
    );
    await colMaster.sendDeploy(deployer.getSender(), 200_000_000n);
    await loanMaster.sendDeploy(deployer.getSender(), 200_000_000n);

    const poolLoanJW = deriveMockJettonWalletAddress(pool.address, loanMaster.address, codes.jettonWallet);
    const poolColJW = deriveMockJettonWalletAddress(pool.address, colMaster.address, codes.jettonWallet);

    if (opts?.setWallets ?? true) {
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
        }),
      });
    }

    return { bc, deployer, guardian, oracle, market, pool, colMaster, loanMaster, poolLoanJW, poolColJW };
  }

  type PoolWorld = Awaited<ReturnType<typeof setupPoolWorld>>;

  async function mint(env: PoolWorld, master: SandboxContract<MockJettonMaster>, to: Address, amount: bigint, queryId: bigint) {
    await master.sendMint(env.deployer.getSender(), 150_000_000n, {
      queryId,
      toAddress: to,
      jettonAmount: amount,
    });
  }

  async function sendSupply(
    env: PoolWorld,
    sender: SandboxContract<TreasuryContract>,
    master: SandboxContract<MockJettonMaster>,
    amount: bigint,
    opId: bigint,
    queryId = opId,
    onBehalf: Address = sender.address
  ) {
    const jwAddr = deriveMockJettonWalletAddress(sender.address, master.address, codes.jettonWallet);
    const jw = env.bc.openContract(MockJettonWallet.createFromAddress(jwAddr));
    return jw.sendTransfer(sender.getSender(), 250_000_000n, {
      queryId,
      amount,
      destination: env.pool.address,
      responseDestination: sender.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(opId, onBehalf),
    });
  }

  async function sendDepositCol(
    env: PoolWorld,
    sender: SandboxContract<TreasuryContract>,
    amount: bigint,
    opId: bigint,
    queryId = opId,
    onBehalf: Address = sender.address
  ) {
    const jwAddr = deriveMockJettonWalletAddress(sender.address, env.colMaster.address, codes.jettonWallet);
    const jw = env.bc.openContract(MockJettonWallet.createFromAddress(jwAddr));
    return jw.sendTransfer(sender.getSender(), 250_000_000n, {
      queryId,
      amount,
      destination: env.pool.address,
      responseDestination: sender.address,
      forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(opId, onBehalf),
    });
  }

  async function initUserPos(
    env: { bc: Blockchain },
    poolAddr: Address,
    owner: SandboxContract<TreasuryContract>,
    key: ReturnType<typeof makeKey>,
    height = key.height
  ) {
    const pos = env.bc.openContract(
      UserPosition.createFromConfig({ poolAddr, ownerHash: addrHashBigInt(owner.address) }, codes.pos)
    );
    await pos.sendInit(owner.getSender(), 100_000_000n, {
      opId: 1n,
      xmssRoot: bufToUint256(key.root),
      pkSeed: bufToUint256(key.pkSeed),
      height,
      networkId: NETWORK_ID,
      tep911BackupHash: 0n,
    });
    return pos;
  }

  async function setupPosHarness() {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const dummyPool = await bc.treasury('dummyPool');
    const owner = await bc.treasury('alice');
    const key = makeKey('alice-pos', 4, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    const pos = await initUserPos({ bc }, dummyPool.address, owner, key);
    return { bc, dummyPool, owner, key, pos };
  }

  async function creditPos(
    h: { bc: Blockchain; dummyPool: SandboxContract<TreasuryContract>; pos: SandboxContract<UserPosition> },
    isCol: boolean,
    opId: bigint,
    shares: bigint
  ) {
    const body = beginCell()
      .storeUint(isCol ? Opcodes.CREDIT_COL : Opcodes.CREDIT_SUP, 32)
      .storeUint(opId, 64)
      .storeUint(shares, 128)
      .endCell();
    await h.dummyPool.send({ to: h.pos.address, value: 80_000_000n, body });
  }

  function packBorrowSnap(p: {
    colPriceLowWad: bigint;
    loanPriceHighWad: bigint;
    lltvWad: bigint;
    colDecimals: number;
    loanDecimals: number;
    totalBorrow: bigint;
    totalBorrowShares: bigint;
    totalCol: bigint;
    totalColShares: bigint;
  }): Cell {
    return beginCell()
      .storeUint(p.colPriceLowWad, 128)
      .storeUint(p.loanPriceHighWad, 128)
      .storeUint(p.lltvWad, 128)
      .storeUint(p.colDecimals, 8)
      .storeUint(p.loanDecimals, 8)
      .storeUint(p.totalBorrow, 128)
      .storeUint(p.totalBorrowShares, 128)
      .storeUint(p.totalCol, 128)
      .storeUint(p.totalColShares, 128)
      .endCell();
  }

  function packLiqExecBody(p: {
    opId: bigint;
    payAmount: bigint;
    minSeize: bigint;
    colPriceLowWad: bigint;
    loanPriceHighWad: bigint;
    lltvWad: bigint;
    hfTargetWad: bigint;
    hfCritWad: bigint;
    lifMinWad: bigint;
    lifMaxWad: bigint;
    epsilonWad: bigint;
    phiLiqWad: bigint;
    dustLoanUnits: bigint;
    colDecimals: number;
    loanDecimals: number;
    totalBorrow: bigint;
    totalBorrowShares: bigint;
    totalCol: bigint;
    totalColShares: bigint;
  }): Cell {
    const ex = beginCell()
      .storeUint(p.epsilonWad, 128)
      .storeUint(p.phiLiqWad, 128)
      .storeUint(p.dustLoanUnits, 128)
      .storeUint(p.colDecimals, 8)
      .storeUint(p.loanDecimals, 8)
      .endCell();
    const liqParams = beginCell()
      .storeUint(p.colPriceLowWad, 128)
      .storeUint(p.loanPriceHighWad, 128)
      .storeUint(p.lltvWad, 128)
      .storeUint(p.hfTargetWad, 128)
      .storeUint(p.hfCritWad, 128)
      .storeUint(p.lifMinWad, 128)
      .storeUint(p.lifMaxWad, 128)
      .storeRef(ex)
      .endCell();
    const snap = beginCell()
      .storeUint(p.totalBorrow, 128)
      .storeUint(p.totalBorrowShares, 128)
      .storeUint(p.totalCol, 128)
      .storeUint(p.totalColShares, 128)
      .endCell();
    return beginCell()
      .storeUint(Opcodes.LIQ_EXEC, 32)
      .storeUint(p.opId, 64)
      .storeUint(p.payAmount, 128)
      .storeUint(p.minSeize, 128)
      .storeRef(liqParams)
      .storeRef(snap)
      .endCell();
  }

  it('AEGIS-C1: computes liquidation HF/LIF on effectiveColShares, caps seized shares at bal.colShares, and gates bad-debt socializing on zero pendingWdCol', async () => {
    const h = await setupPosHarness();
    const { bc, dummyPool, owner, key, pos } = h;

    // Seed collateral + debt, then move part of collateral into pending withdrawal escrow.
    await creditPos(h, true, 1n, 1500n);
    const validUntil = BASE_NOW + 120;
    const borrowSig = key.sign(
      0,
      validUntil,
      computeMsgHashForAddress(pos.address, NETWORK_ID, 0, validUntil, hashBorrowPayload(10n, 900n, owner.address, 0n))
    );
    await pos.sendBorrow(owner.getSender(), 400_000_000n, {
      opId: 10n,
      amount: 900n,
      recipient: owner.address,
      maxDebtShares: 0n,
      sig: borrowSig,
      oracleDualProof: beginCell().endCell(),
    });
    const commitSnap = packBorrowSnap({
      colPriceLowWad: WAD,
      loanPriceHighWad: WAD,
      lltvWad: 800_000_000_000_000_000n,
      colDecimals: 0,
      loanDecimals: 0,
      totalBorrow: 1_000_000_000n,
      totalBorrowShares: 1_000_000_000n,
      totalCol: 1_000_000_000n,
      totalColShares: 1_000_000_000n,
    });
    await dummyPool.send({
      to: pos.address,
      value: 150_000_000n,
      body: beginCell()
        .storeUint(Opcodes.BRW_COMMIT, 32)
        .storeUint(10n, 64)
        .storeUint(900n, 128)
        .storeUint(900n, 128)
        .storeUint(0n, 128)
        .storeRef(commitSnap)
        .endCell(),
    });

    const wdSig = key.sign(
      1,
      validUntil,
      computeMsgHashForAddress(pos.address, NETWORK_ID, 1, validUntil, hashWithdrawColPayload(11n, 500n, owner.address, 0n))
    );
    await pos.sendWithdrawCol(owner.getSender(), 400_000_000n, {
      opId: 11n,
      shares: 500n,
      recipient: owner.address,
      minAssetsOut: 0n,
      sig: wdSig,
    });
    let ps = await pos.getPositionState();
    expect(ps.colShares).toBe(1000n);
    expect(ps.pendingWdCol).toBe(500n);
    expect(ps.debtShares).toBe(900n);

    // HF computed against effectiveColShares = 1500: colAmt ~1500, debt ~900, lltv=0.8 => HF=1.33 >= 1 => NO liquidation
    const liq1 = await sendRawIsolated(
      bc,
      dummyPool.address,
      pos.address,
      200_000_000n,
      packLiqExecBody({
        opId: 20n,
        payAmount: 1000n,
        minSeize: 1n,
        colPriceLowWad: WAD,
        loanPriceHighWad: WAD,
        lltvWad: 800_000_000_000_000_000n,
        hfTargetWad: 1_050_000_000_000_000_000n,
        hfCritWad: 940_000_000_000_000_000n,
        lifMinWad: 1_030_000_000_000_000_000n,
        lifMaxWad: 1_100_000_000_000_000_000n,
        epsilonWad: 20_000_000_000_000_000n,
        phiLiqWad: 100_000_000_000_000_000n,
        dustLoanUnits: 0n,
        colDecimals: 0,
        loanDecimals: 0,
        totalBorrow: 1_000_000_000n,
        totalBorrowShares: 1_000_000_000n,
        totalCol: 1_000_000_000n,
        totalColShares: 1_000_000_000n,
      })
    );
    const settle1 = findTxByBodyOp(liq1.transactions, Opcodes.LIQ_SETTLE);
    expect(settle1).toBeDefined();
    expect(exitCodeOf(settle1!)).toBe(0);
    const ss1 = settle1!.inMessage.body.beginParse();
    expect(ss1.loadUint(32)).toBe(Opcodes.LIQ_SETTLE);
    expect(ss1.loadUintBig(64)).toBe(20n);
    ss1.skip(256);
    const dsb1 = ss1.loadUintBig(128);
    const actualRepay1 = ss1.loadUintBig(128);
    const seizeCs1 = ss1.loadUintBig(128);
    const seizeAmt1 = ss1.loadUintBig(128);
    const refundAmt1 = ss1.loadUintBig(128);
    const ex1 = ss1.loadRef().beginParse();
    const badDebt1 = ex1.loadUintBig(128);
    expect(dsb1).toBe(0n);
    expect(actualRepay1).toBe(0n);
    expect(seizeCs1).toBe(0n);
    expect(seizeAmt1).toBe(0n);
    expect(refundAmt1).toBe(1000n);
    expect(badDebt1).toBe(0n);

    // Now force HF_eff < WAD at lltv=0.1 => liquidation proceeds, but actual seizure is capped at bal.colShares (1000)
    // and bad debt is NOT socialized because pendingWdCol == 500 != 0.
    const liq2 = await sendRawIsolated(
      bc,
      dummyPool.address,
      pos.address,
      200_000_000n,
      packLiqExecBody({
        opId: 21n,
        payAmount: 1000n,
        minSeize: 1n,
        colPriceLowWad: WAD,
        loanPriceHighWad: WAD,
        lltvWad: 100_000_000_000_000_000n,
        hfTargetWad: 1_050_000_000_000_000_000n,
        hfCritWad: 940_000_000_000_000_000n,
        lifMinWad: 1_030_000_000_000_000_000n,
        lifMaxWad: 1_100_000_000_000_000_000n,
        epsilonWad: 20_000_000_000_000_000n,
        phiLiqWad: 100_000_000_000_000_000n,
        dustLoanUnits: 0n,
        colDecimals: 0,
        loanDecimals: 0,
        totalBorrow: 1_000_000_000n,
        totalBorrowShares: 1_000_000_000n,
        totalCol: 1_000_000_000n,
        totalColShares: 1_000_000_000n,
      })
    );
    const settle2 = findTxByBodyOp(liq2.transactions, Opcodes.LIQ_SETTLE);
    expect(settle2).toBeDefined();
    expect(exitCodeOf(settle2!)).toBe(0);
    const ss2 = settle2!.inMessage.body.beginParse();
    ss2.loadUint(32);
    ss2.loadUintBig(64);
    ss2.skip(256);
    const dsb2 = ss2.loadUintBig(128);
    const actualRepay2 = ss2.loadUintBig(128);
    const seizeCs2 = ss2.loadUintBig(128);
    ss2.loadUintBig(128);
    ss2.loadUintBig(128);
    const badDebt2 = ss2.loadRef().beginParse().loadUintBig(128);
    expect(seizeCs2).toBeLessThanOrEqual(1000n); // strictly <= bal.colShares, never effectiveColShares
    expect(actualRepay2).toBeGreaterThan(0n);
    expect(dsb2).toBeGreaterThan(0n);
    expect(badDebt2).toBe(0n); // pendingWdCol != 0 blocks bad-debt socialization
    ps = await pos.getPositionState();
    expect(seizeCs2).toBeLessThanOrEqual(1000n);
    expect(ps.colShares).toBe(1000n - seizeCs2);
    expect(ps.colShares).toBeLessThan(1000n);
    expect(ps.pendingWdCol).toBe(500n);
    expect(ps.debtShares).toBeGreaterThan(0n);
  });

  it('AEGIS-C2: requires mandatory JettonDerivation/wallet derivation, tag-binds excesses, and requires posCommitted+jwState before deleting escrowOut', async () => {
    const env = await setupPoolWorld({ setWallets: false });
    const { bc, deployer, pool } = env;
    const deriv = packJettonDerivation({
      loanJettonMaster: env.loanMaster.address,
      colJettonMaster: env.colMaster.address,
      loanWalletCode: codes.jettonWallet,
      colWalletCode: codes.jettonWallet,
      hasSilentBounceFlag: true,
    });

    // Wrong deterministic wallet => rejected (loanJW must match calcExpectedJettonWallet(pool))
    const wrongLoanJW = deriveMockJettonWalletAddress(deployer.address, env.loanMaster.address, codes.jettonWallet);
    const badSet = await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 90n,
      loanJettonWallet: wrongLoanJW,
      colJettonWallet: env.poolColJW,
      derivation: deriv,
    });
    expect(findTx(badSet.transactions, pool.address, Opcodes.POOL_SET_JETTON_WALLETS)).toBeDefined();
    expect(exitCodeOf(findTx(badSet.transactions, pool.address, Opcodes.POOL_SET_JETTON_WALLETS)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );
    expect((await pool.getJettonWallets()).walletsLocked).toBe(false);

    // Missing derivation ref (legacy nullable format) must fail
    const legacyBody = beginCell()
      .storeUint(Opcodes.POOL_SET_JETTON_WALLETS, 32)
      .storeUint(91n, 64)
      .storeAddress(env.poolLoanJW)
      .storeAddress(env.poolColJW)
      .storeBit(false)
      .endCell();
    const legacySet = await sendRawIsolated(bc, deployer.address, pool.address, 50_000_000n, legacyBody);
    const legacyTx = findTx(legacySet.transactions, pool.address, Opcodes.POOL_SET_JETTON_WALLETS)!;
    expect(exitCodeOf(legacyTx)).not.toBe(0);

    // Valid mandatory set succeeds
    await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 92n,
      loanJettonWallet: env.poolLoanJW,
      colJettonWallet: env.poolColJW,
      derivation: deriv,
    });
    expect((await pool.getJettonWallets()).walletsLocked).toBe(true);

    // Setup real borrow flow
    const supplier = await bc.treasury('supplier');
    const alice = await bc.treasury('alice');
    const mut = await bc.treasury('mut');
    await mint(env, env.loanMaster, supplier.address, 50_000n * pow10(6), 1n);
    await mint(env, env.colMaster, alice.address, 2_000n * pow10(9), 2n);
    await sendSupply(env, supplier, env.loanMaster, 50_000n * pow10(6), 10n);
    await sendDepositCol(env, alice, 2_000n * pow10(9), 11n);

    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(env.oracle.getSender(), 50_000_000n, 100n, 1n, bc.now!, bufToUint256(tree.root));
    const aliceKey = makeKey('alice-c2', 4, [0, 1, 2, 3, 4]);
    const alicePos = await initUserPos(env, pool.address, alice, aliceKey);
    const proof = packDualOracleProofCell(tree.proofForFeed(0), tree.proofForFeed(1));
    const brwOp = 20n;
    const brwAmt = 1_000n * pow10(6);
    const brwSig = aliceKey.sign(
      0,
      bc.now! + 120,
      computeMsgHashForAddress(alicePos.address, NETWORK_ID, 0, bc.now! + 120, hashBorrowPayload(brwOp, brwAmt, alice.address, 0n))
    );
    const brwRes = await alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: brwOp,
      amount: brwAmt,
      recipient: alice.address,
      maxDebtShares: 0n,
      sig: brwSig,
      oracleDualProof: proof,
    });

    // Outbound OP_JETTON_TRANSFER must carry a contract-local tag, not the public opId
    let outboundTag: bigint | null = null;
    for (const tx of brwRes.transactions) {
      const body = tx.inMessage?.body;
      if (!body || exitCodeOf(tx) !== 0) continue;
      if (tx.inMessage?.info?.type === 'internal' && tx.inMessage.info.dest.equals(env.poolLoanJW)) {
        const s = body.beginParse();
        if (s.remainingBits >= 96 && s.loadUint(32) === Opcodes.JETTON_TRANSFER) {
          outboundTag = s.loadUintBig(64);
          break;
        }
      }
    }
    expect(outboundTag).not.toBeNull();
    expect(outboundTag).not.toBe(brwOp);
    expect(outboundTag).not.toBe(0n);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);

    // Spoofed legacy excesses using raw opId must NOT delete a live escrowOut.
    const aliceLoanJWAddr = deriveMockJettonWalletAddress(alice.address, env.loanMaster.address, codes.jettonWallet);
    const aliceLoanJW = bc.openContract(MockJettonWallet.createFromAddress(aliceLoanJWAddr));
    await aliceLoanJW.sendSetSilentBounce(alice.getSender(), true);

    const silentKeyLeaf = 1;
    const brwOp2 = 21n;
    const brwAmt2 = 100n * pow10(6);
    const brwSig2 = aliceKey.sign(
      silentKeyLeaf,
      bc.now! + 120,
      computeMsgHashForAddress(alicePos.address, NETWORK_ID, silentKeyLeaf, bc.now! + 120, hashBorrowPayload(brwOp2, brwAmt2, alice.address, 0n))
    );
    const brwRes2 = await alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: brwOp2,
      amount: brwAmt2,
      recipient: alice.address,
      maxDebtShares: 0n,
      sig: brwSig2,
      oracleDualProof: proof,
    });

    let tag2: bigint | null = null;
    for (const tx of brwRes2.transactions) {
      const body = tx.inMessage?.body;
      if (!body) continue;
      if (tx.inMessage?.info?.type === 'internal' && tx.inMessage.info.dest.equals(env.poolLoanJW)) {
        const s = body.beginParse();
        if (s.remainingBits >= 96 && s.loadUint(32) === Opcodes.JETTON_TRANSFER) {
          tag2 = s.loadUintBig(64);
          break;
        }
      }
    }
    expect(tag2).not.toBeNull();
    expect(tag2).not.toBe(brwOp2);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(1);
    expect((await pool.getEscrowCounts()).escrowIn).toBe(0);

    // Legacy opId spoof from expected wallet is ignored
    const spoofOld = await sendRawIsolated(
      bc,
      aliceLoanJWAddr,
      pool.address,
      50_000_000n,
      beginCell().storeUint(Opcodes.JETTON_EXCESSES, 32).storeUint(brwOp2, 64).endCell()
    );
    expect(exitCodeOf(findTx(spoofOld.transactions, pool.address, Opcodes.JETTON_EXCESSES)!)).toBe(0);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(1);

    // Correct tag from wrong sender rejects with ERR_UNAUTHORIZED and keeps escrowOut intact
    const spoofWrongSender = await sendRawIsolated(
      bc,
      mut.address,
      pool.address,
      50_000_000n,
      beginCell().storeUint(Opcodes.JETTON_EXCESSES, 32).storeUint(tag2!, 64).endCell()
    );
    expect(
      exitCodeOf(findTx(spoofWrongSender.transactions, pool.address, Opcodes.JETTON_EXCESSES)!)
    ).toBe(ErrorCodes.ERR_UNAUTHORIZED);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(1);

    // Bound tag from expected wallet pops escrowOut cleanly
    const realExcess = await sendRawIsolated(
      bc,
      aliceLoanJWAddr,
      pool.address,
      50_000_000n,
      beginCell().storeUint(Opcodes.JETTON_EXCESSES, 32).storeUint(tag2!, 64).endCell()
    );
    expect(exitCodeOf(findTx(realExcess.transactions, pool.address, Opcodes.JETTON_EXCESSES)!)).toBe(0);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
  });

  it('AEGIS-C3: blocks skim unless all escrows empty and attested Loan-side balance covers claims+reserve+excess', async () => {
    const env = await setupPoolWorld();
    const { bc, guardian, pool, deployer } = env;
    const supplier = await bc.treasury('supplier');
    const donor = await bc.treasury('donor');
    await mint(env, env.loanMaster, supplier.address, 20_000n * pow10(6), 1n);
    await sendSupply(env, supplier, env.loanMaster, 20_000n * pow10(6), 10n);

    await mint(env, env.loanMaster, donor.address, 500_001n, 2n);
    const donorJW = bc.openContract(
      MockJettonWallet.createFromAddress(
        deriveMockJettonWalletAddress(donor.address, env.loanMaster.address, codes.jettonWallet)
      )
    );
    await donorJW.sendTransfer(donor.getSender(), 150_000_000n, {
      queryId: 3n,
      amount: 500_001n,
      destination: pool.address,
      responseDestination: donor.address,
      forwardTonAmount: 0n,
    });

    const st0 = await pool.getPoolState();
    const actualL = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, pool.address);
    const excessAmt = 500_001n;
    const required = st0.sTotal - st0.bTotal + st0.rReserve + st0.accountedLExtra + excessAmt;

    // Wrong side (collateral C) rejected explicitly
    const wrongSide = await pool.sendSkimExcess(guardian.getSender(), 50_000_000n, 30n, excessAmt, actualL, env.poolLoanJW, true);
    expect(exitCodeOf(findTx(wrongSide.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );
    // Wrong wallet (collateral wallet) rejected explicitly
    const wrongWallet = await pool.sendSkimExcess(guardian.getSender(), 50_000_000n, 31n, excessAmt, actualL, env.poolColJW, false);
    expect(exitCodeOf(findTx(wrongWallet.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );
    // Attested balance one unit short rejected
    const tooLow = await pool.sendSkimExcess(
      guardian.getSender(),
      50_000_000n,
      32n,
      excessAmt,
      required - 1n,
      env.poolLoanJW,
      false
    );
    expect(exitCodeOf(findTx(tooLow.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(
      ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY
    );

    // Valid skim
    const ok = await pool.sendSkimExcess(
      guardian.getSender(),
      50_000_000n,
      33n,
      excessAmt,
      actualL,
      env.poolLoanJW,
      false
    );
    expect(exitCodeOf(findTx(ok.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(0);
    const stAfter = await pool.getPoolState();
    expect(stAfter.rReserve).toBe(st0.rReserve + excessAmt);
    expect(stAfter.sTotal).toBe(st0.sTotal);
    expect(stAfter.cTotal).toBe(st0.cTotal);

    // Any non-empty escrow map (here escrowIn via first-tx notification) blocks skim
    const notifBody = packNotification(40n, 1n, supplier.address, packSupplyFwd(41n, supplier.address));
    const first = await sendFirstTxAndStop(
      bc,
      env.poolLoanJW,
      pool.address,
      200_000_000n,
      notifBody
    );
    expect(exitCodeOf(first)).toBe(0);
    expect((await pool.getEscrowCounts()).escrowIn).toBe(1);
    const blocked = await sendRawIsolated(
      bc,
      guardian.address,
      pool.address,
      50_000_000n,
      packPoolSkimExcess(34n, excessAmt, actualL, env.poolLoanJW, false)
    );
    expect(exitCodeOf(findTx(blocked.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(
      ErrorCodes.ERR_QUARANTINE_NOT_EMPTY
    );
  });

  it('AEGIS-H1: persists quarantine audit fields, blocks third-party uncommitted borrow timeouts, and rolls back uncommitted borrow on UserPos timeout', async () => {
    const env = await setupPoolWorld();
    const { bc, deployer, pool } = env;
    const supplier = await bc.treasury('supplier');
    const alice = await bc.treasury('alice');
    await mint(env, env.loanMaster, supplier.address, 50_000n * pow10(6), 1n);
    await mint(env, env.colMaster, alice.address, 2_000n * pow10(9), 2n);
    await sendSupply(env, supplier, env.loanMaster, 50_000n * pow10(6), 10n);
    await sendDepositCol(env, alice, 2_000n * pow10(9), 11n);

    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(env.oracle.getSender(), 50_000_000n, 100n, 1n, bc.now!, bufToUint256(tree.root));
    const aliceKey = makeKey('alice-h1', 4, [0, 1, 2, 3, 4, 5]);
    const alicePos = await initUserPos(env, pool.address, alice, aliceKey);
    const ps = await alicePos.getPositionState();
    const proof = packDualOracleProofCell(tree.proofForFeed(0), tree.proofForFeed(1));

    const preState = await pool.getPoolState();
    const preCb = await pool.getCircuitBreakerState();
    const brwOp = 50n;
    const brwAmt = 1_000n * pow10(6);
    const brwReqBody = beginCell()
      .storeUint(Opcodes.BRW_REQ, 32)
      .storeUint(brwOp, 64)
      .storeUint(addrHashBigInt(alice.address), 256)
      .storeUint(brwAmt, 128)
      .storeUint(ps.colShares, 128)
      .storeUint(ps.debtShares, 128)
      .storeRef(beginCell().storeAddress(alice.address).storeUint(0n, 128).storeRef(proof).endCell())
      .endCell();
    const brwFirst = await sendFirstTxAndStop(bc, alicePos.address, pool.address, 300_000_000n, brwReqBody);
    expect(exitCodeOf(brwFirst)).toBe(0);
    const midState = await pool.getPoolState();
    expect(midState.bTotal).toBe(preState.bTotal + brwAmt);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(1);
    const midCb = await pool.getCircuitBreakerState();
    expect(midCb.outflowEwma).toBe(preCb.outflowEwma + brwAmt);

    // Third-party OP_LOCK_EXPIRED_NOTIFY on uncommitted borrow is forbidden
    const notifyBody = beginCell()
      .storeUint(Opcodes.LOCK_EXPIRED_NOTIFY, 32)
      .storeUint(brwOp, 64)
      .storeUint(addrHashBigInt(alice.address), 256)
      .endCell();
    const thirdParty = await sendRawIsolated(bc, deployer.address, pool.address, 50_000_000n, notifyBody);
    expect(exitCodeOf(findTx(thirdParty.transactions, pool.address, Opcodes.LOCK_EXPIRED_NOTIFY)!)).toBe(
      ErrorCodes.ERR_UNAUTHORIZED
    );
    expect((await pool.getEscrowCounts()).escrowOut).toBe(1);
    expect((await pool.getPoolState()).bTotal).toBe(preState.bTotal + brwAmt);

    // Deterministic UserPosition timeout rolls back bTotal/bShares/accountedLExtra/EWMA and does NOT quarantine
    const posNotify = await sendRawIsolated(bc, alicePos.address, pool.address, 100_000_000n, notifyBody);
    expect(exitCodeOf(findTx(posNotify.transactions, pool.address, Opcodes.LOCK_EXPIRED_NOTIFY)!)).toBe(0);
    const afterState = await pool.getPoolState();
    expect(afterState.bTotal).toBe(preState.bTotal);
    expect(afterState.bShares).toBe(preState.bShares);
    expect(afterState.sTotal).toBe(preState.sTotal);
    expect(afterState.accountedLExtra).toBe(preState.accountedLExtra);
    const afterCb = await pool.getCircuitBreakerState();
    expect(afterCb.outflowEwma).toBe(preCb.outflowEwma);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
    expect((await pool.getEscrowCounts()).quarantine).toBe(0);

    // QuarantineEntry persists kind/posCommitted/jwState/shares/debtShares for auditability
    const aliceColJWAddr = deriveMockJettonWalletAddress(alice.address, env.colMaster.address, codes.jettonWallet);
    const aliceColJW = bc.openContract(MockJettonWallet.createFromAddress(aliceColJWAddr));
    await aliceColJW.sendSetSilentBounce(alice.getSender(), true);
    const psNow = await alicePos.getPositionState();
    const wdShares = psNow.colShares / 10n;
    const wdOp = 60n;
    const wdVu = bc.now! + 120;
    const wdSig = aliceKey.sign(
      2,
      wdVu,
      computeMsgHashForAddress(alicePos.address, NETWORK_ID, 2, wdVu, hashWithdrawColPayload(wdOp, wdShares, alice.address, 0n))
    );
    await alicePos.sendWithdrawCol(alice.getSender(), 400_000_000n, {
      opId: wdOp,
      shares: wdShares,
      recipient: alice.address,
      minAssetsOut: 0n,
      sig: wdSig,
    });
    expect((await pool.getEscrowCounts()).escrowOut).toBe(1);
    bc.now! += 121;
    await pool.sendLockExpiredNotify(deployer.getSender(), 50_000_000n, wdOp, addrHashBigInt(alice.address));
    const q = await pool.getQuarantineEntry(wdOp);
    expect(q.found).toBe(true);
    expect(q.kind).toBe(1); // OP_KIND_WD_COL
    expect(q.posCommitted).toBe(true);
    expect(q.jwState).toBe(1); // JW_STATE_SENT
    expect(q.shares).toBe(wdShares);
    expect(q.debtShares).toBe(0n);
    expect(q.amount).toBeGreaterThan(0n);
    expect(q.createdAt).toBe(BASE_NOW); // preserve original escrow creation timestamp for audit trail
  });

  it('AEGIS-H2: enforces epochTs monotonic/future bounds in OracleEpochVerifier and IsolatedPool, and rejects future leaf sampleTs', async () => {
    // OracleEpochVerifier epochTs bounds
    {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const guardian = await bc.treasury('guardian');
      const relayer = await bc.treasury('relayer');
      const keys = [0, 1, 2].map((i) => makeKey(`h2-oracle-${i}`, 4, [0, 1, 2, 3]));
      const oracle = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: guardian.address,
            networkId: NETWORK_ID,
            threshold: 2,
            signers: keys.map((k, i) => ({ signerId: i, xmssRoot: k.root, pkSeed: k.pkSeed, height: k.height })),
          },
          codes.oracle
        )
      );
      await oracle.sendDeploy(guardian.getSender(), 300_000_000n);
      const tree = new OracleMerkleTree([
        { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      ]);
      const signEpoch = (epochId: bigint, epochTs: number, leaf: number) => {
        const payload = hashOracleEpochPayload(epochId, epochTs, tree.root);
        return [0, 1].map((sid) => ({
          signerId: sid,
          signature: keys[sid].sign(
            leaf,
            BASE_NOW + 300,
            computeMsgHashForAddress(oracle.address, NETWORK_ID, leaf, BASE_NOW + 300, payload)
          ),
        }));
      };
      const ok1 = await oracle.sendUpdateEpoch(relayer.getSender(), 700_000_000n, {
        opId: 1n,
        newEpoch: 1n,
        epochTs: BASE_NOW,
        epochPriceRoot: tree.root,
        sigs: signEpoch(1n, BASE_NOW, 0),
      });
      expect(exitCodeOf(findTx(ok1.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(0);

      // Regressing epochTs rejected
      const back = await oracle.sendUpdateEpoch(relayer.getSender(), 700_000_000n, {
        opId: 2n,
        newEpoch: 2n,
        epochTs: BASE_NOW - 1,
        epochPriceRoot: tree.root,
        sigs: signEpoch(2n, BASE_NOW - 1, 1),
      });
      expect(exitCodeOf(findTx(back.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(
        ErrorCodes.ERR_ORACLE_EPOCH_OLD
      );

      // Future epochTs > now + 5 rejected
      const future = await oracle.sendUpdateEpoch(relayer.getSender(), 700_000_000n, {
        opId: 3n,
        newEpoch: 2n,
        epochTs: BASE_NOW + 6,
        epochPriceRoot: tree.root,
        sigs: signEpoch(2n, BASE_NOW + 6, 1),
      });
      expect(exitCodeOf(findTx(future.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(
        ErrorCodes.ERR_ORACLE_STALE
      );
      expect((await oracle.getEpochState()).epochId).toBe(1n);
    }

    // IsolatedPool epochTs bounds + future sampleTs proofs
    {
      const env = await setupPoolWorld();
      const { bc, pool } = env;
      const root = makeSeed('h2-root');
      const okRoot = await pool.sendUpdateOracleRoot(
        env.oracle.getSender(),
        50_000_000n,
        1n,
        1n,
        BASE_NOW,
        bufToUint256(root)
      );
      expect(exitCodeOf(findTx(okRoot.transactions, pool.address, Opcodes.POOL_UPDATE_ORACLE_ROOT)!)).toBe(0);

      const backRoot = await pool.sendUpdateOracleRoot(
        env.oracle.getSender(),
        50_000_000n,
        2n,
        2n,
        BASE_NOW - 1,
        bufToUint256(root)
      );
      expect(exitCodeOf(findTx(backRoot.transactions, pool.address, Opcodes.POOL_UPDATE_ORACLE_ROOT)!)).toBe(
        ErrorCodes.ERR_ORACLE_EPOCH_OLD
      );

      const futureRoot = await pool.sendUpdateOracleRoot(
        env.oracle.getSender(),
        50_000_000n,
        3n,
        2n,
        BASE_NOW + 31,
        bufToUint256(root)
      );
      expect(exitCodeOf(findTx(futureRoot.transactions, pool.address, Opcodes.POOL_UPDATE_ORACLE_ROOT)!)).toBe(
        ErrorCodes.ERR_ORACLE_STALE
      );

      const liq = await bc.treasury('liq');
      const treeNow = new OracleMerkleTree([
        { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: BASE_NOW + 31 },
        { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: BASE_NOW },
      ]);
      await pool.sendUpdateOracleRoot(
        env.oracle.getSender(),
        50_000_000n,
        4n,
        2n,
        BASE_NOW,
        bufToUint256(treeNow.root)
      );
      const futureProof = packDualOracleProofCell(treeNow.proofForFeed(0), treeNow.proofForFeed(1));
      const notif1 = await sendRawIsolated(
        bc,
        env.poolLoanJW,
        pool.address,
        300_000_000n,
        packNotification(10n, 1234n, liq.address, packLiquidateFwd(10n, liq.address, 1n, futureProof))
      );
      expect(exitCodeOf(findTx(notif1.transactions, pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!)).toBe(0);
      expect((await pool.getRefundBalances(addrHashBigInt(liq.address))).refundL).toBe(1234n);
      expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);

      // sampleTs <= now+30 but > dyn.epochTs + 5 must also reject
      const treeEpoch = new OracleMerkleTree([
        { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: BASE_NOW + 6 },
        { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: BASE_NOW },
      ]);
      await pool.sendUpdateOracleRoot(
        env.oracle.getSender(),
        50_000_000n,
        5n,
        3n,
        BASE_NOW,
        bufToUint256(treeEpoch.root)
      );
      const epochProof = packDualOracleProofCell(treeEpoch.proofForFeed(0), treeEpoch.proofForFeed(1));
      const notif2 = await sendRawIsolated(
        bc,
        env.poolLoanJW,
        pool.address,
        300_000_000n,
        packNotification(11n, 4321n, liq.address, packLiquidateFwd(11n, liq.address, 1n, epochProof))
      );
      expect(exitCodeOf(findTx(notif2.transactions, pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!)).toBe(0);
      expect((await pool.getRefundBalances(addrHashBigInt(liq.address))).refundL).toBe(1234n + 4321n);
      expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);
    }
  });

  it('AEGIS-H3: binds inlinePoolCell hash, caps sigCount/pushed pools, keeps legacy hash bit-exact, and preserves pre-funded TON', async () => {
    // Legacy payload hash parity between wrappers
    const root = makeSeed('h3-root');
    expect(sha256OracleEpochPayload(7n, BASE_NOW, root).equals(hashOracleEpochPayload(7n, BASE_NOW, root))).toBe(true);

    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const guardian = await bc.treasury('guardian');
    const relayer = await bc.treasury('relayer');
    const poolA = await bc.treasury('poolA');
    const poolB = await bc.treasury('poolB');
    const keys = [0, 1].map((i) => makeKey(`h3-oracle-${i}`, 4, [0, 1, 2]));
    const oracle = bc.openContract(
      OracleEpoch.createFromConfig(
        {
          guardianAddr: guardian.address,
          networkId: NETWORK_ID,
          threshold: 2,
          signers: keys.map((k, i) => ({ signerId: i, xmssRoot: k.root, pkSeed: k.pkSeed, height: k.height })),
          pools: [{ marketId: 0, address: poolA.address }],
        },
        codes.oracle
      )
    );
    await oracle.sendDeploy(guardian.getSender(), 5_000_000_000n);
    const tree = new OracleMerkleTree([{ feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: BASE_NOW }]);
    const signInline = (epochId: bigint, epochTs: number, inlinePools: Address[], leaf: number) => {
      const payload = hashOracleEpochPayloadWithInlinePools(epochId, epochTs, tree.root, inlinePools);
      return [0, 1].map((sid) => ({
        signerId: sid,
        signature: keys[sid].sign(
          leaf,
          BASE_NOW + 300,
          computeMsgHashForAddress(oracle.address, NETWORK_ID, leaf, BASE_NOW + 300, payload)
        ),
      }));
    };

    // hasInlinePools=true with legacy (non-inline-bound) signatures MUST fail
    const legacySigned = await oracle.sendUpdateEpoch(relayer.getSender(), 700_000_000n, {
      opId: 1n,
      newEpoch: 1n,
      epochTs: BASE_NOW,
      epochPriceRoot: tree.root,
      sigs: [0, 1].map((sid) => ({
        signerId: sid,
        signature: keys[sid].sign(
          0,
          BASE_NOW + 300,
          computeMsgHashForAddress(
            oracle.address,
            NETWORK_ID,
            0,
            BASE_NOW + 300,
            hashOracleEpochPayload(1n, BASE_NOW, tree.root)
          )
        ),
      })),
      inlinePools: [poolA.address],
    });
    expect([ErrorCodes.ERR_PQ_SUM_INVALID, ErrorCodes.ERR_PQ_ROOT_MISMATCH]).toContain(
      exitCodeOf(findTx(legacySigned.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)
    );

    // Properly inline-bound signatures succeed
    const ok = await oracle.sendUpdateEpoch(relayer.getSender(), 700_000_000n, {
      opId: 2n,
      newEpoch: 1n,
      epochTs: BASE_NOW,
      epochPriceRoot: tree.root,
      sigs: signInline(1n, BASE_NOW, [poolA.address], 0),
      inlinePools: [poolA.address],
    });
    expect(exitCodeOf(findTx(ok.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(0);
    expect(findTx(ok.transactions, poolA.address, Opcodes.POOL_UPDATE_ORACLE_ROOT)).toBeDefined();

    // Altering inline pool list without re-signing fails
    const altered = await oracle.sendUpdateEpoch(relayer.getSender(), 700_000_000n, {
      opId: 3n,
      newEpoch: 2n,
      epochTs: BASE_NOW,
      epochPriceRoot: tree.root,
      sigs: signInline(2n, BASE_NOW, [poolA.address], 1),
      inlinePools: [poolB.address],
    });
    expect([ErrorCodes.ERR_PQ_SUM_INVALID, ErrorCodes.ERR_PQ_ROOT_MISMATCH]).toContain(
      exitCodeOf(findTx(altered.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)
    );

    // sigCount > 32 rejected before loop
    const raw33 = beginCell()
      .storeUint(Opcodes.ORACLE_UPDATE_EPOCH, 32)
      .storeUint(4n, 64)
      .storeUint(3n, 64)
      .storeUint(BASE_NOW, 32)
      .storeUint(bufToUint256(root), 256)
      .storeUint(33, 8)
      .storeBit(false)
      .storeRef(beginCell().endCell())
      .endCell();
    const sigCapRes = await sendRawIsolated(bc, relayer.address, oracle.address, 700_000_000n, raw33);
    expect(exitCodeOf(findTx(sigCapRes.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );

    // Pushed pools > 32 rejected
    const thirtyThreePools = Array.from({ length: 33 }, (_, i) => new Address(0, Buffer.alloc(32, i + 1)));
    const capSigs = signInline(3n, BASE_NOW, thirtyThreePools, 1);
    const capRes = await oracle.sendUpdateEpoch(relayer.getSender(), 700_000_000n, {
      opId: 5n,
      newEpoch: 3n,
      epochTs: BASE_NOW,
      epochPriceRoot: tree.root,
      sigs: capSigs,
      inlinePools: thirtyThreePools,
    });
    expect(exitCodeOf(findTx(capRes.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );

    // Pre-funded treasury TON preserved on sweep (CARRY_ALL_REMAINING_MESSAGE_VALUE)
    const guardianKeys = [0, 1].map((i) => makeKey(`h3-guardian-${i}`, 4, [0, 1, 2]));
    const sweepGuardian = bc.openContract(
      GuardianTimelock.createFromConfig(
        {
          networkId: NETWORK_ID,
          threshold: 2,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: guardianKeys.map((k, i) => ({ signerId: i, xmssRoot: k.root, pkSeed: k.pkSeed, height: k.height })),
        },
        codes.guardian
      )
    );
    await sweepGuardian.sendDeploy(guardian.getSender(), 5_000_000_000n);
    const gBalBefore = (await bc.getContract(sweepGuardian.address)).balance;
    const pauseHash = hashGovPausePayload(20n, poolA.address);
    const pauseSigs = [0, 1].map((sid) => ({
      signerId: sid,
      signature: guardianKeys[sid].sign(
        0,
        BASE_NOW + 300,
        computeMsgHashForAddress(sweepGuardian.address, NETWORK_ID, 0, BASE_NOW + 300, pauseHash)
      ),
    }));
    const pauseRes = await sweepGuardian.sendPauseNow(
      relayer.getSender(),
      700_000_000n,
      20n,
      poolA.address,
      pauseSigs
    );
    expect(exitCodeOf(findTx(pauseRes.transactions, sweepGuardian.address, Opcodes.GOV_PAUSE_NOW)!)).toBe(0);
    const gBalAfter = (await bc.getContract(sweepGuardian.address)).balance;
    expect(gBalAfter).toBeGreaterThan(4_000_000_000n);
    expect(gBalAfter).toBeGreaterThan(gBalBefore - 200_000_000n);

    // Guardian sigCount > 32 rejected
    const rawGov = beginCell()
      .storeUint(Opcodes.GOV_PAUSE_NOW, 32)
      .storeUint(30n, 64)
      .storeAddress(poolA.address)
      .storeUint(33, 8)
      .storeRef(beginCell().endCell())
      .endCell();
    const govCapRes = await sendRawIsolated(bc, relayer.address, sweepGuardian.address, 700_000_000n, rawGov);
    expect(exitCodeOf(findTx(govCapRes.transactions, sweepGuardian.address, Opcodes.GOV_PAUSE_NOW)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );
  });

  it('AEGIS-H4a: credits supply CB only on OP_CREDIT_ACK and leaves CB untouched on credit bounce', async () => {
    const env = await setupPoolWorld();
    const { bc, pool } = env;
    const bob = await bc.treasury('bob');
    const alice = await bc.treasury('alice');
    // Seed some initial loan outflow by real borrow
    const supplier = await bc.treasury('supplier');
    await mint(env, env.loanMaster, supplier.address, 40_000n * pow10(6), 1n);
    await mint(env, env.colMaster, alice.address, 2_000n * pow10(9), 2n);
    await sendSupply(env, supplier, env.loanMaster, 40_000n * pow10(6), 10n);
    await sendDepositCol(env, alice, 2_000n * pow10(9), 11n);
    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(env.oracle.getSender(), 50_000_000n, 100n, 1n, bc.now!, bufToUint256(tree.root));
    const aliceKey = makeKey('alice-h4a', 4, [0, 1, 2]);
    const alicePos = await initUserPos(env, pool.address, alice, aliceKey);
    const proof = packDualOracleProofCell(tree.proofForFeed(0), tree.proofForFeed(1));
    const borrowAmt = 1_000n * pow10(6);
    const brwSig = aliceKey.sign(
      0,
      bc.now! + 120,
      computeMsgHashForAddress(alicePos.address, NETWORK_ID, 0, bc.now! + 120, hashBorrowPayload(20n, borrowAmt, alice.address, 0n))
    );
    await alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: 20n,
      amount: borrowAmt,
      recipient: alice.address,
      maxDebtShares: 0n,
      sig: brwSig,
      oracleDualProof: proof,
    });
    const cbBeforeSupply = await pool.getCircuitBreakerState();
    expect(cbBeforeSupply.outflowEwma).toBeGreaterThan(0n);

    const bobHash = addrHashBigInt(bob.address);
    const bobPosAddr = await pool.getUserPositionAddress(bobHash);
    const notifAmt = 1_000n * pow10(6);
    // Stop after Pool notification tx; credit message is discarded, so ACK has not happened
    const notifTx = await sendFirstTxAndStop(
      bc,
      env.poolLoanJW,
      pool.address,
      300_000_000n,
      packNotification(30n, notifAmt, bob.address, packSupplyFwd(30n, bob.address))
    );
    expect(exitCodeOf(notifTx)).toBe(0);
    const stMid = await pool.getPoolState();
    expect((await pool.getEscrowCounts()).escrowIn).toBe(1);
    const cbMid = await pool.getCircuitBreakerState();
    expect(cbMid.outflowEwma).toBe(cbBeforeSupply.outflowEwma); // NOT credited at notification

    // Simulated OP_CREDIT_ACK from deterministic UserPosition applies the supply credit
    const ackRes = await sendRawIsolated(
      bc,
      bobPosAddr,
      pool.address,
      150_000_000n,
      beginCell()
        .storeUint(Opcodes.CREDIT_ACK, 32)
        .storeUint(30n, 64)
        .storeUint(bobHash, 256)
        .endCell()
    );
    expect(exitCodeOf(findTx(ackRes.transactions, pool.address, Opcodes.CREDIT_ACK)!)).toBe(0);
    expect((await pool.getEscrowCounts()).escrowIn).toBe(0);
    const cbAck = await pool.getCircuitBreakerState();
    expect(cbAck.outflowEwma).toBeLessThan(cbMid.outflowEwma);

    // Failed credit bounce does NOT apply CB credit and refunds actual sender
    const notif2Tx = await sendFirstTxAndStop(
      bc,
      env.poolLoanJW,
      pool.address,
      300_000_000n,
      packNotification(31n, notifAmt, bob.address, packSupplyFwd(31n, bob.address))
    );
    expect(exitCodeOf(notif2Tx)).toBe(0);
    const cbBounceBefore = await pool.getCircuitBreakerState();
    const sBeforeBounce = await pool.getPoolState();
    const creditOrig = beginCell()
      .storeUint(Opcodes.CREDIT_SUP, 32)
      .storeUint(31n, 64)
      .storeUint(0, 128)
      .endCell();
    const bounceRes = await sendRawIsolated(
      bc,
      bobPosAddr,
      pool.address,
      150_000_000n,
      makeRichBounceBody(creditOrig),
      { bounced: true }
    );
    const bounceTx = findTx(bounceRes.transactions, pool.address)!;
    expect(exitCodeOf(bounceTx)).toBe(0);
    const cbAfterBounce = await pool.getCircuitBreakerState();
    expect(cbAfterBounce.outflowEwma).toBe(cbBounceBefore.outflowEwma);
    const sAfterBounce = await pool.getPoolState();
    expect(sAfterBounce.sTotal).toBe(sBeforeBounce.sTotal - notifAmt);
    expect((await pool.getRefundBalances(bobHash)).refundL).toBe(notifAmt);
  });

  it('AEGIS-H4b: reverts borrow outflow CB delta on OP_BRW_ABORT and OP_BRW_COMMIT bounce', async () => {
    const env = await setupPoolWorld();
    const { bc, pool } = env;
    const supplier = await bc.treasury('supplier');
    const alice = await bc.treasury('alice');
    await mint(env, env.loanMaster, supplier.address, 50_000n * pow10(6), 1n);
    await mint(env, env.colMaster, alice.address, 2_000n * pow10(9), 2n);
    await sendSupply(env, supplier, env.loanMaster, 50_000n * pow10(6), 10n);
    await sendDepositCol(env, alice, 2_000n * pow10(9), 11n);
    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ]);
    await pool.sendUpdateOracleRoot(env.oracle.getSender(), 50_000_000n, 100n, 1n, bc.now!, bufToUint256(tree.root));
    const aliceKey = makeKey('alice-h4b', 4, [0, 1, 2]);
    const alicePos = await initUserPos(env, pool.address, alice, aliceKey);
    const ps = await alicePos.getPositionState();
    const proof = packDualOracleProofCell(tree.proofForFeed(0), tree.proofForFeed(1));
    const ownerHash = addrHashBigInt(alice.address);

    for (const mode of ['abort', 'bounce'] as const) {
      const pre = await pool.getPoolState();
      const preCb = await pool.getCircuitBreakerState();
      const opId = mode === 'abort' ? 40n : 41n;
      const amt = 500n * pow10(6);
      const reqBody = beginCell()
        .storeUint(Opcodes.BRW_REQ, 32)
        .storeUint(opId, 64)
        .storeUint(ownerHash, 256)
        .storeUint(amt, 128)
        .storeUint(ps.colShares, 128)
        .storeUint(ps.debtShares, 128)
        .storeRef(beginCell().storeAddress(alice.address).storeUint(0n, 128).storeRef(proof).endCell())
        .endCell();
      const first = await sendFirstTxAndStop(bc, alicePos.address, pool.address, 300_000_000n, reqBody);
      expect(exitCodeOf(first)).toBe(0);
      expect((await pool.getPoolState()).bTotal).toBe(pre.bTotal + amt);
      expect((await pool.getCircuitBreakerState()).outflowEwma).toBe(preCb.outflowEwma + amt);

      if (mode === 'abort') {
        const abortBody = beginCell()
          .storeUint(Opcodes.BRW_ABORT, 32)
          .storeUint(opId, 64)
          .storeUint(ownerHash, 256)
          .endCell();
        const res = await sendRawIsolated(bc, alicePos.address, pool.address, 150_000_000n, abortBody);
        expect(exitCodeOf(findTx(res.transactions, pool.address, Opcodes.BRW_ABORT)!)).toBe(0);
      } else {
        const origCommit = beginCell().storeUint(Opcodes.BRW_COMMIT, 32).storeUint(opId, 64).endCell();
        const res = await sendRawIsolated(
          bc,
          alicePos.address,
          pool.address,
          150_000_000n,
          makeRichBounceBody(origCommit),
          { bounced: true }
        );
        expect(exitCodeOf(findTx(res.transactions, pool.address)!)).toBe(0);
      }
      const post = await pool.getPoolState();
      const postCb = await pool.getCircuitBreakerState();
      expect(post.bTotal).toBe(pre.bTotal);
      expect(post.bShares).toBe(pre.bShares);
      expect(post.accountedLExtra).toBe(pre.accountedLExtra);
      expect(postCb.outflowEwma).toBe(preCb.outflowEwma);
      expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
    }
  });

  it('AEGIS-H4c: enforces independent collateral-side CB on 0-debt oracle-less withdrawals', async () => {
    const env = await setupPoolWorld();
    const { bc, pool } = env;
    const bob = await bc.treasury('bob');
    await mint(env, env.colMaster, bob.address, 200n * pow10(9), 1n);
    await sendDepositCol(env, bob, 200n * pow10(9), 10n);
    const bobHash = addrHashBigInt(bob.address);
    const bobPosAddr = await pool.getUserPositionAddress(bobHash);
    const bobKey = makeKey('bob-h4c', 4, [0, 1, 2]);
    const bobPos = await initUserPos(env, pool.address, bob, bobKey);
    expect(bobPos.address.equals(bobPosAddr)).toBe(true);
    const psBefore = await bobPos.getPositionState();
    const wdShares = psBefore.colShares / 2n; // 50% of cTVL >> 15% cbGamma => must reject
    const vu = bc.now! + 120;
    const sig = bobKey.sign(
      0,
      vu,
      computeMsgHashForAddress(bobPos.address, NETWORK_ID, 0, vu, hashWithdrawColPayload(20n, wdShares, bob.address, 0n))
    );
    await bobPos.sendWithdrawCol(bob.getSender(), 400_000_000n, {
      opId: 20n,
      shares: wdShares,
      recipient: bob.address,
      minAssetsOut: 0n,
      sig,
    });
    const psAfter = await bobPos.getPositionState();
    expect(psAfter.colShares).toBe(psBefore.colShares); // NACK restored shares
    expect(psAfter.pendingWdCol).toBe(0n);
    expect(psAfter.activeOpKind).toBe(0);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
  });

  it('AEGIS-M1: binds recipient workchain in UserPosition hashes and asserts basechain-only from/onBehalf in IsolatedPool', async () => {
    const h = await setupPosHarness();
    const { bc, dummyPool, owner, key, pos } = h;
    await creditPos(h, true, 1n, 100n);
    const masterWcRecipient = new Address(-1, Buffer.alloc(32, 0x42));
    const baseWcSameHash = new Address(0, masterWcRecipient.hash);

    // Signature over legacy hash without recWc MUST fail
    const legacyHash = createHash('sha256')
      .update(Buffer.from([0xae, 0x10, 0x00, 0x10]))
      .update(Buffer.from([0, 0, 0, 0, 0, 0, 0, 50]))
      .update(Buffer.alloc(16, 0))
      .update(Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10]))
      .update(masterWcRecipient.hash)
      .update(Buffer.alloc(16, 0))
      .digest();
    const vu = BASE_NOW + 120;
    const legacySig = key.sign(
      0,
      vu,
      computeMsgHashForAddress(pos.address, NETWORK_ID, 0, vu, legacyHash)
    );
    const legacyRes = await pos.sendWithdrawCol(owner.getSender(), 400_000_000n, {
      opId: 50n,
      shares: 10n,
      recipient: masterWcRecipient,
      minAssetsOut: 0n,
      sig: legacySig,
    });
    expect([ErrorCodes.ERR_PQ_SUM_INVALID, ErrorCodes.ERR_PQ_ROOT_MISMATCH]).toContain(
      exitCodeOf(findTx(legacyRes.transactions, pos.address, Opcodes.POS_WITHDRAW_COL)!)
    );

    // Signature for basechain address with same hash MUST NOT replay for masterchain wc
    const baseSig = key.sign(
      0,
      vu,
      computeMsgHashForAddress(
        pos.address,
        NETWORK_ID,
        0,
        vu,
        hashWithdrawColPayload(50n, 10n, baseWcSameHash, 0n)
      )
    );
    const wcReplay = await pos.sendWithdrawCol(owner.getSender(), 400_000_000n, {
      opId: 50n,
      shares: 10n,
      recipient: masterWcRecipient,
      minAssetsOut: 0n,
      sig: baseSig,
    });
    expect([ErrorCodes.ERR_PQ_SUM_INVALID, ErrorCodes.ERR_PQ_ROOT_MISMATCH]).toContain(
      exitCodeOf(findTx(wcReplay.transactions, pos.address, Opcodes.POS_WITHDRAW_COL)!)
    );

    // Properly bound recWc=-1 sig succeeds
    const okSig = key.sign(
      0,
      vu,
      computeMsgHashForAddress(
        pos.address,
        NETWORK_ID,
        0,
        vu,
        hashWithdrawColPayload(50n, 10n, masterWcRecipient, 0n)
      )
    );
    const okRes = await pos.sendWithdrawCol(owner.getSender(), 400_000_000n, {
      opId: 50n,
      shares: 10n,
      recipient: masterWcRecipient,
      minAssetsOut: 0n,
      sig: okSig,
    });
    expect(exitCodeOf(findTx(okRes.transactions, pos.address, Opcodes.POS_WITHDRAW_COL)!)).toBe(0);
    const ps = await pos.getPositionState();
    expect(ps.colShares).toBe(90n);
    expect(ps.pendingWdCol).toBe(10n);

    // Pool non-basechain from/onBehalf handling is refund-safe (C-M1): zero throw.
    const env = await setupPoolWorld();
    const alice = await env.bc.treasury('alice');
    const aliceHash = addrHashBigInt(alice.address);
    const masterFrom = new Address(-1, alice.address.hash);
    const notifFrom = await sendRawIsolated(
      env.bc,
      env.poolLoanJW,
      env.pool.address,
      200_000_000n,
      packNotification(10n, 1000n, masterFrom, packSupplyFwd(10n, alice.address))
    );
    expect(
      exitCodeOf(findTx(notifFrom.transactions, env.pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!)
    ).toBe(0);

    const masterOnBehalf = new Address(-1, alice.address.hash);
    const notifOnBehalf = await sendRawIsolated(
      env.bc,
      env.poolLoanJW,
      env.pool.address,
      200_000_000n,
      packNotification(11n, 1000n, alice.address, packSupplyFwd(11n, masterOnBehalf))
    );
    expect(
      exitCodeOf(findTx(notifOnBehalf.transactions, env.pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!)
    ).toBe(0);
    expect((await env.pool.getRefundBalances(aliceHash)).refundL).toBe(2000n);
    expect((await env.pool.getPoolState()).sTotal).toBe(0n);
  });

  it('C-M1: non-basechain onBehalf/from notifications refund basechain sender without throw and allow claim', async () => {
    const env = await setupPoolWorld();
    const { bc, pool } = env;
    const alice = await bc.treasury('alice');
    const aliceHash = addrHashBigInt(alice.address);
    const masterOnBehalf = new Address(-1, alice.address.hash);
    const masterFrom = new Address(-1, alice.address.hash);

    // Back the received jettons with real liquidity in the pool loan jetton wallet
    await mint(env, env.loanMaster, pool.address, 2000n, 1n);

    // 1. Basechain from + masterchain onBehalf => clean refund to basechain sender, zero throw
    const onBehalfRes = await sendRawIsolated(
      bc,
      env.poolLoanJW,
      pool.address,
      200_000_000n,
      packNotification(20n, 1000n, alice.address, packSupplyFwd(20n, masterOnBehalf))
    );
    const onBehalfTx = findTx(onBehalfRes.transactions, pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!;
    expect(onBehalfTx).toBeDefined();
    expect(exitCodeOf(onBehalfTx)).toBe(0);
    expect((await pool.getRefundBalances(aliceHash)).refundL).toBe(1000n);
    expect((await pool.getEscrowCounts()).escrowIn).toBe(0);
    expect((await pool.getPoolState()).sTotal).toBe(0n);

    // 2. Non-basechain from => non-throwing refund keyed by sender hash
    const fromRes = await sendRawIsolated(
      bc,
      env.poolLoanJW,
      pool.address,
      200_000_000n,
      packNotification(21n, 1000n, masterFrom, packSupplyFwd(21n, alice.address))
    );
    const fromTx = findTx(fromRes.transactions, pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!;
    expect(fromTx).toBeDefined();
    expect(exitCodeOf(fromTx)).toBe(0);
    expect((await pool.getRefundBalances(aliceHash)).refundL).toBe(2000n);

    // 3. Basechain sender claims the full refund back as real Jettons
    const before = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, alice.address);
    await pool.sendClaimRefund(alice.getSender(), 150_000_000n, 22n, false);
    const after = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, alice.address);
    expect(after - before).toBe(2000n);
    expect((await pool.getRefundBalances(aliceHash)).refundL).toBe(0n);
  });

  it('AEGIS-M2: scopes processedOps by SHA256(ownerHash||opId) across users and keeps a uint32 processed counter', async () => {
    const env = await setupPoolWorld();
    const { bc, pool } = env;
    const alice = await bc.treasury('alice');
    const bob = await bc.treasury('bob');
    const amt = 100n * pow10(6);
    await mint(env, env.loanMaster, alice.address, 500n * pow10(6), 1n);
    await mint(env, env.loanMaster, bob.address, 500n * pow10(6), 2n);

    // Same userOpId=777 for two different owners must both succeed
    await sendSupply(env, alice, env.loanMaster, amt, 777n, 11n, alice.address);
    await sendSupply(env, bob, env.loanMaster, amt, 777n, 12n, bob.address);

    const alicePos = bc.openContract(UserPosition.createFromAddress(await pool.getUserPositionAddress(addrHashBigInt(alice.address))));
    const bobPos = bc.openContract(UserPosition.createFromAddress(await pool.getUserPositionAddress(addrHashBigInt(bob.address))));
    expect((await alicePos.getPositionState()).supShares).toBeGreaterThan(0n);
    expect((await bobPos.getPositionState()).supShares).toBeGreaterThan(0n);
    expect((await pool.getEscrowCounts()).processed).toBe(2);
    expect((await pool.getEscrowCounts()).escrowIn).toBe(0);

    // Replay same owner+opId rejected into refund, count unchanged
    await sendSupply(env, alice, env.loanMaster, 10n * pow10(6), 777n, 13n, alice.address);
    expect((await pool.getRefundBalances(addrHashBigInt(alice.address))).refundL).toBe(10n * pow10(6));
    expect((await pool.getEscrowCounts()).processed).toBe(2);

    // Third distinct op increments counter
    await sendSupply(env, bob, env.loanMaster, 20n * pow10(6), 778n, 14n, bob.address);
    expect((await pool.getEscrowCounts()).processed).toBe(3);
  });

  it('AEGIS-M3: enforces gas floors on notifications, BRW_RELEASE, RETRY_RELEASE, RECOVER_LOCK, and OP_LIQ_SETTLE refund fallback', async () => {
    const env = await setupPoolWorld();
    const { bc, pool } = env;
    const alice = await bc.treasury('alice');
    const aliceHash = addrHashBigInt(alice.address);

    // Low-gas transfer notification => refund to fromHash, no outbound dispatch
    const lowNotif = await sendRawIsolated(
      bc,
      env.poolLoanJW,
      pool.address,
      50_000_000n,
      packNotification(10n, 1234n, alice.address, packSupplyFwd(10n, alice.address))
    );
    expect(lowNotif.transactions.length).toBe(1);
    expect(exitCodeOf(findTx(lowNotif.transactions, pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!)).toBe(0);
    expect((await pool.getRefundBalances(aliceHash)).refundL).toBe(1234n);
    expect((await pool.getPoolState()).sTotal).toBe(0n);
    expect((await pool.getEscrowCounts()).escrowIn).toBe(0);

    // Pool OP_BRW_RELEASE gas floor
    const alicePosAddr = await pool.getUserPositionAddress(aliceHash);
    const lowRelease = await sendRawIsolated(
      bc,
      alicePosAddr,
      pool.address,
      50_000_000n,
      beginCell()
        .storeUint(Opcodes.BRW_RELEASE, 32)
        .storeUint(60n, 64)
        .storeUint(aliceHash, 256)
        .endCell()
    );
    expect(exitCodeOf(findTx(lowRelease.transactions, pool.address, Opcodes.BRW_RELEASE)!)).toBe(
      ErrorCodes.ERR_INSUFFICIENT_GAS
    );

    // UserPosition OP_BRW_RELEASE confirmation gas floor + retry/recover gas floors
    const h = await setupPosHarness();
    const lowPosRelease = await sendRawIsolated(
      h.bc,
      h.dummyPool.address,
      h.pos.address,
      50_000_000n,
      beginCell().storeUint(Opcodes.BRW_RELEASE, 32).storeUint(1n, 64).endCell()
    );
    expect(exitCodeOf(findTx(lowPosRelease.transactions, h.pos.address, Opcodes.BRW_RELEASE)!)).toBe(
      ErrorCodes.ERR_INSUFFICIENT_GAS
    );
    const lowRetry = await sendRawIsolated(
      h.bc,
      h.owner.address,
      h.pos.address,
      50_000_000n,
      packPosRetryRelease(1n, 1n)
    );
    expect(exitCodeOf(findTx(lowRetry.transactions, h.pos.address, Opcodes.POS_RETRY_RELEASE)!)).toBe(
      ErrorCodes.ERR_INSUFFICIENT_GAS
    );
    const lowRecover = await sendRawIsolated(
      h.bc,
      h.owner.address,
      h.pos.address,
      50_000_000n,
      packPosRecoverLock(1n)
    );
    expect(exitCodeOf(findTx(lowRecover.transactions, h.pos.address, Opcodes.POS_RECOVER_LOCK)!)).toBe(
      ErrorCodes.ERR_INSUFFICIENT_GAS
    );

    // OP_LIQ_SETTLE low-gas safe fallback -> pull-claimable refundC, no outbound transfer
    const env2 = await setupPoolWorld();
    const bob = await env2.bc.treasury('bob');
    const liq = await env2.bc.treasury('liq');
    await mint(env2, env2.colMaster, bob.address, 1_000n * pow10(9), 1n);
    await sendDepositCol(env2, bob, 1_000n * pow10(9), 10n);
    const bobHash = addrHashBigInt(bob.address);
    const bobPosAddr = await env2.pool.getUserPositionAddress(bobHash);
    const repayNotif = packNotification(20n, 1_000_000n, liq.address, packRepayFwd(20n, bob.address));
    const firstRepay = await sendFirstTxAndStop(
      env2.bc,
      env2.poolLoanJW,
      env2.pool.address,
      300_000_000n,
      repayNotif
    );
    expect(exitCodeOf(firstRepay)).toBe(0);
    expect((await env2.pool.getEscrowCounts()).escrowLiq).toBe(1);

    const settleBody = beginCell()
      .storeUint(Opcodes.LIQ_SETTLE, 32)
      .storeUint(20n, 64)
      .storeUint(bobHash, 256)
      .storeUint(0n, 128) // dsb
      .storeUint(0n, 128) // actualRepay
      .storeUint(1n, 128) // seizeCs
      .storeUint(1_000n, 128) // seizeAmt
      .storeUint(0n, 128) // refundAmt
      .storeRef(beginCell().storeUint(0n, 128).storeUint(0n, 128).endCell()) // badDebtShares, feeCol
      .endCell();
    const settleRes = await sendRawIsolated(env2.bc, bobPosAddr, env2.pool.address, 50_000_000n, settleBody);
    expect(exitCodeOf(findTx(settleRes.transactions, env2.pool.address, Opcodes.LIQ_SETTLE)!)).toBe(0);
    // Low gas: sendAmt=1000 credited to payer refundC, no escrowOut Jettons
    expect((await env2.pool.getRefundBalances(addrHashBigInt(liq.address))).refundC).toBe(1_000n);
    expect((await env2.pool.getEscrowCounts()).escrowOut).toBe(0);
    expect((await env2.pool.getEscrowCounts()).escrowLiq).toBe(0);
    expect(settleRes.transactions.length).toBe(1);
  });

  it('R-8: SUBOP_LIQUIDATE below MIN_OP_GAS_LIQ (0.15 TON) refunds safely without creating escrowLiq', async () => {
    const env = await setupPoolWorld();
    const { bc, pool } = env;
    const liq = await bc.treasury('r8-liq');
    const liqHash = addrHashBigInt(liq.address);
    const amt = 1_234_000n;
    const notif = await sendRawIsolated(
      bc,
      env.poolLoanJW,
      pool.address,
      100_000_000n, // 0.10 TON < MIN_OP_GAS_LIQ 0.15 TON
      packNotification(40n, amt, liq.address, packLiquidateFwd(40n, liq.address, 1n, beginCell().endCell()))
    );
    expect(exitCodeOf(findTx(notif.transactions, pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!)).toBe(0);
    expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);
    expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
    expect((await pool.getEscrowCounts()).escrowIn).toBe(0);
    expect((await pool.getRefundBalances(liqHash)).refundL).toBe(amt);
  });

  it('AEGIS-M4: handles zombie 0-asset collateral debt (dust shares seized, payAmount refunded, debtShares cleared)', async () => {
    const h = await setupPosHarness();
    const { bc, dummyPool, owner, key, pos } = h;
    await creditPos(h, true, 1n, 1n);
    const vu = BASE_NOW + 120;
    // Lock activeOp BRW + commit 1 debtShare against 1 colShare (healthy snapshot at commit time)
    const brwSig = key.sign(
      0,
      vu,
      computeMsgHashForAddress(pos.address, NETWORK_ID, 0, vu, hashBorrowPayload(10n, 1n, owner.address, 0n))
    );
    await pos.sendBorrow(owner.getSender(), 400_000_000n, {
      opId: 10n,
      amount: 1n,
      recipient: owner.address,
      maxDebtShares: 0n,
      sig: brwSig,
      oracleDualProof: beginCell().endCell(),
    });
    const commitSnap = packBorrowSnap({
      colPriceLowWad: 2n * WAD,
      loanPriceHighWad: WAD,
      lltvWad: 800_000_000_000_000_000n,
      colDecimals: 0,
      loanDecimals: 0,
      totalBorrow: 1_000_000n,
      totalBorrowShares: 1_000_000n,
      totalCol: 1_000_000n,
      totalColShares: 1n,
    });
    await dummyPool.send({
      to: pos.address,
      value: 150_000_000n,
      body: beginCell()
        .storeUint(Opcodes.BRW_COMMIT, 32)
        .storeUint(10n, 64)
        .storeUint(1n, 128)
        .storeUint(1n, 128)
        .storeUint(0n, 128)
        .storeRef(commitSnap)
        .endCell(),
    });
    let ps = await pos.getPositionState();
    expect(ps.colShares).toBe(1n);
    expect(ps.debtShares).toBe(1n);

    // Liquidation snapshot makes colAmt(1) == 0 (dust), hfWad < WAD, minSeize=0
    const liqRes = await sendRawIsolated(
      bc,
      dummyPool.address,
      pos.address,
      200_000_000n,
      packLiqExecBody({
        opId: 11n,
        payAmount: 1_000n,
        minSeize: 0n,
        colPriceLowWad: WAD,
        loanPriceHighWad: WAD,
        lltvWad: 800_000_000_000_000_000n,
        hfTargetWad: 1_050_000_000_000_000_000n,
        hfCritWad: 940_000_000_000_000_000n,
        lifMinWad: 1_030_000_000_000_000_000n,
        lifMaxWad: 1_100_000_000_000_000_000n,
        epsilonWad: 20_000_000_000_000_000n,
        phiLiqWad: 100_000_000_000_000_000n,
        dustLoanUnits: 0n,
        colDecimals: 0,
        loanDecimals: 0,
        totalBorrow: 1_000_000n,
        totalBorrowShares: 1_000_000n,
        totalCol: 1n,
        totalColShares: 1_000_000n,
      })
    );
    const settleTx = findTxByBodyOp(liqRes.transactions, Opcodes.LIQ_SETTLE);
    expect(settleTx).toBeDefined();
    expect(exitCodeOf(settleTx!)).toBe(0);
    const sb = settleTx!.inMessage.body.beginParse();
    sb.loadUint(32);
    sb.loadUintBig(64);
    sb.skip(256);
    const dsb = sb.loadUintBig(128);
    const actualRepay = sb.loadUintBig(128);
    const seizeCs = sb.loadUintBig(128);
    const seizeAmt = sb.loadUintBig(128);
    const refundAmt = sb.loadUintBig(128);
    const ex = sb.loadRef().beginParse();
    const badDebt = ex.loadUintBig(128);
    expect(dsb).toBe(0n);
    expect(actualRepay).toBe(0n);
    expect(seizeCs).toBe(1n);
    expect(seizeAmt).toBe(0n);
    expect(refundAmt).toBe(1_000n);
    expect(badDebt).toBe(1n);
    ps = await pos.getPositionState();
    expect(ps.colShares).toBe(0n);
    expect(ps.debtShares).toBe(0n);
  });

  it('AEGIS-M5: refunds failed supply/deposit notifications to actual fromHash, not onBehalf ownerHash', async () => {
    const env = await setupPoolWorld({ paused: true });
    const { bc, pool } = env;
    const alice = await bc.treasury('alice');
    const bob = await bc.treasury('bob');
    const amountL = 10_000n * pow10(6);
    const amountC = 5n * pow10(9);
    await mint(env, env.loanMaster, alice.address, amountL, 1n);
    await mint(env, env.colMaster, alice.address, amountC, 2n);
    await sendSupply(env, alice, env.loanMaster, amountL, 10n, 10n, bob.address);
    await sendDepositCol(env, alice, amountC, 11n, 11n, bob.address);
    expect((await pool.getRefundBalances(addrHashBigInt(alice.address))).refundL).toBe(amountL);
    expect((await pool.getRefundBalances(addrHashBigInt(bob.address))).refundL).toBe(0n);
    expect((await pool.getRefundBalances(addrHashBigInt(alice.address))).refundC).toBe(amountC);
    expect((await pool.getRefundBalances(addrHashBigInt(bob.address))).refundC).toBe(0n);
    expect((await pool.getEscrowCounts()).escrowIn).toBe(0);
    expect((await pool.getEscrowCounts()).processed).toBe(0);
  });

  it('AEGIS-M6: guards OP_WD_ACK decrements by activeOp and uses act.isCol in OP_WD_ACK/OP_WD_NACK', async () => {
    const h = await setupPosHarness();
    const { bc, dummyPool, owner, key, pos } = h;
    await creditPos(h, true, 1n, 100n);
    const vu = BASE_NOW + 120;
    const sig1 = key.sign(
      0,
      vu,
      computeMsgHashForAddress(pos.address, NETWORK_ID, 0, vu, hashWithdrawColPayload(10n, 40n, owner.address, 0n))
    );
    await pos.sendWithdrawCol(owner.getSender(), 400_000_000n, {
      opId: 10n,
      shares: 40n,
      recipient: owner.address,
      minAssetsOut: 0n,
      sig: sig1,
    });
    let ps = await pos.getPositionState();
    expect(ps.pendingWdCol).toBe(40n);
    expect(ps.activeOpKind).toBe(1);

    // Wrong opId ACK MUST NOT decrement pending balances or clear activeOp
    const ackWrongBody = beginCell()
      .storeUint(Opcodes.WD_ACK, 32)
      .storeUint(99n, 64)
      .storeBit(true)
      .storeUint(40n, 128)
      .endCell();
    await dummyPool.send({ to: pos.address, value: 100_000_000n, body: ackWrongBody });
    ps = await pos.getPositionState();
    expect(ps.pendingWdCol).toBe(40n);
    expect(ps.activeOpKind).toBe(1);

    // Correct opId but body isCol=false must still use act.isCol=true (col side)
    const ackBody = beginCell()
      .storeUint(Opcodes.WD_ACK, 32)
      .storeUint(10n, 64)
      .storeBit(false)
      .storeUint(40n, 128)
      .endCell();
    await dummyPool.send({ to: pos.address, value: 100_000_000n, body: ackBody });
    ps = await pos.getPositionState();
    expect(ps.pendingWdCol).toBe(0n);
    expect(ps.pendingWdSup).toBe(0n);
    expect(ps.activeOpKind).toBe(0);
    expect(ps.colShares).toBe(60n);

    // NACK with wrong body isCol must restore actual col side (act.isCol=true)
    await creditPos(h, true, 2n, 20n);
    const sig2 = key.sign(
      1,
      vu,
      computeMsgHashForAddress(pos.address, NETWORK_ID, 1, vu, hashWithdrawColPayload(11n, 10n, owner.address, 0n))
    );
    await pos.sendWithdrawCol(owner.getSender(), 400_000_000n, {
      opId: 11n,
      shares: 10n,
      recipient: owner.address,
      minAssetsOut: 0n,
      sig: sig2,
    });
    ps = await pos.getPositionState();
    expect(ps.pendingWdCol).toBe(10n);
    expect(ps.activeOpKind).toBe(1);
    const nackBody = beginCell()
      .storeUint(Opcodes.WD_NACK, 32)
      .storeUint(11n, 64)
      .storeBit(false)
      .storeUint(999n, 128)
      .endCell();
    await dummyPool.send({ to: pos.address, value: 100_000_000n, body: nackBody });
    ps = await pos.getPositionState();
    expect(ps.pendingWdCol).toBe(0n);
    expect(ps.pendingWdSup).toBe(0n);
    expect(ps.colShares).toBe(80n);
    expect(ps.supShares).toBe(0n);
    expect(ps.activeOpKind).toBe(0);
  });

  it('AEGIS-M7: rejects identical signer re-registration and enforces 7-day timelock execution grace period', async () => {
    // Oracle signer re-registration check
    {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const guardian = await bc.treasury('guardian');
      const keys = [0, 1].map((i) => makeKey(`m7-oracle-${i}`, 4, [0, 1, 2]));
      const oracle = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: guardian.address,
            networkId: NETWORK_ID,
            threshold: 2,
            signers: keys.map((k, i) => ({ signerId: i, xmssRoot: k.root, pkSeed: k.pkSeed, height: k.height })),
          },
          codes.oracle
        )
      );
      await oracle.sendDeploy(guardian.getSender(), 300_000_000n);
      const same = await guardian.send({
        to: oracle.address,
        value: 100_000_000n,
        body: buildOracleRotateSetSignerBody({
          opId: 1n,
          signerId: 0,
          xmssRoot: keys[0].root,
          pkSeed: keys[0].pkSeed,
          height: keys[0].height,
        }),
      });
      expect(exitCodeOf(findTx(same.transactions, oracle.address, Opcodes.ORACLE_ROTATE_SIGNER)!)).toBe(
        ErrorCodes.ERR_INVALID_PARAM
      );
      const rotatedKey = makeKey('m7-oracle-new', 4, [0]);
      const ok = await guardian.send({
        to: oracle.address,
        value: 100_000_000n,
        body: buildOracleRotateSetSignerBody({
          opId: 2n,
          signerId: 0,
          xmssRoot: rotatedKey.root,
          pkSeed: rotatedKey.pkSeed,
          height: rotatedKey.height,
        }),
      });
      expect(exitCodeOf(findTx(ok.transactions, oracle.address, Opcodes.ORACLE_ROTATE_SIGNER)!)).toBe(0);
      expect((await oracle.getSignerInfo(0)).xmssRoot).toBe(bufToUint256(rotatedKey.root));
    }

    // GuardianTimelock signer re-registration + grace expiry
    {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('deployer');
      const relayer = await bc.treasury('relayer');
      const gKeys = [0, 1, 2].map((i) => makeKey(`m7-gov-${i}`, 4, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]));
      const guardian = bc.openContract(
        GuardianTimelock.createFromConfig(
          {
            networkId: NETWORK_ID,
            threshold: 2,
            delaySec: DEFAULT_TIMELOCK_DELAY,
            signers: gKeys.map((k, i) => ({ signerId: i, xmssRoot: k.root, pkSeed: k.pkSeed, height: k.height })),
          },
          codes.guardian
        )
      );
      await guardian.sendDeploy(deployer.getSender(), 400_000_000n);
      let nextLeaf = 0;
      const signGov = (payloadHash: Buffer, ids = [0, 1]) => {
        const li = nextLeaf++;
        const vu = bc.now! + 600;
        return ids.map((sid) => ({
          signerId: sid,
          signature: gKeys[sid].sign(
            li,
            vu,
            computeMsgHashForAddress(guardian.address, NETWORK_ID, li, vu, payloadHash)
          ),
        }));
      };

      const sameAction = buildGovRotateSetSignerPayload({
        signerId: 0,
        xmssRoot: gKeys[0].root,
        pkSeed: gKeys[0].pkSeed,
        height: gKeys[0].height,
      });
      const q1Op = 100n;
      const q1 = buildGovRotateGuardianBody(
        q1Op,
        GOV_ROTATE_SUBOP.SET_SIGNER,
        sameAction,
        signGov(hashGovRotateGuardianPayload(q1Op, GOV_ROTATE_SUBOP.SET_SIGNER, sameAction))
      );
      const q1Res = await relayer.send({ to: guardian.address, value: 700_000_000n, body: q1 });
      expect(exitCodeOf(findTx(q1Res.transactions, guardian.address, Opcodes.GOV_ROTATE_GUARDIAN)!)).toBe(0);
      const q1TxId = (await guardian.getGovState()).nextTxId - 1n;
      bc.now = BASE_NOW + DEFAULT_TIMELOCK_DELAY;
      const ex1 = await relayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(101n, q1TxId),
      });
      expect(exitCodeOf(findTx(ex1.transactions, guardian.address, Opcodes.GOV_EXECUTE)!)).toBe(
        ErrorCodes.ERR_INVALID_PARAM
      );

      // Valid timelocked threshold rotation, but execute past 7-day grace => ERR_EXPIRED
      const thrAction = buildGovRotateSetThresholdPayload(3);
      const q2Op = 102n;
      const q2 = buildGovRotateGuardianBody(
        q2Op,
        GOV_ROTATE_SUBOP.SET_THRESHOLD,
        thrAction,
        signGov(hashGovRotateGuardianPayload(q2Op, GOV_ROTATE_SUBOP.SET_THRESHOLD, thrAction))
      );
      const q2Res = await relayer.send({ to: guardian.address, value: 700_000_000n, body: q2 });
      expect(exitCodeOf(findTx(q2Res.transactions, guardian.address, Opcodes.GOV_ROTATE_GUARDIAN)!)).toBe(0);
      const q2TxId = (await guardian.getGovState()).nextTxId - 1n;
      const q2Info = await guardian.getQueuedTx(q2TxId);
      bc.now = q2Info.eta + TIMELOCK_GRACE_PERIOD + 1;
      const ex2 = await relayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(103n, q2TxId),
      });
      expect(exitCodeOf(findTx(ex2.transactions, guardian.address, Opcodes.GOV_EXECUTE)!)).toBe(
        ErrorCodes.ERR_EXPIRED
      );
      expect((await guardian.getGovState()).threshold).toBe(2);
      expect((await guardian.getQueuedTx(q2TxId)).executed).toBe(false);
    }
  });

  it('AEGIS-L1: enforces lltv>=10%, lifMax<=125%, and oracle-drag-below-target in OP_POOL_UPDATE_PARAMS', async () => {
    const env = await setupPoolWorld();
    const { pool, guardian } = env;
    const send = (p: Parameters<typeof packPoolUpdateParams>[0]) =>
      pool.sendUpdateParams(guardian.getSender(), 50_000_000n, p);

    const lowLltv = await send({
      opId: 1n,
      lltvWad: 99_000_000_000_000_000n,
      hfTargetWad: 1_050_000_000_000_000_000n,
      hfCritWad: 940_000_000_000_000_000n,
      lifMinWad: 1_030_000_000_000_000_000n,
      lifMaxWad: 1_100_000_000_000_000_000n,
      reserveFactorWad: 100_000_000_000_000_000n,
    });
    expect(exitCodeOf(findTx(lowLltv.transactions, pool.address, Opcodes.POOL_UPDATE_PARAMS)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );

    const highLif = await send({
      opId: 2n,
      lltvWad: 100_000_000_000_000_000n,
      hfTargetWad: 1_050_000_000_000_000_000n,
      hfCritWad: 940_000_000_000_000_000n,
      lifMinWad: WAD,
      lifMaxWad: 1_260_000_000_000_000_000n,
      reserveFactorWad: 100_000_000_000_000_000n,
    });
    expect(exitCodeOf(findTx(highLif.transactions, pool.address, Opcodes.POOL_UPDATE_PARAMS)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );

    const drag = await send({
      opId: 3n,
      lltvWad: 800_000_000_000_000_000n,
      hfTargetWad: 1_030_000_000_000_000_000n,
      hfCritWad: 940_000_000_000_000_000n,
      lifMinWad: WAD,
      lifMaxWad: 1_100_000_000_000_000_000n,
      reserveFactorWad: 100_000_000_000_000_000n,
    });
    expect(exitCodeOf(findTx(drag.transactions, pool.address, Opcodes.POOL_UPDATE_PARAMS)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );

    const valid = await send({
      opId: 4n,
      lltvWad: 800_000_000_000_000_000n,
      hfTargetWad: 1_060_000_000_000_000_000n,
      hfCritWad: 940_000_000_000_000_000n,
      lifMinWad: 1_030_000_000_000_000_000n,
      lifMaxWad: 1_100_000_000_000_000_000n,
      reserveFactorWad: 120_000_000_000_000_000n,
    });
    const okTx = findTx(valid.transactions, pool.address, Opcodes.POOL_UPDATE_PARAMS)!;
    expect(exitCodeOf(okTx)).toBe(0);
    expect((await pool.getRiskParams()).hfTargetWad).toBe(1_060_000_000_000_000_000n);
    expect((await pool.getIrmState()).reserveFactorWad).toBe(120_000_000_000_000_000n);
  });

  function buildDeepTwoLeafProofs() {
    const leaf0: OraclePriceLeaf = {
      feedId: 0,
      priceWad: 5n * WAD,
      sigmaWad: 10_000_000_000_000_000n,
      sampleTs: BASE_NOW,
    };
    const leaf1: OraclePriceLeaf = {
      feedId: 1,
      priceWad: 1n * WAD,
      sigmaWad: 1_000_000_000_000_000n,
      sampleTs: BASE_NOW,
    };
    const h0 = hashOracleLeaf(leaf0);
    const h1 = hashOracleLeaf(leaf1);
    let node0 = hashOracleNode(h0, h1); // leaf0: isRight=true sibling h1
    let node1 = hashOracleNode(h0, h1); // leaf1: isRight=false sibling h0
    const steps0: { isRight: boolean; sibling: Buffer }[] = [{ isRight: true, sibling: h1 }];
    const steps1: { isRight: boolean; sibling: Buffer }[] = [{ isRight: false, sibling: h0 }];
    for (let lvl = 1; lvl < 17; lvl++) {
      const sib = makeSeed(`deep-sib-${lvl}`);
      node0 = hashOracleNode(node0, sib);
      node1 = hashOracleNode(node1, sib);
      steps0.push({ isRight: true, sibling: sib });
      steps1.push({ isRight: true, sibling: sib });
    }
    expect(node0.equals(node1)).toBe(true);
    return { root: node0, leaf0, leaf1, steps0, steps1 };
  }

  function packProofManual(
    leaf: OraclePriceLeaf,
    steps: { isRight: boolean; sibling: Buffer }[],
    opts?: { extraBit?: boolean; overrideSteps?: number }
  ): Cell {
    const chunks: { isRight: boolean; sibling: Buffer }[][] = [];
    for (let i = 0; i < steps.length; i += 3) chunks.push(steps.slice(i, i + 3));
    let pathCell: Cell | null = null;
    for (let c = chunks.length - 1; c >= 0; c--) {
      const b = beginCell().storeUint(chunks[c].length, 8);
      for (const s of chunks[c]) {
        b.storeBit(s.isRight);
        b.storeBuffer(s.sibling, 32);
      }
      if (pathCell) b.storeRef(pathCell);
      pathCell = b.endCell();
    }
    const root = beginCell()
      .storeUint(leaf.feedId, 16)
      .storeUint(leaf.priceWad, 128)
      .storeUint(leaf.sigmaWad, 128)
      .storeUint(leaf.sampleTs, 32)
      .storeUint(opts?.overrideSteps ?? steps.length, 8);
    if (opts?.extraBit) root.storeBit(true);
    if (pathCell) root.storeRef(pathCell);
    return root.endCell();
  }

  async function deployBenchHarness(bc: Blockchain, deployer: SandboxContract<TreasuryContract>, oracleRoot: Buffer) {
    const emptySlots = beginCell()
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .endCell();
    const data = beginCell()
      .storeUint(0, 256)
      .storeUint(0, 256)
      .storeUint(12, 8)
      .storeUint(bufToUint256(oracleRoot), 256)
      .storeUint(0, 32)
      .storeRef(emptySlots)
      .endCell();
    const addr = contractAddress(0, { code: codes.bench, data });
    await deployer.send({ to: addr, value: 1_000_000_000n, init: { code: codes.bench, data } });
    return addr;
  }

  it('AEGIS-L3: caps Oracle Merkle totalSteps<=16 in both verifiers and enforces canonical endParse checks', async () => {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('deployer');
    const deep = buildDeepTwoLeafProofs();
    const benchAddr = await deployBenchHarness(bc, deployer, deep.root);

    // Deep 17-step proof would verify to root if uncapped; must fail cap in verifyOracleProof
    const deepProof0 = packProofManual(deep.leaf0, deep.steps0);
    const resDeep = await sendRawIsolated(
      bc,
      deployer.address,
      benchAddr,
      50_000_000n,
      beginCell().storeUint(0x03, 32).storeRef(deepProof0).endCell()
    );
    expect(exitCodeOf(findTx(resDeep.transactions, benchAddr, 0x03)!)).toBe(ErrorCodes.ERR_ORACLE_PROOF_INVALID);

    // Canonical trailing bit in proof root rejected by assertEnd (exit code 9)
    const canonical = packProofManual(
      { ...deep.leaf0, priceWad: 5n * WAD },
      [{ isRight: true, sibling: makeSeed('canon-sib') }],
      { extraBit: true }
    );
    // Root computed for the 1-step leaf used above, using deep root would mismatch; use a dedicated bench root
    const oneLeaf: OraclePriceLeaf = { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: BASE_NOW };
    const sib = makeSeed('canon-sib');
    const canonicalRoot = hashOracleNode(hashOracleLeaf(oneLeaf), sib);
    const bench2 = await deployBenchHarness(bc, deployer, canonicalRoot);
    const trailingProof = packProofManual(oneLeaf, [{ isRight: true, sibling: sib }], { extraBit: true });
    const trailRes = await sendRawIsolated(
      bc,
      deployer.address,
      bench2,
      50_000_000n,
      beginCell().storeUint(0x03, 32).storeRef(trailingProof).endCell()
    );
    const trailTx = findTx(trailRes.transactions, bench2, 0x03)!;
    expect(exitCodeOf(trailTx)).not.toBe(0);
    void canonical;

    // tryVerifyOracleProof cap in IsolatedPool: two 17-step proofs would otherwise pass dual check
    const env = await setupPoolWorld();
    await env.pool.sendUpdateOracleRoot(
      env.oracle.getSender(),
      50_000_000n,
      1n,
      1n,
      BASE_NOW,
      bufToUint256(deep.root)
    );
    const deepProof1 = packProofManual(deep.leaf1, deep.steps1);
    // Sanity: both deep proofs have 17 steps
    expect(deep.steps0.length).toBe(17);
    expect(deep.steps1.length).toBe(17);
    const dualDeep = beginCell().storeRef(deepProof0).storeRef(deepProof1).endCell();
    const liq = await env.bc.treasury('liq');
    const notif = await sendRawIsolated(
      env.bc,
      env.poolLoanJW,
      env.pool.address,
      300_000_000n,
      packNotification(10n, 999n, liq.address, packLiquidateFwd(10n, liq.address, 1n, dualDeep))
    );
    expect(
      exitCodeOf(findTx(notif.transactions, env.pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!)
    ).toBe(0);
    expect((await env.pool.getRefundBalances(addrHashBigInt(liq.address))).refundL).toBe(999n);
    expect((await env.pool.getEscrowCounts()).escrowLiq).toBe(0);
  });

  it('AEGIS-L3b: rejects non-canonical trailing data in OracleEpoch/Guardian quorum signature list cells', async () => {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('deployer');
    const relayer = await bc.treasury('relayer');
    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: BASE_NOW },
    ]);

    // OracleEpoch trailing bit in final sig-list cell
    {
      const keys = [0, 1].map((i) => makeKey(`l3b-oracle-${i}`, 4, [0, 1]));
      const oracle = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: deployer.address,
            networkId: NETWORK_ID,
            threshold: 2,
            signers: keys.map((k, i) => ({ signerId: i, xmssRoot: k.root, pkSeed: k.pkSeed, height: k.height })),
          },
          codes.oracle
        )
      );
      await oracle.sendDeploy(deployer.getSender(), 300_000_000n);
      const payload = hashOracleEpochPayload(1n, BASE_NOW, tree.root);
      const sigs = [0, 1].map((sid) => ({
        signerId: sid,
        signature: keys[sid].sign(
          0,
          BASE_NOW + 300,
          computeMsgHashForAddress(oracle.address, NETWORK_ID, 0, BASE_NOW + 300, payload)
        ),
      }));
      const sig1Cell = packWotsSignatureCell(sigs[1].signature);
      const tailTrailing = beginCell()
        .storeUint(sigs[1].signerId, 8)
        .storeUint(sigs[1].signature.leafIdx, 32)
        .storeUint(sigs[1].signature.validUntil, 32)
        .storeRef(sig1Cell)
        .storeBit(true) // non-canonical trailing bit
        .endCell();
      const headTrailing = beginCell()
        .storeUint(sigs[0].signerId, 8)
        .storeUint(sigs[0].signature.leafIdx, 32)
        .storeUint(sigs[0].signature.validUntil, 32)
        .storeRef(packWotsSignatureCell(sigs[0].signature))
        .storeRef(tailTrailing)
        .endCell();
      const raw = beginCell()
        .storeUint(Opcodes.ORACLE_UPDATE_EPOCH, 32)
        .storeUint(1n, 64)
        .storeUint(1n, 64)
        .storeUint(BASE_NOW, 32)
        .storeUint(bufToUint256(tree.root), 256)
        .storeUint(2, 8)
        .storeBit(false)
        .storeRef(headTrailing)
        .endCell();
      const res = await sendRawIsolated(bc, relayer.address, oracle.address, 700_000_000n, raw);
      expect(exitCodeOf(findTx(res.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(9);
      expect((await oracle.getEpochState()).epochId).toBe(0n);
      // Canonical control body with identical signatures succeeds
      const good = await oracle.sendUpdateEpoch(relayer.getSender(), 700_000_000n, {
        opId: 2n,
        newEpoch: 1n,
        epochTs: BASE_NOW,
        epochPriceRoot: tree.root,
        sigs,
      });
      expect(exitCodeOf(findTx(good.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(0);
      expect((await oracle.getEpochState()).epochId).toBe(1n);
    }

    // GuardianTimelock trailing bit in final sig-list cell
    {
      const gKeys = [0, 1].map((i) => makeKey(`l3b-gov-${i}`, 4, [0]));
      const guardian = bc.openContract(
        GuardianTimelock.createFromConfig(
          {
            networkId: NETWORK_ID,
            threshold: 2,
            delaySec: DEFAULT_TIMELOCK_DELAY,
            signers: gKeys.map((k, i) => ({ signerId: i, xmssRoot: k.root, pkSeed: k.pkSeed, height: k.height })),
          },
          codes.guardian
        )
      );
      await guardian.sendDeploy(deployer.getSender(), 400_000_000n);
      const targetPool = await bc.treasury('l3bTarget');
      const pauseHash = hashGovPausePayload(10n, targetPool.address);
      const sigs = [0, 1].map((sid) => ({
        signerId: sid,
        signature: gKeys[sid].sign(
          0,
          BASE_NOW + 300,
          computeMsgHashForAddress(guardian.address, NETWORK_ID, 0, BASE_NOW + 300, pauseHash)
        ),
      }));
      const tailTrailing = beginCell()
        .storeUint(sigs[1].signerId, 8)
        .storeUint(sigs[1].signature.leafIdx, 32)
        .storeUint(sigs[1].signature.validUntil, 32)
        .storeRef(packWotsSignatureCell(sigs[1].signature))
        .storeBit(true)
        .endCell();
      const headTrailing = beginCell()
        .storeUint(sigs[0].signerId, 8)
        .storeUint(sigs[0].signature.leafIdx, 32)
        .storeUint(sigs[0].signature.validUntil, 32)
        .storeRef(packWotsSignatureCell(sigs[0].signature))
        .storeRef(tailTrailing)
        .endCell();
      const target = targetPool.address;
      const raw = beginCell()
        .storeUint(Opcodes.GOV_PAUSE_NOW, 32)
        .storeUint(10n, 64)
        .storeAddress(target)
        .storeUint(2, 8)
        .storeRef(headTrailing)
        .endCell();
      const res = await sendRawIsolated(bc, relayer.address, guardian.address, 700_000_000n, raw);
      expect(exitCodeOf(findTx(res.transactions, guardian.address, Opcodes.GOV_PAUSE_NOW)!)).toBe(9);
    }
  });

  it('AEGIS-L4: enforces IRM uStar/kD/kU init guards and gracefully clamps uint128 accrual updates', async () => {
    // Valid computeIrmAccrual still works
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('deployer');
    const emptySlots = beginCell()
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .endCell();
    const benchData = beginCell()
      .storeUint(0, 256)
      .storeUint(0, 256)
      .storeUint(12, 8)
      .storeUint(0, 256)
      .storeUint(0, 32)
      .storeRef(emptySlots)
      .endCell();
    const benchAddr = contractAddress(0, { code: codes.bench, data: benchData });
    const bench = bc.openContract(new IrmBench(benchAddr, { code: codes.bench, data: benchData }));
    await deployer.send({ to: benchAddr, value: 1_000_000_000n, init: { code: codes.bench, data: benchData } });
    const cfg = MARKET_TON_USDT;
    const baseArgs = [
      1_000_000_000n,
      1_000_000_000n,
      cfg.rStarMaxWad,
      86400n,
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
    ];
    const okIrm = await bench.getIrm(baseArgs);
    expect(okIrm[0]).toBeGreaterThan(0n);

    // accrueIrm init guards fire for each invalid uStar/kD/kU configuration
    const badOverrides: Partial<MarketConfig>[] = [
      { uStarWad: 0n },
      { uStarWad: WAD },
      { kDWad: WAD },
      { kUWad: WAD },
    ];
    for (let i = 0; i < badOverrides.length; i++) {
      const envBad = await setupPoolWorld({ market: { ...MARKET_TON_USDT, ...badOverrides[i] } });
      const notifBad = await sendRawIsolated(
        envBad.bc,
        envBad.poolLoanJW,
        envBad.pool.address,
        300_000_000n,
        packNotification(BigInt(10 + i), 1000n, envBad.deployer.address, packSupplyFwd(BigInt(10 + i), envBad.deployer.address))
      );
      expect(
        exitCodeOf(findTx(notifBad.transactions, envBad.pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);
      expect((await envBad.pool.getPoolState()).sTotal).toBe(0n);
    }

    // Graceful uint128 clamping in accrueIrm: custom near-max ledger state must clamp, not wrap
    {
      const bc2 = await Blockchain.create();
      bc2.now = BASE_NOW;
      const deployer2 = await bc2.treasury('deployer');
      const guardian2 = await bc2.treasury('guardian');
      const oracle2 = await bc2.treasury('oracle');
      const cfgData = {
        market: MARKET_TON_USDT,
        guardianAddr: guardian2.address,
        oracleAddr: oracle2.address,
        deployerAddr: deployer2.address,
        userPosCode: codes.pos,
        initialLastAccrualTs: BASE_NOW - 86400,
        initialRStarWad: 100_000_000_000_000_000n,
      };
      const baseData = buildIsolatedPoolData(cfgData);
      const rootS = baseData.beginParse();
      const marketId = rootS.loadUint(16);
      const paused = rootS.loadBit();
      const halted = rootS.loadBit();
      const stateRef = rootS.loadRef();
      const configRef = rootS.loadRef();
      const escrowsRef = rootS.loadRef();
      const auxRef = rootS.loadRef();
      const sg = stateRef.beginParse();
      sg.loadRef();
      const extraOld = sg.loadRef();
      const dynRef = sg.loadRef();
      // extraOld reused (zeroed) directly
      const ledgersNew = beginCell()
        .storeUint(MAX_UINT128 - 1n, 128)
        .storeUint(1n, 128) // sShares tiny => mintedShares=0 after accrue
        .storeUint(1_000_000_000n, 128) // bTotal
        .storeUint(1_000_000_000n, 128) // bShares
        .storeUint(0n, 128)
        .storeUint(0n, 128)
        .storeUint(0n, 128)
        .endCell();
      const stateNew = beginCell().storeRef(ledgersNew).storeRef(extraOld).storeRef(dynRef).endCell();
      const dataNew = beginCell()
        .storeUint(marketId, 16)
        .storeBit(paused)
        .storeBit(halted)
        .storeRef(stateNew)
        .storeRef(configRef)
        .storeRef(escrowsRef)
        .storeRef(auxRef)
        .endCell();
      const poolAddr = contractAddress(0, { code: codes.pool, data: dataNew });
      await deployer2.send({ to: poolAddr, value: 300_000_000n, init: { code: codes.pool, data: dataNew } });
      const pool2 = bc2.openContract(IsolatedPool.createFromAddress(poolAddr));
      const loanMaster = bc2.openContract(
        MockJettonMaster.createFromConfig(
          { admin: deployer2.address, content: beginCell().storeStringTail('L4-LOAN').endCell(), walletCode: codes.jettonWallet },
          codes.jettonMaster
        )
      );
      const colMaster = bc2.openContract(
        MockJettonMaster.createFromConfig(
          { admin: deployer2.address, content: beginCell().storeStringTail('L4-COL').endCell(), walletCode: codes.jettonWallet },
          codes.jettonMaster
        )
      );
      await loanMaster.sendDeploy(deployer2.getSender(), 200_000_000n);
      await colMaster.sendDeploy(deployer2.getSender(), 200_000_000n);
      const poolLoanJW = deriveMockJettonWalletAddress(poolAddr, loanMaster.address, codes.jettonWallet);
      const poolColJW = deriveMockJettonWalletAddress(poolAddr, colMaster.address, codes.jettonWallet);
      await pool2.sendSetJettonWallets(deployer2.getSender(), 50_000_000n, {
        opId: 1n,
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
      const alice = await bc2.treasury('alice');
      const notif = await sendRawIsolated(
        bc2,
        poolLoanJW,
        poolAddr,
        300_000_000n,
        packNotification(50n, 1n, alice.address, packSupplyFwd(50n, alice.address))
      );
      const notifTx = findTx(notif.transactions, poolAddr, Opcodes.JETTON_TRANSFER_NOTIFICATION)!;
      expect(exitCodeOf(notifTx)).toBe(0);
      const st = await pool2.getPoolState();
      expect(st.sTotal).toBe(MAX_UINT128); // clamped, never wrapped/truncated
      expect(st.rReserve).toBeGreaterThan(0n);
      expect(st.bTotal).toBeGreaterThan(1_000_000_000n);
      expect(st.sTotal).toBeGreaterThanOrEqual(st.bTotal);
    }
  });

  it('C-1 matrix: transfer_notification never routes collateral refunds into refundL across subop/wallet/payload variants', async () => {
    const subops = [
      { name: 'supply', code: SubOps.SUPPLY },
      { name: 'depositCol', code: SubOps.DEPOSIT_COL },
      { name: 'repay', code: SubOps.REPAY },
      { name: 'liquidate', code: SubOps.LIQUIDATE },
    ] as const;
    const walletSides = ['loan', 'col'] as const;
    const variants = ['valid', 'truncated', 'wrong-wc', 'duplicate'] as const;
    const amt = 1_000_000n;

    for (const sub of subops) {
      for (const walletSide of walletSides) {
        for (const variant of variants) {
          const env = await setupPoolWorld();
          const { bc, pool } = env;
          const alice = await bc.treasury(`c1-${sub.name}-${walletSide}-${variant}`);
          const aliceHash = addrHashBigInt(alice.address);
          const wrongWc = new Address(-1, alice.address.hash);
          const opId = 900n;
          const queryId = 1234n;

          // Fund the pool Loan wallet so a bogus false-side claim would have liquidity to drain.
          await mint(env, env.loanMaster, pool.address, 1_000_000_000n, 1n);

          const buildFwd = () => {
            if (variant === 'truncated') {
              return beginCell().storeUint(sub.code, 8).storeUint(opId, 64).storeUint(0, 100).endCell();
            }
            if (sub.code === SubOps.SUPPLY) {
              return packSupplyFwd(opId, variant === 'wrong-wc' ? wrongWc : alice.address);
            }
            if (sub.code === SubOps.DEPOSIT_COL) {
              // helper uses packSupplyFwd for supply; build deposit payload explicitly
              return beginCell()
                .storeUint(SubOps.DEPOSIT_COL, 8)
                .storeUint(opId, 64)
                .storeAddress(variant === 'wrong-wc' ? wrongWc : alice.address)
                .endCell();
            }
            if (sub.code === SubOps.REPAY) {
              return packRepayFwd(opId, variant === 'wrong-wc' ? wrongWc : alice.address);
            }
            return packLiquidateFwd(
              opId,
              variant === 'wrong-wc' ? wrongWc : alice.address,
              1n,
              beginCell().endCell()
            );
          };

          const walletAddr = walletSide === 'loan' ? env.poolLoanJW : env.poolColJW;
          const sends = variant === 'duplicate' ? 2 : 1;
          for (let i = 0; i < sends; i++) {
            const notif = packNotification(queryId + BigInt(i), amt, alice.address, buildFwd());
            const first = await sendFirstTxAndStop(bc, walletAddr, pool.address, 300_000_000n, notif);
            expect(exitCodeOf(first)).toBe(0);
          }

          const rb = await pool.getRefundBalances(aliceHash);
          if (walletSide === 'col') {
            expect(rb.refundL).toBe(0n);
            if (sub.name === 'depositCol' && variant === 'valid') {
              expect(rb.refundC).toBe(0n); // valid collateral deposit accepted into escrowIn
            } else {
              expect(rb.refundC).toBeGreaterThan(0n);
            }
            // OP_POOL_CLAIM_REFUND(isCol=false) cannot drain loan liquidity using collateral refunds.
            const balBefore = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, pool.address);
            const claimRes = await pool.sendClaimRefund(alice.getSender(), 150_000_000n, 777n, false);
            expect(exitCodeOf(findTx(claimRes.transactions, pool.address, Opcodes.POOL_CLAIM_REFUND)!)).toBe(
              ErrorCodes.ERR_ZERO_AMOUNT
            );
            const balAfter = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, pool.address);
            expect(balAfter).toBe(balBefore);
          } else {
            expect(rb.refundC).toBe(0n);
          }
        }
      }
    }
  });

  it('H-1: WOTS gas floors reject dust malformed spam early without TON drain while funded legitimate calls pass', async () => {
    const env = await setupPoolWorld();
    const { bc, deployer, guardian: guardianTreasury } = env;
    const relayer = await bc.treasury('h1-relayer');
    const oracleKeys = [0, 1].map((i) => makeKey(`h1-oracle-${i}`, 4, [0, 1, 2, 3]));
    const guardianKeys = [0, 1].map((i) => makeKey(`h1-gov-${i}`, 4, [0, 1, 2, 3]));
    const oracle = bc.openContract(
      OracleEpoch.createFromConfig(
        {
          guardianAddr: guardianTreasury.address,
          networkId: NETWORK_ID,
          threshold: 2,
          signers: oracleKeys.map((k, i) => ({
            signerId: i,
            xmssRoot: k.root,
            pkSeed: k.pkSeed,
            height: k.height,
          })),
        },
        codes.oracle
      )
    );
    await oracle.sendDeploy(deployer.getSender(), 2_000_000_000n);
    const guardian = bc.openContract(
      GuardianTimelock.createFromConfig(
        {
          networkId: NETWORK_ID,
          threshold: 2,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: guardianKeys.map((k, i) => ({
            signerId: i,
            xmssRoot: k.root,
            pkSeed: k.pkSeed,
            height: k.height,
          })),
        },
        codes.guardian
      )
    );
    await guardian.sendDeploy(deployer.getSender(), 2_000_000_000n);

    // Oracle: dust malformed WOTS spam -> early ERR_INSUFFICIENT_GAS, no contract TON drain
    const oracleBefore = BigInt((await bc.getContract(oracle.address)).balance as any);
    for (let i = 0; i < 8; i++) {
      const spam = await sendRawIsolated(
        bc,
        relayer.address,
        oracle.address,
        1_000_000n,
        beginCell().storeUint(Opcodes.ORACLE_UPDATE_EPOCH, 32).storeUint(BigInt(10 + i), 64).endCell()
      );
      expect(exitCodeOf(findTx(spam.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(
        ErrorCodes.ERR_INSUFFICIENT_GAS
      );
    }
    const oracleAfter = BigInt((await bc.getContract(oracle.address)).balance as any);
    expect(oracleAfter).toBeGreaterThanOrEqual(oracleBefore);

    // Guardian: all quorum/handlers dust spam rejected before storage/WOTS
    const guardianBefore = BigInt((await bc.getContract(guardian.address)).balance as any);
    const govOps = [
      Opcodes.GOV_PAUSE_NOW,
      Opcodes.GOV_UNPAUSE,
      Opcodes.GOV_QUEUE,
      Opcodes.GOV_EXECUTE,
      Opcodes.GOV_CANCEL,
      Opcodes.GOV_REGISTER_MARKET,
      Opcodes.GOV_ROTATE_GUARDIAN,
    ];
    for (const op of govOps) {
      const spam = await sendRawIsolated(
        bc,
        relayer.address,
        guardian.address,
        1_000_000n,
        beginCell().storeUint(op, 32).storeUint(1n, 64).endCell()
      );
      expect(exitCodeOf(findTx(spam.transactions, guardian.address, op)!)).toBe(ErrorCodes.ERR_INSUFFICIENT_GAS);
    }
    const guardianAfter = BigInt((await bc.getContract(guardian.address)).balance as any);
    expect(guardianAfter).toBeGreaterThanOrEqual(guardianBefore);

    // Funded legitimate oracle update passes
    const tree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5n * WAD, sigmaWad: 10_000_000_000_000_000n, sampleTs: BASE_NOW },
      { feedId: 1, priceWad: 1n * WAD, sigmaWad: 1_000_000_000_000_000n, sampleTs: BASE_NOW },
    ]);
    const payload = hashOracleEpochPayload(1n, BASE_NOW, tree.root);
    const oracleSigs = [0, 1].map((sid) => ({
      signerId: sid,
      signature: oracleKeys[sid].sign(
        0,
        BASE_NOW + 300,
        computeMsgHashForAddress(oracle.address, NETWORK_ID, 0, BASE_NOW + 300, payload)
      ),
    }));
    const oracleOk = await oracle.sendUpdateEpoch(relayer.getSender(), 600_000_000n, {
      opId: 1n,
      newEpoch: 1n,
      epochTs: BASE_NOW,
      epochPriceRoot: tree.root,
      sigs: oracleSigs,
    });
    expect(exitCodeOf(findTx(oracleOk.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH)!)).toBe(0);

    // Funded legitimate guardian pause passes
    const pauseHash = hashGovPausePayload(2n, env.pool.address);
    const pauseSigs = [0, 1].map((sid) => ({
      signerId: sid,
      signature: guardianKeys[sid].sign(
        0,
        BASE_NOW + 300,
        computeMsgHashForAddress(guardian.address, NETWORK_ID, 0, BASE_NOW + 300, pauseHash)
      ),
    }));
    const pauseOk = await guardian.sendPauseNow(relayer.getSender(), 700_000_000n, 2n, env.pool.address, pauseSigs);
    expect(exitCodeOf(findTx(pauseOk.transactions, guardian.address, Opcodes.GOV_PAUSE_NOW)!)).toBe(0);

    // UserPosition: dust malformed rotate spam rejected early; funded legitimate rotate passes
    const owner = await bc.treasury('h1-owner');
    const keyA = makeKey('h1-pos-a', 4, [0, 1, 2, 3]);
    const keyB = makeKey('h1-pos-b', 4, [0]);
    const pos = await initUserPos(env, env.pool.address, owner, keyA);
    await owner.send({ to: pos.address, value: 2_000_000_000n, body: beginCell().endCell() });
    const posBefore = BigInt((await bc.getContract(pos.address)).balance as any);
    for (let i = 0; i < 8; i++) {
      const spam = await sendRawIsolated(
        bc,
        owner.address,
        pos.address,
        1_000_000n,
        beginCell().storeUint(Opcodes.POS_ROTATE_ROOT, 32).storeUint(BigInt(30 + i), 64).endCell()
      );
      expect(exitCodeOf(findTx(spam.transactions, pos.address, Opcodes.POS_ROTATE_ROOT)!)).toBe(
        ErrorCodes.ERR_INSUFFICIENT_GAS
      );
    }
    const posAfter = BigInt((await bc.getContract(pos.address)).balance as any);
    expect(posAfter).toBeGreaterThanOrEqual(posBefore);

    const rootB = bufToUint256(keyB.root);
    const seedB = bufToUint256(keyB.pkSeed);
    const vu = BASE_NOW + 120;
    const rotSig = keyA.sign(
      0,
      vu,
      computeMsgHashForAddress(
        pos.address,
        NETWORK_ID,
        0,
        vu,
        hashRotateRootPayload(40n, rootB, seedB, keyB.height, 0n)
      )
    );
    const rotOk = await pos.sendRotateRoot(owner.getSender(), 300_000_000n, {
      opId: 40n,
      newXmssRoot: rootB,
      newPkSeed: seedB,
      newHeight: keyB.height,
      newTep911BackupHash: 0n,
      sig: rotSig,
    });
    expect(exitCodeOf(findTx(rotOk.transactions, pos.address, Opcodes.POS_ROTATE_ROOT)!)).toBe(0);
    expect((await pos.getPqState()).xmssRoot).toBe(rootB);
  });

  it('M-2: UserPosition rotation A->B succeeds and B->A retired-root replay is rejected with ERR_INVALID_PARAM', async () => {
    const h = await setupPosHarness();
    const { bc, owner, key: keyA, pos } = h;
    const keyB = makeKey('m2-rot-b', 4, [0]);
    const rootA = bufToUint256(keyA.root);
    const seedA = bufToUint256(keyA.pkSeed);
    const rootB = bufToUint256(keyB.root);
    const seedB = bufToUint256(keyB.pkSeed);
    const vu = BASE_NOW + 120;

    const sigB = keyA.sign(
      0,
      vu,
      computeMsgHashForAddress(
        pos.address,
        NETWORK_ID,
        0,
        vu,
        hashRotateRootPayload(60n, rootB, seedB, keyB.height, 0n)
      )
    );
    const rotAB = await pos.sendRotateRoot(owner.getSender(), 300_000_000n, {
      opId: 60n,
      newXmssRoot: rootB,
      newPkSeed: seedB,
      newHeight: keyB.height,
      newTep911BackupHash: 0n,
      sig: sigB,
    });
    expect(exitCodeOf(findTx(rotAB.transactions, pos.address, Opcodes.POS_ROTATE_ROOT)!)).toBe(0);
    expect((await pos.getPqState()).xmssRoot).toBe(rootB);

    const sigA = keyB.sign(
      0,
      vu,
      computeMsgHashForAddress(
        pos.address,
        NETWORK_ID,
        0,
        vu,
        hashRotateRootPayload(61n, rootA, seedA, keyA.height, 0n)
      )
    );
    const rotBA = await pos.sendRotateRoot(owner.getSender(), 300_000_000n, {
      opId: 61n,
      newXmssRoot: rootA,
      newPkSeed: seedA,
      newHeight: keyA.height,
      newTep911BackupHash: 0n,
      sig: sigA,
    });
    expect(exitCodeOf(findTx(rotBA.transactions, pos.address, Opcodes.POS_ROTATE_ROOT)!)).toBe(
      ErrorCodes.ERR_INVALID_PARAM
    );
    const pqAfter = await pos.getPqState();
    expect(pqAfter.xmssRoot).toBe(rootB);
    expect(pqAfter.slots[0].nextLeaf).toBe(0); // rejected before step-0 leaf consumed
  });

  it('M-3: OP_EMERGENCY_EXIT_REQ succeeds even when the EWMA circuit breaker would trip / already blocked a normal withdraw', async () => {
    const env = await setupPoolWorld({ market: { ...MARKET_TON_USDT, cbGammaWad: 150_000_000_000_000_000n } });
    const { bc, pool } = env;
    const alice = await bc.treasury('m3-alice');
    await mint(env, env.colMaster, alice.address, 1_000n * pow10(9), 1n);
    await sendDepositCol(env, alice, 1_000n * pow10(9), 10n);
    const key = makeKey('m3-alice-pos', 4, [0, 1, 2, 3]);
    const pos = await initUserPos(env, env.pool.address, alice, key);
    const psBefore = await pos.getPositionState();
    expect(psBefore.colShares).toBeGreaterThan(0n);

    // Normal col withdrawal (100% of TVL) trips the 15% outflow CB and returns shares via NACK.
    const wdShares = psBefore.colShares;
    const wdVu = bc.now! + 120;
    const wdSig = key.sign(
      0,
      wdVu,
      computeMsgHashForAddress(
        pos.address,
        NETWORK_ID,
        0,
        wdVu,
        hashWithdrawColPayload(20n, wdShares, alice.address, 0n)
      )
    );
    await pos.sendWithdrawCol(alice.getSender(), 400_000_000n, {
      opId: 20n,
      shares: wdShares,
      recipient: alice.address,
      minAssetsOut: 0n,
      sig: wdSig,
    });
    const psAfterNack = await pos.getPositionState();
    expect(psAfterNack.colShares).toBe(wdShares);
    expect(psAfterNack.pendingWdCol).toBe(0n);
    expect(psAfterNack.activeOpKind).toBe(0);

    // Emergency exit for the same full amount bypasses the trip gate but updates EWMA cleanly.
    const exitVu = bc.now! + 120;
    const exitSig = key.sign(
      1,
      exitVu,
      computeMsgHashForAddress(
        pos.address,
        NETWORK_ID,
        1,
        exitVu,
        hashEmergencyExitPayload(21n, true, wdShares, alice.address, 0n)
      )
    );
    const exitRes = await pos.sendEmergencyExit(alice.getSender(), 400_000_000n, {
      opId: 21n,
      isCol: true,
      shares: wdShares,
      recipient: alice.address,
      minAssetsOut: 0n,
      sig: exitSig,
    });
    expect(exitCodeOf(findTx(exitRes.transactions, pos.address, Opcodes.POS_EMERGENCY_EXIT)!)).toBe(0);
    expect((await pos.getPositionState()).colShares).toBe(0n);
    const colCb = await pool.getCollateralCircuitBreakerState();
    expect(colCb.outflowEwmaCol).toBeGreaterThan(0n);
  });

  it('L-1: OP_POOL_SKIM_EXCESS incrementally drains 70 stale recentSettled entries across repeated calls', async () => {
    const env = await setupPoolWorld();
    const { bc, pool } = env;
    const alice = await bc.treasury('l1-alice');
    await mint(env, env.loanMaster, alice.address, 1_000n, 1n); // deploy alice loan wallet
    await mint(env, env.loanMaster, pool.address, 10_000n, 2n); // back claims

    for (let i = 0; i < 70; i++) {
      const low = await sendRawIsolated(
        bc,
        env.poolLoanJW,
        pool.address,
        50_000_000n,
        packNotification(BigInt(2000 + i), 1n, alice.address, packSupplyFwd(BigInt(2000 + i), alice.address))
      );
      expect(exitCodeOf(findTx(low.transactions, pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)!)).toBe(0);
      const claim = await pool.sendClaimRefund(alice.getSender(), 150_000_000n, BigInt(3000 + i), false);
      expect(exitCodeOf(findTx(claim.transactions, pool.address, Opcodes.POOL_CLAIM_REFUND)!)).toBe(0);
    }
    expect(await pool.getRecentSettledCount()).toBe(70);

    bc.now! += 121;
    const actualL = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, pool.address);
    const firstSkim = await pool.sendSkimExcess(
      env.guardian.getSender(),
      50_000_000n,
      4001n,
      1n,
      actualL,
      env.poolLoanJW,
      false
    );
    expect(exitCodeOf(findTx(firstSkim.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(0);
    expect(await pool.getRecentSettledCount()).toBe(6);
    expect(await pool.getSettledArchiveCount()).toBe(64);
    expect((await pool.getPoolState()).rReserve).toBe(0n);

    const secondSkim = await pool.sendSkimExcess(
      env.guardian.getSender(),
      50_000_000n,
      4002n,
      1n,
      actualL,
      env.poolLoanJW,
      false
    );
    expect(exitCodeOf(findTx(secondSkim.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(0);
    expect(await pool.getRecentSettledCount()).toBe(0);
    expect(await pool.getSettledArchiveCount()).toBe(70);
    expect((await pool.getPoolState()).rReserve).toBe(1n);

    // R-2/R-3: archive is TTL-bounded; expired entries prune incrementally (up to 64 per SKIM)
    // without requiring settledArchive to be empty for SKIM to succeed.
    bc.now! += 86401;
    const thirdSkim = await pool.sendSkimExcess(
      env.guardian.getSender(),
      50_000_000n,
      4003n,
      1n,
      actualL,
      env.poolLoanJW,
      false
    );
    expect(exitCodeOf(findTx(thirdSkim.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(0);
    expect(await pool.getSettledArchiveCount()).toBe(6);
    const fourthSkim = await pool.sendSkimExcess(
      env.guardian.getSender(),
      50_000_000n,
      4004n,
      1n,
      actualL,
      env.poolLoanJW,
      false
    );
    expect(exitCodeOf(findTx(fourthSkim.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(0);
    expect(await pool.getSettledArchiveCount()).toBe(0);
  });

  it('L-2: stale escrowLiq timeout recovery refunds payer to refundL and unblocks skim', async () => {
    const env = await setupPoolWorld();
    const { bc, pool } = env;
    const bob = await bc.treasury('l2-bob');
    const liq = await bc.treasury('l2-liq');
    const bobHash = addrHashBigInt(bob.address);
    const liqHash = addrHashBigInt(liq.address);
    const amt = 1_000_000n;
    await mint(env, env.loanMaster, pool.address, 5_000_000n, 1n);

    const notif = await sendFirstTxAndStop(
      bc,
      env.poolLoanJW,
      pool.address,
      300_000_000n,
      packNotification(20n, amt, liq.address, packRepayFwd(20n, bob.address))
    );
    expect(exitCodeOf(notif)).toBe(0);
    expect((await pool.getEscrowCounts()).escrowLiq).toBe(1);

    // Early timeout recovery rejected with ERR_LOCK_NOT_EXPIRED
    const early = await pool.sendLockExpiredNotify(env.deployer.getSender(), 50_000_000n, 20n, bobHash);
    expect(exitCodeOf(findTx(early.transactions, pool.address, Opcodes.LOCK_EXPIRED_NOTIFY)!)).toBe(
      ErrorCodes.ERR_LOCK_NOT_EXPIRED
    );
    expect((await pool.getEscrowCounts()).escrowLiq).toBe(1);

    bc.now! += 121;
    const recover = await pool.sendLockExpiredNotify(env.deployer.getSender(), 50_000_000n, 20n, bobHash);
    expect(exitCodeOf(findTx(recover.transactions, pool.address, Opcodes.LOCK_EXPIRED_NOTIFY)!)).toBe(0);
    expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);
    expect((await pool.getRefundBalances(liqHash)).refundL).toBe(amt);
    expect((await pool.getRefundBalances(liqHash)).refundC).toBe(0n);

    const actualL = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, pool.address);
    const skim = await pool.sendSkimExcess(
      env.guardian.getSender(),
      50_000_000n,
      21n,
      1n,
      actualL,
      env.poolLoanJW,
      false
    );
    expect(exitCodeOf(findTx(skim.transactions, pool.address, Opcodes.POOL_SKIM_EXCESS)!)).toBe(0);

    const before = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, liq.address);
    const claim = await pool.sendClaimRefund(liq.getSender(), 150_000_000n, 22n, false);
    expect(exitCodeOf(findTx(claim.transactions, pool.address, Opcodes.POOL_CLAIM_REFUND)!)).toBe(0);
    const after = await getJettonBalance(bc, env.loanMaster, codes.jettonWallet, liq.address);
    expect(after - before).toBe(amt);
  });

  it('M-1 deploy guards: resolveInitialSecurityGuards is calibrated non-zero and IsolatedPool.createFromConfig accepts it while legacy default stays zero', async () => {
    const g0 = resolveInitialSecurityGuards(DEFAULT_MARKET_CAPS[0]);
    expect(g0).toEqual({
      maxPriceJumpBps: 2000,
      anchorColPriceWad: 0n,
      anchorLoanPriceWad: 0n,
      maxSingleBorrow: 5_000n * pow10(6),
      maxSingleWithdraw: 0n,
      badDebtAutoPauseBps: 500,
    });
    const g2 = resolveInitialSecurityGuards(DEFAULT_MARKET_CAPS[2]);
    expect(g2.maxSingleBorrow).toBe(1_000n * pow10(9));
    expect(g2.badDebtAutoPauseBps).toBe(500);

    const env = await setupPoolWorld();
    expect(await env.pool.getSecurityGuards()).toEqual({
      maxPriceJumpBps: 0,
      anchorColPriceWad: 0n,
      anchorLoanPriceWad: 0n,
      maxSingleBorrow: 0n,
      maxSingleWithdraw: 0n,
      badDebtAutoPauseBps: 0,
    });
    const guardedPool = env.bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market: MARKET_TON_USDT,
          guardianAddr: env.guardian.address,
          oracleAddr: env.oracle.address,
          deployerAddr: env.deployer.address,
          userPosCode: codes.pos,
          initialLastAccrualTs: env.bc.now!,
          initialRStarWad: 100_000_000_000_000_000n,
          initialSecurityGuards: g0,
        },
        codes.pool
      )
    );
    await guardedPool.sendDeploy(env.deployer.getSender(), 300_000_000n);
    expect(await guardedPool.getSecurityGuards()).toEqual(g0);
  });
});
