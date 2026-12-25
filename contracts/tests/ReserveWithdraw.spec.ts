import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain, SandboxContract } from '@ton/sandbox';
import { Address, beginCell, Cell, Dictionary, contractAddress } from '@ton/core';
import { ErrorCodes, MARKET_TON_USDT, Opcodes } from '../wrappers/MarketConfigs';
import {
  IsolatedPool,
  OP_POOL_WITHDRAW_RESERVE,
  buildIsolatedPoolData,
  packJettonDerivation,
  packPoolWithdrawReserve,
  packRepayForwardPayload,
} from '../wrappers/IsolatedPool';
import {
  MockJettonMaster,
  MockJettonWallet,
  deriveMockJettonWalletAddress,
} from '../wrappers/MockJetton';
import { computeMsgHashForAddress, XmssKeypair } from '../wrappers/WotsC256';
import {
  DEFAULT_TIMELOCK_DELAY,
  GuardianTimelock,
  hashGovQueuePayload,
} from '../wrappers/GuardianTimelock';
import { addrHashBigInt } from '../wrappers/UserPosition';

jest.setTimeout(120_000);

const BASE_NOW = 1_766_200_000;
const NETWORK_ID = -239;
const MIN_OP_GAS_ADMIN = 40_000_000n;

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

function makeInternalMsg(src: Address, dest: Address, value: bigint, body: Cell) {
  return {
    info: {
      type: 'internal' as const,
      src,
      dest,
      value: { coins: value },
      bounce: false,
      bounced: false,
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
  body: Cell
) {
  const iter = await bc.sendMessageIter(makeInternalMsg(src, dest, value, body), {
    allowParallel: true,
  });
  const transactions: any[] = [];
  for await (const tx of iter) transactions.push(tx);
  return { transactions };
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

function exitCodeOf(tx: any): number {
  return (tx.description?.computePhase?.exitCode ?? 0) as number;
}

function findExitCode(txs: any[], addr: Address, op?: number): number | null {
  const tx = findTx(txs, addr, op);
  if (!tx) return null;
  return exitCodeOf(tx);
}

async function getJettonBalance(
  bc: Blockchain,
  masterAddr: Address,
  walletCode: Cell,
  owner: Address
): Promise<bigint> {
  const w = bc.openContract(
    MockJettonWallet.createFromAddress(
      deriveMockJettonWalletAddress(owner, masterAddr, walletCode)
    )
  );
  return (await w.getWalletData()).balance;
}

interface Codes {
  pool: Cell;
  guardian: Cell;
  pos: Cell;
  jettonMaster: Cell;
  jettonWallet: Cell;
}

interface ReserveWorldOpts {
  rReserve: bigint;
  bTotal?: bigint;
  sTotal?: bigint;
  sShares?: bigint;
  cTotal?: bigint;
  haltedInsolvent?: boolean;
  quarantineNonEmpty?: boolean;
  withTimelock?: boolean;
}

function emptyCellDict() {
  return Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Cell());
}

function buildReservePoolData(params: {
  guardianAddr: Address;
  oracleAddr: Address;
  deployerAddr: Address;
  userPosCode: Cell;
  rReserve: bigint;
  bTotal?: bigint;
  sTotal?: bigint;
  sShares?: bigint;
  cTotal?: bigint;
  haltedInsolvent?: boolean;
  quarantineNonEmpty?: boolean;
}): Cell {
  const base = buildIsolatedPoolData({
    market: MARKET_TON_USDT,
    guardianAddr: params.guardianAddr,
    oracleAddr: params.oracleAddr,
    deployerAddr: params.deployerAddr,
    userPosCode: params.userPosCode,
    initialLastAccrualTs: BASE_NOW,
    initialRStarWad: 100_000_000_000_000_000n,
  });
  const root = base.beginParse();
  const marketId = root.loadUint(16);
  const paused = root.loadBit();
  const halted = root.loadBit();
  const stateRef = root.loadRef();
  const configRef = root.loadRef();
  const escrowsRef = root.loadRef();
  const auxRef = root.loadRef();

  const ss = stateRef.beginParse();
  ss.loadRef();
  const extraRef = ss.loadRef();
  const dynRef = ss.loadRef();

  const ledgers = beginCell()
    .storeUint(params.sTotal ?? 0n, 128)
    .storeUint(params.sShares ?? 0n, 128)
    .storeUint(params.bTotal ?? 0n, 128)
    .storeUint(0n, 128) // bShares
    .storeUint(params.rReserve, 128)
    .storeUint(0n, 128) // badDebtSocialized
    .storeUint(params.cTotal ?? 0n, 128)
    .endCell();
  const state = beginCell()
    .storeRef(ledgers)
    .storeRef(extraRef)
    .storeRef(dynRef)
    .endCell();

  let escrows = escrowsRef;
  if (params.quarantineNonEmpty) {
    const qDict = emptyCellDict();
    const qEntry = beginCell()
      .storeBit(false) // isCol
      .storeUint(0x11n, 256) // ownerHash
      .storeUint(0x22n, 256) // recipientHash
      .storeUint(1n, 128) // amount
      .storeUint(1n, 128) // shares
      .storeUint(0n, 128) // debtShares
      .storeUint(5, 8) // kind
      .storeBit(true) // posCommitted
      .storeUint(2, 8) // jwState
      .storeUint(BASE_NOW, 32) // createdAt
      .storeUint(77n, 64) // opId
      .endCell();
    qDict.set(0x1234567890abcdefn, qEntry);
    escrows = beginCell()
      .storeDict(emptyCellDict()) // escrowIn
      .storeDict(emptyCellDict()) // escrowOut
      .storeDict(emptyCellDict()) // escrowLiq
      .storeDict(qDict) // quarantine
      .endCell();
  }

  return beginCell()
    .storeUint(marketId, 16)
    .storeBit(paused)
    .storeBit(params.haltedInsolvent ?? halted)
    .storeRef(state)
    .storeRef(configRef)
    .storeRef(escrows)
    .storeRef(auxRef)
    .endCell();
}

async function setupReserveWorld(
  codes: Codes,
  label: string,
  opts: ReserveWorldOpts
) {
  const bc = await Blockchain.create();
  bc.now = BASE_NOW;
  const deployer = await bc.treasury(`${label}-deployer`);
  const guardian = await bc.treasury(`${label}-guardian`);
  const oracle = await bc.treasury(`${label}-oracle`);
  const relayer = await bc.treasury(`${label}-relayer`);
  const treasury = await bc.treasury(`${label}-treasury`);
  const attacker = await bc.treasury(`${label}-attacker`);

  let timelock: SandboxContract<GuardianTimelock> | undefined = undefined;
  const govKeys: any[] = [];
  let guardianAddr = guardian.address;
  if (opts.withTimelock) {
    const govSeed0 = makeSeed(`${label}-gov-pk-0`);
    const govSeed1 = makeSeed(`${label}-gov-pk-1`);
    govKeys.push(
      {
        pkSeed: govSeed0,
        height: 4,
        kp: XmssKeypair.createFastForTesting(
          makeSeed(`${label}-gov-ms-0`),
          govSeed0,
          4,
          [0, 1]
        ),
      },
      {
        pkSeed: govSeed1,
        height: 4,
        kp: XmssKeypair.createFastForTesting(
          makeSeed(`${label}-gov-ms-1`),
          govSeed1,
          4,
          [0, 1]
        ),
      }
    );
    timelock = bc.openContract(
      GuardianTimelock.createFromConfig(
        {
          networkId: NETWORK_ID,
          threshold: 2,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: [
            { signerId: 0, xmssRoot: govKeys[0].kp.root, pkSeed: govSeed0, height: 4 },
            { signerId: 1, xmssRoot: govKeys[1].kp.root, pkSeed: govSeed1, height: 4 },
          ],
        },
        codes.guardian
      )
    );
    await timelock.sendDeploy(deployer.getSender(), 500_000_000n);
    guardianAddr = timelock.address;
  }

  const loanMaster = bc.openContract(
    MockJettonMaster.createFromConfig(
      {
        admin: deployer.address,
        content: beginCell().storeStringTail('USDT').endCell(),
        walletCode: codes.jettonWallet,
      },
      codes.jettonMaster
    )
  );
  const colMaster = bc.openContract(
    MockJettonMaster.createFromConfig(
      {
        admin: deployer.address,
        content: beginCell().storeStringTail('TON').endCell(),
        walletCode: codes.jettonWallet,
      },
      codes.jettonMaster
    )
  );
  await loanMaster.sendDeploy(deployer.getSender(), 200_000_000n);
  await colMaster.sendDeploy(deployer.getSender(), 200_000_000n);

  const data = buildReservePoolData({
    guardianAddr,
    oracleAddr: oracle.address,
    deployerAddr: deployer.address,
    userPosCode: codes.pos,
    rReserve: opts.rReserve,
    bTotal: opts.bTotal,
    sTotal: opts.sTotal,
    sShares: opts.sShares,
    cTotal: opts.cTotal,
    haltedInsolvent: opts.haltedInsolvent,
    quarantineNonEmpty: opts.quarantineNonEmpty,
  });
  const init = { code: codes.pool, data };
  const poolAddr = contractAddress(0, init);
  const pool = bc.openContract(new IsolatedPool(poolAddr, init));
  await pool.sendDeploy(deployer.getSender(), 300_000_000n);

  const poolLoanJW = deriveMockJettonWalletAddress(
    pool.address,
    loanMaster.address,
    codes.jettonWallet
  );
  const poolColJW = deriveMockJettonWalletAddress(
    pool.address,
    colMaster.address,
    codes.jettonWallet
  );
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

  return {
    bc,
    deployer,
    guardian,
    oracle,
    relayer,
    treasury,
    attacker,
    timelock,
    govKeys,
    pool,
    loanMaster,
    colMaster,
    poolLoanJW,
    poolColJW,
    walletCode: codes.jettonWallet,
  };
}

async function queueAndExecuteReserveWithdraw(
  w: Awaited<ReturnType<typeof setupReserveWorld>>,
  govOpId: bigint,
  payload: Cell,
  valueCoins = 80_000_000n
) {
  const txId = (await w.timelock!.getGovState()).nextTxId;
  // Each signed governance operation consumes a distinct XMSS leaf (slots [0,1] active).
  const leafIdx = Number(txId - 1n);
  const qHash = hashGovQueuePayload({
    opId: govOpId,
    target: w.pool.address,
    valueCoins,
    delayOverride: 0,
    opPayload: payload,
  });
  const validUntil = w.bc.now! + 600;
  const sigs = w.govKeys.map((k, i) => ({
    signerId: i,
    signature: k.kp.sign(
      leafIdx,
      validUntil,
      computeMsgHashForAddress(
        w.timelock!.address,
        NETWORK_ID,
        leafIdx,
        validUntil,
        qHash
      )
    ),
  }));
  const qRes = await w.timelock!.sendQueue(w.relayer.getSender(), 600_000_000n, {
    opId: govOpId,
    target: w.pool.address,
    valueCoins,
    delayOverride: 0,
    opPayload: payload,
    sigs,
  });
  expect(
    findExitCode(qRes.transactions, w.timelock!.address, Opcodes.GOV_QUEUE)
  ).toBe(0);
  w.bc.now! += DEFAULT_TIMELOCK_DELAY + 1;
  const execRes = await w.timelock!.sendExecute(
    w.relayer.getSender(),
    250_000_000n,
    govOpId + 1n,
    txId
  );
  expect(
    findExitCode(execRes.transactions, w.timelock!.address, Opcodes.GOV_EXECUTE)
  ).toBe(0);
  return execRes;
}

describe('IsolatedPool timelocked reserve withdrawal', () => {
  let codes: Codes;

  beforeAll(async () => {
    const [pool, guardian, pos, jettonMaster, jettonWallet] = await Promise.all([
      compileTolk('contracts/isolated_pool.tolk'),
      compileTolk('contracts/guardian_timelock.tolk'),
      compileTolk('contracts/user_position.tolk'),
      compileTolk('contracts/test/mock_jetton_master.tolk'),
      compileTolk('contracts/test/mock_jetton_wallet.tolk'),
    ]);
    codes = { pool, guardian, pos, jettonMaster, jettonWallet };
  });

  it('withdraws 80% of rReserve via GuardianTimelock when bTotal == 0, credits refundL, and claims end-to-end', async () => {
    const w = await setupReserveWorld(codes, 'wd-happy', {
      rReserve: 10_000_000_000n,
      bTotal: 0n,
      sTotal: 50_000_000_000n,
      sShares: 1_000_000n,
      cTotal: 777n,
      withTimelock: true,
    });
    const withdrawable = 8_000_000_000n;
    const minCushion = 2_000_000_000n;
    expect(await w.pool.getWithdrawableReserve()).toEqual({
      withdrawable,
      minCushion,
    });

    // Initialize treasury and pool jetton wallets so the later claim can settle.
    await w.loanMaster.sendMint(w.deployer.getSender(), 120_000_000n, {
      queryId: 11n,
      toAddress: w.treasury.address,
      jettonAmount: 1_000n,
    });
    await w.loanMaster.sendMint(w.deployer.getSender(), 120_000_000n, {
      queryId: 12n,
      toAddress: w.pool.address,
      jettonAmount: withdrawable,
    });

    const payload = packPoolWithdrawReserve(
      9001n,
      w.treasury.address,
      withdrawable
    );
    const queueValue = 80_000_000n;
    const qHash = hashGovQueuePayload({
      opId: 9002n,
      target: w.pool.address,
      valueCoins: queueValue,
      delayOverride: 0,
      opPayload: payload,
    });
    const validUntil = w.bc.now! + 600;
    const sigs = w.govKeys.map((k, i) => ({
      signerId: i,
      signature: k.kp.sign(
        0,
        validUntil,
        computeMsgHashForAddress(
          w.timelock!.address,
          NETWORK_ID,
          0,
          validUntil,
          qHash
        )
      ),
    }));
    const qRes = await w.timelock!.sendQueue(w.relayer.getSender(), 600_000_000n, {
      opId: 9002n,
      target: w.pool.address,
      valueCoins: queueValue,
      delayOverride: 0,
      opPayload: payload,
      sigs,
    });
    expect(findExitCode(qRes.transactions, w.timelock!.address, Opcodes.GOV_QUEUE)).toBe(0);

    w.bc.now! += DEFAULT_TIMELOCK_DELAY + 1;
    const execRes = await w.timelock!.sendExecute(
      w.relayer.getSender(),
      250_000_000n,
      9003n,
      1n
    );
    expect(findExitCode(execRes.transactions, w.timelock!.address, Opcodes.GOV_EXECUTE)).toBe(0);
    const withdrawTx = findTx(
      execRes.transactions,
      w.pool.address,
      OP_POOL_WITHDRAW_RESERVE
    );
    expect(withdrawTx).toBeDefined();
    expect(exitCodeOf(withdrawTx!)).toBe(0);

    const stAfter = await w.pool.getPoolState();
    expect(stAfter.rReserve).toBe(minCushion);
    expect(stAfter.sTotal).toBe(50_000_000_000n);
    expect(stAfter.sShares).toBe(1_000_000n);
    expect(stAfter.bTotal).toBe(0n);
    expect(stAfter.cTotal).toBe(777n);
    // Cumulative cushion is anchored to rReserve + withdrawnCumulative = 10e9,
    // so after withdrawing 80% the remaining 2e9 is entirely locked as cushion.
    expect(await w.pool.getWithdrawableReserve()).toEqual({
      withdrawable: 0n,
      minCushion: 2_000_000_000n,
    });
    const treasuryHash = addrHashBigInt(w.treasury.address);
    expect((await w.pool.getRefundBalances(treasuryHash)).refundL).toBe(withdrawable);

    const balBefore = await getJettonBalance(
      w.bc,
      w.loanMaster.address,
      w.walletCode,
      w.treasury.address
    );
    const claimRes = await w.pool.sendClaimRefund(
      w.treasury.getSender(),
      250_000_000n,
      778n,
      false
    );
    expect(
      findExitCode(claimRes.transactions, w.pool.address, Opcodes.POOL_CLAIM_REFUND)
    ).toBe(0);
    const balAfter = await getJettonBalance(
      w.bc,
      w.loanMaster.address,
      w.walletCode,
      w.treasury.address
    );
    expect(balAfter - balBefore).toBe(withdrawable);

    const stFinal = await w.pool.getPoolState();
    expect(stFinal.rReserve).toBe(minCushion);
    expect(stFinal.sTotal).toBe(50_000_000_000n);
    expect(stFinal.sShares).toBe(1_000_000n);
    expect(stFinal.bTotal).toBe(0n);
    expect(stFinal.cTotal).toBe(777n);
    expect((await w.pool.getRefundBalances(treasuryHash)).refundL).toBe(0n);
  });

  it('enforces the exact 0.50% * bTotal ceiling cushion boundary when bTotal dominates', async () => {
    const rReserve = 1_000_000_000n;
    const bTotal = 100_000_000_001n;
    const sTotal = 200_000_000_000n;
    const minCushion = 500_000_001n;
    const withdrawable = 499_999_999n;
    const w = await setupReserveWorld(codes, 'wd-borrow-cushion', {
      rReserve,
      bTotal,
      sTotal,
    });
    expect(await w.pool.getWithdrawableReserve()).toEqual({
      withdrawable,
      minCushion,
    });

    const tooMuch = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      20n,
      w.treasury.address,
      withdrawable + 1n
    );
    expect(
      findExitCode(tooMuch.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);
    expect((await w.pool.getPoolState()).rReserve).toBe(rReserve);

    const exact = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      21n,
      w.treasury.address,
      withdrawable
    );
    expect(
      findExitCode(exact.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(0);
    const st = await w.pool.getPoolState();
    expect(st.rReserve).toBe(minCushion);
    expect(st.bTotal).toBe(bTotal);
    expect(st.sTotal).toBe(sTotal);
    expect(await w.pool.getWithdrawableReserve()).toEqual({
      withdrawable: 0n,
      minCushion,
    });
    expect(
      (await w.pool.getRefundBalances(addrHashBigInt(w.treasury.address))).refundL
    ).toBe(withdrawable);
  });

  it('enforces the exact 20% * rReserve ceiling cushion boundary when rReserve dominates', async () => {
    const rReserve = 1_000_000_001n;
    const bTotal = 10_000n;
    const sTotal = 2_000_000_000n;
    const minCushion = 200_000_001n;
    const withdrawable = 800_000_000n;
    const w = await setupReserveWorld(codes, 'wd-reserve-cushion', {
      rReserve,
      bTotal,
      sTotal,
    });
    expect(await w.pool.getWithdrawableReserve()).toEqual({
      withdrawable,
      minCushion,
    });

    const tooMuch = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      30n,
      w.treasury.address,
      withdrawable + 1n
    );
    expect(
      findExitCode(tooMuch.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);
    expect((await w.pool.getPoolState()).rReserve).toBe(rReserve);

    const exact = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      31n,
      w.treasury.address,
      withdrawable
    );
    expect(
      findExitCode(exact.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(0);
    const st = await w.pool.getPoolState();
    expect(st.rReserve).toBe(minCushion);
    expect(st.bTotal).toBe(bTotal);
    expect(st.sTotal).toBe(sTotal);
    expect(
      (await w.pool.getRefundBalances(addrHashBigInt(w.treasury.address))).refundL
    ).toBe(withdrawable);
  });

  it('rejects non-guardian, invalid recipient, zero amount, duplicate opId, and dust gas', async () => {
    const w = await setupReserveWorld(codes, 'wd-negative', {
      rReserve: 10_000_000_000n,
      bTotal: 0n,
      sTotal: 50_000_000_000n,
    });

    const unauth = await w.pool.sendWithdrawReserve(
      w.attacker.getSender(),
      50_000_000n,
      40n,
      w.treasury.address,
      1_000n
    );
    expect(
      findExitCode(unauth.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_UNAUTHORIZED);

    const masterchainRecipient = new Address(-1, Buffer.alloc(32, 0xab));
    const badWc = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      41n,
      masterchainRecipient,
      1_000n
    );
    expect(
      findExitCode(badWc.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_INVALID_PARAM);

    const zeroAmt = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      42n,
      w.treasury.address,
      0n
    );
    expect(
      findExitCode(zeroAmt.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_ZERO_AMOUNT);

    const dust = await sendRawIsolated(
      w.bc,
      w.guardian.address,
      w.pool.address,
      MIN_OP_GAS_ADMIN - 1n,
      packPoolWithdrawReserve(43n, w.treasury.address, 1_000n)
    );
    expect(
      findExitCode(dust.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_INSUFFICIENT_GAS);

    const first = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      44n,
      w.treasury.address,
      10_000n
    );
    expect(
      findExitCode(first.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(0);
    const replay = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      44n,
      w.treasury.address,
      10_000n
    );
    expect(
      findExitCode(replay.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_DUPLICATE_OP);
    const st = await w.pool.getPoolState();
    expect(st.rReserve).toBe(10_000_000_000n - 10_000n);
    expect(
      (await w.pool.getRefundBalances(addrHashBigInt(w.treasury.address))).refundL
    ).toBe(10_000n);
  });

  it('rejects halted-insolvent pools and non-empty quarantine with the required error codes', async () => {
    const halted = await setupReserveWorld(codes, 'wd-halted', {
      rReserve: 10_000_000_000n,
      bTotal: 0n,
      sTotal: 50_000_000_000n,
      haltedInsolvent: true,
    });
    const haltedRes = await halted.pool.sendWithdrawReserve(
      halted.guardian.getSender(),
      50_000_000n,
      50n,
      halted.treasury.address,
      1_000n
    );
    expect(
      findExitCode(
        haltedRes.transactions,
        halted.pool.address,
        OP_POOL_WITHDRAW_RESERVE
      )
    ).not.toBe(0);
    expect((await halted.pool.getPoolState()).rReserve).toBe(10_000_000_000n);

    const quarantined = await setupReserveWorld(codes, 'wd-quarantine', {
      rReserve: 10_000_000_000n,
      bTotal: 0n,
      sTotal: 50_000_000_000n,
      quarantineNonEmpty: true,
    });
    expect((await quarantined.pool.getEscrowCounts()).quarantine).toBe(1);
    const quarantineRes = await quarantined.pool.sendWithdrawReserve(
      quarantined.guardian.getSender(),
      50_000_000n,
      51n,
      quarantined.treasury.address,
      1_000n
    );
    expect(
      findExitCode(
        quarantineRes.transactions,
        quarantined.pool.address,
        OP_POOL_WITHDRAW_RESERVE
      )
    ).toBe(ErrorCodes.ERR_QUARANTINE_NOT_EMPTY);
    expect((await quarantined.pool.getPoolState()).rReserve).toBe(
      10_000_000_000n
    );
  });

  it('M-1: user SUBOP_REPAY with same (recipientHash, opId) cannot block timelocked reserve withdrawal', async () => {
    const rReserve = 1_000_000_000n;
    const w = await setupReserveWorld(codes, 'wd-m1-domain-sep', {
      rReserve,
      bTotal: 0n,
      sTotal: 50_000_000_000n,
      withTimelock: true,
    });

    // Attacker sends 1-unit loan jetton to the Pool with SUBOP_REPAY(opId=777, target=treasury).
    await w.loanMaster.sendMint(w.deployer.getSender(), 120_000_000n, {
      queryId: 700n,
      toAddress: w.attacker.address,
      jettonAmount: 1_000n,
    });
    const attackerLoanJW = w.bc.openContract(
      MockJettonWallet.createFromAddress(
        deriveMockJettonWalletAddress(
          w.attacker.address,
          w.loanMaster.address,
          w.walletCode
        )
      )
    );
    const repayRes = await attackerLoanJW.sendTransfer(
      w.attacker.getSender(),
      250_000_000n,
      {
        queryId: 777n,
        amount: 1n,
        destination: w.pool.address,
        responseDestination: w.attacker.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packRepayForwardPayload(777n, w.treasury.address),
      }
    );
    const notifTx = findTx(
      repayRes.transactions,
      w.pool.address,
      Opcodes.JETTON_TRANSFER_NOTIFICATION
    );
    expect(notifTx).toBeDefined();
    expect(exitCodeOf(notifTx!)).toBe(0);
    expect((await w.pool.getEscrowCounts()).processed).toBeGreaterThanOrEqual(1);

    // Timelocked OP_POOL_WITHDRAW_RESERVE with the SAME opId=777 and recipient=treasury
    // must still succeed (its replay key is domain-separated from user opKeys).
    const withdrawable = 800_000_000n;
    const payload = packPoolWithdrawReserve(
      777n,
      w.treasury.address,
      withdrawable
    );
    const execRes = await queueAndExecuteReserveWithdraw(w, 9001n, payload);
    const withdrawTx = findTx(
      execRes.transactions,
      w.pool.address,
      OP_POOL_WITHDRAW_RESERVE
    );
    expect(withdrawTx).toBeDefined();
    expect(exitCodeOf(withdrawTx!)).toBe(0);
    const stAfter = await w.pool.getPoolState();
    expect(stAfter.rReserve).toBe(200_000_000n);
    expect(
      (await w.pool.getRefundBalances(addrHashBigInt(w.treasury.address))).refundL
    ).toBe(withdrawable);

    // Same-op replay of the withdrawal itself MUST still fail with ERR_DUPLICATE_OP.
    const replayExec = await queueAndExecuteReserveWithdraw(w, 9003n, payload);
    expect(
      findExitCode(
        replayExec.transactions,
        w.pool.address,
        OP_POOL_WITHDRAW_RESERVE
      )
    ).toBe(ErrorCodes.ERR_DUPLICATE_OP);
    expect((await w.pool.getPoolState()).rReserve).toBe(200_000_000n);
  });

  it('M-2: cumulative high-water cushion locks 20% of total reserve historically and only allows 80% of new inflow', async () => {
    const w = await setupReserveWorld(codes, 'wd-m2-cumulative', {
      rReserve: 1_000n,
      bTotal: 0n,
      sTotal: 50_000_000_000n,
    });
    expect(await w.pool.getWithdrawableReserve()).toEqual({
      withdrawable: 800n,
      minCushion: 200n,
    });

    const first = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      60n,
      w.treasury.address,
      800n
    );
    expect(
      findExitCode(first.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(0);
    let st = await w.pool.getPoolState();
    expect(st.rReserve).toBe(200n);
    expect(await w.pool.getWithdrawableReserve()).toEqual({
      withdrawable: 0n,
      minCushion: 200n,
    });

    // Repeated withdrawal cannot drain below the 20% historical cushion.
    const second = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      61n,
      w.treasury.address,
      1n
    );
    expect(
      findExitCode(second.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);
    expect((await w.pool.getPoolState()).rReserve).toBe(200n);

    // New reserve inflow of 500: total base = 700 + 800 = 1500 -> cushion = 300,
    // so only 400 (80% of new inflow) becomes withdrawable.
    const inflow = 500n;
    const actualBalanceL =
      st.sTotal - st.bTotal + st.rReserve + st.accountedLExtra + inflow;
    const skim = await w.pool.sendSkimExcess(
      w.guardian.getSender(),
      50_000_000n,
      62n,
      inflow,
      actualBalanceL,
      w.poolLoanJW,
      false
    );
    expect(
      findExitCode(skim.transactions, w.pool.address, Opcodes.POOL_SKIM_EXCESS)
    ).toBe(0);
    st = await w.pool.getPoolState();
    expect(st.rReserve).toBe(700n);
    expect(await w.pool.getWithdrawableReserve()).toEqual({
      withdrawable: 400n,
      minCushion: 300n,
    });

    const tooMuch = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      63n,
      w.treasury.address,
      401n
    );
    expect(
      findExitCode(tooMuch.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);

    const third = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      64n,
      w.treasury.address,
      400n
    );
    expect(
      findExitCode(third.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(0);
    st = await w.pool.getPoolState();
    expect(st.rReserve).toBe(300n);
    expect(await w.pool.getWithdrawableReserve()).toEqual({
      withdrawable: 0n,
      minCushion: 300n,
    });

    const fourth = await w.pool.sendWithdrawReserve(
      w.guardian.getSender(),
      50_000_000n,
      65n,
      w.treasury.address,
      1n
    );
    expect(
      findExitCode(fourth.transactions, w.pool.address, OP_POOL_WITHDRAW_RESERVE)
    ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);
  });
});
