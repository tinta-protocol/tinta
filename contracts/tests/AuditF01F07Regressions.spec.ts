import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain, SandboxContract, TreasuryContract } from '@ton/sandbox';

type Treasury = SandboxContract<TreasuryContract>;
import {
  Address,
  beginCell,
  Cell,
  Contract,
  ContractProvider,
  contractAddress,
  Dictionary,
} from '@ton/core';
import {
  ErrorCodes,
  MARKET_TON_USDT,
  MarketConfig,
  Opcodes,
  RAY,
  SubOps,
  WAD,
} from '../wrappers/MarketConfigs';
import { computeMsgHashForAddress, XmssKeypair } from '../wrappers/WotsC256';
import { hashOracleEpochPayload } from '../wrappers/OracleMerkle';
import {
  OracleEpoch,
  QuorumSigEntry,
  buildOracleUpdateEpochBody,
  packSignerRecordCell,
} from '../wrappers/OracleEpoch';
import {
  DEFAULT_TIMELOCK_DELAY,
  GOV_ROTATE_SUBOP,
  GuardianTimelock,
  buildGovExecuteBody,
  buildGovRotateGuardianBody,
  hashGovCancelPayload,
  hashGovPausePayload,
  hashGovQueuePayload,
  hashGovRegisterMarketPayload,
  hashGovRotateGuardianPayload,
  hashGovUnpausePayload,
} from '../wrappers/GuardianTimelock';
import {
  CAP_COL_KEY,
  CAP_SUPPLY_KEY,
  IsolatedPool,
  buildIsolatedPoolData,
  deriveJettonWalletAddress,
  packJettonDerivation,
} from '../wrappers/IsolatedPool';
import {
  WtonMaster,
  buildWtonMasterContentCell,
} from '../wrappers/WtonMaster';
import {
  WtonWallet,
  deriveWtonWalletAddress,
  wtonWalletInitData,
} from '../wrappers/WtonWallet';
import { addrHashBigInt } from '../wrappers/UserPosition';

jest.setTimeout(300_000);

const BASE_NOW = 1_766_200_000;
const NETWORK_ID = -239;
const MIN_STORAGE_RESERVE = 50_000_000n;
const MAX_UINT128 = (1n << 128n) - 1n;
const SECONDS_PER_YEAR = 31_557_600n;
const RAY_PER_WAD = 1_000_000_000n;
const MAX_EXP_INPUT_RAY = 4n * RAY;
const STEP_4_RAY = 54_598_150_033_273_397_717_982_283_319n;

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

function makeKeys(label: string, count = 2, height = 4, leaves = 16) {
  return Array.from({ length: count }, (_, i) => {
    const masterSeed = makeSeed(`${label}-master-${i}`);
    const pkSeed = makeSeed(`${label}-pk-${i}`);
    const leafList = Array.from({ length: leaves }, (_, j) => j);
    const kp = XmssKeypair.createFastForTesting(masterSeed, pkSeed, height, leafList);
    return { masterSeed, pkSeed, height, root: kp.root, sign: kp.sign };
  });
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

function exitCodeOf(tx: any): number {
  return (tx?.description?.computePhase?.exitCode ?? 0) as number;
}

function opcodeOf(tx: any): number | null {
  const body = tx.inMessage?.body;
  if (!body) return null;
  const s = body.beginParse();
  if (s.remainingBits < 32) return null;
  return s.loadUint(32);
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
  const iter = await bc.sendMessageIter(makeInternalMsg(src, dest, value, body, opts) as any, {
    allowParallel: true,
  });
  const transactions: any[] = [];
  for await (const tx of iter) transactions.push(tx);
  return { transactions };
}

async function getBalance(bc: Blockchain, addr: Address): Promise<bigint> {
  return BigInt((await bc.getContract(addr)).balance as any);
}

async function topUpTo(
  bc: Blockchain,
  funder: Treasury,
  target: Address,
  targetBalance: bigint
): Promise<bigint> {
  let bal = await getBalance(bc, target);
  if (bal < targetBalance) {
    const delta = targetBalance - bal;
    await funder.send({ to: target, value: delta, body: beginCell().endCell() });
    bal = await getBalance(bc, target);
  }
  return bal;
}

function findInternalTxTo(
  txs: any[],
  dest: Address,
  opts?: { src?: Address; op?: number }
): any | undefined {
  const h = addrHashBigInt(dest);
  const srcHash = opts?.src ? addrHashBigInt(opts!.src) : null;
  for (const tx of txs) {
    if (tx.address !== h) continue;
    const info = tx.inMessage?.info;
    if (info?.type !== 'internal') continue;
    if (srcHash !== null && addrHashBigInt(info.src as Address) !== srcHash) continue;
    if (opts?.op !== undefined && opcodeOf(tx) !== opts.op) continue;
    return tx;
  }
  return undefined;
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

class GovTargetView implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}
  async getCounter(provider: ContractProvider): Promise<number> {
    const res = await provider.get('getCounter', []);
    return res.stack.readNumber();
  }
}

class BenchView implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}
  async getIrm(provider: ContractProvider, args: bigint[]): Promise<bigint[]> {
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

// ============================================================
// Pure-TS reference matching contracts/common/math.tolk & Rust
// STEP_4_RAY / powRay / computeIrmAccrual exact semantics.
// ============================================================
function mulDivFloor(a: bigint, b: bigint, c: bigint): bigint {
  return (a * b) / c;
}

function minBig(a: bigint, b: bigint): bigint {
  return a < b ? a : b;
}

function clampBig(x: bigint, lo: bigint, hi: bigint): bigint {
  if (x < lo) return lo;
  if (x > hi) return hi;
  return x;
}

function pade33M6Ref(xRay: bigint): bigint {
  if (xRay <= 0n) return RAY;
  const x = xRay > MAX_EXP_INPUT_RAY ? MAX_EXP_INPUT_RAY : xRay;
  const y = x >> 6n;
  const y2 = mulDivFloor(y, y, RAY);
  const y3 = mulDivFloor(y2, y, RAY);
  const c120 = 120n * RAY;
  const c60y = 60n * y;
  const c12y2 = 12n * y2;
  const num = c120 + c60y + c12y2 + y3;
  const den = c120 - c60y + c12y2 - y3;
  let r = mulDivFloor(num, RAY, den);
  for (let i = 0; i < 6; i++) r = mulDivFloor(r, r, RAY);
  const lb = RAY + x;
  return r < lb ? lb : r;
}

function expNegRayRef(xRay: bigint): bigint {
  if (xRay <= 0n) return RAY;
  if (xRay >= 40n * RAY) return 0n;
  let remaining = xRay;
  let res = RAY;
  while (remaining > MAX_EXP_INPUT_RAY) {
    res = mulDivFloor(res, RAY, STEP_4_RAY);
    remaining -= MAX_EXP_INPUT_RAY;
  }
  const pos = pade33M6Ref(remaining);
  return mulDivFloor(res, RAY, pos);
}

function powRayRef(baseRay: bigint, exp: bigint): bigint {
  let result = RAY;
  let base = baseRay;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) !== 0n) {
      result = mulDivFloor(result, base, RAY);
    }
    e >>= 1n;
    if (e > 0n) {
      base = mulDivFloor(base, base, RAY);
    }
  }
  return result;
}

interface IrmRefResult {
  newRStar: bigint;
  avgRate: bigint;
  instRate: bigint;
  deltaBorrow: bigint;
  deltaReserve: bigint;
}

function computeIrmAccrualRef(
  totalSupply: bigint,
  totalBorrow: bigint,
  rStarWad: bigint,
  dtSec: bigint,
  uStarWad: bigint,
  kDWad: bigint,
  kUWad: bigint,
  kPWad: bigint,
  dzMaxWad: bigint,
  rStarMinWad: bigint,
  rStarMaxWad: bigint,
  rMinWad: bigint,
  rMaxWad: bigint,
  reserveFactorWad: bigint
): IrmRefResult {
  const u =
    totalSupply <= 0n
      ? 0n
      : totalBorrow >= totalSupply
        ? WAD
        : mulDivFloor(totalBorrow, WAD, totalSupply);
  const eWad =
    u >= uStarWad
      ? mulDivFloor(u - uStarWad, WAD, WAD - uStarWad)
      : -mulDivFloor(uStarWad - u, WAD, uStarWad);

  const kDTerm = WAD - mulDivFloor(WAD, WAD, kDWad);
  let cWad = WAD;
  if (eWad < 0n) {
    cWad = WAD - mulDivFloor(kDTerm, -eWad, WAD);
  } else if (eWad > 0n) {
    const slopeBelow = mulDivFloor(kDTerm, WAD, uStarWad);
    const ratioAbove = mulDivFloor(WAD - uStarWad, WAD, kUWad - WAD);
    const sub = mulDivFloor(slopeBelow, ratioAbove, WAD);
    const lambdaWad = sub >= WAD ? 0n : WAD - sub;
    const e2 = mulDivFloor(eWad, eWad, WAD);
    const inner =
      mulDivFloor(WAD - lambdaWad, eWad, WAD) + mulDivFloor(lambdaWad, e2, WAD);
    cWad = WAD + mulDivFloor(kUWad - WAD, inner, WAD);
  }

  let newRStar = clampBig(rStarWad, rStarMinWad, rStarMaxWad);
  if (dtSec > 0n && eWad !== 0n) {
    const absE = eWad < 0n ? -eWad : eWad;
    const absDzWad = minBig(
      dzMaxWad,
      mulDivFloor(mulDivFloor(kPWad, absE, WAD), dtSec, SECONDS_PER_YEAR)
    );
    const absDzRay = absDzWad * RAY_PER_WAD;
    if (eWad > 0n) {
      const expFactor = pade33M6Ref(absDzRay);
      newRStar = mulDivFloor(newRStar, expFactor, RAY);
    } else {
      const expNeg = expNegRayRef(absDzRay);
      newRStar = mulDivFloor(newRStar, expNeg, RAY);
    }
    newRStar = clampBig(newRStar, rStarMinWad, rStarMaxWad);
  }

  const avgRStar = (clampBig(rStarWad, rStarMinWad, rStarMaxWad) + newRStar) >> 1n;
  const avgRate = clampBig(mulDivFloor(avgRStar, cWad, WAD), rMinWad, rMaxWad);
  const instRate = clampBig(mulDivFloor(newRStar, cWad, WAD), rMinWad, rMaxWad);

  let deltaBorrow = 0n;
  let deltaReserve = 0n;
  if (dtSec > 0n && totalBorrow > 0n) {
    const xRay = mulDivFloor(avgRate * RAY_PER_WAD, dtSec, SECONDS_PER_YEAR);
    if (xRay <= MAX_EXP_INPUT_RAY) {
      const factorRay = pade33M6Ref(xRay);
      deltaBorrow = minBig(mulDivFloor(totalBorrow, factorRay - RAY, RAY), MAX_UINT128);
      deltaReserve = mulDivFloor(deltaBorrow, reserveFactorWad, WAD);
    } else {
      const k = xRay / MAX_EXP_INPUT_RAY;
      const rem = xRay - k * MAX_EXP_INPUT_RAY;
      if (k >= 23n) {
        deltaBorrow = MAX_UINT128;
        deltaReserve = mulDivFloor(deltaBorrow, reserveFactorWad, WAD);
      } else {
        const factorRay = powRayRef(STEP_4_RAY, k);
        const acc0 = mulDivFloor(totalBorrow, factorRay, RAY);
        const delta0 = acc0 - totalBorrow;
        if (delta0 >= MAX_UINT128) {
          deltaBorrow = MAX_UINT128;
          deltaReserve = mulDivFloor(deltaBorrow, reserveFactorWad, WAD);
        } else {
          let acc = acc0;
          if (rem > 0n) {
            acc = mulDivFloor(acc, pade33M6Ref(rem), RAY);
          }
          deltaBorrow = minBig(acc - totalBorrow, MAX_UINT128);
          deltaReserve = mulDivFloor(deltaBorrow, reserveFactorWad, WAD);
        }
      }
    }
  }
  return { newRStar, avgRate, instRate, deltaBorrow, deltaReserve };
}

// ============================================================
// Pool data builders used by F-03 / F-07 regression tests.
// ============================================================
function buildPoolDataWithLedgers(params: {
  market: MarketConfig;
  guardianAddr: Address;
  oracleAddr: Address;
  deployerAddr: Address;
  userPosCode: Cell;
  lastAccrualTs: number;
  rStarWad: bigint;
  sTotal: bigint;
  sShares?: bigint;
  bTotal: bigint;
  rReserve: bigint;
  cTotal?: bigint;
  initialMaxSupplyCap?: bigint;
  initialMaxColCap?: bigint;
}): Cell {
  const base = buildIsolatedPoolData({
    market: params.market,
    guardianAddr: params.guardianAddr,
    oracleAddr: params.oracleAddr,
    deployerAddr: params.deployerAddr,
    userPosCode: params.userPosCode,
    initialLastAccrualTs: params.lastAccrualTs,
    initialRStarWad: params.rStarWad,
    initialMaxSupplyCap: params.initialMaxSupplyCap,
    initialMaxColCap: params.initialMaxColCap,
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
  ss.loadRef(); // drop default ledgers
  const extraRef = ss.loadRef();
  const dynRef = ss.loadRef();

  const ledgers = beginCell()
    .storeUint(params.sTotal, 128)
    .storeUint(params.sShares ?? params.sTotal, 128)
    .storeUint(params.bTotal, 128)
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

  return beginCell()
    .storeUint(marketId, 16)
    .storeBit(paused)
    .storeBit(halted)
    .storeRef(state)
    .storeRef(configRef)
    .storeRef(escrowsRef)
    .storeRef(auxRef)
    .endCell();
}

function buildGuardianDataWithQueue(params: {
  networkId: number;
  delaySec: number;
  keys: Array<{ root: Buffer; pkSeed: Buffer; height: number }>;
  target: Address;
  payload: Cell;
  eta: number;
  valueCoins: bigint;
  nextTxId: bigint;
}): Cell {
  const signersDict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Cell());
  const retiredRootsDict = Dictionary.empty(
    Dictionary.Keys.BigUint(256),
    Dictionary.Values.Bool()
  );
  params.keys.forEach((k, i) => {
    signersDict.set(
      i,
      packSignerRecordCell({
        signerId: i,
        xmssRoot: k.root,
        pkSeed: k.pkSeed,
        height: k.height,
      })
    );
    retiredRootsDict.set(BigInt('0x' + k.root.toString('hex')), true);
  });
  const marketsDict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Address());
  const queueDict = Dictionary.empty(Dictionary.Keys.BigUint(64), Dictionary.Values.Cell());
  const queuedCell = beginCell()
    .storeAddress(params.target)
    .storeRef(params.payload)
    .storeUint(params.eta, 32)
    .storeCoins(params.valueCoins)
    .storeBit(false) // executed
    .storeBit(false) // cancelled
    .storeUint(0, 32) // executedAt
    .endCell();
  queueDict.set(1n, queuedCell);
  return beginCell()
    .storeInt(params.networkId, 32)
    .storeUint(params.keys.length, 8) // threshold = all signers
    .storeUint(params.keys.length, 8)
    .storeUint(params.delaySec, 32)
    .storeUint(params.nextTxId, 64)
    .storeDict(signersDict)
    .storeDict(marketsDict)
    .storeDict(queueDict)
    .storeDict(retiredRootsDict)
    .storeUint(0, 64) // pendingExecTxId
    .storeUint(0, 256) // pendingExecTargetHash
    .storeUint(0, 256) // pendingExecPayloadHash
    .endCell();
}

describe('Wave 2 Audit Regressions — F-01, F-03, F-04, F-05, F-06, F-07', () => {
  let codes: {
    oracle: Cell;
    guardian: Cell;
    bench: Cell;
    wtonMaster: Cell;
    wtonWallet: Cell;
    pool: Cell;
    govTarget: Cell;
  };

  beforeAll(async () => {
    const [oracle, guardian, bench, wtonMaster, wtonWallet, pool, govTarget] =
      await Promise.all([
        compileTolk('contracts/oracle_epoch.tolk'),
        compileTolk('contracts/guardian_timelock.tolk'),
        compileTolk('contracts/bench_harness.tolk'),
        compileTolk('contracts/wton_master.tolk'),
        compileTolk('contracts/wton_wallet.tolk'),
        compileTolk('contracts/isolated_pool.tolk'),
        compileTolk('contracts/test/mock_gov_target.tolk'),
      ]);
    codes = { oracle, guardian, bench, wtonMaster, wtonWallet, pool, govTarget };
  });

  // ----------------------------------------------------------
  // F-01 OracleEpochVerifier — prefund preservation & refunds
  // ----------------------------------------------------------
  describe('F-01 OracleEpochVerifier prefund preservation and excess refunds', () => {
    async function setupOracle(
      label: string,
      opts: { pools?: Address[]; deployValue?: bigint; topUpTarget?: bigint } = {}
    ) {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury(`${label}-deployer`);
      const relayer = await bc.treasury(`${label}-relayer`);
      const guardian = await bc.treasury(`${label}-guardian`);
      const keys = makeKeys(`${label}-oracle`, 2, 4, 16);
      const oracle = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: guardian.address,
            networkId: NETWORK_ID,
            threshold: 2,
            signers: keys.map((k, i) => ({
              signerId: i,
              xmssRoot: k.root,
              pkSeed: k.pkSeed,
              height: k.height,
            })),
            pools: (opts.pools ?? []).map((address, marketId) => ({ marketId, address })),
          },
          codes.oracle
        )
      );
      await oracle.sendDeploy(deployer.getSender(), opts.deployValue ?? 100_000_000n);
      if (opts.topUpTarget !== undefined) {
        await topUpTo(bc, deployer, oracle.address, opts.topUpTarget);
      }
      return { bc, deployer, relayer, guardian, keys, oracle };
    }

    function signOracleUpdate(
      oracleAddr: Address,
      keys: ReturnType<typeof makeKeys>,
      epochId: bigint,
      epochTs: number,
      root: Buffer,
      leafIdx = 0
    ): QuorumSigEntry[] {
      const validUntil = epochTs + 600;
      const payloadHash = hashOracleEpochPayload(epochId, epochTs, root);
      return keys.map((k, signerId) => ({
        signerId,
        signature: k.sign(
          leafIdx,
          validUntil,
          computeMsgHashForAddress(oracleAddr, NETWORK_ID, leafIdx, validUntil, payloadHash)
        ),
      }));
    }

    it('prefunded above MIN_STORAGE_RESERVE preserves prefund across registered pool pushes and refunds only inbound change', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f1-a-deployer');
      const relayer = await bc.treasury('f1-a-relayer');
      const pool0 = await bc.treasury('f1-a-pool0');
      const pool1 = await bc.treasury('f1-a-pool1');
      const keys = makeKeys('f1-a-oracle', 2, 4, 16);
      const guardian = await bc.treasury('f1-a-guardian');
      const oracle = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: guardian.address,
            networkId: NETWORK_ID,
            threshold: 2,
            signers: keys.map((k, i) => ({
              signerId: i,
              xmssRoot: k.root,
              pkSeed: k.pkSeed,
              height: k.height,
            })),
            pools: [
              { marketId: 0, address: pool0.address },
              { marketId: 1, address: pool1.address },
            ],
          },
          codes.oracle
        )
      );
      await oracle.sendDeploy(deployer.getSender(), 100_000_000n);
      await topUpTo(bc, deployer, oracle.address, 1_050_000_000n);
      const preBal = await getBalance(bc, oracle.address);
      expect(preBal).toBeGreaterThanOrEqual(1_000_000_000n);
      expect(preBal).toBeGreaterThan(MIN_STORAGE_RESERVE);

      const epochTs = bc.now!;
      const root = createHash('sha256').update('f1-oracle-root-a').digest();
      const attach = 800_000_000n;
      const body = buildOracleUpdateEpochBody({
        opId: 10n,
        newEpoch: 1n,
        epochTs,
        epochPriceRoot: root,
        sigs: signOracleUpdate(oracle.address, keys, 1n, epochTs, root, 0),
      });
      const res = await relayer.send({ to: oracle.address, value: attach, body });
      const oracleTx = findTx(res.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH);
      expect(oracleTx).toBeDefined();
      expect(exitCodeOf(oracleTx!)).toBe(0);

      const st = await oracle.getEpochState();
      expect(st.epochId).toBe(1n);
      expect(st.epochPriceRoot).toBe(BigInt('0x' + root.toString('hex')));

      // Both registered pools receive the pushed root.
      const pushGas = 25_000_000n;
      for (const pool of [pool0, pool1]) {
        const pushTx = findTx(res.transactions, pool.address, Opcodes.POOL_UPDATE_ORACLE_ROOT);
        expect(pushTx).toBeDefined();
        expect((pushTx.inMessage.info.src as Address).equals(oracle.address)).toBe(true);
        expect(pushTx.inMessage.info.value.coins as bigint).toBeGreaterThanOrEqual(20_000_000n);
        const ps = pushTx.inMessage.body.beginParse();
        ps.loadUint(32);
        expect(ps.loadUintBig(64)).toBe(10n);
        expect(ps.loadUintBig(64)).toBe(1n);
        expect(ps.loadUint(32)).toBe(epochTs);
        expect(ps.loadUintBig(256)).toBe(BigInt('0x' + root.toString('hex')));
      }

      // Pre-funded balance is NOT drained by pushes or refunds.
      const postBal = await getBalance(bc, oracle.address);
      expect(postBal).toBeGreaterThanOrEqual(preBal);
      expect(postBal).toBeLessThanOrEqual(preBal + 2_000_000n);

      // Caller receives remaining inbound change only (never any of the prefund).
      const refundTx = findInternalTxTo(res.transactions, relayer.address, {
        src: oracle.address,
      });
      expect(refundTx).toBeDefined();
      const refund = refundTx.inMessage.info.value.coins as bigint;
      const pushTotal = pushGas * 2n;
      expect(refund).toBeGreaterThan(attach - pushTotal - 150_000_000n);
      expect(refund).toBeLessThanOrEqual(attach - pushTotal);
    });

    it('at MIN_STORAGE_RESERVE refunds unspent attached change instead of silently dropping it', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f1-b-deployer');
      const relayer = await bc.treasury('f1-b-relayer');
      const pool0 = await bc.treasury('f1-b-pool0');
      const keys = makeKeys('f1-b-oracle', 2, 4, 16);
      const guardian = await bc.treasury('f1-b-guardian');
      const oracle = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: guardian.address,
            networkId: NETWORK_ID,
            threshold: 2,
            signers: keys.map((k, i) => ({
              signerId: i,
              xmssRoot: k.root,
              pkSeed: k.pkSeed,
              height: k.height,
            })),
            pools: [{ marketId: 0, address: pool0.address }],
          },
          codes.oracle
        )
      );
      // Deploy right around 0.05 TON storage reserve.
      await oracle.sendDeploy(deployer.getSender(), MIN_STORAGE_RESERVE);
      const preBal = await getBalance(bc, oracle.address);
      expect(preBal).toBeLessThanOrEqual(MIN_STORAGE_RESERVE);
      expect(preBal).toBeGreaterThan(MIN_STORAGE_RESERVE - 10_000_000n);

      const epochTs = bc.now!;
      const root = createHash('sha256').update('f1-oracle-root-b').digest();
      const attach = 800_000_000n;
      const body = buildOracleUpdateEpochBody({
        opId: 11n,
        newEpoch: 1n,
        epochTs,
        epochPriceRoot: root,
        sigs: signOracleUpdate(oracle.address, keys, 1n, epochTs, root, 0),
      });
      const res = await relayer.send({ to: oracle.address, value: attach, body });
      const oracleTx = findTx(res.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH);
      expect(oracleTx).toBeDefined();
      expect(exitCodeOf(oracleTx!)).toBe(0);

      const postBal = await getBalance(bc, oracle.address);
      expect(postBal).toBeGreaterThanOrEqual(preBal);
      expect(postBal).toBeGreaterThanOrEqual(MIN_STORAGE_RESERVE - 1_000_000n);
      expect(postBal).toBeLessThanOrEqual(MIN_STORAGE_RESERVE + 5_000_000n);

      const refundTx = findInternalTxTo(res.transactions, relayer.address, {
        src: oracle.address,
      });
      expect(refundTx).toBeDefined();
      const refund = refundTx.inMessage.info.value.coins as bigint;
      const pushTotal = 25_000_000n;
      expect(refund).toBeGreaterThan(attach - pushTotal - 150_000_000n);
      expect(refund).toBeLessThanOrEqual(attach - pushTotal);
      expect((await oracle.getEpochState()).epochId).toBe(1n);
    });
  });

  // ----------------------------------------------------------
  // F-01 GuardianTimelock — prefund preservation & excess refunds
  // ----------------------------------------------------------
  describe('F-01 GuardianTimelock prefund preservation and excess refunds', () => {
    async function deployGovTarget(bc: Blockchain, deployer: Treasury, label: string) {
      const targetData = beginCell().storeBit(false).storeUint(0, 32).storeUint(0, 32).endCell();
      const targetAddr = contractAddress(0, { code: codes.govTarget, data: targetData });
      await deployer.send({
        to: targetAddr,
        value: 200_000_000n,
        init: { code: codes.govTarget, data: targetData },
      });
      return { targetAddr, view: bc.openContract(new GovTargetView(targetAddr)) };
    }

    function signGovPayload(
      guardianAddr: Address,
      keys: ReturnType<typeof makeKeys>,
      payloadHash: Buffer,
      leafIdx: number,
      validUntil: number
    ): QuorumSigEntry[] {
      return keys.map((k, signerId) => ({
        signerId,
        signature: k.sign(
          leafIdx,
          validUntil,
          computeMsgHashForAddress(guardianAddr, NETWORK_ID, leafIdx, validUntil, payloadHash)
        ),
      }));
    }

    it('prefunded Guardian preserves prefund on OP_GOV_PAUSE_NOW and OP_GOV_EXECUTE and refunds caller excess', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f1-gov-a-deployer');
      const relayer = await bc.treasury('f1-gov-a-relayer');
      const pauseTarget = await bc.treasury('f1-gov-a-pause-target');
      const keys = makeKeys('f1-gov-a', 2, 4, 16);
      const { targetAddr, view } = await deployGovTarget(bc, deployer, 'f1-gov-a-target');

      const guardian = bc.openContract(
        GuardianTimelock.createFromConfig(
          {
            networkId: NETWORK_ID,
            threshold: 2,
            delaySec: DEFAULT_TIMELOCK_DELAY,
            signers: keys.map((k, i) => ({
              signerId: i,
              xmssRoot: k.root,
              pkSeed: k.pkSeed,
              height: k.height,
            })),
          },
          codes.guardian
        )
      );
      await guardian.sendDeploy(deployer.getSender(), 100_000_000n);
      await topUpTo(bc, deployer, guardian.address, 1_000_000_000n);
      const prePauseBal = await getBalance(bc, guardian.address);
      expect(prePauseBal).toBeGreaterThanOrEqual(950_000_000n);

      // ---- OP_GOV_PAUSE_NOW ----
      const pauseAttach = 700_000_000n;
      const pauseSigs = signGovPayload(
        guardian.address,
        keys,
        hashGovPausePayload(1n, pauseTarget.address),
        0,
        bc.now! + 600
      );
      const pauseRes = await guardian.sendPauseNow(
        relayer.getSender(),
        pauseAttach,
        1n,
        pauseTarget.address,
        pauseSigs
      );
      const pauseTx = findTx(pauseRes.transactions, guardian.address, Opcodes.GOV_PAUSE_NOW);
      expect(pauseTx).toBeDefined();
      expect(exitCodeOf(pauseTx!)).toBe(0);
      const pauseDelivered = findTx(pauseRes.transactions, pauseTarget.address);
      expect(pauseDelivered).toBeDefined();
      expect(opcodeOf(pauseDelivered)).toBe(Opcodes.POOL_SET_PAUSE);

      const postPauseBal = await getBalance(bc, guardian.address);
      expect(postPauseBal).toBeGreaterThanOrEqual(prePauseBal);
      expect(postPauseBal).toBeLessThanOrEqual(prePauseBal + 2_000_000n);
      const pauseRefundTx = findInternalTxTo(pauseRes.transactions, relayer.address, {
        src: guardian.address,
      });
      expect(pauseRefundTx).toBeDefined();
      const pauseRefund = pauseRefundTx.inMessage.info.value.coins as bigint;
      expect(pauseRefund).toBeGreaterThan(450_000_000n);
      expect(pauseRefund).toBeLessThanOrEqual(pauseAttach - 50_000_000n);

      // ---- OP_GOV_EXECUTE with normal valueCoins=0 ----
      const payload = beginCell().storeUint(0x02, 32).endCell();
      const queueAttach = 700_000_000n;
      const qHash = hashGovQueuePayload({
        opId: 2n,
        target: targetAddr,
        valueCoins: 0n,
        delayOverride: 0,
        opPayload: payload,
      });
      const queueRes = await guardian.sendQueue(relayer.getSender(), queueAttach, {
        opId: 2n,
        target: targetAddr,
        valueCoins: 0n,
        delayOverride: 0,
        opPayload: payload,
        sigs: signGovPayload(guardian.address, keys, qHash, 1, bc.now! + 600),
      });
      expect(
        exitCodeOf(findTx(queueRes.transactions, guardian.address, Opcodes.GOV_QUEUE)!)
      ).toBe(0);
      const txId = (await guardian.getGovState()).nextTxId - 1n;
      const qi = await guardian.getQueuedTx(txId);
      expect(qi.found).toBe(true);
      expect(qi.eta).toBe(bc.now! + DEFAULT_TIMELOCK_DELAY);

      await topUpTo(bc, deployer, guardian.address, 1_000_000_000n);
      const preExecBal = await getBalance(bc, guardian.address);
      expect(preExecBal).toBeGreaterThanOrEqual(950_000_000n);

      bc.now = qi.eta + 5;
      const execAttach = 150_000_000n;
      const execRes = await relayer.send({
        to: guardian.address,
        value: execAttach,
        body: buildGovExecuteBody(3n, txId),
      });
      const execTx = findTx(execRes.transactions, guardian.address, Opcodes.GOV_EXECUTE);
      expect(execTx).toBeDefined();
      expect(exitCodeOf(execTx!)).toBe(0);
      const targetTx = findTx(execRes.transactions, targetAddr);
      expect(targetTx).toBeDefined();
      expect(exitCodeOf(targetTx!)).toBe(0);
      expect(await view.getCounter()).toBe(1);
      expect((await guardian.getQueuedTx(txId)).executed).toBe(true);

      const postExecBal = await getBalance(bc, guardian.address);
      // Allow tiny storage-rent deduction for the 1-day timelock advance; prefund is otherwise untouched.
      expect(postExecBal).toBeGreaterThanOrEqual(preExecBal - 2_000_000n);
      expect(postExecBal).toBeLessThanOrEqual(preExecBal + 2_000_000n);
      const execRefundTx = findInternalTxTo(execRes.transactions, relayer.address, {
        src: guardian.address,
      });
      expect(execRefundTx).toBeDefined();
      const execRefund = execRefundTx.inMessage.info.value.coins as bigint;
      expect(execRefund).toBeGreaterThan(50_000_000n);
      expect(execRefund).toBeLessThanOrEqual(execAttach - 50_000_000n);
    });

    it('at MIN_STORAGE_RESERVE refunds excess change on both OP_GOV_PAUSE_NOW and OP_GOV_EXECUTE', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f1-gov-b-deployer');
      const relayer = await bc.treasury('f1-gov-b-relayer');
      const pauseTarget = await bc.treasury('f1-gov-b-pause-target');
      const keys = makeKeys('f1-gov-b', 2, 4, 16);
      const { targetAddr, view } = await deployGovTarget(bc, deployer, 'f1-gov-b-target');

      const payload = beginCell().storeUint(0x02, 32).endCell();
      const data = buildGuardianDataWithQueue({
        networkId: NETWORK_ID,
        delaySec: DEFAULT_TIMELOCK_DELAY,
        keys,
        target: targetAddr,
        payload,
        eta: BASE_NOW,
        valueCoins: 0n,
        nextTxId: 2n,
      });
      const init = { code: codes.guardian, data };
      const guardianAddr = contractAddress(0, init);
      const guardian = bc.openContract(new GuardianTimelock(guardianAddr, init));
      await deployer.send({ to: guardianAddr, value: MIN_STORAGE_RESERVE, init });
      const preBal = await getBalance(bc, guardian.address);
      expect(preBal).toBeLessThanOrEqual(MIN_STORAGE_RESERVE);
      expect(preBal).toBeGreaterThan(MIN_STORAGE_RESERVE - 10_000_000n);

      // ---- OP_GOV_PAUSE_NOW at MIN_STORAGE_RESERVE ----
      const pauseAttach = 700_000_000n;
      const pauseRes = await guardian.sendPauseNow(
        relayer.getSender(),
        pauseAttach,
        1n,
        pauseTarget.address,
        signGovPayload(
          guardian.address,
          keys,
          hashGovPausePayload(1n, pauseTarget.address),
          0,
          bc.now! + 600
        )
      );
      expect(
        exitCodeOf(findTx(pauseRes.transactions, guardian.address, Opcodes.GOV_PAUSE_NOW)!)
      ).toBe(0);
      const pauseRefundTx = findInternalTxTo(pauseRes.transactions, relayer.address, {
        src: guardian.address,
      });
      expect(pauseRefundTx).toBeDefined();
      const pauseRefund = pauseRefundTx.inMessage.info.value.coins as bigint;
      expect(pauseRefund).toBeGreaterThan(pauseAttach - 50_000_000n - 150_000_000n);
      expect(pauseRefund).toBeLessThanOrEqual(pauseAttach - 50_000_000n);
      const balAfterPause = await getBalance(bc, guardian.address);
      expect(balAfterPause).toBeGreaterThanOrEqual(preBal);
      expect(balAfterPause).toBeGreaterThanOrEqual(MIN_STORAGE_RESERVE - 1_000_000n);
      expect(balAfterPause).toBeLessThanOrEqual(MIN_STORAGE_RESERVE + 5_000_000n);

      // ---- OP_GOV_EXECUTE at MIN_STORAGE_RESERVE ----
      const execAttach = 150_000_000n;
      const execRes = await relayer.send({
        to: guardian.address,
        value: execAttach,
        body: buildGovExecuteBody(2n, 1n),
      });
      const execTx = findTx(execRes.transactions, guardian.address, Opcodes.GOV_EXECUTE);
      expect(execTx).toBeDefined();
      expect(exitCodeOf(execTx!)).toBe(0);
      const targetTx = findTx(execRes.transactions, targetAddr);
      expect(targetTx).toBeDefined();
      expect(exitCodeOf(targetTx!)).toBe(0);
      expect(await view.getCounter()).toBe(1);
      expect((await guardian.getQueuedTx(1n)).executed).toBe(true);

      const execRefundTx = findInternalTxTo(execRes.transactions, relayer.address, {
        src: guardian.address,
      });
      expect(execRefundTx).toBeDefined();
      const execRefund = execRefundTx.inMessage.info.value.coins as bigint;
      expect(execRefund).toBeGreaterThan(execAttach - 50_000_000n - 50_000_000n);
      expect(execRefund).toBeLessThanOrEqual(execAttach - 50_000_000n);
      const balAfterExec = await getBalance(bc, guardian.address);
      expect(balAfterExec).toBeGreaterThanOrEqual(balAfterPause);
      expect(balAfterExec).toBeGreaterThanOrEqual(MIN_STORAGE_RESERVE - 1_000_000n);
    });

    it('prefunded OP_GOV_EXECUTE with valueCoins>0 draws only shortfall from prefund and refunds unspent caller gas', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f1-gov-c-deployer');
      const relayer = await bc.treasury('f1-gov-c-relayer');
      const keys = makeKeys('f1-gov-c', 2, 4, 16);
      const { targetAddr, view } = await deployGovTarget(bc, deployer, 'f1-gov-c-target');

      const guardian = bc.openContract(
        GuardianTimelock.createFromConfig(
          {
            networkId: NETWORK_ID,
            threshold: 2,
            delaySec: DEFAULT_TIMELOCK_DELAY,
            signers: keys.map((k, i) => ({
              signerId: i,
              xmssRoot: k.root,
              pkSeed: k.pkSeed,
              height: k.height,
            })),
          },
          codes.guardian
        )
      );
      await guardian.sendDeploy(deployer.getSender(), 100_000_000n);

      const targetPayload = beginCell().storeUint(0x02, 32).endCell();
      const valueCoins = 500_000_000n;
      const qHash = hashGovQueuePayload({
        opId: 2n,
        target: targetAddr,
        valueCoins,
        delayOverride: 0,
        opPayload: targetPayload,
      });
      const queueRes = await guardian.sendQueue(relayer.getSender(), 700_000_000n, {
        opId: 2n,
        target: targetAddr,
        valueCoins,
        delayOverride: 0,
        opPayload: targetPayload,
        sigs: signGovPayload(guardian.address, keys, qHash, 0, bc.now! + 600),
      });
      expect(
        exitCodeOf(findTx(queueRes.transactions, guardian.address, Opcodes.GOV_QUEUE)!)
      ).toBe(0);
      const txId = (await guardian.getGovState()).nextTxId - 1n;
      const qi = await guardian.getQueuedTx(txId);
      expect(qi.found).toBe(true);
      expect(qi.valueCoins).toBe(valueCoins);

      await topUpTo(bc, deployer, guardian.address, 2_000_000_000n);
      const preBal = await getBalance(bc, guardian.address);
      expect(preBal).toBeGreaterThanOrEqual(1_980_000_000n);

      bc.now = qi.eta + 5;
      const execAttach = 150_000_000n;
      const execRes = await relayer.send({
        to: guardian.address,
        value: execAttach,
        body: buildGovExecuteBody(3n, txId),
      });
      const execTx = findTx(execRes.transactions, guardian.address, Opcodes.GOV_EXECUTE);
      expect(execTx).toBeDefined();
      expect(exitCodeOf(execTx!)).toBe(0);
      const targetTx = findTx(execRes.transactions, targetAddr, 0x02);
      expect(targetTx).toBeDefined();
      expect(exitCodeOf(targetTx!)).toBe(0);
      const delivered = targetTx.inMessage.info.value.coins as bigint;
      // Guardian sends q.valueCoins = 0.5 TON to the target (mode-0 message value net of protocol fee).
      expect(delivered).toBeGreaterThan(498_000_000n);
      expect(delivered).toBeLessThanOrEqual(valueCoins);
      expect(await view.getCounter()).toBe(1);
      expect((await guardian.getQueuedTx(txId)).executed).toBe(true);

      // Guardian only spent the shortfall from its 2.0 TON prefund: remaining balance
      // stays well above MIN_STORAGE_RESERVE (>= 1.5 TON).
      const postBal = await getBalance(bc, guardian.address);
      // Caller attach covers its 0.15 TON (minus 0.08 TON base budget); the remaining
      // 0.43 TON shortfall comes from prefund, leaving ~1.57 TON of the 2.0 TON prefund.
      expect(postBal).toBeGreaterThanOrEqual(preBal - 430_000_000n - 2_000_000n);
      expect(postBal).toBeLessThanOrEqual(preBal - 430_000_000n + 2_000_000n);
      expect(postBal).toBeGreaterThan(1_500_000_000n);
      expect(postBal).toBeGreaterThan(MIN_STORAGE_RESERVE);

      const refundTx = findInternalTxTo(execRes.transactions, relayer.address, {
        src: guardian.address,
      });
      expect(refundTx).toBeDefined();
      const refund = refundTx.inMessage.info.value.coins as bigint;
      expect(refund).toBeGreaterThan(0n);
      expect(refund).toBeLessThanOrEqual(execAttach);
    });
  });

  // ----------------------------------------------------------
  // F-03 computeIrmAccrual 50-year / 1000% APR & chunked golden
  // ----------------------------------------------------------
  describe('F-03 computeIrmAccrual overflow-safe 50-year saturation and STEP_4_RAY golden vectors', () => {
    async function deployBench(bc: Blockchain, deployer: Treasury) {
      const emptySlots = beginCell()
        .storeUint(0, 16)
        .storeUint(0, 64)
        .storeUint(0, 16)
        .storeUint(0, 64)
        .storeUint(0, 16)
        .storeUint(0, 64)
        .storeUint(0, 16)
        .storeUint(0, 64)
        .endCell();
      const data = beginCell()
        .storeUint(0, 256)
        .storeUint(0, 256)
        .storeUint(12, 8)
        .storeUint(0, 256)
        .storeUint(0, 32)
        .storeRef(emptySlots)
        .endCell();
      const addr = contractAddress(0, { code: codes.bench, data });
      const bench = bc.openContract(new BenchView(addr, { code: codes.bench, data }));
      await deployer.send({
        to: addr,
        value: 1_000_000_000n,
        init: { code: codes.bench, data },
      });
      return bench;
    }

    it('50-year idle period at 1000% APR saturates at MAX_UINT128 with exitCode 0 (BenchHarness + pool accrual)', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f3-deployer');
      const bench = await deployBench(bc, deployer);

      const dt50y = 50n * 365n * 86400n;
      const reserveFactor = WAD / 10n;
      const args = [
        2n, // totalSupply
        1n, // totalBorrow (u == uStar == 50%)
        10n * WAD, // rStarWad
        dt50y,
        WAD / 2n,
        2n * WAD,
        3n * WAD,
        2n * WAD,
        WAD / 5n,
        0n,
        10n * WAD,
        0n,
        10n * WAD,
        reserveFactor,
      ];
      const ref = computeIrmAccrualRef(
        args[0],
        args[1],
        args[2],
        args[3],
        args[4],
        args[5],
        args[6],
        args[7],
        args[8],
        args[9],
        args[10],
        args[11],
        args[12],
        args[13]
      );
      expect(ref.deltaBorrow).toBe(MAX_UINT128);
      expect(ref.deltaReserve).toBe(mulDivFloor(MAX_UINT128, reserveFactor, WAD));
      const got = await bench.getIrm(args);
      expect(got).toEqual([
        ref.newRStar,
        ref.avgRate,
        ref.instRate,
        ref.deltaBorrow,
        ref.deltaReserve,
      ]);
      expect(got[0]).toBe(10n * WAD);
      expect(got[1]).toBe(10n * WAD);
      expect(got[2]).toBe(10n * WAD);
      expect(got[3]).toBe(MAX_UINT128);
      expect(got[4]).toBe(MAX_UINT128 / 10n);

      // Real transaction path: pool accrual over 50 years idle at rMaxWad = 1000% APR.
      const guardian = await bc.treasury('f3-guardian');
      const oracle = await bc.treasury('f3-oracle');
      const market: MarketConfig = { ...MARKET_TON_USDT, rMaxWad: 10n * WAD };
      const data = buildPoolDataWithLedgers({
        market,
        guardianAddr: guardian.address,
        oracleAddr: oracle.address,
        deployerAddr: deployer.address,
        userPosCode: codes.govTarget,
        lastAccrualTs: BASE_NOW,
        rStarWad: 800_000_000_000_000_000n,
        sTotal: 1_000_000_000_000n,
        bTotal: 1_000_000_000_000n,
        rReserve: 0n,
      });
      const init = { code: codes.pool, data };
      const poolAddr = contractAddress(0, init);
      const pool = bc.openContract(new IsolatedPool(poolAddr, init));
      await pool.sendDeploy(deployer.getSender(), 300_000_000n);
      // Fund enough TON to cover 50 years of storage rent in the sandbox.
      await topUpTo(bc, deployer, pool.address, 100_000_000_000_000n);
      bc.now = BASE_NOW + Number(dt50y);

      const updateRes = await pool.sendUpdateParams(guardian.getSender(), 50_000_000n, {
        opId: 77n,
        lltvWad: market.lltvWad,
        hfTargetWad: market.hfTargetWad,
        hfCritWad: market.hfCritWad,
        lifMinWad: market.lifMinWad,
        lifMaxWad: market.lifMaxWad,
        reserveFactorWad: market.reserveFactorWad,
      });
      const updateTx = findTx(updateRes.transactions, pool.address, Opcodes.POOL_UPDATE_PARAMS);
      expect(updateTx).toBeDefined();
      expect(exitCodeOf(updateTx!)).toBe(0);

      const post = await pool.getPoolState();
      const satReserve = mulDivFloor(MAX_UINT128, reserveFactor, WAD);
      // deltaBorrow saturates at MAX_UINT128; net supply accrual is deltaBorrow - deltaReserve,
      // both clamped to uint128 without wrapping/overflow.
      expect(post.bTotal).toBe(MAX_UINT128);
      expect(post.sTotal).toBe(minBig(1_000_000_000_000n + MAX_UINT128 - satReserve, MAX_UINT128));
      expect(post.rReserve).toBe(satReserve);
      expect(post.sTotal).toBeLessThanOrEqual(MAX_UINT128);
      expect(post.rReserve).toBeLessThanOrEqual(MAX_UINT128);
      const irm = await pool.getIrmState();
      expect(irm.lastAccrualTs).toBe(BASE_NOW + Number(dt50y));
      expect(irm.rStarWad).toBe(800_000_000_000_000_000n);
    });

    it('matches Rust STEP_4_RAY powRay formula exactly for k=1..22 and rem>0', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f3-golden-deployer');
      const bench = await deployBench(bc, deployer);

      const reserveFactor = WAD / 10n;
      const callRef = (dt: bigint) =>
        computeIrmAccrualRef(
          2n,
          1n,
          WAD,
          dt,
          WAD / 2n,
          2n * WAD,
          3n * WAD,
          2n * WAD,
          WAD / 5n,
          0n,
          10n * WAD,
          0n,
          10n * WAD,
          reserveFactor
        );
      const callChain = (dt: bigint) =>
        bench.getIrm([
          2n,
          1n,
          WAD,
          dt,
          WAD / 2n,
          2n * WAD,
          3n * WAD,
          2n * WAD,
          WAD / 5n,
          0n,
          10n * WAD,
          0n,
          10n * WAD,
          reserveFactor,
        ]);
      const expectResult = async (dt: bigint) => {
        const ref = callRef(dt);
        const got = await callChain(dt);
        expect(got).toEqual([
          ref.newRStar,
          ref.avgRate,
          ref.instRate,
          ref.deltaBorrow,
          ref.deltaReserve,
        ]);
        return got;
      };

      for (let k = 1; k <= 22; k++) {
        const dtExact = BigInt(k) * 4n * SECONDS_PER_YEAR;
        const exact = await expectResult(dtExact);
        expect(exact[1]).toBe(WAD);
        expect(exact[2]).toBe(WAD);

        const dtRem = dtExact + SECONDS_PER_YEAR; // remainder == RAY
        const withRem = await expectResult(dtRem);
        expect(withRem[1]).toBe(WAD);
        expect(withRem[2]).toBe(WAD);
      }

      // Cross-check explicit Rust golden vectors.
      const g1 = await expectResult(4n * SECONDS_PER_YEAR);
      expect(g1[3]).toBe(53n);
      expect(g1[4]).toBe(5n);
      const g22 = await expectResult(22n * 4n * SECONDS_PER_YEAR);
      expect(g22[3]).toBe(165163625507995912746796853097512233403n);
      expect(g22[4]).toBe(16516362550799591274679685309751223340n);
      const g22RemHalf = await expectResult(22n * 4n * SECONDS_PER_YEAR + SECONDS_PER_YEAR / 2n);
      expect(g22RemHalf[3]).toBe(272308782520983119779548806095862238006n);
      expect(g22RemHalf[4]).toBe(27230878252098311977954880609586223800n);
      const g10Rem = await expectResult(10n * 4n * SECONDS_PER_YEAR + SECONDS_PER_YEAR);
      expect(g10Rem[3]).toBe(639843493545191324n);
      expect(g10Rem[4]).toBe(63984349354519132n);
      const g23 = await expectResult(23n * 4n * SECONDS_PER_YEAR);
      expect(g23[3]).toBe(MAX_UINT128);
      expect(g23[4]).toBe(mulDivFloor(MAX_UINT128, reserveFactor, WAD));
    });

    it('non-chunked computeIrmAccrual (xRay <= 4*RAY) saturates deltaBorrow at MAX_UINT128 matching Rust', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f3-nonchunk-deployer');
      const bench = await deployBench(bc, deployer);

      const reserveFactor = WAD / 10n;
      const args = [
        MAX_UINT128, // totalSupply
        MAX_UINT128, // totalBorrow
        WAD, // rStarWad
        SECONDS_PER_YEAR, // dtSec: xRay == avgRate * RAY_PER_WAD
        WAD / 2n,
        2n * WAD,
        3n * WAD,
        2n * WAD,
        WAD / 5n,
        0n,
        10n * WAD,
        0n,
        10n * WAD,
        reserveFactor,
      ];
      const ref = computeIrmAccrualRef(
        args[0],
        args[1],
        args[2],
        args[3],
        args[4],
        args[5],
        args[6],
        args[7],
        args[8],
        args[9],
        args[10],
        args[11],
        args[12],
        args[13]
      );
      const xRay = mulDivFloor(ref.avgRate * RAY_PER_WAD, SECONDS_PER_YEAR, SECONDS_PER_YEAR);
      expect(xRay).toBeLessThanOrEqual(MAX_EXP_INPUT_RAY);
      expect(ref.deltaBorrow).toBe(MAX_UINT128);
      expect(ref.deltaReserve).toBe(mulDivFloor(MAX_UINT128, reserveFactor, WAD));

      const got = await bench.getIrm(args);
      expect(got).toEqual([
        ref.newRStar,
        ref.avgRate,
        ref.instRate,
        ref.deltaBorrow,
        ref.deltaReserve,
      ]);
      expect(got[3]).toBe(MAX_UINT128);
      expect(got[4]).toBe(mulDivFloor(MAX_UINT128, reserveFactor, WAD));
    });
  });

  // ----------------------------------------------------------
  // F-04 wton_master burn excess refund & zero prefund sweep
  // ----------------------------------------------------------
  describe('F-04 wton_master burn excess gas refund and prefund preservation', () => {
    it('burn with 0.50 TON attached refunds excess via OP_JETTON_EXCESSES, delivers exact mintAmount, and preserves prefund', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f4-deployer');
      const user = await bc.treasury('f4-user');
      const burnRecipient = await bc.treasury('f4-burn-recipient');

      const master = bc.openContract(
        WtonMaster.createFromConfig(
          { content: buildWtonMasterContentCell(), walletCode: codes.wtonWallet },
          codes.wtonMaster
        )
      );
      await master.sendDeploy(deployer.getSender(), 100_000_000n);

      const mintAmount = 200_000_000n;
      const wrapRes = await master.sendWrap(user.getSender(), 500_000_000n, {
        queryId: 1n,
        recipient: user.address,
        mintAmount,
      });
      expect(
        exitCodeOf(findTx(wrapRes.transactions, master.address, Opcodes.WTON_WRAP)!)
      ).toBe(0);

      // Add prefund above strict 1:1 backing + MIN_STORAGE_RESERVE.
      await topUpTo(bc, deployer, master.address, 1_000_000_000n);
      const preBal = await getBalance(bc, master.address);
      const supplyBefore = (await master.getJettonData()).totalSupply;
      expect(supplyBefore).toBe(mintAmount);
      expect(preBal - supplyBefore - MIN_STORAGE_RESERVE).toBeGreaterThan(500_000_000n);
      const prefundBefore = preBal - supplyBefore - MIN_STORAGE_RESERVE;

      const userWalletAddr = deriveWtonWalletAddress(user.address, master.address, codes.wtonWallet);
      const wallet = bc.openContract(WtonWallet.createFromAddress(userWalletAddr));
      const burnQueryId = 4242n;
      const burnAttach = 500_000_000n;
      const burnRes = await wallet.sendBurn(user.getSender(), burnAttach, {
        queryId: burnQueryId,
        amount: mintAmount,
        responseDestination: burnRecipient.address,
      });
      expect(
        exitCodeOf(findTx(burnRes.transactions, userWalletAddr, Opcodes.JETTON_BURN)!)
      ).toBe(0);
      const notifTx = findTx(
        burnRes.transactions,
        master.address,
        Opcodes.JETTON_BURN_NOTIFICATION
      );
      expect(notifTx).toBeDefined();
      expect(exitCodeOf(notifTx!)).toBe(0);
      const notifInValue = notifTx.inMessage.info.value.coins as bigint;
      expect(notifInValue).toBeGreaterThan(300_000_000n);
      expect((await master.getJettonData()).totalSupply).toBe(0n);

      const recipientHash = addrHashBigInt(burnRecipient.address);
      const toRecipient = burnRes.transactions.filter((tx: any) => {
        if (tx.address !== recipientHash) return false;
        const info = tx.inMessage?.info;
        if (info?.type !== 'internal') return false;
        return (info.src as Address).equals(master.address);
      });
      // Exact 1:1 native TON unlock.
      const unlockTx = toRecipient.find((tx: any) => {
        const body = tx.inMessage?.body;
        return !body || body.beginParse().remainingBits === 0;
      });
      expect(unlockTx).toBeDefined();
      expect((unlockTx!.inMessage!.info as any).value.coins as bigint).toBe(mintAmount);
      // Excess attached gas refunded via OP_JETTON_EXCESSES with matching queryId.
      const excessTx = toRecipient.find(
        (tx: any) => opcodeOf(tx) === Opcodes.JETTON_EXCESSES
      );
      expect(excessTx).toBeDefined();
      const es = excessTx!.inMessage!.body.beginParse();
      es.loadUint(32);
      expect(es.loadUintBig(64)).toBe(burnQueryId);
      const excessValue = (excessTx!.inMessage!.info as any).value.coins as bigint;
      expect(excessValue).toBeGreaterThan(300_000_000n);
      expect(excessValue).toBeLessThanOrEqual(notifInValue);

      // Pre-funded TON above backing + storage reserve is completely intact
      // (zero prefund sweep): final balance == preBal - mintAmount.
      const postBal = await getBalance(bc, master.address);
      expect(postBal).toBe(preBal - mintAmount);
      const prefundAfter = postBal - MIN_STORAGE_RESERVE;
      expect(prefundAfter).toBe(prefundBefore);
    });
  });

  // ----------------------------------------------------------
  // F-05 wton_wallet internal_transfer gas guard & first-deploy wrap
  // ----------------------------------------------------------
  describe('F-05 wton_wallet internal_transfer gas guard and first-time deploy wrap', () => {
    it('direct OP_JETTON_INTERNAL_TRANSFER with forwardTonAmount leaving remaining<0 throws ERR_INSUFFICIENT_GAS (206) before notifying', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f5a-deployer');
      const user = await bc.treasury('f5a-user');
      const master = bc.openContract(
        WtonMaster.createFromConfig(
          { content: buildWtonMasterContentCell(), walletCode: codes.wtonWallet },
          codes.wtonMaster
        )
      );
      await master.sendDeploy(deployer.getSender(), 100_000_000n);
      const walletAddr = deriveWtonWalletAddress(user.address, master.address, codes.wtonWallet);
      const wallet = bc.openContract(WtonWallet.createFromAddress(walletAddr));
      const walletInit = wtonWalletInitData(user.address, master.address, codes.wtonWallet);
      await deployer.send({
        to: walletAddr,
        value: 100_000_000n,
        init: { code: codes.wtonWallet, data: walletInit },
        body: beginCell().endCell(),
      });
      expect((await wallet.getWalletData()).balance).toBe(0n);

      // Attach exactly MIN_OP_GAS_WTON_INTERNAL (0.02 TON) with forwardTonAmount 0.01 TON.
      // remaining = 0.02 - storageFee(0) - GAS_CONSUMPTION(0.015) - 0.01 - fwdFee < 0.
      const internalBody = beginCell()
        .storeUint(Opcodes.JETTON_INTERNAL_TRANSFER, 32)
        .storeUint(555n, 64)
        .storeCoins(1_000_000n)
        .storeAddress(user.address)
        .storeAddress(user.address)
        .storeCoins(10_000_000n)
        .storeBit(false) // empty forward payload slice
        .endCell();
      const res = await sendRawIsolated(
        bc,
        master.address,
        walletAddr,
        20_000_000n,
        internalBody
      );
      const tx = findTx(res.transactions, walletAddr, Opcodes.JETTON_INTERNAL_TRANSFER);
      expect(tx).toBeDefined();
      expect(exitCodeOf(tx!)).toBe(ErrorCodes.ERR_INSUFFICIENT_GAS);
      expect(tx!.description.computePhase.exitCode).toBe(206);
      // No OP_JETTON_TRANSFER_NOTIFICATION emitted anywhere.
      expect(
        res.transactions.some(
          (t: any) => opcodeOf(t) === Opcodes.JETTON_TRANSFER_NOTIFICATION
        )
      ).toBe(false);
      // Storage balance rolled back (no mint/credit).
      expect((await wallet.getWalletData()).balance).toBe(0n);
    });

    it('first-time wallet deploy wrap with non-trivial forward payload and exact 0.05 TON reserve delivers OP_JETTON_TRANSFER_NOTIFICATION', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f5b-deployer');
      const user = await bc.treasury('f5b-user');
      const master = bc.openContract(
        WtonMaster.createFromConfig(
          { content: buildWtonMasterContentCell(), walletCode: codes.wtonWallet },
          codes.wtonMaster
        )
      );
      await master.sendDeploy(deployer.getSender(), 100_000_000n);
      const masterPreBal = await getBalance(bc, master.address);

      const leaf = beginCell()
        .storeUint(0x41454749, 32)
        .storeUint(0x53415544, 32)
        .storeBuffer(Buffer.alloc(32, 0xab))
        .endCell();
      const mid = beginCell()
        .storeUint(SubOps.SUPPLY, 8)
        .storeUint(88n, 64)
        .storeAddress(user.address)
        .storeRef(leaf)
        .endCell();
      const forwardPayload = beginCell()
        .storeUint(0x1122334455667788n, 64)
        .storeUint(42, 32)
        .storeRef(mid)
        .endCell();

      const mintAmount = 200_000_000n;
      const forwardTonAmount = 150_000_000n;
      const attach = mintAmount + forwardTonAmount + 50_000_000n; // exact WTON_WRAP_GAS_RESERVE margin
      const queryId = 777n;
      const wrapRes = await master.sendWrap(user.getSender(), attach, {
        queryId,
        recipient: user.address,
        mintAmount,
        forwardTonAmount,
        forwardPayload,
      });
      const wrapTx = findTx(wrapRes.transactions, master.address, Opcodes.WTON_WRAP);
      expect(wrapTx).toBeDefined();
      expect(exitCodeOf(wrapTx!)).toBe(0);

      const walletAddr = deriveWtonWalletAddress(user.address, master.address, codes.wtonWallet);
      const wallet = bc.openContract(WtonWallet.createFromAddress(walletAddr));
      const wd = await wallet.getWalletData();
      expect(wd.balance).toBe(mintAmount);
      expect(wd.owner.equals(user.address)).toBe(true);
      expect(wd.master.equals(master.address)).toBe(true);
      expect((await master.getJettonData()).totalSupply).toBe(mintAmount);
      expect(await getBalance(bc, master.address)).toBe(masterPreBal + mintAmount);

      const notifTx = findInternalTxTo(wrapRes.transactions, user.address, {
        src: walletAddr,
        op: Opcodes.JETTON_TRANSFER_NOTIFICATION,
      });
      expect(notifTx).toBeDefined();
      expect(exitCodeOf(notifTx!)).toBe(0);
      const ns = notifTx.inMessage.body.beginParse();
      expect(ns.loadUint(32)).toBe(Opcodes.JETTON_TRANSFER_NOTIFICATION);
      expect(ns.loadUintBig(64)).toBe(queryId);
      expect(ns.loadCoins()).toBe(mintAmount);
      expect(ns.loadAddress().equals(user.address)).toBe(true);
      expect(ns.loadBit()).toBe(true);
      const notifiedPayload = ns.loadRef();
      expect(notifiedPayload.hash().equals(forwardPayload.hash())).toBe(true);
      expect(notifTx.inMessage.info.value.coins as bigint).toBe(forwardTonAmount);
    });
  });

  // ----------------------------------------------------------
  // F-06 GuardianTimelock bounced RichBounce wrong workchain
  // ----------------------------------------------------------
  describe('F-06 GuardianTimelock bounce rollback workchain authentication', () => {
    it('rejects bounced RichBounce matching target hash/payload but from wrong workchain wc=-1', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f6-deployer');
      const relayer = await bc.treasury('f6-relayer');
      const keys = makeKeys('f6-gov', 2, 4, 16);
      const targetData = beginCell().storeBit(false).storeUint(0, 32).storeUint(0, 32).endCell();
      const targetAddr = contractAddress(0, { code: codes.govTarget, data: targetData });
      await deployer.send({
        to: targetAddr,
        value: 200_000_000n,
        init: { code: codes.govTarget, data: targetData },
      });
      const view = bc.openContract(new GovTargetView(targetAddr));

      const guardian = bc.openContract(
        GuardianTimelock.createFromConfig(
          {
            networkId: NETWORK_ID,
            threshold: 2,
            delaySec: DEFAULT_TIMELOCK_DELAY,
            signers: keys.map((k, i) => ({
              signerId: i,
              xmssRoot: k.root,
              pkSeed: k.pkSeed,
              height: k.height,
            })),
          },
          codes.guardian
        )
      );
      await guardian.sendDeploy(deployer.getSender(), 200_000_000n);

      const signSigs = (payloadHash: Buffer, leafIdx: number) => {
        const validUntil = bc.now! + 600;
        return keys.map((k, signerId) => ({
          signerId,
          signature: k.sign(
            leafIdx,
            validUntil,
            computeMsgHashForAddress(
              guardian.address,
              NETWORK_ID,
              leafIdx,
              validUntil,
              payloadHash
            )
          ),
        }));
      };

      const payload = beginCell().storeUint(0x02, 32).endCell();
      const qHash = hashGovQueuePayload({
        opId: 20n,
        target: targetAddr,
        valueCoins: 0n,
        delayOverride: 0,
        opPayload: payload,
      });
      const queueRes = await guardian.sendQueue(relayer.getSender(), 700_000_000n, {
        opId: 20n,
        target: targetAddr,
        valueCoins: 0n,
        delayOverride: 0,
        opPayload: payload,
        sigs: signSigs(qHash, 0),
      });
      expect(
        exitCodeOf(findTx(queueRes.transactions, guardian.address, Opcodes.GOV_QUEUE)!)
      ).toBe(0);
      const txId = (await guardian.getGovState()).nextTxId - 1n;
      const qi = await guardian.getQueuedTx(txId);
      bc.now = qi.eta + 5;

      const execRes = await relayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(21n, txId),
      });
      expect(
        exitCodeOf(findTx(execRes.transactions, guardian.address, Opcodes.GOV_EXECUTE)!)
      ).toBe(0);
      expect(exitCodeOf(findTx(execRes.transactions, targetAddr)!)).toBe(0);
      expect((await guardian.getQueuedTx(txId)).executed).toBe(true);
      expect(await view.getCounter()).toBe(1);

      // Same target hash and payload hash, but source address is in workchain -1.
      const wrongWcTarget = new Address(-1, targetAddr.hash);
      const bounceBody = makeRichBounceBody(qi.payload!);
      const bounceRes = await sendRawIsolated(
        bc,
        wrongWcTarget,
        guardian.address,
        100_000_000n,
        bounceBody,
        { bounced: true }
      );
      const bounceTx = findInternalTxTo(bounceRes.transactions, guardian.address, {
        src: wrongWcTarget,
      });
      expect(bounceTx).toBeDefined();
      expect(exitCodeOf(bounceTx!)).toBe(0);

      // Rollback MUST be rejected: q.executed remains true.
      const after = await guardian.getQueuedTx(txId);
      expect(after.executed).toBe(true);
      expect(after.cancelled).toBe(false);
      expect(await view.getCounter()).toBe(1);
    });
  });

  // ----------------------------------------------------------
  // F-07 isolated_pool withdraw-reserve accrual & cap-key masking
  // ----------------------------------------------------------
  describe('F-07 isolated_pool reserve withdraw accrual timing and cap-key refund masking', () => {
    async function deployPoolWithData(
      bc: Blockchain,
      deployer: Treasury,
      market: MarketConfig,
      guardianAddr: Address,
      oracleAddr: Address,
      data: Cell
    ) {
      const init = { code: codes.pool, data };
      const poolAddr = contractAddress(0, init);
      const pool = bc.openContract(new IsolatedPool(poolAddr, init));
      await pool.sendDeploy(deployer.getSender(), 300_000_000n);
      const loanMaster = new Address(0, Buffer.alloc(32, 0x11));
      const colMaster = new Address(0, Buffer.alloc(32, 0x22));
      const walletCode = codes.wtonWallet;
      const loanJW = deriveJettonWalletAddress({
        owner: pool.address,
        master: loanMaster,
        walletCode,
        hasSilentBounceFlag: true,
        layout: 0,
      });
      const colJW = deriveJettonWalletAddress({
        owner: pool.address,
        master: colMaster,
        walletCode,
        hasSilentBounceFlag: true,
        layout: 0,
      });
      await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
        opId: 1n,
        loanJettonWallet: loanJW,
        colJettonWallet: colJW,
        derivation: packJettonDerivation({
          loanJettonMaster: loanMaster,
          colJettonMaster: colMaster,
          loanWalletCode: walletCode,
          colWalletCode: walletCode,
          hasSilentBounceFlag: true,
          layout: 0,
        }),
      });
      return { pool, poolAddr };
    }

    it('OP_POOL_WITHDRAW_RESERVE accrues IRM before calcReserveCushion so elapsed time makes reserve withdrawable', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f7a-deployer');
      const guardian = await bc.treasury('f7a-guardian');
      const oracle = await bc.treasury('f7a-oracle');
      const treasury = await bc.treasury('f7a-treasury');

      const market = MARKET_TON_USDT;
      const sTotal = 1_100_000_000n;
      const bTotal = 1_000_000_000n;
      const rStarWad = 100_000_000_000_000_000n;
      const data = buildPoolDataWithLedgers({
        market,
        guardianAddr: guardian.address,
        oracleAddr: oracle.address,
        deployerAddr: deployer.address,
        userPosCode: codes.govTarget,
        lastAccrualTs: BASE_NOW,
        rStarWad,
        sTotal,
        bTotal,
        rReserve: 0n,
      });
      const { pool } = await deployPoolWithData(
        bc,
        deployer,
        market,
        guardian.address,
        oracle.address,
        data
      );

      const before = await pool.getPoolState();
      expect(before.rReserve).toBe(0n);
      expect(before.bTotal).toBe(bTotal);
      expect((await pool.getIrmState()).lastAccrualTs).toBe(BASE_NOW);
      expect(await pool.getWithdrawableReserve()).toEqual({ withdrawable: 0n, minCushion: 5_000_000n });

      const dt = 365n * 86400n; // 1 year
      bc.now = BASE_NOW + Number(dt);
      const expected = computeIrmAccrualRef(
        sTotal,
        bTotal,
        rStarWad,
        dt,
        market.uStarWad,
        market.kDWad,
        market.kUWad,
        market.kPWad,
        market.dzMaxWad,
        market.rStarMinWad,
        market.rStarMaxWad,
        market.rMinWad,
        market.rMaxWad,
        market.reserveFactorWad
      );
      expect(expected.deltaBorrow).toBeGreaterThan(0n);
      expect(expected.deltaReserve).toBeGreaterThan(0n);

      const withdrawAmt = 1_000_000n;
      const res = await pool.sendWithdrawReserve(
        guardian.getSender(),
        50_000_000n,
        42n,
        treasury.address,
        withdrawAmt
      );
      const tx = findTx(res.transactions, pool.address, Opcodes.POOL_WITHDRAW_RESERVE);
      expect(tx).toBeDefined();
      expect(exitCodeOf(tx!)).toBe(0);

      const irm = await pool.getIrmState();
      expect(irm.lastAccrualTs).toBe(BASE_NOW + Number(dt));
      const after = await pool.getPoolState();
      // Accrued reserve included before cushion evaluation and before withdrawal debit.
      expect(after.rReserve).toBe(expected.deltaReserve - withdrawAmt);
      expect(after.bTotal).toBe(minBig(bTotal + expected.deltaBorrow, MAX_UINT128));
      expect(after.sTotal).toBe(
        minBig(sTotal + expected.deltaBorrow - expected.deltaReserve, MAX_UINT128)
      );
      const refunds = await pool.getRefundBalances(addrHashBigInt(treasury.address));
      expect(refunds.refundL).toBe(withdrawAmt);
    });

    it('getPendingRefund/getRefundBalances return (0,0) for CAP_SUPPLY_KEY and CAP_COL_KEY even when nonzero caps are set', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f7b-deployer');
      const guardian = await bc.treasury('f7b-guardian');
      const oracle = await bc.treasury('f7b-oracle');

      const maxSupplyCap = 5_000_000_000n;
      const maxColCap = 7_000_000_000n;
      const data = buildPoolDataWithLedgers({
        market: MARKET_TON_USDT,
        guardianAddr: guardian.address,
        oracleAddr: oracle.address,
        deployerAddr: deployer.address,
        userPosCode: codes.govTarget,
        lastAccrualTs: BASE_NOW,
        rStarWad: 100_000_000_000_000_000n,
        sTotal: 0n,
        bTotal: 0n,
        rReserve: 0n,
        initialMaxSupplyCap: maxSupplyCap,
        initialMaxColCap: maxColCap,
      });
      const init = { code: codes.pool, data };
      const poolAddr = contractAddress(0, init);
      const pool = bc.openContract(new IsolatedPool(poolAddr, init));
      await pool.sendDeploy(deployer.getSender(), 300_000_000n);

      const caps = await pool.getCapState();
      expect(caps).toEqual({
        maxSupplyCap,
        maxColCap,
        sunsetMode: false,
      });

      for (const key of [CAP_SUPPLY_KEY, CAP_COL_KEY]) {
        expect(await pool.getPendingRefund(key)).toEqual({ refundL: 0n, refundC: 0n });
        expect(await pool.getRefundBalances(key)).toEqual({ refundL: 0n, refundC: 0n });
      }
    });
  });

  // ----------------------------------------------------------
  // Wave 4 R1-H1 — GuardianTimelock excess refunds when deployed
  // below MIN_STORAGE_RESERVE
  // ----------------------------------------------------------
  describe('Wave 4 R1-H1 GuardianTimelock refunds caller excess below MIN_STORAGE_RESERVE', () => {
    it('refunds caller excess for QUEUE, UNPAUSE, CANCEL, self-target EXECUTE, REGISTER_MARKET, and ROTATE_GUARDIAN', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('w4-gov-a-deployer');
      const relayer = await bc.treasury('w4-gov-a-relayer');
      const cancelTarget = await bc.treasury('w4-gov-a-cancel-target');
      const keys = makeKeys('w4-gov-a', 2, 4, 16);

      const data = buildGuardianDataWithQueue({
        networkId: NETWORK_ID,
        delaySec: DEFAULT_TIMELOCK_DELAY,
        keys,
        target: cancelTarget.address,
        payload: beginCell().storeUint(0x02, 32).endCell(),
        eta: BASE_NOW,
        valueCoins: 0n,
        nextTxId: 2n,
      });
      const init = { code: codes.guardian, data };
      const guardianAddr = contractAddress(0, init);
      const guardian = bc.openContract(new GuardianTimelock(guardianAddr, init));
      await deployer.send({ to: guardianAddr, value: MIN_STORAGE_RESERVE, init });
      const preBal = await getBalance(bc, guardian.address);
      expect(preBal).toBeLessThan(MIN_STORAGE_RESERVE);
      expect(preBal).toBeGreaterThan(MIN_STORAGE_RESERVE - 10_000_000n);

      let nextLeaf = 0;
      const signGov = (payloadHash: Buffer) => {
        const li = nextLeaf++;
        const validUntil = bc.now! + 600;
        return keys.map((k, signerId) => ({
          signerId,
          signature: k.sign(
            li,
            validUntil,
            computeMsgHashForAddress(
              guardian.address,
              NETWORK_ID,
              li,
              validUntil,
              payloadHash
            )
          ),
        }));
      };
      const expectRefund = (res: { transactions: any[] }, minRefund: bigint) => {
        const refundTx = findInternalTxTo(res.transactions, relayer.address, {
          src: guardian.address,
        });
        expect(refundTx).toBeDefined();
        const refund = refundTx!.inMessage.info.value.coins as bigint;
        expect(refund).toBeGreaterThan(minRefund);
        return refund;
      };
      const opAttach = 700_000_000n;

      // 1. OP_GOV_CANCEL
      const cancelSigs = signGov(hashGovCancelPayload(1n, 1n));
      const cancelRes = await guardian.sendCancel(relayer.getSender(), opAttach, 1n, 1n, cancelSigs);
      expect(exitCodeOf(findTx(cancelRes.transactions, guardian.address, Opcodes.GOV_CANCEL)!)).toBe(0);
      expectRefund(cancelRes, 550_000_000n);
      expect((await guardian.getQueuedTx(1n)).cancelled).toBe(true);

      // 2. OP_GOV_QUEUE
      const queueTarget = await bc.treasury('w4-gov-a-queue-target');
      const queuePayload = beginCell().storeUint(0x02, 32).endCell();
      const queueSigs = signGov(
        hashGovQueuePayload({
          opId: 2n,
          target: queueTarget.address,
          valueCoins: 0n,
          delayOverride: 0,
          opPayload: queuePayload,
        })
      );
      const queueRes = await guardian.sendQueue(relayer.getSender(), opAttach, {
        opId: 2n,
        target: queueTarget.address,
        valueCoins: 0n,
        delayOverride: 0,
        opPayload: queuePayload,
        sigs: queueSigs,
      });
      expect(exitCodeOf(findTx(queueRes.transactions, guardian.address, Opcodes.GOV_QUEUE)!)).toBe(0);
      expectRefund(queueRes, 550_000_000n);

      // 3. OP_GOV_UNPAUSE
      const unpauseSigs = signGov(hashGovUnpausePayload(3n, queueTarget.address));
      const unpauseRes = await guardian.sendUnpause(
        relayer.getSender(),
        opAttach,
        3n,
        queueTarget.address,
        unpauseSigs
      );
      expect(
        exitCodeOf(findTx(unpauseRes.transactions, guardian.address, Opcodes.GOV_UNPAUSE)!)
      ).toBe(0);
      expectRefund(unpauseRes, 550_000_000n);

      // 4. OP_GOV_REGISTER_MARKET (enqueues self-target txId 4)
      const registeredPool = new Address(0, Buffer.alloc(32, 0x5a));
      const regSigs = signGov(hashGovRegisterMarketPayload(4n, 0, registeredPool));
      const regRes = await guardian.sendRegisterMarket(
        relayer.getSender(),
        opAttach,
        4n,
        0,
        registeredPool,
        regSigs
      );
      expect(
        exitCodeOf(findTx(regRes.transactions, guardian.address, Opcodes.GOV_REGISTER_MARKET)!)
      ).toBe(0);
      expectRefund(regRes, 550_000_000n);

      // 5. OP_GOV_ROTATE_GUARDIAN (enqueues self-target txId 5)
      const rotActionPayload = beginCell().storeUint(2, 8).endCell();
      const rotOpId = 5n;
      const rotSigs = signGov(
        hashGovRotateGuardianPayload(rotOpId, GOV_ROTATE_SUBOP.SET_THRESHOLD, rotActionPayload)
      );
      const rotBody = buildGovRotateGuardianBody(
        rotOpId,
        GOV_ROTATE_SUBOP.SET_THRESHOLD,
        rotActionPayload,
        rotSigs
      );
      const rotRes = await guardian.sendBody(relayer.getSender(), opAttach, rotBody);
      expect(
        exitCodeOf(findTx(rotRes.transactions, guardian.address, Opcodes.GOV_ROTATE_GUARDIAN)!)
      ).toBe(0);
      expectRefund(rotRes, 550_000_000n);

      // 6. Self-target OP_GOV_EXECUTE (executes queued REGISTER_MARKET txId 4)
      const queuedReg = await guardian.getQueuedTx(4n);
      expect(queuedReg.found).toBe(true);
      expect(queuedReg.target!.equals(guardian.address)).toBe(true);
      bc.now = queuedReg.eta + 5;
      const execAttach = 150_000_000n;
      const execRes = await relayer.send({
        to: guardian.address,
        value: execAttach,
        body: buildGovExecuteBody(6n, 4n),
      });
      const execTx = findTx(execRes.transactions, guardian.address, Opcodes.GOV_EXECUTE);
      expect(execTx).toBeDefined();
      expect(exitCodeOf(execTx!)).toBe(0);
      expect((await guardian.getQueuedTx(4n)).executed).toBe(true);
      const market0 = await guardian.getMarketAddress(0);
      expect(market0).not.toBeNull();
      expect(market0!.equals(registeredPool)).toBe(true);
      const execRefund = expectRefund(execRes, 100_000_000n);
      expect(execRefund).toBeLessThanOrEqual(execAttach);
      const postBal = await getBalance(bc, guardian.address);
      expect(postBal).toBeGreaterThanOrEqual(MIN_STORAGE_RESERVE - 5_000_000n);
    });
  });

  // ----------------------------------------------------------
  // Wave 4 R1-M1 — pre-validated outbound action funding & bounce
  // on action fail
  // ----------------------------------------------------------
  describe('Wave 4 R1-M1 pre-validated outbound funding and bounce on action fail', () => {
    it('rejects underfunded OP_ORACLE_UPDATE_EPOCH (32 registered pools, 0.18 TON attach) with ERR_INSUFFICIENT_GAS and bounces attach', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('w4-oracle-deployer');
      const relayer = await bc.treasury('w4-oracle-relayer');
      const guardian = await bc.treasury('w4-oracle-guardian');
      const keys = makeKeys('w4-oracle', 2, 4, 16);
      const pools = Array.from({ length: 32 }, (_, i) => ({
        marketId: i,
        address: new Address(0, Buffer.alloc(32, i + 1)),
      }));
      const oracle = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: guardian.address,
            networkId: NETWORK_ID,
            threshold: 2,
            signers: keys.map((k, i) => ({
              signerId: i,
              xmssRoot: k.root,
              pkSeed: k.pkSeed,
              height: k.height,
            })),
            pools,
          },
          codes.oracle
        )
      );
      await oracle.sendDeploy(deployer.getSender(), 100_000_000n);
      const preBal = await getBalance(bc, oracle.address);

      const epochTs = bc.now!;
      const root = createHash('sha256').update('w4-oracle-root').digest();
      const validUntil = epochTs + 600;
      const payloadHash = hashOracleEpochPayload(1n, epochTs, root);
      const sigs = keys.map((k, signerId) => ({
        signerId,
        signature: k.sign(
          0,
          validUntil,
          computeMsgHashForAddress(
            oracle.address,
            NETWORK_ID,
            0,
            validUntil,
            payloadHash
          )
        ),
      }));
      const attach = 180_000_000n;
      const body = buildOracleUpdateEpochBody({
        opId: 1n,
        newEpoch: 1n,
        epochTs,
        epochPriceRoot: root,
        sigs,
      });
      const res = await relayer.send({ to: oracle.address, value: attach, body });
      const oracleTx = findTx(res.transactions, oracle.address, Opcodes.ORACLE_UPDATE_EPOCH);
      expect(oracleTx).toBeDefined();
      expect(exitCodeOf(oracleTx!)).toBe(ErrorCodes.ERR_INSUFFICIENT_GAS);
      expect(oracleTx!.description.computePhase.exitCode).toBe(206);

      // State not committed and attach not trapped.
      expect((await oracle.getEpochState()).epochId).toBe(0n);
      const postBal = await getBalance(bc, oracle.address);
      expect(postBal).toBeLessThanOrEqual(preBal);
      const bouncedTx = res.transactions.find(
        (t: any) =>
          t.address === addrHashBigInt(relayer.address) && t.inMessage?.info?.bounced === true
      );
      expect(bouncedTx).toBeDefined();
      const bouncedValue = (bouncedTx!.inMessage!.info as any).value.coins as bigint;
      expect(bouncedValue).toBeGreaterThan(0n);
    });

    it('rejects underfunded external OP_GOV_EXECUTE (5 TON valueCoins, 0.2 TON balance, 0.15 TON attach) with ERR_INSUFFICIENT_GAS and bounces attach', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('w4-exec-deployer');
      const relayer = await bc.treasury('w4-exec-relayer');
      const target = await bc.treasury('w4-exec-target');
      const keys = makeKeys('w4-exec-gov', 2, 4, 16);
      const data = buildGuardianDataWithQueue({
        networkId: NETWORK_ID,
        delaySec: DEFAULT_TIMELOCK_DELAY,
        keys,
        target: target.address,
        payload: beginCell().storeUint(0x02, 32).endCell(),
        eta: BASE_NOW,
        valueCoins: 5_000_000_000n,
        nextTxId: 2n,
      });
      const init = { code: codes.guardian, data };
      const guardianAddr = contractAddress(0, init);
      const guardian = bc.openContract(new GuardianTimelock(guardianAddr, init));
      await deployer.send({ to: guardianAddr, value: 200_000_000n, init });
      const preBal = await getBalance(bc, guardian.address);
      expect(preBal).toBeGreaterThan(150_000_000n);

      const attach = 150_000_000n;
      const res = await relayer.send({
        to: guardian.address,
        value: attach,
        body: buildGovExecuteBody(1n, 1n),
      });
      const execTx = findTx(res.transactions, guardian.address, Opcodes.GOV_EXECUTE);
      expect(execTx).toBeDefined();
      expect(exitCodeOf(execTx!)).toBe(ErrorCodes.ERR_INSUFFICIENT_GAS);
      expect(execTx!.description.computePhase.exitCode).toBe(206);

      // Queued tx remains executable (not marked executed) and attach bounces back.
      expect((await guardian.getQueuedTx(1n)).executed).toBe(false);
      expect(findTx(res.transactions, target.address)).toBeUndefined();
      const postBal = await getBalance(bc, guardian.address);
      expect(postBal).toBeLessThanOrEqual(preBal);
      const bouncedTx = res.transactions.find(
        (t: any) =>
          t.address === addrHashBigInt(relayer.address) && t.inMessage?.info?.bounced === true
      );
      expect(bouncedTx).toBeDefined();
      const bouncedValue = (bouncedTx!.inMessage!.info as any).value.coins as bigint;
      expect(bouncedValue).toBeGreaterThan(0n);
    });
  });

  // ----------------------------------------------------------
  // F-12, F-14 & F-15 regressions
  // ----------------------------------------------------------
  describe('F-12, F-14 & F-15 isolated_pool cash-available cap, claim gas floor, and quarantine symmetry', () => {
    const inlineSliceValue = {
      serialize: (src: Cell, builder: any) => {
        builder.storeSlice(src.beginParse());
      },
      parse: (src: any) => beginCell().storeSlice(src).endCell(),
    };

    function buildPoolDataWithExtraAndAux(params: {
      market: MarketConfig;
      guardianAddr: Address;
      oracleAddr: Address;
      deployerAddr: Address;
      userPosCode: Cell;
      lastAccrualTs: number;
      rStarWad: bigint;
      sTotal: bigint;
      bTotal: bigint;
      rReserve: bigint;
      accountedLExtra?: bigint;
      skimSeq?: number;
      settledArchive?: Array<{
        tag: bigint;
        isCol: boolean;
        ownerHash: bigint;
        amount: bigint;
        settledAt: number;
        escrowKey: bigint;
        createdSkimSeq: number;
      }>;
      refundL?: Array<{ ownerHash: bigint; amount: bigint }>;
    }): Cell {
      const base = buildPoolDataWithLedgers({
        market: params.market,
        guardianAddr: params.guardianAddr,
        oracleAddr: params.oracleAddr,
        deployerAddr: params.deployerAddr,
        userPosCode: params.userPosCode,
        lastAccrualTs: params.lastAccrualTs,
        rStarWad: params.rStarWad,
        sTotal: params.sTotal,
        bTotal: params.bTotal,
        rReserve: params.rReserve,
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
      const ledgersRef = ss.loadRef();
      ss.loadRef(); // drop default extraLedgers
      const dynRef = ss.loadRef();

      const archDict = Dictionary.empty(Dictionary.Keys.BigUint(64), inlineSliceValue);
      for (const e of params.settledArchive ?? []) {
        archDict.set(
          e.tag,
          beginCell()
            .storeUint(e.tag, 64)
            .storeBit(e.isCol)
            .storeUint(e.ownerHash, 256)
            .storeUint(e.amount, 128)
            .storeUint(e.settledAt, 32)
            .storeUint(e.escrowKey, 256)
            .storeUint(e.createdSkimSeq, 32)
            .endCell()
        );
      }
      const extraLedgers = beginCell()
        .storeUint(0n, 128) // cShares
        .storeUint(params.accountedLExtra ?? 0n, 128)
        .storeUint(0n, 128) // accountedCExtra
        .storeUint(params.skimSeq ?? 0, 32)
        .storeUint(0n, 128) // badDebtPauseBaseline
        .storeUint(0n, 128) // reserveWithdrawnCumulative
        .storeBit(false) // recentSettled
        .storeDict(params.settledArchive && params.settledArchive.length > 0 ? archDict : null)
        .endCell();
      const state = beginCell()
        .storeRef(ledgersRef)
        .storeRef(extraLedgers)
        .storeRef(dynRef)
        .endCell();

      let aux = auxRef;
      if (params.refundL && params.refundL.length > 0) {
        const refundLDict = Dictionary.empty(
          Dictionary.Keys.BigUint(256),
          Dictionary.Values.BigUint(128)
        );
        for (const r of params.refundL) {
          refundLDict.set(r.ownerHash, r.amount);
        }
        aux = beginCell()
          .storeDict(refundLDict)
          .storeBit(false) // refundC
          .storeBit(false) // processedOps
          .storeUint(0, 32) // processedCount
          .storeUint(1n, 64) // nextTransferTag
          .storeBit(false) // transferTags
          .endCell();
      }

      return beginCell()
        .storeUint(marketId, 16)
        .storeBit(paused)
        .storeBit(halted)
        .storeRef(state)
        .storeRef(configRef)
        .storeRef(escrowsRef)
        .storeRef(aux)
        .endCell();
    }

    async function deployPool(
      bc: Blockchain,
      deployer: Treasury,
      data: Cell,
      opts?: { loanMaster?: Address; colMaster?: Address; walletCode?: Cell }
    ) {
      const init = { code: codes.pool, data };
      const poolAddr = contractAddress(0, init);
      const pool = bc.openContract(new IsolatedPool(poolAddr, init));
      await pool.sendDeploy(deployer.getSender(), 300_000_000n);
      const loanMaster = opts?.loanMaster ?? new Address(0, Buffer.alloc(32, 0x11));
      const colMaster = opts?.colMaster ?? new Address(0, Buffer.alloc(32, 0x22));
      const walletCode = opts?.walletCode ?? codes.wtonWallet;
      const loanJW = deriveJettonWalletAddress({
        owner: pool.address,
        master: loanMaster,
        walletCode,
        hasSilentBounceFlag: true,
        layout: 0,
      });
      const colJW = deriveJettonWalletAddress({
        owner: pool.address,
        master: colMaster,
        walletCode,
        hasSilentBounceFlag: true,
        layout: 0,
      });
      await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
        opId: 1n,
        loanJettonWallet: loanJW,
        colJettonWallet: colJW,
        derivation: packJettonDerivation({
          loanJettonMaster: loanMaster,
          colJettonMaster: colMaster,
          loanWalletCode: walletCode,
          colWalletCode: walletCode,
          hasSilentBounceFlag: true,
          layout: 0,
        }),
      });
      return pool;
    }

    it('F-12a: 100% utilization accrued virtual reserve cannot be withdrawn or drain another user refundL', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f12a-deployer');
      const guardian = await bc.treasury('f12a-guardian');
      const oracle = await bc.treasury('f12a-oracle');
      const treasury = await bc.treasury('f12a-treasury');
      const alice = await bc.treasury('f12a-alice');
      const aliceHash = addrHashBigInt(alice.address);
      const aliceRefund = 50_000_000n;

      const sTotal = 1_000_000_000n;
      const bTotal = 1_000_000_000n;
      const rStarWad = 100_000_000_000_000_000n;
      const data = buildPoolDataWithExtraAndAux({
        market: MARKET_TON_USDT,
        guardianAddr: guardian.address,
        oracleAddr: oracle.address,
        deployerAddr: deployer.address,
        userPosCode: codes.govTarget,
        lastAccrualTs: BASE_NOW,
        rStarWad,
        sTotal,
        bTotal,
        rReserve: 0n,
        accountedLExtra: aliceRefund,
        refundL: [{ ownerHash: aliceHash, amount: aliceRefund }],
      });
      const pool = await deployPool(bc, deployer, data);

      const dt = 365n * 86400n;
      bc.now = BASE_NOW + Number(dt);
      const expected = computeIrmAccrualRef(
        sTotal,
        bTotal,
        rStarWad,
        dt,
        MARKET_TON_USDT.uStarWad,
        MARKET_TON_USDT.kDWad,
        MARKET_TON_USDT.kUWad,
        MARKET_TON_USDT.kPWad,
        MARKET_TON_USDT.dzMaxWad,
        MARKET_TON_USDT.rStarMinWad,
        MARKET_TON_USDT.rStarMaxWad,
        MARKET_TON_USDT.rMinWad,
        MARKET_TON_USDT.rMaxWad,
        MARKET_TON_USDT.reserveFactorWad
      );
      expect(expected.deltaReserve).toBeGreaterThan(1_000_000n);

      const res = await pool.sendWithdrawReserve(
        guardian.getSender(),
        50_000_000n,
        10n,
        treasury.address,
        1n
      );
      expect(
        exitCodeOf(findTx(res.transactions, pool.address, Opcodes.POOL_WITHDRAW_RESERVE)!)
      ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);
      expect((await pool.getPoolState()).rReserve).toBe(0n);
      expect((await pool.getRefundBalances(aliceHash)).refundL).toBe(aliceRefund);
      expect((await pool.getRefundBalances(addrHashBigInt(treasury.address))).refundL).toBe(0n);

      // Also verify getWithdrawableReserve caps a pre-accrued zero-cash pool at 0.
      const zeroCashData = buildPoolDataWithExtraAndAux({
        market: MARKET_TON_USDT,
        guardianAddr: guardian.address,
        oracleAddr: oracle.address,
        deployerAddr: deployer.address,
        userPosCode: codes.govTarget,
        lastAccrualTs: bc.now,
        rStarWad,
        sTotal: 1_000_000_000n,
        bTotal: 1_100_000_000n,
        rReserve: 100_000_000n,
      });
      const zeroCashPool = await deployPool(bc, deployer, zeroCashData);
      expect(await zeroCashPool.getWithdrawableReserve()).toEqual({
        withdrawable: 0n,
        minCushion: 20_000_000n,
      });
    });

    it('F-12b: caps reserve withdrawal at real cashAvail when cushion allows more', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f12b-deployer');
      const guardian = await bc.treasury('f12b-guardian');
      const oracle = await bc.treasury('f12b-oracle');
      const treasury = await bc.treasury('f12b-treasury');

      // cashAvail = 1_000_000_000 + 100_000_000 - 1_090_000_000 = 10_000_000 (< 80_000_000 cushion withdrawable).
      const data = buildPoolDataWithExtraAndAux({
        market: MARKET_TON_USDT,
        guardianAddr: guardian.address,
        oracleAddr: oracle.address,
        deployerAddr: deployer.address,
        userPosCode: codes.govTarget,
        lastAccrualTs: BASE_NOW,
        rStarWad: 100_000_000_000_000_000n,
        sTotal: 1_000_000_000n,
        bTotal: 1_090_000_000n,
        rReserve: 100_000_000n,
      });
      const pool = await deployPool(bc, deployer, data);
      expect(await pool.getWithdrawableReserve()).toEqual({
        withdrawable: 10_000_000n,
        minCushion: 20_000_000n,
      });

      const over = await pool.sendWithdrawReserve(
        guardian.getSender(),
        50_000_000n,
        20n,
        treasury.address,
        10_000_001n
      );
      expect(
        exitCodeOf(findTx(over.transactions, pool.address, Opcodes.POOL_WITHDRAW_RESERVE)!)
      ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);

      const exact = await pool.sendWithdrawReserve(
        guardian.getSender(),
        50_000_000n,
        21n,
        treasury.address,
        10_000_000n
      );
      expect(
        exitCodeOf(findTx(exact.transactions, pool.address, Opcodes.POOL_WITHDRAW_RESERVE)!)
      ).toBe(0);
      const stAfter = await pool.getPoolState();
      expect(stAfter.sTotal + stAfter.rReserve - stAfter.bTotal).toBe(0n);
      expect(stAfter.rReserve).toBe(90_000_000n);
      expect(await pool.getWithdrawableReserve()).toEqual({
        withdrawable: 0n,
        minCushion: 20_000_000n,
      });
    });

    it('F-12c: OP_POOL_RECOVER_SILENT_BOUNCE post-SKIM caps rCut by cashAvail and retains residual', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f12c-deployer');
      const guardian = await bc.treasury('f12c-guardian');
      const oracle = await bc.treasury('f12c-oracle');
      const alice = await bc.treasury('f12c-alice');
      const aliceHash = addrHashBigInt(alice.address);
      const tag = 42n;

      // Case (i): cashAvail = 0 -> must revert ERR_INSUFFICIENT_LIQUIDITY and keep archive entry.
      const zeroPool = await deployPool(
        bc,
        deployer,
        buildPoolDataWithExtraAndAux({
          market: MARKET_TON_USDT,
          guardianAddr: guardian.address,
          oracleAddr: oracle.address,
          deployerAddr: deployer.address,
          userPosCode: codes.govTarget,
          lastAccrualTs: BASE_NOW,
          rStarWad: 100_000_000_000_000_000n,
          sTotal: 1_000_000_000n,
          bTotal: 1_100_000_000n,
          rReserve: 100_000_000n,
          skimSeq: 1,
          settledArchive: [
            {
              tag,
              isCol: false,
              ownerHash: aliceHash,
              amount: 50_000_000n,
              settledAt: BASE_NOW,
              escrowKey: 0x55n,
              createdSkimSeq: 0,
            },
          ],
        })
      );
      const revZero = await zeroPool.sendRecoverSilentBounce(
        guardian.getSender(),
        50_000_000n,
        30n,
        tag
      );
      expect(
        exitCodeOf(
          findTx(revZero.transactions, zeroPool.address, Opcodes.POOL_RECOVER_SILENT_BOUNCE)!
        )
      ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);
      expect((await zeroPool.getRefundBalances(aliceHash)).refundL).toBe(0n);

      // Case (ii): cashAvail = 20_000_000 < 50_000_000 -> credits 20M, retains 30M residual.
      const partialPool = await deployPool(
        bc,
        deployer,
        buildPoolDataWithExtraAndAux({
          market: MARKET_TON_USDT,
          guardianAddr: guardian.address,
          oracleAddr: oracle.address,
          deployerAddr: deployer.address,
          userPosCode: codes.govTarget,
          lastAccrualTs: BASE_NOW,
          rStarWad: 100_000_000_000_000_000n,
          sTotal: 1_000_000_000n,
          bTotal: 1_080_000_000n,
          rReserve: 100_000_000n,
          skimSeq: 1,
          settledArchive: [
            {
              tag,
              isCol: false,
              ownerHash: aliceHash,
              amount: 50_000_000n,
              settledAt: BASE_NOW,
              escrowKey: 0x55n,
              createdSkimSeq: 0,
            },
          ],
        })
      );
      const partialRes = await partialPool.sendRecoverSilentBounce(
        guardian.getSender(),
        50_000_000n,
        31n,
        tag
      );
      expect(
        exitCodeOf(
          findTx(partialRes.transactions, partialPool.address, Opcodes.POOL_RECOVER_SILENT_BOUNCE)!
        )
      ).toBe(0);
      expect((await partialPool.getRefundBalances(aliceHash)).refundL).toBe(20_000_000n);
      const stAfter = await partialPool.getPoolState();
      expect(stAfter.rReserve).toBe(80_000_000n);
      expect(stAfter.sTotal + stAfter.rReserve - stAfter.bTotal).toBe(0n);

      // Second recovery with residual 30M still archived and cashAvail == 0 reverts with ERR_INSUFFICIENT_LIQUIDITY.
      const secondRes = await partialPool.sendRecoverSilentBounce(
        guardian.getSender(),
        50_000_000n,
        32n,
        tag
      );
      expect(
        exitCodeOf(
          findTx(secondRes.transactions, partialPool.address, Opcodes.POOL_RECOVER_SILENT_BOUNCE)!
        )
      ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);
      expect((await partialPool.getRefundBalances(aliceHash)).refundL).toBe(20_000_000n);
    });

    it('F-14: OP_POOL_CLAIM_REFUND enforces 0.12 TON floor and succeeds at exact floor without exit 37', async () => {
      const { MockJettonMaster, MockJettonWallet, deriveMockJettonWalletAddress } = await import(
        '../wrappers/MockJetton'
      );
      const [jettonMasterCode, jettonWalletCode] = await Promise.all([
        compileTolk('contracts/test/mock_jetton_master.tolk'),
        compileTolk('contracts/test/mock_jetton_wallet.tolk'),
      ]);
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f14-deployer');
      const guardian = await bc.treasury('f14-guardian');
      const oracle = await bc.treasury('f14-oracle');
      const alice = await bc.treasury('f14-alice');
      const aliceHash = addrHashBigInt(alice.address);
      const refundAmt = 50_000_000n;

      const loanMaster = bc.openContract(
        MockJettonMaster.createFromConfig(
          {
            admin: deployer.address,
            content: beginCell().storeStringTail('USDT').endCell(),
            walletCode: jettonWalletCode,
          },
          jettonMasterCode
        )
      );
      const colMaster = bc.openContract(
        MockJettonMaster.createFromConfig(
          {
            admin: deployer.address,
            content: beginCell().storeStringTail('TON').endCell(),
            walletCode: jettonWalletCode,
          },
          jettonMasterCode
        )
      );
      await loanMaster.sendDeploy(deployer.getSender(), 200_000_000n);
      await colMaster.sendDeploy(deployer.getSender(), 200_000_000n);

      const data = buildPoolDataWithExtraAndAux({
        market: MARKET_TON_USDT,
        guardianAddr: guardian.address,
        oracleAddr: oracle.address,
        deployerAddr: deployer.address,
        userPosCode: codes.govTarget,
        lastAccrualTs: BASE_NOW,
        rStarWad: 100_000_000_000_000_000n,
        sTotal: 1_000_000_000n,
        bTotal: 0n,
        rReserve: 0n,
        accountedLExtra: refundAmt,
        refundL: [{ ownerHash: aliceHash, amount: refundAmt }],
      });
      const pool = await deployPool(bc, deployer, data, {
        loanMaster: loanMaster.address,
        colMaster: colMaster.address,
        walletCode: jettonWalletCode,
      });

      await loanMaster.sendMint(deployer.getSender(), 120_000_000n, {
        queryId: 1n,
        toAddress: pool.address,
        jettonAmount: refundAmt,
      });
      await loanMaster.sendMint(deployer.getSender(), 120_000_000n, {
        queryId: 2n,
        toAddress: alice.address,
        jettonAmount: 1n,
      });

      for (const [opId, value] of [
        [40n, 90_000_000n],
        [41n, 119_999_999n],
      ] as const) {
        const res = await pool.sendClaimRefund(alice.getSender(), value, opId, false);
        const tx = findTx(res.transactions, pool.address, Opcodes.POOL_CLAIM_REFUND);
        expect(tx).toBeDefined();
        expect(exitCodeOf(tx!)).toBe(ErrorCodes.ERR_INSUFFICIENT_GAS);
        expect((await pool.getRefundBalances(aliceHash)).refundL).toBe(refundAmt);
      }

      const aliceLoanJW = bc.openContract(
        MockJettonWallet.createFromAddress(
          deriveMockJettonWalletAddress(alice.address, loanMaster.address, jettonWalletCode)
        )
      );
      const balBefore = (await aliceLoanJW.getWalletData()).balance;
      const ok = await pool.sendClaimRefund(alice.getSender(), 120_000_000n, 42n, false);
      const claimTx = findTx(ok.transactions, pool.address, Opcodes.POOL_CLAIM_REFUND);
      expect(claimTx).toBeDefined();
      expect(exitCodeOf(claimTx!)).toBe(0);
      expect(claimTx!.description.actionPhase?.success).toBe(true);
      expect(claimTx!.description.actionPhase?.resultCode).toBe(0);
      expect((await pool.getRefundBalances(aliceHash)).refundL).toBe(0n);
      expect((await aliceLoanJW.getWalletData()).balance - balBefore).toBe(refundAmt);
    });

    it('F-15: OP_POOL_RECONCILE_QUARANTINE forfeit (toRefund=false) on ESCROW_KIND_SUPPLY_BOUNCE unwinds symmetrically or reverts when illiquid', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('f15-deployer');
      const guardian = await bc.treasury('f15-guardian');
      const oracle = await bc.treasury('f15-oracle');
      const alice = await bc.treasury('f15-alice');
      const aliceHash = addrHashBigInt(alice.address);
      const targetOpId = 777n;
      const qAmt = 500_000_000n;
      const qShares = 500_000_000n;

      const buildWithQuarantine = (bTotal: bigint): Cell => {
        const base = buildPoolDataWithLedgers({
          market: MARKET_TON_USDT,
          guardianAddr: guardian.address,
          oracleAddr: oracle.address,
          deployerAddr: deployer.address,
          userPosCode: codes.govTarget,
          lastAccrualTs: BASE_NOW,
          rStarWad: 100_000_000_000_000_000n,
          sTotal: 1_000_000_000n,
          sShares: 1_000_000_000n,
          bTotal,
          rReserve: 0n,
        });
        const root = base.beginParse();
        const marketId = root.loadUint(16);
        const paused = root.loadBit();
        const halted = root.loadBit();
        const stateRef = root.loadRef();
        const configRef = root.loadRef();
        root.loadRef(); // drop default escrows
        const auxRef = root.loadRef();

        const keyBuf = createHash('sha256')
          .update(
            beginCell().storeUint(aliceHash, 256).storeUint(targetOpId, 64).endCell().beginParse().loadBuffer(40)
          )
          .digest();
        const qKey = BigInt('0x' + keyBuf.toString('hex'));
        const qDict = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Cell());
        qDict.set(
          qKey,
          beginCell()
            .storeBit(false) // isCol
            .storeUint(aliceHash, 256) // ownerHash
            .storeUint(aliceHash, 256) // recipientHash
            .storeUint(qAmt, 128) // amount
            .storeUint(qShares, 128) // shares
            .storeUint(0n, 128) // debtShares
            .storeUint(7, 8) // ESCROW_KIND_SUPPLY_BOUNCE
            .storeBit(false) // posCommitted
            .storeUint(0, 8) // jwState
            .storeUint(BASE_NOW, 32) // createdAt
            .storeUint(targetOpId, 64) // opId
            .endCell()
        );
        const escrows = beginCell()
          .storeBit(false) // escrowIn
          .storeBit(false) // escrowOut
          .storeBit(false) // escrowLiq
          .storeDict(qDict) // quarantine
          .endCell();

        return beginCell()
          .storeUint(marketId, 16)
          .storeBit(paused)
          .storeBit(halted)
          .storeRef(stateRef)
          .storeRef(configRef)
          .storeRef(escrows)
          .storeRef(auxRef)
          .endCell();
      };

      // Case (i): illiquid (available = 200M < 500M) -> must revert ERR_INSUFFICIENT_LIQUIDITY.
      const illiquidPool = await deployPool(bc, deployer, buildWithQuarantine(800_000_000n));
      const bad = await illiquidPool.sendReconcileQuarantine(
        guardian.getSender(),
        50_000_000n,
        90n,
        targetOpId,
        aliceHash,
        false
      );
      expect(
        exitCodeOf(
          findTx(bad.transactions, illiquidPool.address, Opcodes.POOL_RECONCILE_QUARANTINE)!
        )
      ).toBe(ErrorCodes.ERR_INSUFFICIENT_LIQUIDITY);
      const stBad = await illiquidPool.getPoolState();
      expect(stBad.sTotal).toBe(1_000_000_000n);
      expect(stBad.sShares).toBe(1_000_000_000n);
      expect((await illiquidPool.getEscrowCounts()).quarantine).toBe(1);

      // Case (ii): liquid (available = 800M >= 500M) -> symmetrically unwinds both sTotal and sShares.
      const liquidPool = await deployPool(bc, deployer, buildWithQuarantine(200_000_000n));
      const ok = await liquidPool.sendReconcileQuarantine(
        guardian.getSender(),
        50_000_000n,
        91n,
        targetOpId,
        aliceHash,
        false
      );
      expect(
        exitCodeOf(
          findTx(ok.transactions, liquidPool.address, Opcodes.POOL_RECONCILE_QUARANTINE)!
        )
      ).toBe(0);
      const stOk = await liquidPool.getPoolState();
      expect(stOk.sTotal).toBe(500_000_000n);
      expect(stOk.sShares).toBe(500_000_000n);
      expect((await liquidPool.getRefundBalances(aliceHash)).refundL).toBe(0n);
      expect((await liquidPool.getEscrowCounts()).quarantine).toBe(0);
    });
  });
});
