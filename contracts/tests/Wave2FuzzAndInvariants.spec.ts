import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain, SandboxContract, TreasuryContract } from '@ton/sandbox';
import { Address, beginCell, Cell, contractAddress, Dictionary } from '@ton/core';
import {
  ErrorCodes,
  MARKET_TON_USDT,
  Opcodes,
  SubOps,
  WAD,
} from '../wrappers/MarketConfigs';
import {
  MarketStatus,
  ProtocolRegistry,
  ZERO_BASECHAIN_ADDR,
} from '../wrappers/ProtocolRegistry';
import {
  WtonMaster,
  buildWtonBurnNotificationBody,
  buildWtonWrapBody,
} from '../wrappers/WtonMaster';
import {
  WtonWallet,
  buildWtonBurnBody,
  deriveWtonWalletAddress,
  wtonWalletInitData,
} from '../wrappers/WtonWallet';
import { OracleEpoch } from '../wrappers/OracleEpoch';
import {
  DEFAULT_TIMELOCK_DELAY,
  GuardianTimelock,
} from '../wrappers/GuardianTimelock';
import {
  IsolatedPool,
  packDepositColForwardPayload,
  packJettonDerivation,
  packLiquidateForwardPayload,
  packRepayForwardPayload,
  packSupplyForwardPayload,
} from '../wrappers/IsolatedPool';
import {
  MockJettonMaster,
  MockJettonWallet,
  buildJettonTransferBody,
  deriveMockJettonWalletAddress,
} from '../wrappers/MockJetton';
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
  OracleMerkleTree,
  OraclePriceLeaf,
  packDualOracleProofCell,
} from '../wrappers/OracleMerkle';
import { SecurityGuardsConfig } from '../wrappers/IsolatedPool';

jest.setTimeout(240_000);

const NETWORK_ID = -239;
const BASE_NOW = 1_766_200_000;
const MIN_STORAGE_RESERVE = 50_000_000n; // 0.05 TON

// ---------------------------------------------------------------------------
// Deterministic compilation / PRNG / low-level helpers
// ---------------------------------------------------------------------------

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

/** Seeded mulberry32 PRNG: 100% deterministic, reproducible failures. */
class Mulberry32 {
  private s: number;
  constructor(readonly seed: number) {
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
  chance(p: number): boolean {
    return this.next() < p;
  }
  pick<T>(arr: readonly T[]): T {
    return arr[this.int(0, arr.length - 1)];
  }
}

function randU256(rng: Mulberry32): bigint {
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    v = (v << 32n) | BigInt(rng.int(0, 0xffff_ffff));
  }
  return v;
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

function findExitCode(txs: any[], addr: Address, op?: number): number | null {
  const tx = findTx(txs, addr, op);
  if (!tx) return null;
  return tx.description?.computePhase?.exitCode ?? null;
}

function txExitCode(tx: any): number {
  return tx.description?.computePhase?.exitCode ?? -1;
}

async function getTonBalance(bc: Blockchain, addr: Address): Promise<bigint> {
  const st = await bc.getContract(addr);
  return BigInt((st.balance as any) ?? 0n);
}

function isZeroHash(a: Address): boolean {
  return a.hash.every((b) => b === 0);
}

function isBasechainNonZero(a: Address): boolean {
  return a.workChain === 0 && !isZeroHash(a);
}

function addrHashHex(a: Address): string {
  return a.hash.toString('hex');
}

function makeInternalMsg(
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell,
  opts?: { bounced?: boolean; bounce?: boolean; createdAt?: number }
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
      createdAt: opts?.createdAt ?? BASE_NOW,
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

async function sendRawInternal(
  bc: Blockchain,
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell,
  opts?: { bounced?: boolean; bounce?: boolean }
) {
  return bc.sendMessage(
    makeInternalMsg(src, dest, value, body, {
      bounced: opts?.bounced,
      bounce: opts?.bounce,
      createdAt: bc.now!,
    }) as any
  );
}

/** Executes only the first transaction of a message cascade and stops before
 *  queued outbound messages are delivered (used to induce/mock genuine bounce paths). */
async function sendFirstTxAndStop(
  bc: Blockchain,
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell,
  opts?: { bounced?: boolean; bounce?: boolean }
): Promise<any> {
  const iter = await bc.sendMessageIter(
    makeInternalMsg(src, dest, value, body, {
      bounced: opts?.bounced,
      bounce: opts?.bounce,
      createdAt: bc.now!,
    }),
    { allowParallel: true }
  );
  const first = await iter.next();
  if (first.done) throw new Error('sendFirstTxAndStop: no transaction produced');
  return first.value;
}

async function withStep<T>(
  label: string,
  fn: () => Promise<T> | T
): Promise<T> {
  try {
    return await fn();
  } catch (e: any) {
    const wrapped = new Error(`[${label}] ${e?.message ?? String(e)}`);
    if (e?.stack) {
      wrapped.stack = `${wrapped.name}: ${wrapped.message}\n${e.stack}`;
    }
    throw wrapped;
  }
}

// ===========================================================================
// 1. ProtocolRegistry 60-step randomized adversarial state-machine fuzzer
// ===========================================================================

type RegEntrySnap = {
  found: boolean;
  poolAddr: Address;
  status: number;
  successorAddr: Address | null;
  codeHash: bigint;
  deployedAt: number;
  migrationDeadline: number;
};

type RegLatestSnap = {
  found: boolean;
  activeVersion: number;
  activePoolAddr: Address;
  sunsetVersion: number;
  sunsetPoolAddr: Address | null;
  migrationDeadline: number;
};

type RegInfoSnap = {
  protocolVersion: number;
  minClientVersion: number;
  guardianAddr: Address;
  oracleAddr: Address;
  wtonMasterAddr: Address;
  entryCount: number;
};

type RegSnap = {
  entries: RegEntrySnap[][]; // [market 0..2][version 0..6]
  latest: RegLatestSnap[];
  info: RegInfoSnap;
};

const REG_MARKETS = 3;
const REG_MAX_VERSION = 6;

async function snapshotRegistry(
  registry: SandboxContract<ProtocolRegistry>
): Promise<RegSnap> {
  const entries: RegEntrySnap[][] = [];
  for (let m = 0; m < REG_MARKETS; m++) {
    const row: RegEntrySnap[] = [];
    for (let v = 0; v <= REG_MAX_VERSION; v++) {
      row.push(await registry.getMarketVersion(m, v));
    }
    entries.push(row);
  }
  const latest: RegLatestSnap[] = [];
  for (let m = 0; m < REG_MARKETS; m++) {
    latest.push(await registry.getLatestMarketVersion(m));
  }
  const info = await registry.getRegistryInfo();
  return { entries, latest, info };
}

function addrOptEq(a: Address | null, b: Address | null): boolean {
  if (a === null || b === null) return a === b;
  return a.equals(b);
}

function regEntryEq(a: RegEntrySnap, b: RegEntrySnap): boolean {
  if (a.found !== b.found) return false;
  if (!a.found) return true;
  return (
    a.poolAddr.equals(b.poolAddr) &&
    a.status === b.status &&
    addrOptEq(a.successorAddr, b.successorAddr) &&
    a.codeHash === b.codeHash &&
    a.deployedAt === b.deployedAt &&
    a.migrationDeadline === b.migrationDeadline
  );
}

function regLatestEq(a: RegLatestSnap, b: RegLatestSnap): boolean {
  if (a.found !== b.found) return false;
  if (!a.found) return true;
  return (
    a.activeVersion === b.activeVersion &&
    a.activePoolAddr.equals(b.activePoolAddr) &&
    a.sunsetVersion === b.sunsetVersion &&
    addrOptEq(a.sunsetPoolAddr, b.sunsetPoolAddr) &&
    a.migrationDeadline === b.migrationDeadline
  );
}

function regInfoEq(a: RegInfoSnap, b: RegInfoSnap): boolean {
  return (
    a.protocolVersion === b.protocolVersion &&
    a.minClientVersion === b.minClientVersion &&
    a.guardianAddr.equals(b.guardianAddr) &&
    a.oracleAddr.equals(b.oracleAddr) &&
    a.wtonMasterAddr.equals(b.wtonMasterAddr) &&
    a.entryCount === b.entryCount
  );
}

type RegOp =
  | {
      kind: 'register';
      senderIsGuardian: boolean;
      opId: bigint;
      marketId: number;
      version: number;
      poolAddr: Address;
      codeHash: bigint;
    }
  | {
      kind: 'upgrade';
      senderIsGuardian: boolean;
      opId: bigint;
      marketId: number;
      oldVersion: number;
      newVersion: number;
      newPoolAddr: Address;
      newCodeHash: bigint;
      migrationDeadline: number;
    }
  | {
      kind: 'setStatus';
      senderIsGuardian: boolean;
      opId: bigint;
      marketId: number;
      version: number;
      newStatus: number;
    }
  | {
      kind: 'setCore';
      senderIsGuardian: boolean;
      opId: bigint;
      oracleAddr: Address;
      wtonMasterAddr: Address;
      minClientVersion: number;
    }
  | {
      kind: 'topup';
      value: bigint;
    };

function registryOpKey(opId: bigint): string {
  return opId.toString();
}

function usedPoolHashesFromSnap(snap: RegSnap): Map<string, { market: number; version: number }> {
  const map = new Map<string, { market: number; version: number }>();
  for (let m = 0; m < REG_MARKETS; m++) {
    for (let v = 0; v <= REG_MAX_VERSION; v++) {
      const e = snap.entries[m][v];
      if (e.found) map.set(addrHashHex(e.poolAddr), { market: m, version: v });
    }
  }
  return map;
}

/** Mirrors protocol_registry.tolk exact check order to predict the exit code. */
function predictRegistryOp(
  snap: RegSnap,
  processed: Set<string>,
  op: RegOp,
  now: number
): number {
  if (op.kind === 'topup') return 0;
  if (!op.senderIsGuardian) return ErrorCodes.ERR_UNAUTHORIZED;
  if (processed.has(registryOpKey(op.opId))) return ErrorCodes.ERR_DUPLICATE_OP;

  const usedPools = usedPoolHashesFromSnap(snap);

  if (op.kind === 'register') {
    if (!isBasechainNonZero(op.poolAddr)) return ErrorCodes.ERR_INVALID_PARAM;
    if (op.version <= 0) return ErrorCodes.ERR_INVALID_PARAM;
    if (op.codeHash === 0n) return ErrorCodes.ERR_INVALID_PARAM;
    if (snap.entries[op.marketId][op.version].found) return ErrorCodes.ERR_DUPLICATE_OP;
    if (snap.latest[op.marketId].found) return ErrorCodes.ERR_DUPLICATE_OP;
    if (usedPools.has(addrHashHex(op.poolAddr))) return ErrorCodes.ERR_DUPLICATE_OP;
    return 0;
  }

  if (op.kind === 'upgrade') {
    if (!isBasechainNonZero(op.newPoolAddr)) return ErrorCodes.ERR_INVALID_PARAM;
    if (op.newCodeHash === 0n) return ErrorCodes.ERR_INVALID_PARAM;
    if (op.newVersion <= op.oldVersion) return ErrorCodes.ERR_INVALID_PARAM;
    if (op.migrationDeadline <= now) return ErrorCodes.ERR_INVALID_PARAM;
    const oldEntry = snap.entries[op.marketId][op.oldVersion];
    if (!oldEntry.found) return ErrorCodes.ERR_INVALID_PARAM;
    if (oldEntry.status !== MarketStatus.ACTIVE) return ErrorCodes.ERR_INVALID_PARAM;
    if (op.newPoolAddr.equals(oldEntry.poolAddr)) return ErrorCodes.ERR_INVALID_PARAM;
    const latest = snap.latest[op.marketId];
    if (!latest.found) return ErrorCodes.ERR_INVALID_PARAM;
    if (latest.activeVersion !== op.oldVersion) return ErrorCodes.ERR_INVALID_PARAM;
    if (latest.sunsetVersion !== 0) {
      const sunsetEntry = snap.entries[op.marketId][latest.sunsetVersion];
      if (!sunsetEntry.found) return ErrorCodes.ERR_INVALID_PARAM;
      if (sunsetEntry.status !== MarketStatus.DEPRECATED) {
        return ErrorCodes.ERR_INVALID_PARAM;
      }
    }
    if (op.newVersion > REG_MAX_VERSION) {
      // Still represent actual contract semantics if out-of-range version supplied;
      // callers restrict to 0..6 for this fuzzer.
      return ErrorCodes.ERR_INVALID_PARAM;
    }
    if (snap.entries[op.marketId][op.newVersion].found) return ErrorCodes.ERR_DUPLICATE_OP;
    if (usedPools.has(addrHashHex(op.newPoolAddr))) return ErrorCodes.ERR_DUPLICATE_OP;
    return 0;
  }

  if (op.kind === 'setStatus') {
    if (op.newStatus > MarketStatus.DEPRECATED) return ErrorCodes.ERR_INVALID_PARAM;
    const entry = snap.entries[op.marketId][op.version];
    if (!entry.found) return ErrorCodes.ERR_INVALID_PARAM;
    if (op.newStatus <= entry.status) return ErrorCodes.ERR_INVALID_PARAM;
    const latest = snap.latest[op.marketId];
    if (latest.found && latest.activeVersion === op.version) {
      return ErrorCodes.ERR_INVALID_PARAM;
    }
    return 0;
  }

  // setCore
  if (!isBasechainNonZero(op.oracleAddr)) return ErrorCodes.ERR_INVALID_PARAM;
  if (!isBasechainNonZero(op.wtonMasterAddr)) return ErrorCodes.ERR_INVALID_PARAM;
  return 0;
}

function assertRegistryInvariants(
  stepLabel: string,
  prev: RegSnap | null,
  next: RegSnap,
  prefundFloor: bigint,
  balance: bigint,
  tolerance: bigint
) {
  // (a) At most ONE ACTIVE version per market; version 0 is never registered.
  for (let m = 0; m < REG_MARKETS; m++) {
    expect(next.entries[m][0].found).toBe(false);
    const activeVersions: number[] = [];
    for (let v = 1; v <= REG_MAX_VERSION; v++) {
      const e = next.entries[m][v];
      if (e.found && e.status === MarketStatus.ACTIVE) activeVersions.push(v);
    }
    expect(activeVersions.length).toBeLessThanOrEqual(1);
  }

  // (b) Whenever latest exists, latest.activeVersion has status ACTIVE and
  //     matches the latest active pool pointer.
  for (let m = 0; m < REG_MARKETS; m++) {
    const latest = next.latest[m];
    if (latest.found) {
      const active = next.entries[m][latest.activeVersion];
      expect(active.found).toBe(true);
      expect(active.status).toBe(MarketStatus.ACTIVE);
      expect(active.poolAddr.equals(latest.activePoolAddr)).toBe(true);
      if (latest.sunsetVersion !== 0) {
        expect(latest.sunsetPoolAddr).not.toBeNull();
        const sunset = next.entries[m][latest.sunsetVersion];
        expect(sunset.found).toBe(true);
        expect(sunset.poolAddr.equals(latest.sunsetPoolAddr!)).toBe(true);
      }
    }
  }

  // (c) Global poolAddr uniqueness across ALL markets and versions.
  const seenPools = new Map<string, string>();
  let foundCount = 0;
  for (let m = 0; m < REG_MARKETS; m++) {
    for (let v = 0; v <= REG_MAX_VERSION; v++) {
      const e = next.entries[m][v];
      if (!e.found) continue;
      foundCount += 1;
      expect(isBasechainNonZero(e.poolAddr)).toBe(true);
      const key = addrHashHex(e.poolAddr);
      expect(seenPools.has(key)).toBe(false);
      if (seenPools.has(key)) {
        throw new Error(
          `duplicate pool ${key} at market ${m} v${v} and ${seenPools.get(key)}`
        );
      }
      seenPools.set(key, `m${m}:v${v}`);
    }
  }
  expect(next.info.entryCount).toBe(foundCount);
  expect(next.info.protocolVersion).toBe(2);

  // (d) Immutability of poolAddr, codeHash, deployedAt and status monotonicity
  //     on every pre-existing entry.
  if (prev) {
    for (let m = 0; m < REG_MARKETS; m++) {
      for (let v = 0; v <= REG_MAX_VERSION; v++) {
        const before = prev.entries[m][v];
        if (!before.found) continue;
        const after = next.entries[m][v];
        expect(after.found).toBe(true);
        expect(after.poolAddr.equals(before.poolAddr)).toBe(true);
        expect(after.codeHash).toBe(before.codeHash);
        expect(after.deployedAt).toBe(before.deployedAt);
        expect(after.status).toBeGreaterThanOrEqual(before.status);
      }
      if (prev.latest[m].found) {
        expect(next.latest[m].found).toBe(true);
      }
    }
    expect(next.info.guardianAddr.equals(prev.info.guardianAddr)).toBe(true);
  }

  // (e) Pre-funded TON balance is never swept below initial reserve (+topups).
  expect(balance).toBeGreaterThanOrEqual(prefundFloor - tolerance);
}

describe('Wave 2 Deterministic Seeded Fuzz & Invariant Stress Suite', () => {
  let codes: {
    registry: Cell;
    wtonMaster: Cell;
    wtonWallet: Cell;
    pool: Cell;
    pos: Cell;
    oracle: Cell;
    guardian: Cell;
    jettonMaster: Cell;
    jettonWallet: Cell;
  };

  beforeAll(async () => {
    const [registry, wtonMaster, wtonWallet, pool, pos, oracle, guardian, jettonMaster, jettonWallet] =
      await Promise.all([
        compileTolk('contracts/protocol_registry.tolk'),
        compileTolk('contracts/wton_master.tolk'),
        compileTolk('contracts/wton_wallet.tolk'),
        compileTolk('contracts/isolated_pool.tolk'),
        compileTolk('contracts/user_position.tolk'),
        compileTolk('contracts/oracle_epoch.tolk'),
        compileTolk('contracts/guardian_timelock.tolk'),
        compileTolk('contracts/test/mock_jetton_master.tolk'),
        compileTolk('contracts/test/mock_jetton_wallet.tolk'),
      ]);
    codes = { registry, wtonMaster, wtonWallet, pool, pos, oracle, guardian, jettonMaster, jettonWallet };
  });

  // -------------------------------------------------------------------------
  // 1. ProtocolRegistry 60-step state-machine fuzzer
  // -------------------------------------------------------------------------
  it('ProtocolRegistry: 60-step seeded adversarial state-machine fuzzer (3 markets, versions 0..6) preserves all registry invariants', async () => {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('w2-reg-deployer');
    const guardian = await bc.treasury('w2-reg-guardian');
    const attacker = await bc.treasury('w2-reg-attacker');

    const initialOracle = new Address(0, Buffer.alloc(32, 0x11));
    const initialWton = new Address(0, Buffer.alloc(32, 0x22));

    const registry = bc.openContract(
      ProtocolRegistry.createFromConfig(
        {
          guardianAddr: guardian.address,
          oracleAddr: initialOracle,
          wtonMasterAddr: initialWton,
          minClientVersion: 1,
        },
        codes.registry
      )
    );
    await registry.sendDeploy(deployer.getSender(), 300_000_000n);

    // Pre-fund 2 TON: must never be swept by any registry operation.
    await deployer.send({ to: registry.address, value: 2n * pow10(9), body: beginCell().endCell() });
    const prefundBalance = await getTonBalance(bc, registry.address);
    const balanceTolerance = 20_000_000n; // storage-fee drift allowance
    let cumulativeTopUps = 0n;

    const poolSeq = { n: 1 };
    function freshPool(): Address {
      const b = Buffer.alloc(32);
      b.writeUInt32BE(0x5152_0000, 24);
      b.writeUInt32BE(poolSeq.n++ >>> 0, 28);
      return new Address(0, b);
    }
    const poolA = freshPool();
    const poolB = freshPool();
    const poolC = freshPool();
    const poolD = freshPool();
    const poolE = freshPool();
    const poolF = freshPool();
    const zeroAddr = ZERO_BASECHAIN_ADDR;
    const masterchainAddr = new Address(-1, Buffer.alloc(32, 0x55));
    const newOracleAddr = new Address(0, Buffer.alloc(32, 0x33));
    const newWtonAddr = new Address(0, Buffer.alloc(32, 0x44));

    const opSeq = { n: 1n };
    const freshOpId = (): bigint => opSeq.n++;
    const processed = new Set<string>();
    const poolHashes = usedPoolHashesFromSnap(await snapshotRegistry(registry));
    const processedOpList: bigint[] = [];

    const rng = new Mulberry32(0xa361_7e9d);
    let snap = await snapshotRegistry(registry);
    let balance = await getTonBalance(bc, registry.address);
    const initialReserve = prefundBalance;

    const coverage = {
      registerMarkets: new Set<number>(),
      upgradeOk: 0,
      statusOk: 0,
      coreOk: 0,
      topups: 0,
      replayRejected: 0,
      duplicatePoolRejected: 0,
      parity1Rejected: 0,
      v2v3BeforeDepRejected: 0,
      badDeadlineRejected: 0,
      versionZeroRejected: 0,
      zeroAddrRejected: 0,
      masterchainRejected: 0,
      unauthorizedRejected: 0,
      randomSteps: 0,
    };

    async function executeRegOp(step: number, op: RegOp): Promise<void> {
      const desc = `registry step ${step} ${JSON.stringify({
        kind: op.kind,
        ...(op.kind !== 'topup'
          ? {
              opId: op.opId.toString(),
              guardian: op.senderIsGuardian,
              ...(op.kind === 'register'
                ? {
                    marketId: op.marketId,
                    version: op.version,
                    pool: op.poolAddr.toString(),
                    codeHash: op.codeHash.toString(16),
                  }
                : {}),
              ...(op.kind === 'upgrade'
                ? {
                    marketId: op.marketId,
                    oldVersion: op.oldVersion,
                    newVersion: op.newVersion,
                    pool: op.newPoolAddr.toString(),
                    deadline: op.migrationDeadline,
                  }
                : {}),
              ...(op.kind === 'setStatus'
                ? {
                    marketId: op.marketId,
                    version: op.version,
                    status: op.newStatus,
                  }
                : {}),
              ...(op.kind === 'setCore'
                ? {
                    oracle: op.oracleAddr.toString(),
                    wton: op.wtonMasterAddr.toString(),
                    minClient: op.minClientVersion,
                  }
                : {}),
            }
          : { value: op.value.toString() }),
      })}`;

      const prevSnap = snap;
      const expectedCode = predictRegistryOp(prevSnap, processed, op, bc.now!);

      const preMeta = {
        replay: op.kind !== 'topup' && processed.has(registryOpKey(op.opId)),
        unauthorized: op.kind !== 'topup' && !op.senderIsGuardian,
        dupPool:
          op.kind === 'register'
            ? isBasechainNonZero(op.poolAddr) && poolHashes.has(addrHashHex(op.poolAddr))
            : op.kind === 'upgrade'
              ? isBasechainNonZero(op.newPoolAddr) && poolHashes.has(addrHashHex(op.newPoolAddr))
              : false,
        activeStatusAttempt:
          op.kind === 'setStatus' &&
          prevSnap.latest[op.marketId].found &&
          prevSnap.latest[op.marketId].activeVersion === op.version,
        v2v3BeforeDepAttempt:
          op.kind === 'upgrade' &&
          prevSnap.latest[op.marketId].found &&
          prevSnap.latest[op.marketId].activeVersion === op.oldVersion &&
          prevSnap.latest[op.marketId].sunsetVersion !== 0 &&
          prevSnap.entries[op.marketId][prevSnap.latest[op.marketId].sunsetVersion].found &&
          prevSnap.entries[op.marketId][prevSnap.latest[op.marketId].sunsetVersion].status !==
            MarketStatus.DEPRECATED,
        badDeadline: op.kind === 'upgrade' && op.migrationDeadline <= bc.now!,
        versionZero: op.kind === 'register' && op.version === 0,
        zeroAddr:
          (op.kind === 'register' && op.poolAddr.equals(zeroAddr)) ||
          (op.kind === 'upgrade' && op.newPoolAddr.equals(zeroAddr)) ||
          (op.kind === 'setCore' &&
            (op.oracleAddr.equals(zeroAddr) || op.wtonMasterAddr.equals(zeroAddr))),
        masterchain:
          (op.kind === 'register' && op.poolAddr.workChain !== 0) ||
          (op.kind === 'upgrade' && op.newPoolAddr.workChain !== 0) ||
          (op.kind === 'setCore' &&
            (op.oracleAddr.workChain !== 0 || op.wtonMasterAddr.workChain !== 0)),
      };

      await withStep(desc, async () => {
        if (op.kind === 'topup') {
          await deployer.send({
            to: registry.address,
            value: op.value,
            body: beginCell().endCell(),
          });
          cumulativeTopUps += op.value;
          coverage.topups += 1;
        } else {
          const via = op.senderIsGuardian ? guardian : attacker;
          let res: { transactions: any[] };
          if (op.kind === 'register') {
            res = await registry.sendRegisterMarket(via.getSender(), 80_000_000n, {
              opId: op.opId,
              marketId: op.marketId,
              version: op.version,
              poolAddr: op.poolAddr,
              codeHash: op.codeHash,
            });
          } else if (op.kind === 'upgrade') {
            res = await registry.sendProposeUpgrade(via.getSender(), 80_000_000n, {
              opId: op.opId,
              marketId: op.marketId,
              oldVersion: op.oldVersion,
              newVersion: op.newVersion,
              newPoolAddr: op.newPoolAddr,
              newCodeHash: op.newCodeHash,
              migrationDeadline: op.migrationDeadline,
            });
          } else if (op.kind === 'setStatus') {
            res = await registry.sendSetStatus(via.getSender(), 80_000_000n, {
              opId: op.opId,
              marketId: op.marketId,
              version: op.version,
              newStatus: op.newStatus,
            });
          } else {
            res = await registry.sendSetCoreAddresses(via.getSender(), 80_000_000n, {
              opId: op.opId,
              oracleAddr: op.oracleAddr,
              wtonMasterAddr: op.wtonMasterAddr,
              minClientVersion: op.minClientVersion,
            });
          }
          const opcode =
            op.kind === 'register'
              ? Opcodes.REG_REGISTER_MARKET
              : op.kind === 'upgrade'
                ? Opcodes.REG_PROPOSE_UPGRADE
                : op.kind === 'setStatus'
                  ? Opcodes.REG_SET_STATUS
                  : Opcodes.REG_SET_CORE_ADDRESSES;
          const actualCode = findExitCode(res.transactions, registry.address, opcode);
          expect(actualCode).toBe(expectedCode);

          if (expectedCode === 0) {
            processed.add(registryOpKey(op.opId));
            processedOpList.push(op.opId);
            poolHashes.clear();
            for (const [k, v] of usedPoolHashesFromSnap(prevSnap)) poolHashes.set(k, v);
            if (op.kind === 'register') {
              poolHashes.set(addrHashHex(op.poolAddr), { market: op.marketId, version: op.version });
            } else if (op.kind === 'upgrade') {
              poolHashes.set(addrHashHex(op.newPoolAddr), {
                market: op.marketId,
                version: op.newVersion,
              });
            }
          }

          if (expectedCode === 0) {
            if (op.kind === 'register') {
              coverage.registerMarkets.add(op.marketId);
            } else if (op.kind === 'upgrade') {
              coverage.upgradeOk += 1;
            } else if (op.kind === 'setStatus') {
              coverage.statusOk += 1;
            } else if (op.kind === 'setCore') {
              coverage.coreOk += 1;
            }
          } else {
            if (preMeta.replay) coverage.replayRejected += 1;
            if (preMeta.unauthorized) coverage.unauthorizedRejected += 1;
            if (preMeta.dupPool) coverage.duplicatePoolRejected += 1;
            if (preMeta.activeStatusAttempt) coverage.parity1Rejected += 1;
            if (preMeta.v2v3BeforeDepAttempt) coverage.v2v3BeforeDepRejected += 1;
            if (preMeta.badDeadline) coverage.badDeadlineRejected += 1;
            if (preMeta.versionZero) coverage.versionZeroRejected += 1;
            if (preMeta.zeroAddr) coverage.zeroAddrRejected += 1;
            if (preMeta.masterchain) coverage.masterchainRejected += 1;
          }
        }

        snap = await snapshotRegistry(registry);
        balance = await getTonBalance(bc, registry.address);
        const floor =
          initialReserve +
          cumulativeTopUps;
        assertRegistryInvariants(desc, prevSnap, snap, floor, balance, balanceTolerance);

        // Exact semantic checks for successful operations.
        if (op.kind !== 'topup' && expectedCode === 0) {
          if (op.kind === 'register') {
            const e = snap.entries[op.marketId][op.version];
            expect(e.found).toBe(true);
            expect(e.poolAddr.equals(op.poolAddr)).toBe(true);
            expect(e.codeHash).toBe(op.codeHash);
            expect(e.status).toBe(MarketStatus.ACTIVE);
            expect(e.successorAddr).toBeNull();
            expect(e.deployedAt).toBe(bc.now!);
            const l = snap.latest[op.marketId];
            expect(l.found).toBe(true);
            expect(l.activeVersion).toBe(op.version);
            expect(l.activePoolAddr.equals(op.poolAddr)).toBe(true);
            expect(l.sunsetVersion).toBe(0);
            expect(l.sunsetPoolAddr).toBeNull();
            expect(snap.info.entryCount).toBe(prevSnap.info.entryCount + 1);
          } else if (op.kind === 'upgrade') {
            const oldAfter = snap.entries[op.marketId][op.oldVersion];
            const oldBefore = prevSnap.entries[op.marketId][op.oldVersion];
            expect(oldAfter.status).toBe(MarketStatus.SUNSET);
            expect(oldAfter.successorAddr?.equals(op.newPoolAddr)).toBe(true);
            expect(oldAfter.poolAddr.equals(oldBefore.poolAddr)).toBe(true);
            expect(oldAfter.codeHash).toBe(oldBefore.codeHash);
            expect(oldAfter.deployedAt).toBe(oldBefore.deployedAt);
            expect(oldAfter.migrationDeadline).toBe(op.migrationDeadline);
            const newEntry = snap.entries[op.marketId][op.newVersion];
            expect(newEntry.found).toBe(true);
            expect(newEntry.poolAddr.equals(op.newPoolAddr)).toBe(true);
            expect(newEntry.codeHash).toBe(op.newCodeHash);
            expect(newEntry.status).toBe(MarketStatus.ACTIVE);
            expect(newEntry.successorAddr).toBeNull();
            expect(newEntry.deployedAt).toBe(bc.now!);
            const l = snap.latest[op.marketId];
            expect(l.found).toBe(true);
            expect(l.activeVersion).toBe(op.newVersion);
            expect(l.activePoolAddr.equals(op.newPoolAddr)).toBe(true);
            expect(l.sunsetVersion).toBe(op.oldVersion);
            expect(l.sunsetPoolAddr?.equals(oldBefore.poolAddr)).toBe(true);
            expect(snap.info.entryCount).toBe(prevSnap.info.entryCount + 1);
          } else if (op.kind === 'setStatus') {
            const e = snap.entries[op.marketId][op.version];
            expect(e.status).toBe(op.newStatus);
            expect(e.poolAddr.equals(prevSnap.entries[op.marketId][op.version].poolAddr)).toBe(true);
            expect(e.codeHash).toBe(prevSnap.entries[op.marketId][op.version].codeHash);
            expect(e.deployedAt).toBe(prevSnap.entries[op.marketId][op.version].deployedAt);
            expect(snap.info.entryCount).toBe(prevSnap.info.entryCount);
          } else if (op.kind === 'setCore') {
            expect(snap.info.oracleAddr.equals(op.oracleAddr)).toBe(true);
            expect(snap.info.wtonMasterAddr.equals(op.wtonMasterAddr)).toBe(true);
            expect(snap.info.minClientVersion).toBe(op.minClientVersion);
            expect(snap.info.entryCount).toBe(prevSnap.info.entryCount);
          }
        } else if (op.kind !== 'topup' && expectedCode !== 0) {
          // Failed operations must be fully rolled back (no state mutation).
          expect(regInfoEq(snap.info, prevSnap.info)).toBe(true);
          for (let m = 0; m < REG_MARKETS; m++) {
            expect(regLatestEq(snap.latest[m], prevSnap.latest[m])).toBe(true);
            for (let v = 0; v <= REG_MAX_VERSION; v++) {
              expect(regEntryEq(snap.entries[m][v], prevSnap.entries[m][v])).toBe(true);
            }
          }
          // Replays must never consume after refusal; state above already proves it.
        } else {
          // Top-up: ledger state must be untouched.
          expect(regInfoEq(snap.info, prevSnap.info)).toBe(true);
        }

        // (e) explicitly re-check balance floor including pre-funded reserve.
        expect(balance).toBeGreaterThanOrEqual(prefundBalance - balanceTolerance);
      });
    }

    const futureDeadline = (): number => bc.now! + 30 * 86400;

    for (let step = 0; step < 60; step++) {
      if (step > 0 && step !== 20) bc.now! += rng.int(1, 10);

      let op: RegOp;
      if (step < 21) {
        // Deterministic adversarial coverage prefix (still deterministic-seeded overall).
        const guard = { senderIsGuardian: true };
        switch (step) {
          case 0:
            op = { kind: 'register', ...guard, opId: freshOpId(), marketId: 0, version: 1, poolAddr: poolA, codeHash: 0x11n };
            break;
          case 1:
            op = { kind: 'register', ...guard, opId: freshOpId(), marketId: 1, version: 1, poolAddr: poolB, codeHash: 0x22n };
            break;
          case 2:
            op = { kind: 'register', ...guard, opId: freshOpId(), marketId: 2, version: 1, poolAddr: poolC, codeHash: 0x33n };
            break;
          case 3:
            op = { kind: 'register', senderIsGuardian: false, opId: freshOpId(), marketId: 0, version: 2, poolAddr: poolD, codeHash: 0x44n };
            break;
          case 4:
            op = { kind: 'register', ...guard, opId: freshOpId(), marketId: 0, version: 0, poolAddr: poolD, codeHash: 0x44n };
            break;
          case 5:
            op = { kind: 'register', ...guard, opId: freshOpId(), marketId: 0, version: 2, poolAddr: zeroAddr, codeHash: 0x44n };
            break;
          case 6:
            op = { kind: 'register', ...guard, opId: freshOpId(), marketId: 0, version: 2, poolAddr: masterchainAddr, codeHash: 0x44n };
            break;
          case 7:
            op = { kind: 'upgrade', ...guard, opId: freshOpId(), marketId: 1, oldVersion: 1, newVersion: 2, newPoolAddr: poolA, newCodeHash: 0x55n, migrationDeadline: futureDeadline() };
            break;
          case 8:
            op = { kind: 'upgrade', ...guard, opId: freshOpId(), marketId: 0, oldVersion: 1, newVersion: 2, newPoolAddr: poolD, newCodeHash: 0x55n, migrationDeadline: 0 };
            break;
          case 9:
            op = { kind: 'upgrade', ...guard, opId: freshOpId(), marketId: 0, oldVersion: 1, newVersion: 2, newPoolAddr: poolD, newCodeHash: 0x55n, migrationDeadline: bc.now! - 1 };
            break;
          case 10:
            op = { kind: 'upgrade', ...guard, opId: freshOpId(), marketId: 0, oldVersion: 1, newVersion: 2, newPoolAddr: poolD, newCodeHash: 0x55n, migrationDeadline: futureDeadline() };
            break;
          case 11:
            op = { kind: 'upgrade', ...guard, opId: freshOpId(), marketId: 0, oldVersion: 2, newVersion: 3, newPoolAddr: poolE, newCodeHash: 0x66n, migrationDeadline: futureDeadline() };
            break;
          case 12:
            op = { kind: 'setStatus', ...guard, opId: freshOpId(), marketId: 0, version: 1, newStatus: MarketStatus.DEPRECATED };
            break;
          case 13:
            op = { kind: 'setStatus', ...guard, opId: freshOpId(), marketId: 0, version: 2, newStatus: MarketStatus.SUNSET };
            break;
          case 14:
            op = { kind: 'setStatus', ...guard, opId: freshOpId(), marketId: 0, version: 2, newStatus: MarketStatus.DEPRECATED };
            break;
          case 15:
            op = { kind: 'upgrade', ...guard, opId: freshOpId(), marketId: 0, oldVersion: 2, newVersion: 3, newPoolAddr: poolE, newCodeHash: 0x66n, migrationDeadline: futureDeadline() };
            break;
          case 16:
            op = { kind: 'setStatus', ...guard, opId: freshOpId(), marketId: 0, version: 2, newStatus: MarketStatus.DEPRECATED };
            break;
          case 17:
            op = { kind: 'upgrade', ...guard, opId: freshOpId(), marketId: 0, oldVersion: 3, newVersion: 6, newPoolAddr: poolF, newCodeHash: 0x77n, migrationDeadline: futureDeadline() };
            break;
          case 18:
            op = { kind: 'setCore', ...guard, opId: freshOpId(), oracleAddr: newOracleAddr, wtonMasterAddr: newWtonAddr, minClientVersion: 3 };
            break;
          case 19: {
            const replayId = processedOpList[0];
            op = { kind: 'register', ...guard, opId: replayId, marketId: 0, version: 1, poolAddr: freshPool(), codeHash: 0x88n };
            break;
          }
          default:
            op = { kind: 'topup', value: 500_000_000n };
            break;
        }
      } else {
        // Pure seeded PRNG adversarial mixture.
        coverage.randomSteps += 1;
        const kindRoll = rng.next();
        const useReplay = processedOpList.length > 0 && rng.chance(0.16);
        const opId = useReplay ? rng.pick(processedOpList) : freshOpId();
        const senderIsGuardian = !rng.chance(0.14);

        if (kindRoll < 0.06) {
          op = { kind: 'topup', value: BigInt(rng.int(60, 800)) * 1_000_000n };
        } else if (kindRoll < 0.34) {
          const marketId = rng.int(0, 2);
          const version = rng.chance(0.14) ? 0 : rng.int(1, 6);
          const poolRoll = rng.next();
          let poolAddr: Address;
          if (poolRoll < 0.16) poolAddr = zeroAddr;
          else if (poolRoll < 0.28) poolAddr = masterchainAddr;
          else if (poolRoll < 0.55 && poolHashes.size > 0) {
            const existing = Array.from(poolHashes.values());
            const pick = rng.pick(existing);
            poolAddr = snap.entries[pick.market][pick.version].poolAddr;
          } else poolAddr = freshPool();
          const codeHash = rng.chance(0.14) ? 0n : randU256(rng) | 1n;
          op = { kind: 'register', senderIsGuardian, opId, marketId, version, poolAddr, codeHash };
        } else if (kindRoll < 0.62) {
          const marketId = rng.int(0, 2);
          const latest = snap.latest[marketId];
          let oldVersion: number;
          if (latest.found && rng.chance(0.6)) oldVersion = latest.activeVersion;
          else oldVersion = rng.int(0, 6);
          let newVersion: number;
          const verRoll = rng.next();
          if (verRoll < 0.6) newVersion = Math.min(6, oldVersion + rng.int(1, 3));
          else if (verRoll < 0.75) newVersion = oldVersion;
          else newVersion = rng.int(0, 6);
          const poolRoll = rng.next();
          let newPoolAddr: Address;
          const oldEntry =
            oldVersion >= 0 && oldVersion <= 6 ? snap.entries[marketId][oldVersion] : null;
          if (poolRoll < 0.14) newPoolAddr = zeroAddr;
          else if (poolRoll < 0.26) newPoolAddr = masterchainAddr;
          else if (poolRoll < 0.42 && oldEntry?.found) newPoolAddr = oldEntry.poolAddr;
          else if (poolRoll < 0.62 && poolHashes.size > 0) {
            const existing = Array.from(poolHashes.values());
            const pick = rng.pick(existing);
            newPoolAddr = snap.entries[pick.market][pick.version].poolAddr;
          } else newPoolAddr = freshPool();
          const newCodeHash = rng.chance(0.14) ? 0n : randU256(rng) | 1n;
          const dlRoll = rng.next();
          const migrationDeadline =
            dlRoll < 0.14
              ? 0
              : dlRoll < 0.28
                ? bc.now! - rng.int(1, 500)
                : dlRoll < 0.38
                  ? bc.now!
                  : bc.now! + rng.int(60, 60 * 86400);
          op = {
            kind: 'upgrade',
            senderIsGuardian,
            opId,
            marketId,
            oldVersion,
            newVersion,
            newPoolAddr,
            newCodeHash,
            migrationDeadline,
          };
        } else if (kindRoll < 0.82) {
          const marketId = rng.int(0, 2);
          const latest = snap.latest[marketId];
          let version: number;
          const existing = [];
          for (let v = 0; v <= 6; v++) {
            if (snap.entries[marketId][v].found) existing.push(v);
          }
          if (latest.found && rng.chance(0.42)) version = latest.activeVersion;
          else if (existing.length > 0 && rng.chance(0.55)) version = rng.pick(existing);
          else version = rng.int(0, 6);
          const statusRoll = rng.next();
          let newStatus: number;
          if (latest.found && version === latest.activeVersion) {
            newStatus = rng.chance(0.5) ? MarketStatus.SUNSET : MarketStatus.DEPRECATED;
            if (rng.chance(0.15)) newStatus = rng.int(0, 3);
          } else {
            newStatus = statusRoll < 0.25 ? 0 : statusRoll < 0.5 ? 1 : statusRoll < 0.85 ? 2 : 3;
          }
          op = { kind: 'setStatus', senderIsGuardian, opId, marketId, version, newStatus };
        } else if (kindRoll < 0.97) {
          const addRoll = rng.next();
          let oracleAddr: Address;
          if (addRoll < 0.15) oracleAddr = zeroAddr;
          else if (addRoll < 0.28) oracleAddr = new Address(-1, Buffer.alloc(32, 0x61));
          else oracleAddr = new Address(0, makeSeed(`w2-reg-oracle-${step}-${rng.int(0, 999999)}`));
          const addRoll2 = rng.next();
          let wtonAddr: Address;
          if (addRoll2 < 0.15) wtonAddr = zeroAddr;
          else if (addRoll2 < 0.28) wtonAddr = new Address(-1, Buffer.alloc(32, 0x62));
          else wtonAddr = new Address(0, makeSeed(`w2-reg-wton-${step}-${rng.int(0, 999999)}`));
          op = {
            kind: 'setCore',
            senderIsGuardian,
            opId,
            oracleAddr,
            wtonMasterAddr: wtonAddr,
            minClientVersion: rng.int(0, 1000),
          };
        } else {
          op = { kind: 'topup', value: BigInt(rng.int(10, 300)) * 1_000_000n };
        }
      }

      await executeRegOp(step, op);
    }

    // Coverage guarantees: all requested adversarial paths were exercised.
    expect(coverage.registerMarkets.size).toBe(3);
    expect(coverage.upgradeOk).toBeGreaterThanOrEqual(3);
    expect(coverage.statusOk).toBeGreaterThanOrEqual(2);
    expect(coverage.coreOk).toBeGreaterThanOrEqual(1);
    expect(coverage.topups).toBeGreaterThanOrEqual(1);
    expect(coverage.replayRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.duplicatePoolRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.parity1Rejected).toBeGreaterThanOrEqual(2);
    expect(coverage.v2v3BeforeDepRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.badDeadlineRejected).toBeGreaterThanOrEqual(2);
    expect(coverage.versionZeroRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.zeroAddrRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.masterchainRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.unauthorizedRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.randomSteps).toBe(39);

    // Final explicit checks: latest market0 is v6, pre-funded balance preserved.
    expect(snap.latest[0].activeVersion).toBe(6);
    const finalBalance = await getTonBalance(bc, registry.address);
    expect(finalBalance).toBeGreaterThanOrEqual(
      prefundBalance + cumulativeTopUps - balanceTolerance
    );
  });

  // -------------------------------------------------------------------------
  // 2. wTON 60-step randomized 1:1 backing & bounce fuzzer
  // -------------------------------------------------------------------------
  it('wTON: 60-step seeded 1:1 backing, sum(walletBalances), admin-null & bounce fuzzer across 3 users', async () => {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('w2-wton-deployer');
    const user0 = await bc.treasury('w2-wton-user0');
    const user1 = await bc.treasury('w2-wton-user1');
    const user2 = await bc.treasury('w2-wton-user2');
    const burnRecipient = await bc.treasury('w2-wton-burn-recipient');
    const users = [user0, user1, user2] as const;

    const walletCode = codes.wtonWallet;
    const content = beginCell().storeStringTail('wTON-Wave2').endCell();

    const master = bc.openContract(
      WtonMaster.createFromConfig({ content, walletCode }, codes.wtonMaster)
    );
    await master.sendDeploy(deployer.getSender(), 100_000_000n);
    // Pre-funded surplus TON (must never be swept; storage-fee headroom too).
    await deployer.send({ to: master.address, value: 1n * pow10(9), body: beginCell().endCell() });

    const walletAddrs = users.map((u) =>
      deriveWtonWalletAddress(u.address, master.address, walletCode)
    );
    const wallets = walletAddrs.map((a) =>
      bc.openContract(WtonWallet.createFromAddress(a))
    );

    async function getWtonWalletBalance(idx: number): Promise<bigint> {
      const st = await bc.getContract(walletAddrs[idx]);
      if (st.accountState?.type !== 'active') return 0n;
      return (await wallets[idx].getWalletData()).balance;
    }

    async function assertWtonInvariants(label: string) {
      const jd = await master.getJettonData();
      const md = await master.getWtonMasterData();
      expect(md.totalSupply).toBe(jd.totalSupply);
      const masterBal = await getTonBalance(bc, master.address);
      expect(masterBal).toBeGreaterThanOrEqual(jd.totalSupply + MIN_STORAGE_RESERVE);
      const walletBals: bigint[] = [];
      for (let i = 0; i < 3; i++) walletBals.push(await getWtonWalletBalance(i));
      const sum = walletBals.reduce((a, b) => a + b, 0n);
      expect(sum).toBe(jd.totalSupply);
      expect(jd.adminAddress).toBeNull();
    }

    let querySeq = 1000n;
    const freshQuery = (): bigint => querySeq++;

    const rng = new Mulberry32(0x77c0_ff3e);
    const coverage = {
      directWrap: 0,
      forwardWrap: 0,
      oversizedRejected: 0,
      deepRejected: 0,
      peerTransfer: 0,
      hostileTransferRejected: 0,
      burnHighHeadroom: 0,
      burnBoundaryExact: 0,
      topup: 0,
      mintBounce: 0,
      burnBounce: 0,
      fakeBurnRejected: 0,
      invalidWrapRejected: 0,
      randomSteps: 0,
    };

    async function ensureTokens(minAmount: bigint): Promise<number> {
      for (let i = 0; i < 3; i++) {
        if ((await getWtonWalletBalance(i)) >= minAmount) return i;
      }
      // Mint via a direct wrap to user0 so downstream burn/bounce ops are executable.
      const amount = minAmount + 2n * pow10(9);
      await master.sendWrap(user0.getSender(), amount + 40_000_000n, {
        queryId: freshQuery(),
        recipient: user0.address,
        mintAmount: amount,
      });
      coverage.directWrap += 1;
      return 0;
    }

    async function doDirectWrap(amount: bigint, extra = 0n): Promise<number> {
      const idx = rng.int(0, 2);
      const user = users[idx];
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const beforeBal = await getWtonWalletBalance(idx);
      const res = await master.sendWrap(user.getSender(), amount + 40_000_000n + extra, {
        queryId: freshQuery(),
        recipient: user.address,
        mintAmount: amount,
      });
      expect(findExitCode(res.transactions, master.address, Opcodes.WTON_WRAP)).toBe(0);
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal + amount);
      expect(await getWtonWalletBalance(idx)).toBe(beforeBal + amount);
      coverage.directWrap += 1;
      return idx;
    }

    async function doForwardWrap(amount: bigint, forwardTon: bigint): Promise<number> {
      const idx = rng.int(0, 2);
      const user = users[idx];
      const qid = freshQuery();
      const payload = beginCell()
        .storeUint(SubOps.SUPPLY, 8)
        .storeUint(qid, 64)
        .storeAddress(user.address)
        .endCell();
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const beforeBal = await getWtonWalletBalance(idx);
      const res = await master.sendWrap(
        user.getSender(),
        amount + forwardTon + 40_000_000n + BigInt(rng.int(0, 20)) * 1_000_000n,
        {
          queryId: qid,
          recipient: user.address,
          mintAmount: amount,
          forwardTonAmount: forwardTon,
          forwardPayload: payload,
        }
      );
      expect(findExitCode(res.transactions, master.address, Opcodes.WTON_WRAP)).toBe(0);
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal + amount);
      expect(await getWtonWalletBalance(idx)).toBe(beforeBal + amount);
      coverage.forwardWrap += 1;
      return idx;
    }

    async function doHostilePayloadWrap(kind: 'oversized' | 'deep'): Promise<void> {
      let payload: Cell;
      if (kind === 'oversized') {
        const buildBranch = (i: number) =>
          beginCell()
            .storeUint(10 + i, 8)
            .storeRef(beginCell().storeUint(100 + i * 2, 8).endCell())
            .storeRef(beginCell().storeUint(101 + i * 2, 8).endCell())
            .endCell();
        payload = beginCell()
          .storeUint(3, 8)
          .storeRef(buildBranch(0))
          .storeRef(buildBranch(1))
          .storeRef(buildBranch(2))
          .storeRef(buildBranch(3))
          .endCell(); // 1 + 4 + 8 = 13 distinct cells (> 8), depth 2 (<= 3)
      } else {
        let p = beginCell().storeUint(9, 8).endCell();
        for (let i = 0; i < 4; i++) p = beginCell().storeRef(p).endCell();
        payload = p; // depth 4 (> 3), 5 cells (<= 8)
      }
      const idx = rng.int(0, 2);
      const amount = 1n * pow10(9);
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const beforeBal = await getWtonWalletBalance(idx);
      const res = await master.sendWrap(
        users[idx].getSender(),
        amount + 40_000_000n,
        {
          queryId: freshQuery(),
          recipient: users[idx].address,
          mintAmount: amount,
          forwardPayload: payload,
        }
      );
      expect(findExitCode(res.transactions, master.address, Opcodes.WTON_WRAP)).toBe(
        ErrorCodes.ERR_INVALID_PARAM
      );
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal);
      expect(await getWtonWalletBalance(idx)).toBe(beforeBal);
      if (kind === 'oversized') coverage.oversizedRejected += 1;
      else coverage.deepRejected += 1;
    }

    async function doInvalidWrap(): Promise<void> {
      const idx = rng.int(0, 2);
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const beforeBal = await getWtonWalletBalance(idx);
      const variant = rng.int(0, 1);
      let res: { transactions: any[] };
      let expected: number;
      if (variant === 0) {
        res = await master.sendWrap(users[idx].getSender(), 100_000_000n, {
          queryId: freshQuery(),
          recipient: users[idx].address,
          mintAmount: 0n,
        });
        expected = ErrorCodes.ERR_ZERO_AMOUNT;
      } else {
        // Unbacked / insufficient gas: value below mint + 0.04 TON wrap reserve.
        res = await master.sendWrap(users[idx].getSender(), 200_000_000n, {
          queryId: freshQuery(),
          recipient: users[idx].address,
          mintAmount: 1n * pow10(9),
        });
        expected = ErrorCodes.ERR_INSUFFICIENT_GAS;
      }
      expect(findExitCode(res.transactions, master.address, Opcodes.WTON_WRAP)).toBe(expected);
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal);
      expect(await getWtonWalletBalance(idx)).toBe(beforeBal);
      coverage.invalidWrapRejected += 1;
    }

    async function doPeerTransfer(hostile: boolean): Promise<void> {
      let senderIdx = 0;
      for (let i = 1; i < 3; i++) {
        if ((await getWtonWalletBalance(i)) > (await getWtonWalletBalance(senderIdx))) {
          senderIdx = i;
        }
      }
      const senderBal = await getWtonWalletBalance(senderIdx);
      if (senderBal <= 0n || hostile) {
        // still exercise hostile over-balance transfer even when empty
      }
      const receiverIdx = (senderIdx + 1) % 3;
      let amount: bigint;
      if (hostile) {
        amount = senderBal + 1n * pow10(9);
      } else {
        if (senderBal <= 0n) {
          await doDirectWrap(2n * pow10(9));
          return doPeerTransfer(false);
        }
        const pct = BigInt(rng.int(5, 35));
        amount = (senderBal * pct) / 100n;
        if (amount <= 0n) amount = 1n;
      }
      const beforeSender = senderBal;
      const beforeReceiver = await getWtonWalletBalance(receiverIdx);
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const value = 150_000_000n;
      const res = await wallets[senderIdx].sendTransfer(users[senderIdx].getSender(), value, {
        queryId: freshQuery(),
        amount,
        destination: users[receiverIdx].address,
        responseDestination: users[senderIdx].address,
        forwardTonAmount: 0n,
      });
      const senderTx = findTx(res.transactions, walletAddrs[senderIdx], Opcodes.JETTON_TRANSFER);
      expect(senderTx).toBeDefined();
      if (hostile) {
        expect(txExitCode(senderTx)).toBe(706);
        expect(await getWtonWalletBalance(senderIdx)).toBe(beforeSender);
        expect(await getWtonWalletBalance(receiverIdx)).toBe(beforeReceiver);
        coverage.hostileTransferRejected += 1;
      } else {
        expect(txExitCode(senderTx)).toBe(0);
        expect(await getWtonWalletBalance(senderIdx)).toBe(beforeSender - amount);
        expect(await getWtonWalletBalance(receiverIdx)).toBe(beforeReceiver + amount);
        coverage.peerTransfer += 1;
      }
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal);
    }

    async function doBurnHighHeadroom(): Promise<void> {
      let idx = 0;
      for (let i = 1; i < 3; i++) {
        if ((await getWtonWalletBalance(i)) > (await getWtonWalletBalance(idx))) idx = i;
      }
      let bal = await getWtonWalletBalance(idx);
      if (bal < 100_000_000n) {
        idx = await ensureTokens(2n * pow10(9));
        bal = await getWtonWalletBalance(idx);
      }
      const pct = BigInt(rng.int(3, 25));
      let amount = (bal * pct) / 100n;
      if (amount <= 0n) amount = 1n;
      if (amount > bal) amount = bal;
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const beforeMasterBal = await getTonBalance(bc, master.address);
      const res = await wallets[idx].sendBurn(users[idx].getSender(), 100_000_000n, {
        queryId: freshQuery(),
        amount,
        responseDestination: burnRecipient.address,
      });
      const walletTx = findTx(res.transactions, walletAddrs[idx], Opcodes.JETTON_BURN);
      expect(walletTx).toBeDefined();
      expect(txExitCode(walletTx)).toBe(0);
      const notifTx = findTx(
        res.transactions,
        master.address,
        Opcodes.JETTON_BURN_NOTIFICATION
      );
      expect(notifTx).toBeDefined();
      expect(txExitCode(notifTx)).toBe(0);
      expect(await getWtonWalletBalance(idx)).toBe(bal - amount);
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal - amount);
      // High-headroom branch delivers exact unlocked TON value (fees paid separately).
      const destHash = addrHashBigInt(burnRecipient.address);
      const destTx = res.transactions.find((tx: any) => tx.address === destHash);
      expect(destTx).toBeDefined();
      expect(((destTx!.inMessage!.info as any).value.coins as bigint)).toBe(amount);
      const afterMasterBal = await getTonBalance(bc, master.address);
      expect(afterMasterBal).toBeGreaterThanOrEqual(
        beforeTotal - amount + MIN_STORAGE_RESERVE
      );
      expect(beforeMasterBal).toBeGreaterThanOrEqual(
        beforeTotal + MIN_STORAGE_RESERVE + 5_000_000n
      );
      coverage.burnHighHeadroom += 1;
    }

    async function doBurnBounce(): Promise<void> {
      let idx = 0;
      for (let i = 1; i < 3; i++) {
        if ((await getWtonWalletBalance(i)) > (await getWtonWalletBalance(idx))) idx = i;
      }
      let bal = await getWtonWalletBalance(idx);
      if (bal < 500_000_000n) {
        idx = await ensureTokens(2n * pow10(9));
        bal = await getWtonWalletBalance(idx);
      }
      const amount = bal / 4n > 0n ? bal / 4n : 1n;
      const qid = freshQuery();
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const beforeBal = await getWtonWalletBalance(idx);
      const burnBody = buildWtonBurnBody({
        queryId: qid,
        amount,
        responseDestination: burnRecipient.address,
      });
      // Stop after the wallet deducts balance and queues burn_notification.
      const firstTx = await sendFirstTxAndStop(
        bc,
        users[idx].address,
        walletAddrs[idx],
        100_000_000n,
        burnBody
      );
      expect(txExitCode(firstTx)).toBe(0);
      expect(await getWtonWalletBalance(idx)).toBe(beforeBal - amount);
      const notifBody = buildWtonBurnNotificationBody({
        queryId: qid,
        amount,
        senderAddress: users[idx].address,
        responseDestination: burnRecipient.address,
      });
      // Induce authenticated RichBounce from the master back to the wallet.
      const bounceRes = await sendRawInternal(
        bc,
        master.address,
        walletAddrs[idx],
        50_000_000n,
        makeRichBounceBody(notifBody),
        { bounced: true }
      );
      const bounceTx = findTx(bounceRes.transactions, walletAddrs[idx]);
      expect(bounceTx).toBeDefined();
      expect(txExitCode(bounceTx)).toBe(0);
      expect(await getWtonWalletBalance(idx)).toBe(beforeBal);
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal);
      coverage.burnBounce += 1;
    }

    async function doMintBounce(): Promise<void> {
      const idx = rng.int(0, 2);
      const amount = BigInt(rng.int(1, 4)) * pow10(9);
      const qid = freshQuery();
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const beforeBal = await getWtonWalletBalance(idx);
      const wrapBody = buildWtonWrapBody({
        queryId: qid,
        recipient: users[idx].address,
        mintAmount: amount,
        forwardTonAmount: 0n,
      });
      // Execute master wrap only (totalSupply incremented, mint message not yet delivered).
      const firstTx = await sendFirstTxAndStop(
        bc,
        users[idx].address,
        master.address,
        amount + 40_000_000n,
        wrapBody
      );
      expect(txExitCode(firstTx)).toBe(0);
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal + amount);
      const originalMintBody = beginCell()
        .storeUint(Opcodes.JETTON_INTERNAL_TRANSFER, 32)
        .storeUint(qid, 64)
        .storeCoins(amount)
        .storeAddress(users[idx].address)
        .storeAddress(users[idx].address)
        .storeCoins(0n)
        .storeBit(false)
        .storeRef(beginCell().storeAddress(users[idx].address).endCell())
        .endCell();
      // Authentic RichBounce from the deterministic recipient wallet rolls back supply.
      const bounceRes = await sendRawInternal(
        bc,
        walletAddrs[idx],
        master.address,
        50_000_000n,
        makeRichBounceBody(originalMintBody),
        { bounced: true }
      );
      const bounceTx = findTx(bounceRes.transactions, master.address);
      expect(bounceTx).toBeDefined();
      expect(txExitCode(bounceTx)).toBe(0);
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal);
      expect(await getWtonWalletBalance(idx)).toBe(beforeBal);
      coverage.mintBounce += 1;
    }

    async function doFakeBurnRejected(): Promise<void> {
      const idx = rng.int(0, 2);
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const notif = buildWtonBurnNotificationBody({
        queryId: freshQuery(),
        amount: 1n * pow10(9),
        senderAddress: users[idx].address,
        responseDestination: burnRecipient.address,
      });
      const res = await sendRawInternal(
        bc,
        users[idx].address,
        master.address,
        80_000_000n,
        notif
      );
      const tx = findTx(res.transactions, master.address, Opcodes.JETTON_BURN_NOTIFICATION);
      expect(tx).toBeDefined();
      expect(txExitCode(tx)).toBe(ErrorCodes.ERR_UNAUTHORIZED);
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal);
      coverage.fakeBurnRejected += 1;
    }

    async function doTopUp(): Promise<void> {
      const idx = rng.int(0, 2);
      const beforeBal = await getTonBalance(bc, master.address);
      const beforeTotal = (await master.getJettonData()).totalSupply;
      const value = BigInt(rng.int(20, 150)) * 1_000_000n;
      await users[idx].send({ to: master.address, value, body: beginCell().endCell() });
      expect(await getTonBalance(bc, master.address)).toBeGreaterThan(beforeBal);
      expect((await master.getJettonData()).totalSupply).toBe(beforeTotal);
      coverage.topup += 1;
    }

    async function doExactBoundaryBurnProbe(step: number): Promise<void> {
      const exactSupply = 5n * pow10(9);
      const exactContent = beginCell().storeStringTail(`wTON-exact-${step}`).endCell();
      const exactData = beginCell()
        .storeCoins(exactSupply)
        .storeRef(exactContent)
        .storeRef(walletCode)
        .endCell();
      const exactAddr = contractAddress(0, { code: codes.wtonMaster, data: exactData });
      await deployer.send({
        to: exactAddr,
        value: 100_000_000n,
        init: { code: codes.wtonMaster, data: exactData },
        body: beginCell().endCell(),
      });
      const target = exactSupply + MIN_STORAGE_RESERVE;
      let bal = await getTonBalance(bc, exactAddr);
      if (bal < target) {
        await deployer.send({ to: exactAddr, value: target - bal, body: beginCell().endCell() });
      }
      let storedBefore = await getTonBalance(bc, exactAddr);
      // If deployment gas nudged balance slightly below target, top up the exact delta.
      if (storedBefore + 500_000n < target) {
        await deployer.send({ to: exactAddr, value: target - storedBefore, body: beginCell().endCell() });
        storedBefore = await getTonBalance(bc, exactAddr);
      }
      const exactMaster = bc.openContract(WtonMaster.createFromAddress(exactAddr));
      expect((await exactMaster.getJettonData()).adminAddress).toBeNull();
      expect(storedBefore).toBeGreaterThanOrEqual(target - 1_500_000n);
      expect(storedBefore).toBeLessThanOrEqual(target + 2_000_000n);

      const burnAmt = 2n * pow10(9);
      const qid = freshQuery();
      const exactWalletAddr = deriveWtonWalletAddress(
        users[0].address,
        exactAddr,
        walletCode
      );
      const burnNotifBody = buildWtonBurnNotificationBody({
        queryId: qid,
        amount: burnAmt,
        senderAddress: users[0].address,
        responseDestination: burnRecipient.address,
      });
      // Low inbound value (0.002 TON < 0.005 fee reserve, but >> actual fee headroom)
      // plus a balance at exact totalSupply + 0.05 TON forces the exact-boundary
      // mode-0 fee-from-value fallback.
      const res = await sendRawInternal(
        bc,
        exactWalletAddr,
        exactAddr,
        2_000_000n,
        burnNotifBody
      );
      const burnTx = findTx(res.transactions, exactAddr, Opcodes.JETTON_BURN_NOTIFICATION);
      expect(burnTx).toBeDefined();
      expect(txExitCode(burnTx)).toBe(0);
      expect(burnTx!.description.computePhase.success).toBe(true);
      expect((await exactMaster.getJettonData()).totalSupply).toBe(exactSupply - burnAmt);
      const afterBal = await getTonBalance(bc, exactAddr);
      expect(afterBal).toBeGreaterThanOrEqual(
        exactSupply - burnAmt + MIN_STORAGE_RESERVE
      );
      const destTx = res.transactions.find(
        (tx: any) => tx.address === addrHashBigInt(burnRecipient.address)
      );
      expect(destTx).toBeDefined();
      const delivered = (destTx!.inMessage!.info as any).value.coins as bigint;
      expect(delivered).toBeGreaterThan(0n);
      // Mode-0 fallback: forward fee is deducted from unlocked value.
      expect(delivered).toBeLessThan(burnAmt);
      coverage.burnBoundaryExact += 1;
    }

    async function executeWtonOp(op: string, step: number): Promise<void> {
      switch (op) {
        case 'directWrap': {
          const amount = BigInt(rng.int(1, 12)) * pow10(9) + BigInt(rng.int(0, 999)) * 1_000_000n;
          await doDirectWrap(amount, BigInt(rng.int(0, 30)) * 1_000_000n);
          break;
        }
        case 'forwardWrap': {
          const amount = BigInt(rng.int(1, 6)) * pow10(9);
          const fwd = BigInt(rng.int(10, 150)) * 1_000_000n;
          await doForwardWrap(amount, fwd);
          break;
        }
        case 'oversized':
          await doHostilePayloadWrap('oversized');
          break;
        case 'deep':
          await doHostilePayloadWrap('deep');
          break;
        case 'peerTransfer':
          await doPeerTransfer(false);
          break;
        case 'hostileTransfer':
          await doPeerTransfer(true);
          break;
        case 'burnHigh':
          await doBurnHighHeadroom();
          break;
        case 'burnBounce':
          await doBurnBounce();
          break;
        case 'mintBounce':
          await doMintBounce();
          break;
        case 'fakeBurnRejected':
          await doFakeBurnRejected();
          break;
        case 'invalidWrap':
          await doInvalidWrap();
          break;
        case 'topup':
          await doTopUp();
          break;
        case 'boundaryExact':
          await doExactBoundaryBurnProbe(step);
          break;
        default:
          await doDirectWrap(2n * pow10(9));
      }
    }

    const coverageKeys = [
      'directWrap',
      'forwardWrap',
      'oversized',
      'deep',
      'peerTransfer',
      'hostileTransfer',
      'burnHigh',
      'burnBoundaryExact' as const,
      'topup',
      'mintBounce',
      'burnBounce',
      'fakeBurnRejected',
      'invalidWrap',
    ] as const;

    const covField = (key: (typeof coverageKeys)[number]): keyof typeof coverage => {
      switch (key) {
        case 'directWrap':
          return 'directWrap';
        case 'forwardWrap':
          return 'forwardWrap';
        case 'oversized':
          return 'oversizedRejected';
        case 'deep':
          return 'deepRejected';
        case 'peerTransfer':
          return 'peerTransfer';
        case 'hostileTransfer':
          return 'hostileTransferRejected';
        case 'burnHigh':
          return 'burnHighHeadroom';
        case 'burnBoundaryExact':
          return 'burnBoundaryExact';
        case 'topup':
          return 'topup';
        case 'mintBounce':
          return 'mintBounce';
        case 'burnBounce':
          return 'burnBounce';
        case 'fakeBurnRejected':
          return 'fakeBurnRejected';
        case 'invalidWrap':
          return 'invalidWrapRejected';
      }
    };

    for (let step = 0; step < 60; step++) {
      if (step > 0) bc.now! += rng.int(1, 6);

      let chosen: string;
      if (step === 0) {
        chosen = 'directWrap';
      } else if (step >= 32) {
        const missing = coverageKeys.find(
          (k) => (coverage[covField(k)] as number) === 0
        );
        if (missing) {
          chosen = missing === 'burnBoundaryExact' ? 'boundaryExact' : missing;
        } else {
          coverage.randomSteps += 1;
          const r = rng.next();
          chosen =
            r < 0.2
              ? 'directWrap'
              : r < 0.35
                ? 'forwardWrap'
                : r < 0.43
                  ? 'oversized'
                  : r < 0.51
                    ? 'deep'
                    : r < 0.65
                      ? rng.chance(0.82) ? 'peerTransfer' : 'hostileTransfer'
                      : r < 0.8
                        ? rng.chance(0.85) ? 'burnHigh' : 'burnBounce'
                        : r < 0.87
                          ? 'topup'
                          : r < 0.92
                            ? 'mintBounce'
                            : r < 0.96
                              ? 'fakeBurnRejected'
                              : 'invalidWrap';
        }
      } else {
        coverage.randomSteps += 1;
        const r = rng.next();
        chosen =
          r < 0.22
            ? 'directWrap'
            : r < 0.36
              ? 'forwardWrap'
              : r < 0.43
                ? 'oversized'
                : r < 0.5
                  ? 'deep'
                  : r < 0.64
                    ? rng.chance(0.83) ? 'peerTransfer' : 'hostileTransfer'
                    : r < 0.78
                      ? rng.chance(0.85) ? 'burnHigh' : 'burnBounce'
                      : r < 0.85
                        ? 'topup'
                        : r < 0.9
                          ? 'mintBounce'
                          : r < 0.94
                            ? 'burnBounce'
                            : r < 0.98
                              ? 'fakeBurnRejected'
                              : 'invalidWrap';
      }

      await withStep(`wton step ${step} op=${chosen}`, async () => {
        await executeWtonOp(chosen, step);
        await assertWtonInvariants(`wton step ${step} op=${chosen}`);
      });
    }

    expect(coverage.directWrap).toBeGreaterThanOrEqual(2);
    expect(coverage.forwardWrap).toBeGreaterThanOrEqual(1);
    expect(coverage.oversizedRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.deepRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.peerTransfer).toBeGreaterThanOrEqual(1);
    expect(coverage.hostileTransferRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.burnHighHeadroom).toBeGreaterThanOrEqual(1);
    expect(coverage.burnBoundaryExact).toBeGreaterThanOrEqual(1);
    expect(coverage.topup).toBeGreaterThanOrEqual(1);
    expect(coverage.mintBounce).toBeGreaterThanOrEqual(1);
    expect(coverage.burnBounce).toBeGreaterThanOrEqual(1);
    expect(coverage.fakeBurnRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.invalidWrapRejected).toBeGreaterThanOrEqual(1);
    expect(coverage.randomSteps).toBeGreaterThan(0);
  });

  // -------------------------------------------------------------------------
  // 3. IsolatedPool 50-step adversarial crash/spike/caps/guards/sunset fuzzer
  // -------------------------------------------------------------------------
  it('IsolatedPool: 50-step seeded SecurityGuards + TVL Caps + Sunset + Direct Seize + getPendingRefund fuzzer', async () => {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;

    const deployer = await bc.treasury('w2-pool-deployer');
    const guardian = await bc.treasury('w2-pool-guardian');
    const oracleTreasury = await bc.treasury('w2-pool-oracle');
    const supplier = await bc.treasury('w2-pool-supplier');
    const alice = await bc.treasury('w2-pool-alice');
    const bob = await bc.treasury('w2-pool-bob');
    const carol = await bc.treasury('w2-pool-carol');
    const liqDirect = await bc.treasury('w2-pool-liq-direct');
    const liqFallback = await bc.treasury('w2-pool-liq-fallback');
    const liqSpike = await bc.treasury('w2-pool-liq-spike');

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
    await pool.sendDeploy(deployer.getSender(), 400_000_000n);

    let opSeq = 1n;
    const nextOp = (): bigint => opSeq++;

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
      opId: nextOp(),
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

    const MAX_SUPPLY_CAP = 45_000n * pow10(6);
    const MAX_COL_CAP = 14_000n * pow10(9);
    const MAX_SINGLE_BORROW = 2_000n * pow10(6);
    const MAX_SINGLE_WITHDRAW = 1_000_000_000n; // 1 TON or 1000 USDT in base units
    const INITIAL_SUPPLY = 40_000n * pow10(6);
    const INITIAL_COL_CAROL = 10_000n * pow10(9);
    const INITIAL_COL_ALICE = 1_000n * pow10(9);
    const INITIAL_COL_BOB = 1_000n * pow10(9);
    const LLTV_WAD = MARKET_TON_USDT.lltvWad;

    await pool.sendSetCaps(guardian.getSender(), 80_000_000n, {
      opId: nextOp(),
      maxSupplyCap: MAX_SUPPLY_CAP,
      maxColCap: MAX_COL_CAP,
      sunsetMode: false,
    });
    await pool.sendSetSecurityGuards(guardian.getSender(), 80_000_000n, {
      opId: nextOp(),
      maxPriceJumpBps: 2000,
      anchorColPriceWad: 0n,
      anchorLoanPriceWad: 0n,
      maxSingleBorrow: MAX_SINGLE_BORROW,
      maxSingleWithdraw: MAX_SINGLE_WITHDRAW,
      badDebtAutoPauseBps: 0,
    });

    async function mintJetton(
      kind: 'loan' | 'col',
      to: Address,
      amount: bigint
    ): Promise<void> {
      const master = kind === 'loan' ? loanMaster : colMaster;
      await master.sendMint(deployer.getSender(), 120_000_000n, {
        queryId: nextOp(),
        toAddress: to,
        jettonAmount: amount,
      });
    }

    async function getJettonWalletAddress(
      kind: 'loan' | 'col',
      owner: Address
    ): Promise<Address> {
      const master = kind === 'loan' ? loanMaster : colMaster;
      return deriveMockJettonWalletAddress(owner, master.address, codes.jettonWallet);
    }

    async function getJettonBalance(
      owner: Address,
      kind: 'loan' | 'col'
    ): Promise<bigint> {
      const wAddr = await getJettonWalletAddress(kind, owner);
      const st = await bc.getContract(wAddr);
      if (st.accountState?.type !== 'active') return 0n;
      const w = bc.openContract(MockJettonWallet.createFromAddress(wAddr));
      return (await w.getWalletData()).balance;
    }

    async function sendJettonToPool(
      kind: 'loan' | 'col',
      from: SandboxContract<TreasuryContract>,
      amount: bigint,
      forwardPayload: Cell,
      forwardTon: bigint = 150_000_000n
    ) {
      const wAddr = await getJettonWalletAddress(kind, from.address);
      const w = bc.openContract(MockJettonWallet.createFromAddress(wAddr));
      return w.sendTransfer(from.getSender(), 300_000_000n, {
        queryId: nextOp(),
        amount,
        destination: pool.address,
        responseDestination: from.address,
        forwardTonAmount: forwardTon,
        forwardPayload,
      });
    }

    // Pre-mint generous test jetton balances before the fuzzer begins.
    await mintJetton('loan', supplier.address, 5_000_000n * pow10(6));
    await mintJetton('loan', alice.address, 5_000_000n * pow10(6));
    await mintJetton('loan', bob.address, 5_000_000n * pow10(6));
    await mintJetton('loan', carol.address, 500_000n * pow10(6));
    await mintJetton('loan', liqDirect.address, 100_000n * pow10(6));
    await mintJetton('loan', liqFallback.address, 100_000n * pow10(6));
    await mintJetton('loan', liqSpike.address, 100_000n * pow10(6));
    await mintJetton('col', carol.address, 200_000n * pow10(9));
    await mintJetton('col', alice.address, 200_000n * pow10(9));
    await mintJetton('col', bob.address, 200_000n * pow10(9));
    await mintJetton('col', supplier.address, 50_000n * pow10(9));

    // Bootstrap pool liquidity & collateral via real TEP-74 transfer notifications.
    {
      const op = nextOp();
      await sendJettonToPool(
        'loan',
        supplier,
        INITIAL_SUPPLY,
        packSupplyForwardPayload(op, supplier.address)
      );
      const op2 = nextOp();
      await sendJettonToPool(
        'col',
        carol,
        INITIAL_COL_CAROL,
        packDepositColForwardPayload(op2, carol.address)
      );
      const op3 = nextOp();
      await sendJettonToPool(
        'col',
        alice,
        INITIAL_COL_ALICE,
        packDepositColForwardPayload(op3, alice.address)
      );
      const op4 = nextOp();
      await sendJettonToPool(
        'col',
        bob,
        INITIAL_COL_BOB,
        packDepositColForwardPayload(op4, bob.address)
      );
    }
    let bootState = await pool.getPoolState();
    expect(bootState.sTotal).toBe(INITIAL_SUPPLY);
    expect(bootState.cTotal).toBe(
      INITIAL_COL_CAROL + INITIAL_COL_ALICE + INITIAL_COL_BOB
    );

    interface PoolPos {
      key: 'supplier' | 'alice' | 'bob' | 'carol';
      treasury: SandboxContract<TreasuryContract>;
      pos: SandboxContract<UserPosition>;
      pq: ReturnType<typeof XmssKeypair.createFastForTesting>;
      pkSeed: Buffer;
      nextLeaf: number;
      ownerHash: bigint;
    }

    async function initPoolPos(
      key: PoolPos['key'],
      treasury: SandboxContract<TreasuryContract>,
      leafCount: number
    ): Promise<PoolPos> {
      const pkSeed = makeSeed(`w2-pool-${key}-pk`);
      const activeLeaves = Array.from({ length: leafCount }, (_, i) => i);
      const pq = XmssKeypair.createFastForTesting(
        makeSeed(`w2-pool-${key}-ms`),
        pkSeed,
        12,
        activeLeaves
      );
      const ownerHash = addrHashBigInt(treasury.address);
      const pos = bc.openContract(
        UserPosition.createFromConfig(
          { poolAddr: pool.address, ownerHash },
          codes.pos
        )
      );
      await pos.sendInit(treasury.getSender(), 80_000_000n, {
        opId: nextOp(),
        xmssRoot: bufToUint256(pq.root),
        pkSeed: bufToUint256(pkSeed),
        height: 12,
        networkId: NETWORK_ID,
        tep911BackupHash: bufToUint256(makeSeed(`w2-pool-${key}-tep911`)),
      });
      return { key, treasury, pos, pq, pkSeed, nextLeaf: 0, ownerHash };
    }

    const posSupplier = await initPoolPos('supplier', supplier, 32);
    const posAlice = await initPoolPos('alice', alice, 80);
    const posBob = await initPoolPos('bob', bob, 80);
    const posCarol = await initPoolPos('carol', carol, 32);
    const posMap: Record<PoolPos['key'], PoolPos> = {
      supplier: posSupplier,
      alice: posAlice,
      bob: posBob,
      carol: posCarol,
    };
    const treasuryMap: Record<PoolPos['key'], SandboxContract<TreasuryContract>> = {
      supplier,
      alice,
      bob,
      carol,
    };

    const lowGasPayer = liqFallback;
    const trackedHashes = [
      deployer,
      guardian,
      oracleTreasury,
      supplier,
      alice,
      bob,
      carol,
      liqDirect,
      liqFallback,
      liqSpike,
    ].map((t) => ({
      label: t.address.toString(),
      hash: addrHashBigInt(t.address),
    }));

    // Oracle epoch helpers.
    let epochSeq = 1n;
    let currentColPriceWad = 5n * WAD;
    let currentLoanPriceWad = 1n * WAD;
    async function pushOracleRoot(
      colPriceWad: bigint,
      loanPriceWad: bigint
    ): Promise<Cell> {
      const colSigma = colPriceWad / 1000n > 0n ? colPriceWad / 1000n : 1n;
      const loanSigma = loanPriceWad / 1000n > 0n ? loanPriceWad / 1000n : 1n;
      const leaves: OraclePriceLeaf[] = [
        { feedId: 0, priceWad: colPriceWad, sigmaWad: colSigma, sampleTs: bc.now! },
        { feedId: 1, priceWad: loanPriceWad, sigmaWad: loanSigma, sampleTs: bc.now! },
      ];
      const tree = new OracleMerkleTree(leaves);
      const epochId = epochSeq++;
      await pool.sendUpdateOracleRoot(
        oracleTreasury.getSender(),
        50_000_000n,
        nextOp(),
        epochId,
        bc.now!,
        bufToUint256(tree.root)
      );
      return packDualOracleProofCell(tree.proofForFeed(0), tree.proofForFeed(1));
    }

    // Share / value helpers mirroring common/math.tolk.
    function sharesForAssetsFloor(
      totalAssets: bigint,
      totalShares: bigint,
      targetAssets: bigint
    ): bigint {
      if (targetAssets <= 0n) return 1n;
      const den = totalAssets + 1n;
      const num = targetAssets * (totalShares + 1_000_000n);
      const s = (num + den - 1n) / den;
      return s > 0n ? s : 1n;
    }

    function assetsFromSharesFloor(
      shares: bigint,
      totalAssets: bigint,
      totalShares: bigint
    ): bigint {
      if (shares <= 0n) return 0n;
      return (shares * (totalAssets + 1n)) / (totalShares + 1_000_000n);
    }

    function assetsFromSharesCeil(
      shares: bigint,
      totalAssets: bigint,
      totalShares: bigint
    ): bigint {
      if (shares <= 0n) return 0n;
      const den = totalShares + 1_000_000n;
      return (shares * (totalAssets + 1n) + den - 1n) / den;
    }

    function valueWad(
      amount: bigint,
      priceWad: bigint,
      decimals: number
    ): bigint {
      if (amount <= 0n) return 0n;
      return (amount * priceWad) / pow10(decimals);
    }

    function hfHelper(
      colAmt: bigint,
      colPriceWad: bigint,
      debtAmt: bigint,
      loanPriceWad: bigint
    ): bigint {
      const colVal = valueWad(colAmt, colPriceWad, 9);
      const debtVal = valueWad(debtAmt, loanPriceWad, 6);
      if (debtVal <= 0n) return 10n ** 30n;
      return ((colVal * LLTV_WAD) / WAD * WAD) / debtVal;
    }

    async function estimatePositionHf(
      key: PoolPos['key'],
      colPriceWad: bigint,
      loanPriceWad: bigint,
      isLiq: boolean
    ): Promise<{ hf: bigint; colAmt: bigint; debtAmt: bigint }> {
      const ps = await posMap[key].pos.getPositionState();
      const st = await pool.getPoolState();
      const colAmt = assetsFromSharesFloor(ps.colShares, st.cTotal, st.cShares);
      const debtAmt = assetsFromSharesCeil(ps.debtShares, st.bTotal, st.bShares);
      const colLow = (colPriceWad * (isLiq ? 999n : 998n)) / 1000n;
      const loanHigh = (loanPriceWad * (isLiq ? 1001n : 1002n)) / 1000n;
      return { hf: hfHelper(colAmt, colLow, debtAmt, loanHigh), colAmt, debtAmt };
    }

    // UserPosition action wrappers.
    async function doBorrowRaw(
      key: PoolPos['key'],
      amount: bigint,
      proof: Cell
    ) {
      const p = posMap[key];
      const opId = nextOp();
      const leaf = p.nextLeaf++;
      const validUntil = bc.now! + 120;
      const sig = p.pq.sign(
        leaf,
        validUntil,
        computeMsgHashForAddress(
          p.pos.address,
          NETWORK_ID,
          leaf,
          validUntil,
          hashBorrowPayload(opId, amount, p.treasury.address, 0n)
        )
      );
      const res = await p.pos.sendBorrow(p.treasury.getSender(), 400_000_000n, {
        opId,
        amount,
        recipient: p.treasury.address,
        maxDebtShares: 0n,
        sig,
        oracleDualProof: proof,
      });
      expect(findExitCode(res.transactions, p.pos.address, Opcodes.POS_BORROW)).toBe(0);
      return res;
    }

    async function doWithdrawColRaw(
      key: PoolPos['key'],
      shares: bigint,
      proof?: Cell
    ) {
      const p = posMap[key];
      const user = treasuryMap[key];
      const opId = nextOp();
      const leaf = p.nextLeaf++;
      const validUntil = bc.now! + 120;
      const sig = p.pq.sign(
        leaf,
        validUntil,
        computeMsgHashForAddress(
          p.pos.address,
          NETWORK_ID,
          leaf,
          validUntil,
          hashWithdrawColPayload(opId, shares, user.address, 0n)
        )
      );
      const res = await p.pos.sendWithdrawCol(user.getSender(), 400_000_000n, {
        opId,
        shares,
        recipient: user.address,
        minAssetsOut: 0n,
        sig,
        oracleDualProof: proof,
      });
      expect(findExitCode(res.transactions, p.pos.address, Opcodes.POS_WITHDRAW_COL)).toBe(0);
      return res;
    }

    async function doWithdrawSupRaw(key: PoolPos['key'], shares: bigint) {
      const p = posMap[key];
      const user = treasuryMap[key];
      const opId = nextOp();
      const leaf = p.nextLeaf++;
      const validUntil = bc.now! + 120;
      const sig = p.pq.sign(
        leaf,
        validUntil,
        computeMsgHashForAddress(
          p.pos.address,
          NETWORK_ID,
          leaf,
          validUntil,
          hashWithdrawSupPayload(opId, shares, user.address, 0n)
        )
      );
      const res = await p.pos.sendWithdrawSup(user.getSender(), 400_000_000n, {
        opId,
        shares,
        recipient: user.address,
        minAssetsOut: 0n,
        sig,
      });
      expect(findExitCode(res.transactions, p.pos.address, Opcodes.POS_WITHDRAW_SUP)).toBe(0);
      return res;
    }

    async function doEmergencyExitRaw(
      key: PoolPos['key'],
      shares: bigint,
      recipient: Address,
      isCol: boolean,
      proof?: Cell
    ) {
      const p = posMap[key];
      const user = treasuryMap[key];
      const opId = nextOp();
      const leaf = p.nextLeaf++;
      const validUntil = bc.now! + 120;
      const sig = p.pq.sign(
        leaf,
        validUntil,
        computeMsgHashForAddress(
          p.pos.address,
          NETWORK_ID,
          leaf,
          validUntil,
          hashEmergencyExitPayload(opId, isCol, shares, recipient, 0n)
        )
      );
      const res = await p.pos.sendEmergencyExit(user.getSender(), 400_000_000n, {
        opId,
        isCol,
        shares,
        recipient,
        minAssetsOut: 0n,
        sig,
        oracleDualProof: proof,
      });
      expect(findExitCode(res.transactions, p.pos.address, Opcodes.POS_EMERGENCY_EXIT)).toBe(0);
      return res;
    }

    // Bootstrap seed borrow @ $5/TON: seeds SecurityGuard anchors (5 WAD, 1 WAD)
    // and gives borrowers a baseline position.
    let setupProof = await pushOracleRoot(currentColPriceWad, currentLoanPriceWad);
    await doBorrowRaw('alice', 500n * pow10(6), setupProof);
    await doBorrowRaw('alice', 1_150n * pow10(6), setupProof);
    await doBorrowRaw('bob', 1_650n * pow10(6), setupProof);
    {
      const g = await pool.getSecurityGuards();
      expect(g.anchorColPriceWad).toBe(currentColPriceWad);
      expect(g.anchorLoanPriceWad).toBe(currentLoanPriceWad);
      expect((await posAlice.pos.getPositionState()).debtShares).toBeGreaterThan(0n);
      expect((await posBob.pos.getPositionState()).debtShares).toBeGreaterThan(0n);
    }

    let lastSunsetMode = false;
    const coverage = {
      supplyInside: 0,
      supplyCross: 0,
      depositInside: 0,
      depositCross: 0,
      borrowInside: 0,
      borrowOverCap: 0,
      borrowRejectedGuard: 0,
      withdrawSupInside: 0,
      withdrawSupOverCap: 0,
      withdrawColInside: 0,
      withdrawColOverCap: 0,
      withdrawColRejectedGuard: 0,
      crashDirect: 0,
      directLiqChecked: 0,
      spike: 0,
      emergencyExitAdvance: 0,
      lowGasLiq: 0,
      claimRefund: 0,
      repay: 0,
      sunsetEnabled: 0,
      sunsetFlipRejected: 0,
      sunsetBlockedSupply: 0,
      sunsetBlockedDeposit: 0,
      sunsetBlockedBorrow: 0,
      winddownRepay: 0,
      randomSteps: 0,
      randomPostSunsetSteps: 0,
    };

    async function assertPoolInvariants(label: string) {
      const st = await pool.getPoolState();
      const caps = await pool.getCapState();
      expect(st.bTotal).toBeLessThanOrEqual(st.sTotal + st.rReserve);
      expect(st.cTotal).toBeGreaterThanOrEqual(0n);
      expect(st.sTotal).toBeGreaterThanOrEqual(0n);
      expect(st.bTotal).toBeGreaterThanOrEqual(0n);
      expect(st.rReserve).toBeGreaterThanOrEqual(0n);
      expect(st.paused).toBe(false); // badDebtAutoPauseBps=0; no pause expected
      expect(caps.maxSupplyCap).toBe(MAX_SUPPLY_CAP);
      expect(caps.maxColCap).toBe(MAX_COL_CAP);
      if (lastSunsetMode) {
        expect(caps.sunsetMode).toBe(true);
      }
      if (caps.sunsetMode) lastSunsetMode = true;
      for (const a of trackedHashes) {
        const pending = await pool.getPendingRefund(a.hash);
        const balances = await pool.getRefundBalances(a.hash);
        expect(pending.refundL).toBe(balances.refundL);
        expect(pending.refundC).toBe(balances.refundC);
      }
    }

    // -----------------------------------------------------------------
    // Pool operation helpers
    // -----------------------------------------------------------------
    async function supplyOp(
      key: 'alice' | 'bob' | 'carol' | 'supplier',
      mode: 'inside' | 'cross' | 'sunsetBlocked'
    ): Promise<void> {
      const user = treasuryMap[key];
      const stBefore = await pool.getPoolState();
      const caps = await pool.getCapState();
      const walletBal = await getJettonBalance(user.address, 'loan');
      let amount: bigint;
      if (mode === 'inside') {
        const room = caps.maxSupplyCap - stBefore.sTotal;
        const hardMax = room > 5_000_000n ? room - 5_000_000n : 0n;
        const desired = BigInt(rng.int(40, 100)) * pow10(6); // 40..100 USDT
        amount = desired < hardMax ? desired : hardMax;
        if (amount <= 0n) {
          // No room at the moment; exercise cross-cap refund path instead.
          mode = 'cross';
          amount = BigInt(rng.int(500, 2_000)) * pow10(6);
        }
      } else if (mode === 'cross') {
        const room = caps.maxSupplyCap > stBefore.sTotal
          ? caps.maxSupplyCap - stBefore.sTotal
          : 0n;
        amount = room + BigInt(rng.int(500, 2_000)) * pow10(6);
      } else {
        amount = BigInt(rng.int(50, 300)) * pow10(6);
      }
      if (amount > walletBal) amount = walletBal;
      expect(amount).toBeGreaterThan(0n);
      const userHash = addrHashBigInt(user.address);
      const prefBefore = await pool.getPendingRefund(userHash);
      const psBefore = await posMap[key].pos.getPositionState();
      const opId = nextOp();
      const res = await sendJettonToPool(
        'loan',
        user,
        amount,
        packSupplyForwardPayload(opId, user.address),
        150_000_000n
      );
      const notifTx = findTx(res.transactions, pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION);
      expect(notifTx).toBeDefined();
      expect(txExitCode(notifTx)).toBe(0);
      const stAfter = await pool.getPoolState();
      const prefAfter = await pool.getPendingRefund(userHash);
      const psAfter = await posMap[key].pos.getPositionState();
      const blocked =
        mode === 'sunsetBlocked' ||
        caps.sunsetMode ||
        (caps.maxSupplyCap > 0n && stBefore.sTotal + amount > caps.maxSupplyCap);
      if (!blocked) {
        expect(stAfter.sTotal).toBeGreaterThanOrEqual(stBefore.sTotal + amount);
        expect(stAfter.sShares).toBeGreaterThan(stBefore.sShares);
        expect(psAfter.supShares).toBeGreaterThan(psBefore.supShares);
        expect(prefAfter.refundL).toBe(prefBefore.refundL);
        coverage.supplyInside += 1;
      } else {
        expect(stAfter.sTotal).toBe(stBefore.sTotal);
        expect(stAfter.sShares).toBe(stBefore.sShares);
        expect(psAfter.supShares).toBe(psBefore.supShares);
        expect(prefAfter.refundL).toBe(prefBefore.refundL + amount);
        if (mode === 'sunsetBlocked' || caps.sunsetMode) {
          coverage.sunsetBlockedSupply += 1;
        } else {
          coverage.supplyCross += 1;
        }
      }
    }

    async function depositOp(
      key: 'alice' | 'bob' | 'carol' | 'supplier',
      mode: 'inside' | 'cross' | 'sunsetBlocked'
    ): Promise<void> {
      const user = treasuryMap[key];
      const stBefore = await pool.getPoolState();
      const caps = await pool.getCapState();
      const walletBal = await getJettonBalance(user.address, 'col');
      let amount: bigint;
      if (mode === 'inside') {
        const room = caps.maxColCap - stBefore.cTotal;
        const hardMax = room > 2n * pow10(9) ? room - 2n * pow10(9) : 0n;
        const desired = BigInt(rng.int(5, 40)) * pow10(9); // 5..40 TON
        amount = desired < hardMax ? desired : hardMax;
        if (amount <= 0n) {
          mode = 'cross';
          amount = BigInt(rng.int(100, 1_000)) * pow10(9);
        }
      } else if (mode === 'cross') {
        const room = caps.maxColCap > stBefore.cTotal
          ? caps.maxColCap - stBefore.cTotal
          : 0n;
        amount = room + BigInt(rng.int(50, 500)) * pow10(9);
      } else {
        amount = BigInt(rng.int(5, 40)) * pow10(9);
      }
      if (amount > walletBal) amount = walletBal;
      expect(amount).toBeGreaterThan(0n);
      const userHash = addrHashBigInt(user.address);
      const prefBefore = await pool.getPendingRefund(userHash);
      const psBefore = await posMap[key].pos.getPositionState();
      const opId = nextOp();
      const res = await sendJettonToPool(
        'col',
        user,
        amount,
        packDepositColForwardPayload(opId, user.address),
        150_000_000n
      );
      const notifTx = findTx(res.transactions, pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION);
      expect(notifTx).toBeDefined();
      expect(txExitCode(notifTx)).toBe(0);
      const stAfter = await pool.getPoolState();
      const prefAfter = await pool.getPendingRefund(userHash);
      const psAfter = await posMap[key].pos.getPositionState();
      const blocked =
        mode === 'sunsetBlocked' ||
        caps.sunsetMode ||
        (caps.maxColCap > 0n && stBefore.cTotal + amount > caps.maxColCap);
      if (!blocked) {
        expect(stAfter.cTotal).toBeGreaterThanOrEqual(stBefore.cTotal + amount);
        expect(stAfter.cShares).toBeGreaterThan(stBefore.cShares);
        expect(psAfter.colShares).toBeGreaterThan(psBefore.colShares);
        expect(prefAfter.refundC).toBe(prefBefore.refundC);
        coverage.depositInside += 1;
      } else {
        expect(stAfter.cTotal).toBe(stBefore.cTotal);
        expect(stAfter.cShares).toBe(stBefore.cShares);
        expect(psAfter.colShares).toBe(psBefore.colShares);
        expect(prefAfter.refundC).toBe(prefBefore.refundC + amount);
        if (mode === 'sunsetBlocked' || caps.sunsetMode) {
          coverage.sunsetBlockedDeposit += 1;
        } else {
          coverage.depositCross += 1;
        }
      }
    }

    async function borrowExpectOk(
      key: 'alice' | 'bob',
      amount: bigint,
      proof: Cell
    ): Promise<void> {
      const p = posMap[key];
      const stBefore = await pool.getPoolState();
      const psBefore = await p.pos.getPositionState();
      const balBefore = await getJettonBalance(p.treasury.address, 'loan');
      const gBefore = await pool.getSecurityGuards();
      await doBorrowRaw(key, amount, proof);
      const stAfter = await pool.getPoolState();
      const psAfter = await p.pos.getPositionState();
      const balAfter = await getJettonBalance(p.treasury.address, 'loan');
      const gAfter = await pool.getSecurityGuards();
      expect(psAfter.activeOpKind).toBe(0);
      expect(psAfter.debtShares).toBeGreaterThan(psBefore.debtShares);
      expect(stAfter.bTotal).toBeGreaterThanOrEqual(stBefore.bTotal + amount);
      expect(balAfter).toBe(balBefore + amount);
      expect(gAfter.anchorColPriceWad).toBe(currentColPriceWad);
      expect(gAfter.anchorLoanPriceWad).toBe(currentLoanPriceWad);
      expect(gAfter.maxSingleBorrow).toBe(gBefore.maxSingleBorrow);
      expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
      expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);
    }

    async function borrowExpectReject(
      key: 'alice' | 'bob' | 'carol',
      amount: bigint,
      proof: Cell
    ): Promise<void> {
      const p = posMap[key];
      const psBefore = await p.pos.getPositionState();
      const balBefore = await getJettonBalance(p.treasury.address, 'loan');
      const gBefore = await pool.getSecurityGuards();
      await doBorrowRaw(key, amount, proof);
      const psAfter = await p.pos.getPositionState();
      const balAfter = await getJettonBalance(p.treasury.address, 'loan');
      const gAfter = await pool.getSecurityGuards();
      expect(psAfter.activeOpKind).toBe(0);
      expect(psAfter.debtShares).toBe(psBefore.debtShares);
      expect(balAfter).toBe(balBefore);
      expect(gAfter.anchorColPriceWad).toBe(gBefore.anchorColPriceWad);
      expect(gAfter.anchorLoanPriceWad).toBe(gBefore.anchorLoanPriceWad);
      expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
    }

    async function borrowInsideOp(proof: Cell): Promise<void> {
      const candidates: Array<'alice' | 'bob'> = ['alice', 'bob'];
      let best: 'alice' | 'bob' = 'alice';
      let bestHf = -1n;
      for (const k of candidates) {
        const e = await estimatePositionHf(k, currentColPriceWad, currentLoanPriceWad, false);
        if (e.hf > bestHf) {
          bestHf = e.hf;
          best = k;
        }
      }
      const amount = bestHf > 1_200_000_000_000_000_000n
        ? BigInt(rng.int(20, 120)) * pow10(6)
        : 5n * pow10(6);
      if (bestHf < 1_020_000_000_000_000_000n) {
        // No healthy borrower capacity; exercise over-cap NACK instead.
        await borrowExpectReject('alice', MAX_SINGLE_BORROW + 100n * pow10(6), proof);
        coverage.borrowOverCap += 1;
        return;
      }
      await borrowExpectOk(best, amount, proof);
      coverage.borrowInside += 1;
    }

    async function borrowOverCapOp(proof: Cell): Promise<void> {
      const amount = MAX_SINGLE_BORROW + BigInt(rng.int(100, 1_000)) * pow10(6);
      await borrowExpectReject(rng.chance(0.5) ? 'alice' : 'bob', amount, proof);
      coverage.borrowOverCap += 1;
    }

    async function borrowSunsetBlockedOp(proof: Cell): Promise<void> {
      const amount = BigInt(rng.int(50, 300)) * pow10(6);
      await borrowExpectReject('alice', amount, proof);
      coverage.sunsetBlockedBorrow += 1;
    }

    async function withdrawSupOp(
      mode: 'inside' | 'overCap'
    ): Promise<void> {
      const p = posMap.supplier;
      const stBefore = await pool.getPoolState();
      const psBefore = await p.pos.getPositionState();
      const targetAssets = mode === 'inside' ? 100n * pow10(6) : 2_000n * pow10(6);
      let shares = sharesForAssetsFloor(stBefore.sTotal, stBefore.sShares, targetAssets);
      if (shares > psBefore.supShares) shares = psBefore.supShares;
      expect(shares).toBeGreaterThan(0n);
      const balBefore = await getJettonBalance(p.treasury.address, 'loan');
      await doWithdrawSupRaw('supplier', shares);
      const psAfter = await p.pos.getPositionState();
      const stAfter = await pool.getPoolState();
      const balAfter = await getJettonBalance(p.treasury.address, 'loan');
      expect(psAfter.activeOpKind).toBe(0);
      expect(psAfter.pendingWdSup).toBe(0n);
      expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
      if (mode === 'inside') {
        expect(psAfter.supShares).toBe(psBefore.supShares - shares);
        const delta = balAfter - balBefore;
        expect(delta).toBeGreaterThanOrEqual(targetAssets);
        expect(delta).toBeLessThan(targetAssets + 10_000_000n);
        expect(stAfter.sTotal).toBeLessThanOrEqual(stBefore.sTotal);
        coverage.withdrawSupInside += 1;
      } else {
        expect(psAfter.supShares).toBe(psBefore.supShares);
        expect(balAfter).toBe(balBefore);
        coverage.withdrawSupOverCap += 1;
      }
    }

    async function withdrawColOp(
      key: 'alice' | 'bob' | 'carol',
      mode: 'inside' | 'overCap',
      proof?: Cell
    ): Promise<void> {
      const p = posMap[key];
      const stBefore = await pool.getPoolState();
      const psBefore = await p.pos.getPositionState();
      const targetAssets =
        mode === 'inside' ? 100_000_000n : 2_000_000_000n; // 0.1 TON vs 2 TON (>1e9 cap)
      let shares = sharesForAssetsFloor(stBefore.cTotal, stBefore.cShares, targetAssets);
      if (shares > psBefore.colShares) shares = psBefore.colShares / 10n;
      if (shares <= 0n) shares = 1n;
      expect(shares).toBeLessThanOrEqual(psBefore.colShares);
      const balBefore = await getJettonBalance(p.treasury.address, 'col');
      const gBefore = await pool.getSecurityGuards();
      await doWithdrawColRaw(key, shares, proof);
      const psAfter = await p.pos.getPositionState();
      const balAfter = await getJettonBalance(p.treasury.address, 'col');
      const gAfter = await pool.getSecurityGuards();
      expect(psAfter.activeOpKind).toBe(0);
      expect(psAfter.pendingWdCol).toBe(0n);
      expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
      if (mode === 'inside') {
        expect(psAfter.colShares).toBe(psBefore.colShares - shares);
        expect(balAfter).toBeGreaterThan(balBefore);
        coverage.withdrawColInside += 1;
      } else {
        expect(psAfter.colShares).toBe(psBefore.colShares);
        expect(balAfter).toBe(balBefore);
        expect(gAfter.anchorColPriceWad).toBe(gBefore.anchorColPriceWad);
        coverage.withdrawColOverCap += 1;
      }
    }

    async function withdrawColInsideAuto(proof: Cell): Promise<void> {
      const candidates: Array<'alice' | 'bob'> = ['alice', 'bob'];
      let chosen: 'alice' | 'bob' | 'carol' = 'carol';
      let chosenProof: Cell | undefined = undefined;
      for (const k of candidates) {
        const ps = await posMap[k].pos.getPositionState();
        if (ps.colShares <= 0n) continue;
        const e = await estimatePositionHf(k, currentColPriceWad, currentLoanPriceWad, false);
        if (ps.debtShares > 0n && e.hf > 1_200_000_000_000_000_000n) {
          chosen = k;
          chosenProof = proof;
          break;
        }
        if (ps.debtShares === 0n) {
          chosen = k;
          chosenProof = undefined;
          break;
        }
      }
      await withdrawColOp(chosen, 'inside', chosenProof);
    }

    async function repayPartialOp(key: 'alice' | 'bob' = rng.chance(0.5) ? 'alice' : 'bob'): Promise<void> {
      const p = posMap[key];
      const stBefore = await pool.getPoolState();
      const psBefore = await p.pos.getPositionState();
      if (psBefore.debtShares === 0n) {
        // No debt on this actor; repay on the other if possible.
        const other: 'alice' | 'bob' = key === 'alice' ? 'bob' : 'alice';
        if ((await posMap[other].pos.getPositionState()).debtShares > 0n) {
          return repayPartialOp(other);
        }
        return;
      }
      const balBefore = await getJettonBalance(p.treasury.address, 'loan');
      const prefBefore = await pool.getPendingRefund(p.ownerHash);
      const debtAmt = assetsFromSharesCeil(psBefore.debtShares, stBefore.bTotal, stBefore.bShares);
      let amount = BigInt(rng.int(50, 200)) * pow10(6);
      if (amount > debtAmt) amount = debtAmt;
      if (amount > balBefore) amount = balBefore;
      expect(amount).toBeGreaterThan(0n);
      const opId = nextOp();
      const res = await sendJettonToPool(
        'loan',
        p.treasury,
        amount,
        packRepayForwardPayload(opId, p.treasury.address),
        150_000_000n
      );
      const settleTx = findTx(res.transactions, pool.address, Opcodes.REP_SETTLE);
      expect(settleTx).toBeDefined();
      expect(txExitCode(settleTx)).toBe(0);
      const psAfter = await p.pos.getPositionState();
      const prefAfter = await pool.getPendingRefund(p.ownerHash);
      expect(psAfter.debtShares).toBeLessThanOrEqual(psBefore.debtShares);
      expect(psAfter.activeOpKind).toBe(0);
      expect(await getJettonBalance(p.treasury.address, 'loan')).toBe(balBefore - amount);
      expect(prefAfter.refundL).toBeGreaterThanOrEqual(prefBefore.refundL);
      expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);
      coverage.repay += 1;
    }

    async function repayFullOp(key: 'alice' | 'bob'): Promise<boolean> {
      const p = posMap[key];
      const stBefore = await pool.getPoolState();
      const psBefore = await p.pos.getPositionState();
      if (psBefore.debtShares === 0n) return false;
      const debtAmt = assetsFromSharesCeil(psBefore.debtShares, stBefore.bTotal, stBefore.bShares);
      let balBefore = await getJettonBalance(p.treasury.address, 'loan');
      let amount = debtAmt + 10_000_000n; // overpay buffer (10 USDT) -> excess refundL
      if (balBefore < amount) {
        await mintJetton('loan', p.treasury.address, amount - balBefore + 1_000_000n * pow10(6));
        balBefore = await getJettonBalance(p.treasury.address, 'loan');
      }
      const prefBefore = await pool.getPendingRefund(p.ownerHash);
      const opId = nextOp();
      const res = await sendJettonToPool(
        'loan',
        p.treasury,
        amount,
        packRepayForwardPayload(opId, p.treasury.address),
        150_000_000n
      );
      const settleTx = findTx(res.transactions, pool.address, Opcodes.REP_SETTLE);
      expect(settleTx).toBeDefined();
      expect(txExitCode(settleTx)).toBe(0);
      const psAfter = await p.pos.getPositionState();
      const prefAfter = await pool.getPendingRefund(p.ownerHash);
      expect(psAfter.debtShares).toBe(0n);
      expect(psAfter.activeOpKind).toBe(0);
      expect(prefAfter.refundL).toBeGreaterThan(prefBefore.refundL);
      expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);
      coverage.repay += 1;
      return true;
    }

    // -----------------------------------------------------------------
    // SecurityGuards crash (-60%) / spike (+200%) scenarios
    // -----------------------------------------------------------------
    async function prepareForCrash(
      key: 'alice' | 'bob',
      proof: Cell
    ): Promise<void> {
      const p = posMap[key];
      // Ensure meaningful collateral exists (top up via deposit if ever depleted).
      let ps = await p.pos.getPositionState();
      let st = await pool.getPoolState();
      let colAmt = assetsFromSharesFloor(ps.colShares, st.cTotal, st.cShares);
      if (colAmt < 100n * pow10(9)) {
        const caps = await pool.getCapState();
        const room = caps.maxColCap - st.cTotal;
        if (room > 10n * pow10(9)) {
          const dep = room > 500n * pow10(9) ? 500n * pow10(9) : room - 2n * pow10(9);
          await depositOp(key, 'inside');
          void dep;
          ps = await p.pos.getPositionState();
          st = await pool.getPoolState();
          colAmt = assetsFromSharesFloor(ps.colShares, st.cTotal, st.cShares);
        }
      }
      const g = await pool.getSecurityGuards();
      const pAnchor = g.anchorColPriceWad;
      const pExt = (pAnchor * 4n) / 10n;
      const colLowExt = (pExt * 999n) / 1000n;
      for (let iter = 0; iter < 3; iter++) {
        ps = await p.pos.getPositionState();
        st = await pool.getPoolState();
        colAmt = assetsFromSharesFloor(ps.colShares, st.cTotal, st.cShares);
        const debtAmt = assetsFromSharesCeil(ps.debtShares, st.bTotal, st.bShares);
        const colValExt = valueWad(colAmt, colLowExt, 9);
        // Target liquidation HF ~0.92 at the -60% price.
        const desiredDebtVal = (colValExt * LLTV_WAD) / ((92n * WAD) / 100n) + 20n * WAD;
        const debtValNow = valueWad(debtAmt, (currentLoanPriceWad * 1001n) / 1000n, 6);
        if (debtValNow >= desiredDebtVal) break;
        const extraVal = desiredDebtVal - debtValNow;
        let amt = (extraVal * pow10(6)) / currentLoanPriceWad + 1n;
        // Cap by maxSingleBorrow AND by healthy HF at the anchor price (HF >= 1.05).
        const colValAnchor = valueWad(colAmt, (pAnchor * 998n) / 1000n, 9);
        const maxHealthyVal = (colValAnchor * LLTV_WAD) / ((105n * WAD) / 100n);
        const capVal = maxHealthyVal > debtValNow ? maxHealthyVal - debtValNow : 0n;
        let capAmt = (capVal * pow10(6)) / currentLoanPriceWad;
        if (capAmt > MAX_SINGLE_BORROW) capAmt = MAX_SINGLE_BORROW;
        if (amt > capAmt) amt = capAmt;
        if (amt <= 0n) break;
        await borrowExpectOk(key, amt, proof);
      }
      const hfExt = await estimatePositionHf(key, pExt, currentLoanPriceWad, true);
      expect(hfExt.hf).toBeLessThan(WAD);
    }

    async function ensureDebtForSpike(
      key: 'alice' | 'bob'
    ): Promise<void> {
      const ps = await posMap[key].pos.getPositionState();
      if (ps.debtShares > 0n) return;
      const amount = 100n * pow10(6);
      // proof provided by caller captured in closure variable lastStepProof
      await borrowExpectOk(key, amount, lastStepProof);
    }

    let lastStepProof: Cell;

    async function runExtremeScenario(
      kind: 'crash' | 'spike'
    ): Promise<void> {
      const targetKey: 'alice' | 'bob' = kind === 'crash' ? 'alice' : 'bob';
      if (kind === 'crash') {
        await prepareForCrash('alice', lastStepProof);
      } else {
        await ensureDebtForSpike('bob');
      }
      const guardsAnchor = await pool.getSecurityGuards();
      const pAnchor = guardsAnchor.anchorColPriceWad;
      const loanAnchor = guardsAnchor.anchorLoanPriceWad;
      expect(pAnchor).toBe(currentColPriceWad);
      expect(loanAnchor).toBe(currentLoanPriceWad);
      const pExt =
        kind === 'crash'
          ? (pAnchor * 4n) / 10n
          : (pAnchor * 300n) / 100n;
      const proofExt = await pushOracleRoot(pExt, currentLoanPriceWad);

      // 1. Risk-increasing borrow MUST reject WITHOUT poisoning anchors.
      const refuseBorrowKey: 'alice' | 'bob' = targetKey === 'alice' ? 'bob' : 'alice';
      const brPsBefore = await posMap[refuseBorrowKey].pos.getPositionState();
      await doBorrowRaw(refuseBorrowKey, 100n * pow10(6), proofExt);
      const brPsAfter = await posMap[refuseBorrowKey].pos.getPositionState();
      expect(brPsAfter.debtShares).toBe(brPsBefore.debtShares);
      expect(brPsAfter.activeOpKind).toBe(0);
      let guardsNow = await pool.getSecurityGuards();
      expect(guardsNow.anchorColPriceWad).toBe(guardsAnchor.anchorColPriceWad);
      expect(guardsNow.anchorLoanPriceWad).toBe(guardsAnchor.anchorLoanPriceWad);
      coverage.borrowRejectedGuard += 1;

      // 2. Risk-increasing normal with-debt collateral withdraw MUST reject
      //    without poisoning anchors.
      const wdPsBefore = await posMap[targetKey].pos.getPositionState();
      expect(wdPsBefore.debtShares).toBeGreaterThan(0n);
      expect(wdPsBefore.colShares).toBeGreaterThan(0n);
      const wdSt = await pool.getPoolState();
      let wdShares = sharesForAssetsFloor(wdSt.cTotal, wdSt.cShares, 50_000_000n);
      if (wdShares > wdPsBefore.colShares) wdShares = wdPsBefore.colShares / 10n;
      if (wdShares <= 0n) wdShares = 1n;
      await doWithdrawColRaw(targetKey, wdShares, proofExt);
      const wdPsAfter = await posMap[targetKey].pos.getPositionState();
      expect(wdPsAfter.colShares).toBe(wdPsBefore.colShares);
      expect(wdPsAfter.pendingWdCol).toBe(0n);
      expect(wdPsAfter.activeOpKind).toBe(0);
      guardsNow = await pool.getSecurityGuards();
      expect(guardsNow.anchorColPriceWad).toBe(guardsAnchor.anchorColPriceWad);
      expect(guardsNow.anchorLoanPriceWad).toBe(guardsAnchor.anchorLoanPriceWad);
      coverage.withdrawColRejectedGuard += 1;

      // 3. SUBOP_LIQUIDATE remains live with fresh extreme proof and advances anchors.
      const payer = kind === 'crash' ? liqDirect : liqSpike;
      const payerHash = addrHashBigInt(payer.address);
      const guardianHash = addrHashBigInt(guardian.address);
      const stBeforeLiq = await pool.getPoolState();
      const targetPsBefore = await posMap[targetKey].pos.getPositionState();
      const payerColBefore = await getJettonBalance(payer.address, 'col');
      const payerRefBefore = await pool.getPendingRefund(payerHash);
      const guardianRefBefore = await pool.getPendingRefund(guardianHash);
      const liqAmt = kind === 'crash' ? 5_000n * pow10(6) : 1_000n * pow10(6);
      const liqOp = nextOp();
      const liqRes = await sendJettonToPool(
        'loan',
        payer,
        liqAmt,
        packLiquidateForwardPayload(
          liqOp,
          posMap[targetKey].treasury.address,
          1n,
          proofExt
        ),
        150_000_000n
      );
      const settleTx = findTx(liqRes.transactions, pool.address, Opcodes.LIQ_SETTLE);
      expect(settleTx).toBeDefined();
      expect(txExitCode(settleTx)).toBe(0);
      const settleVal = (settleTx!.inMessage!.info as any).value.coins as bigint;
      expect(settleVal).toBeGreaterThanOrEqual(80_000_000n); // standard 0.15 TON direct gas
      const stAfterLiq = await pool.getPoolState();
      const targetPsAfter = await posMap[targetKey].pos.getPositionState();
      const payerColAfter = await getJettonBalance(payer.address, 'col');
      const payerRefAfter = await pool.getPendingRefund(payerHash);
      const guardianRefAfter = await pool.getPendingRefund(guardianHash);
      guardsNow = await pool.getSecurityGuards();
      // R-9: out-of-band risk-reducing ops preserve prior anchors.
      expect(guardsNow.anchorColPriceWad).toBe(guardsAnchor.anchorColPriceWad);
      expect(guardsNow.anchorLoanPriceWad).toBe(guardsAnchor.anchorLoanPriceWad);
      expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);
      expect((await pool.getEscrowCounts()).escrowOut).toBe(0);

      if (kind === 'crash') {
        const seizeAmt = stBeforeLiq.cTotal - stAfterLiq.cTotal;
        expect(seizeAmt).toBeGreaterThan(0n);
        expect(targetPsAfter.colShares).toBeLessThan(targetPsBefore.colShares);
        const payerColDelta = payerColAfter - payerColBefore;
        expect(payerColDelta).toBeGreaterThan(0n);
        const guardianDelta = guardianRefAfter.refundC - guardianRefBefore.refundC;
        expect(guardianDelta).toBeGreaterThanOrEqual(0n);
        // Direct-seize value conservation: delivered + protocol fee == seized collateral.
        expect(payerColDelta + guardianDelta).toBe(seizeAmt);
        // Direct delivery never books refundC for the liquidator.
        expect(payerRefAfter.refundC).toBe(payerRefBefore.refundC);
        expect(payerRefAfter.refundC).toBe(0n);
        coverage.crashDirect += 1;
        coverage.directLiqChecked += 1;
      } else {
        // +200% spike: liquidation workflow is live and advances anchors, but
        // healthy HF keeps collateral untouched and refunds loan as refundL.
        expect(stAfterLiq.cTotal).toBe(stBeforeLiq.cTotal);
        expect(stAfterLiq.cShares).toBe(stBeforeLiq.cShares);
        expect(targetPsAfter.colShares).toBe(targetPsBefore.colShares);
        expect(targetPsAfter.debtShares).toBe(targetPsBefore.debtShares);
        expect(payerColAfter).toBe(payerColBefore);
        expect(guardianRefAfter.refundC).toBe(guardianRefBefore.refundC);
        expect(payerRefAfter.refundL - payerRefBefore.refundL).toBe(liqAmt);
        expect(payerRefAfter.refundC).toBe(payerRefBefore.refundC);
        coverage.spike += 1;
      }

      // 4. OP_EMERGENCY_EXIT_REQ remains live with extreme proof and advances anchors,
      //    even beyond maxSingleWithdraw per-tx cap (2 TON > 1 TON cap).
      const carolPsBefore = await posMap.carol.pos.getPositionState();
      const stExBefore = await pool.getPoolState();
      let exShares = sharesForAssetsFloor(stExBefore.cTotal, stExBefore.cShares, 2_000_000_000n);
      if (exShares > carolPsBefore.colShares) exShares = carolPsBefore.colShares / 10n;
      expect(exShares).toBeGreaterThan(0n);
      const carolColBefore = await getJettonBalance(carol.address, 'col');
      await doEmergencyExitRaw('carol', exShares, carol.address, true, proofExt);
      const carolPsAfter = await posMap.carol.pos.getPositionState();
      const carolColAfter = await getJettonBalance(carol.address, 'col');
      const stExAfter = await pool.getPoolState();
      const outAmt = assetsFromSharesFloor(exShares, stExBefore.cTotal, stExBefore.cShares);
      expect(carolPsAfter.colShares).toBe(carolPsBefore.colShares - exShares);
      expect(carolPsAfter.activeOpKind).toBe(0);
      expect(carolColAfter - carolColBefore).toBe(outAmt);
      expect(stExAfter.cTotal).toBe(stExBefore.cTotal - outAmt);
      guardsNow = await pool.getSecurityGuards();
      expect(guardsNow.anchorColPriceWad).toBe(guardsAnchor.anchorColPriceWad);
      expect(guardsNow.anchorLoanPriceWad).toBe(guardsAnchor.anchorLoanPriceWad);
      // Guardian re-anchors to the new genuine price regime for subsequent fuzz steps.
      await pool.sendSetSecurityGuards(guardian.getSender(), 80_000_000n, {
        opId: nextOp(),
        maxPriceJumpBps: guardsNow.maxPriceJumpBps,
        anchorColPriceWad: pExt,
        anchorLoanPriceWad: currentLoanPriceWad,
        maxSingleBorrow: guardsNow.maxSingleBorrow,
        maxSingleWithdraw: guardsNow.maxSingleWithdraw,
        badDebtAutoPauseBps: guardsNow.badDebtAutoPauseBps,
      });
      coverage.emergencyExitAdvance += 1;

      currentColPriceWad = pExt;
    }

    async function runLowGasFallbackScenario(): Promise<void> {
      await prepareForCrash('bob', lastStepProof);
      const guardsAnchor = await pool.getSecurityGuards();
      const pAnchor = guardsAnchor.anchorColPriceWad;
      expect(pAnchor).toBe(currentColPriceWad);
      const pExt = (pAnchor * 4n) / 10n;
      const proofExt = await pushOracleRoot(pExt, currentLoanPriceWad);

      const payer = lowGasPayer;
      const payerHash = addrHashBigInt(payer.address);
      const guardianHash = addrHashBigInt(guardian.address);
      const stBefore = await pool.getPoolState();
      const bobPsBefore = await posBob.pos.getPositionState();
      const payerColBefore = await getJettonBalance(payer.address, 'col');
      const payerRefBefore = await pool.getPendingRefund(payerHash);
      const guardianRefBefore = await pool.getPendingRefund(guardianHash);
      const liqOp = nextOp();
      const liqAmt = 5_000n * pow10(6);

      // Move real loan jettons into the Pool's loan Jetton wallet (no forward
      // notification), then drive the Pool liquidation-notification handler and
      // stop before its LIQ_EXEC cascade so we can inject a genuinely low-gas
      // OP_LIQ_EXEC -> OP_LIQ_SETTLE path.
      const payerWallet = bc.openContract(
        MockJettonWallet.createFromAddress(
          await getJettonWalletAddress('loan', payer.address)
        )
      );
      await payerWallet.sendTransfer(payer.getSender(), 150_000_000n, {
        queryId: nextOp(),
        amount: liqAmt,
        destination: pool.address,
        responseDestination: payer.address,
        forwardTonAmount: 0n,
      });

      const notifBody = beginCell()
        .storeUint(Opcodes.JETTON_TRANSFER_NOTIFICATION, 32)
        .storeUint(liqOp, 64)
        .storeCoins(liqAmt)
        .storeAddress(payer.address)
        .storeBit(true)
        .storeRef(
          packLiquidateForwardPayload(
            liqOp,
            bob.address,
            1n,
            proofExt
          )
        )
        .endCell();
      const notifTx = await sendFirstTxAndStop(
        bc,
        poolLoanJW,
        pool.address,
        300_000_000n,
        notifBody
      );
      expect(txExitCode(notifTx)).toBe(0);
      expect((await pool.getEscrowCounts()).escrowLiq).toBe(1);

      // Recover the exact OP_LIQ_EXEC body emitted by the Pool and replay it to
      // the deterministic UserPosition with low gas (0.055 TON), producing a
      // genuine low-gas OP_LIQ_SETTLE (< 0.08 TON direct-delivery threshold).
      const outMsgs = Array.from((notifTx.outMessages as Map<any, any>).values());
      const execMsg = outMsgs.find((m: any) => {
        const b = m.body as Cell | undefined;
        if (!b) return false;
        const s = b.beginParse();
        if (s.remainingBits < 32) return false;
        return s.loadUint(32) === Opcodes.LIQ_EXEC;
      });
      expect(execMsg).toBeDefined();
      const execDest = execMsg!.info.dest as Address;
      const execBody = execMsg!.body as Cell;
      expect(execDest.equals(posBob.pos.address)).toBe(true);
      const execRes = await sendRawInternal(
        bc,
        pool.address,
        execDest,
        55_000_000n,
        execBody
      );
      const settleTx = findTx(execRes.transactions, pool.address, Opcodes.LIQ_SETTLE);
      expect(settleTx).toBeDefined();
      expect(txExitCode(settleTx)).toBe(0);
      const settleVal = (settleTx!.inMessage!.info as any).value.coins as bigint;
      expect(settleVal).toBeLessThan(80_000_000n);

      const stAfter = await pool.getPoolState();
      const bobPsAfter = await posBob.pos.getPositionState();
      const payerColAfter = await getJettonBalance(payer.address, 'col');
      const payerRefAfter = await pool.getPendingRefund(payerHash);
      const guardianRefAfter = await pool.getPendingRefund(guardianHash);
      const guardsAfter = await pool.getSecurityGuards();
      expect(guardsAfter.anchorColPriceWad).toBe(guardsAnchor.anchorColPriceWad);
      expect(guardsAfter.anchorLoanPriceWad).toBe(guardsAnchor.anchorLoanPriceWad);
      await pool.sendSetSecurityGuards(guardian.getSender(), 80_000_000n, {
        opId: nextOp(),
        maxPriceJumpBps: guardsAfter.maxPriceJumpBps,
        anchorColPriceWad: pExt,
        anchorLoanPriceWad: currentLoanPriceWad,
        maxSingleBorrow: guardsAfter.maxSingleBorrow,
        maxSingleWithdraw: guardsAfter.maxSingleWithdraw,
        badDebtAutoPauseBps: guardsAfter.badDebtAutoPauseBps,
      });

      const seizeAmt = stBefore.cTotal - stAfter.cTotal;
      expect(seizeAmt).toBeGreaterThan(0n);
      expect(bobPsAfter.colShares).toBeLessThan(bobPsBefore.colShares);
      expect(payerColAfter).toBe(payerColBefore); // no direct jetton delivery in fallback
      const payerRefCDelta = payerRefAfter.refundC - payerRefBefore.refundC;
      const guardianRefCDelta = guardianRefAfter.refundC - guardianRefBefore.refundC;
      expect(payerRefCDelta).toBeGreaterThan(0n);
      expect(guardianRefCDelta).toBeGreaterThanOrEqual(0n);
      expect(payerRefCDelta + guardianRefCDelta).toBe(seizeAmt);
      expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
      expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);
      // getPendingRefund matches getRefundBalances already asserted globally, and
      // must be nonzero for the low-gas liquidator.
      expect((await pool.getPendingRefund(payerHash)).refundC).toBe(payerRefAfter.refundC);
      expect(payerRefAfter.refundC).toBeGreaterThan(0n);
      coverage.lowGasLiq += 1;
      currentColPriceWad = pExt;
    }

    async function claimFallbackRefundOp(): Promise<void> {
      const p = lowGasPayer;
      const h = addrHashBigInt(p.address);
      const pending = await pool.getPendingRefund(h);
      expect(pending.refundC).toBeGreaterThan(0n);
      const stBefore = await pool.getPoolState();
      const colBefore = await getJettonBalance(p.address, 'col');
      const res = await pool.sendClaimRefund(p.getSender(), 150_000_000n, nextOp(), true);
      const claimTx = findTx(res.transactions, pool.address, Opcodes.POOL_CLAIM_REFUND);
      expect(claimTx).toBeDefined();
      expect(txExitCode(claimTx)).toBe(0);
      const pendingAfter = await pool.getPendingRefund(h);
      const balancesAfter = await pool.getRefundBalances(h);
      expect(pendingAfter.refundC).toBe(0n);
      expect(balancesAfter.refundC).toBe(0n);
      expect(pendingAfter.refundL).toBe(balancesAfter.refundL);
      const colAfter = await getJettonBalance(p.address, 'col');
      expect(colAfter - colBefore).toBe(pending.refundC);
      const stAfter = await pool.getPoolState();
      expect(stAfter.cTotal).toBe(stBefore.cTotal);
      expect(stAfter.cShares).toBe(stBefore.cShares);
      expect((await pool.getEscrowCounts()).escrowOut).toBe(0);
      expect((await pool.getEscrowCounts()).escrowLiq).toBe(0);
      coverage.claimRefund += 1;
    }

    async function enableSunsetOp(): Promise<void> {
      const before = await pool.getCapState();
      expect(before.sunsetMode).toBe(false);
      const res = await pool.sendSetCaps(guardian.getSender(), 80_000_000n, {
        opId: nextOp(),
        maxSupplyCap: MAX_SUPPLY_CAP,
        maxColCap: MAX_COL_CAP,
        sunsetMode: true,
      });
      expect(findExitCode(res.transactions, pool.address, Opcodes.POOL_SET_CAPS)).toBe(0);
      expect((await pool.getCapState()).sunsetMode).toBe(true);
      // One-way: attempting to flip sunsetMode back off must fail and preserve true.
      const resOff = await pool.sendSetCaps(guardian.getSender(), 80_000_000n, {
        opId: nextOp(),
        maxSupplyCap: MAX_SUPPLY_CAP,
        maxColCap: MAX_COL_CAP,
        sunsetMode: false,
      });
      expect(findExitCode(resOff.transactions, pool.address, Opcodes.POOL_SET_CAPS)).toBe(
        ErrorCodes.ERR_INVALID_PARAM
      );
      expect(await pool.getCapState()).toEqual({
        maxSupplyCap: MAX_SUPPLY_CAP,
        maxColCap: MAX_COL_CAP,
        sunsetMode: true,
      });
      coverage.sunsetEnabled += 1;
      coverage.sunsetFlipRejected += 1;
    }

    const rng = new Mulberry32(0x5e7f_00d1);
    const sunsetStep = 32;

    const preSunsetCoverageKeys = [
      'supplyInside',
      'supplyCross',
      'depositInside',
      'depositCross',
      'borrowInside',
      'borrowOverCap',
      'withdrawSupInside',
      'withdrawSupOverCap',
      'withdrawColInside',
      'withdrawColOverCap',
      'crashDirect',
      'spike',
      'lowGasLiq',
      'claimRefund',
    ] as const;

    for (let step = 0; step < 50; step++) {
      if (step > 0) bc.now! += rng.int(1, 8);

      // Fresh oracle root each step at current price (unless an extreme scenario
      // pushes its own extreme epoch inside the step).
      lastStepProof = await pushOracleRoot(currentColPriceWad, currentLoanPriceWad);

      let action: string;

      if (step === sunsetStep) {
        action = 'enableSunset';
      } else if (step < sunsetStep) {
        const missingKey = preSunsetCoverageKeys.find(
          (k) => (coverage[k] as number) === 0
        );
        if (step >= 4 && missingKey) {
          const mapping: Record<(typeof preSunsetCoverageKeys)[number], string> = {
            supplyInside: 'supplyInside',
            supplyCross: 'supplyCross',
            depositInside: 'depositInside',
            depositCross: 'depositCross',
            borrowInside: 'borrowInside',
            borrowOverCap: 'borrowOverCap',
            withdrawSupInside: 'withdrawSupInside',
            withdrawSupOverCap: 'withdrawSupOverCap',
            withdrawColInside: 'withdrawColInside',
            withdrawColOverCap: 'withdrawColOverCap',
            crashDirect: 'crashDirect',
            spike: 'spike',
            lowGasLiq: 'lowGasLiq',
            claimRefund: 'claimRefund',
          };
          action = mapping[missingKey];
        } else {
          coverage.randomSteps += 1;
          const r = rng.next();
          action =
            r < 0.1
              ? 'supplyInside'
              : r < 0.18
                ? 'supplyCross'
                : r < 0.28
                  ? 'depositInside'
                  : r < 0.36
                    ? 'depositCross'
                    : r < 0.48
                      ? 'borrowInside'
                      : r < 0.56
                        ? 'borrowOverCap'
                        : r < 0.66
                          ? 'withdrawSupInside'
                          : r < 0.72
                            ? 'withdrawSupOverCap'
                            : r < 0.82
                              ? 'withdrawColInside'
                              : r < 0.88
                                ? 'withdrawColOverCap'
                                : 'repayPartial';
        }
      } else if (step >= 45) {
        // Final wind-down guaranteed to reach B_total === 0.
        action = 'winddown';
      } else {
        const missingBlocked = (
          ['sunsetBlockedSupply', 'sunsetBlockedDeposit', 'sunsetBlockedBorrow'] as const
        ).find((k) => (coverage[k] as number) === 0);
        if (step >= 41 && missingBlocked) {
          action = missingBlocked;
        } else {
          coverage.randomPostSunsetSteps += 1;
          const r = rng.next();
          action =
            r < 0.34
              ? 'repayPartial'
              : r < 0.5
                ? 'withdrawSupInside'
                : r < 0.66
                  ? 'withdrawColInside'
                  : r < 0.76
                    ? 'sunsetBlockedSupply'
                    : r < 0.86
                      ? 'sunsetBlockedDeposit'
                      : r < 0.94
                        ? 'sunsetBlockedBorrow'
                        : 'repayPartial';
        }
      }

      await withStep(`pool step ${step} action=${action}`, async () => {
        switch (action) {
          case 'supplyInside':
            await supplyOp(rng.pick(['alice', 'bob', 'carol', 'supplier']), 'inside');
            break;
          case 'supplyCross':
            await supplyOp(rng.pick(['alice', 'bob', 'carol', 'supplier']), 'cross');
            break;
          case 'depositInside':
            await depositOp(rng.pick(['alice', 'bob', 'carol', 'supplier']), 'inside');
            break;
          case 'depositCross':
            await depositOp(rng.pick(['alice', 'bob', 'carol', 'supplier']), 'cross');
            break;
          case 'borrowInside':
            await borrowInsideOp(lastStepProof);
            break;
          case 'borrowOverCap':
            await borrowOverCapOp(lastStepProof);
            break;
          case 'withdrawSupInside':
            await withdrawSupOp('inside');
            break;
          case 'withdrawSupOverCap':
            await withdrawSupOp('overCap');
            break;
          case 'withdrawColInside':
            await withdrawColInsideAuto(lastStepProof);
            break;
          case 'withdrawColOverCap':
            await withdrawColOp(
              rng.chance(0.5) ? 'alice' : 'bob',
              'overCap',
              lastStepProof
            );
            break;
          case 'crashDirect':
            await runExtremeScenario('crash');
            break;
          case 'spike':
            await runExtremeScenario('spike');
            break;
          case 'lowGasLiq':
            await runLowGasFallbackScenario();
            break;
          case 'claimRefund':
            if ((await pool.getPendingRefund(addrHashBigInt(lowGasPayer.address))).refundC > 0n) {
              await claimFallbackRefundOp();
            } else {
              // Coverage fallback if a prior random state already consumed it.
              await withdrawColInsideAuto(lastStepProof);
            }
            break;
          case 'repayPartial':
            await repayPartialOp();
            break;
          case 'enableSunset':
            await enableSunsetOp();
            break;
          case 'sunsetBlockedSupply':
            await supplyOp('alice', 'sunsetBlocked');
            break;
          case 'sunsetBlockedDeposit':
            await depositOp('bob', 'sunsetBlocked');
            break;
          case 'sunsetBlockedBorrow':
            await borrowSunsetBlockedOp(lastStepProof);
            break;
          case 'winddown': {
            // Repay every remaining borrower debt to drive B_total === 0.
            for (const k of ['alice', 'bob'] as const) {
              while ((await posMap[k].pos.getPositionState()).debtShares > 0n) {
                const did = await repayFullOp(k);
                if (!did) break;
              }
            }
            coverage.winddownRepay += 1;
            break;
          }
          default:
            throw new Error(`unknown pool action ${action}`);
        }

        const capsAfter = await pool.getCapState();
        if (step > sunsetStep) {
          expect(capsAfter.sunsetMode).toBe(true);
        }
        await assertPoolInvariants(`pool step ${step} action=${action}`);
      });
    }

    expect(coverage.supplyInside).toBeGreaterThanOrEqual(1);
    expect(coverage.supplyCross).toBeGreaterThanOrEqual(1);
    expect(coverage.depositInside).toBeGreaterThanOrEqual(1);
    expect(coverage.depositCross).toBeGreaterThanOrEqual(1);
    expect(coverage.borrowInside).toBeGreaterThanOrEqual(1);
    expect(coverage.borrowOverCap).toBeGreaterThanOrEqual(1);
    expect(coverage.borrowRejectedGuard).toBeGreaterThanOrEqual(1);
    expect(coverage.withdrawSupInside).toBeGreaterThanOrEqual(1);
    expect(coverage.withdrawSupOverCap).toBeGreaterThanOrEqual(1);
    expect(coverage.withdrawColInside).toBeGreaterThanOrEqual(1);
    expect(coverage.withdrawColOverCap).toBeGreaterThanOrEqual(1);
    expect(coverage.withdrawColRejectedGuard).toBeGreaterThanOrEqual(1);
    expect(coverage.crashDirect).toBeGreaterThanOrEqual(1);
    expect(coverage.directLiqChecked).toBeGreaterThanOrEqual(1);
    expect(coverage.spike).toBeGreaterThanOrEqual(1);
    expect(coverage.emergencyExitAdvance).toBeGreaterThanOrEqual(2);
    expect(coverage.lowGasLiq).toBeGreaterThanOrEqual(1);
    expect(coverage.claimRefund).toBeGreaterThanOrEqual(1);
    expect(coverage.repay).toBeGreaterThanOrEqual(1);
    expect(coverage.sunsetEnabled).toBe(1);
    expect(coverage.sunsetFlipRejected).toBe(1);
    expect(coverage.sunsetBlockedSupply).toBeGreaterThanOrEqual(1);
    expect(coverage.sunsetBlockedDeposit).toBeGreaterThanOrEqual(1);
    expect(coverage.sunsetBlockedBorrow).toBeGreaterThanOrEqual(1);
    expect(coverage.winddownRepay).toBeGreaterThanOrEqual(1);
    expect(coverage.randomSteps).toBeGreaterThan(0);
    expect(coverage.randomPostSunsetSteps).toBeGreaterThan(0);

    const finalState = await pool.getPoolState();
    const finalCaps = await pool.getCapState();
    expect(finalCaps.sunsetMode).toBe(true);
    expect(finalState.bTotal).toBe(0n);
    expect(finalState.bTotal).toBeLessThanOrEqual(finalState.sTotal + finalState.rReserve);
    expect(finalState.cTotal).toBeGreaterThanOrEqual(0n);
    for (const a of trackedHashes) {
      const pending = await pool.getPendingRefund(a.hash);
      const balances = await pool.getRefundBalances(a.hash);
      expect(pending.refundL).toBe(balances.refundL);
      expect(pending.refundC).toBe(balances.refundC);
    }
  });

  // -------------------------------------------------------------------------
  // 4. R-1 universal ingress floor + fast unknown-opcode rejection (all 7)
  // -------------------------------------------------------------------------
  it('R-1: 1-nano unknown-op and low-value spam reverts cheaply before Storage.load across all 7 contracts without draining reserves', async () => {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('r1-deployer');
    const guardian = await bc.treasury('r1-guardian');
    const oracleAdmin = await bc.treasury('r1-oracle');
    const user = await bc.treasury('r1-user');
    const relayer = await bc.treasury('r1-relayer');

    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market: MARKET_TON_USDT,
          guardianAddr: guardian.address,
          oracleAddr: oracleAdmin.address,
          deployerAddr: deployer.address,
          userPosCode: codes.pos,
          initialLastAccrualTs: BASE_NOW,
          initialRStarWad: 100_000_000_000_000_000n,
        },
        codes.pool
      )
    );
    await pool.sendDeploy(deployer.getSender(), 300_000_000n);

    const pos = bc.openContract(
      UserPosition.createFromConfig(
        { poolAddr: pool.address, ownerHash: addrHashBigInt(user.address) },
        codes.pos
      )
    );
    await pos.sendInit(user.getSender(), 100_000_000n, {
      opId: 1n,
      xmssRoot: 12345n,
      pkSeed: 67890n,
      height: 4,
      networkId: NETWORK_ID,
      tep911BackupHash: 0n,
    });
    expect((await pos.getPositionState()).initialized).toBe(true);

    const oracle = bc.openContract(
      OracleEpoch.createFromConfig(
        {
          guardianAddr: guardian.address,
          networkId: NETWORK_ID,
          threshold: 1,
          signers: [],
        },
        codes.oracle
      )
    );
    await oracle.sendDeploy(deployer.getSender(), 300_000_000n);

    const guardianContract = bc.openContract(
      GuardianTimelock.createFromConfig(
        {
          networkId: NETWORK_ID,
          threshold: 1,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: [],
        },
        codes.guardian
      )
    );
    await guardianContract.sendDeploy(deployer.getSender(), 300_000_000n);

    const registry = bc.openContract(
      ProtocolRegistry.createFromConfig(
        {
          guardianAddr: guardian.address,
          oracleAddr: oracleAdmin.address,
          wtonMasterAddr: deployer.address,
          minClientVersion: 1,
        },
        codes.registry
      )
    );
    await registry.sendDeploy(deployer.getSender(), 300_000_000n);

    const wtonMaster = bc.openContract(
      WtonMaster.createFromConfig(
        {
          content: beginCell().storeStringTail('wTON').endCell(),
          walletCode: codes.wtonWallet,
        },
        codes.wtonMaster
      )
    );
    await wtonMaster.sendDeploy(deployer.getSender(), 100_000_000n);

    const wtonWalletData = wtonWalletInitData(user.address, wtonMaster.address, codes.wtonWallet);
    const wtonWalletAddr = contractAddress(0, { code: codes.wtonWallet, data: wtonWalletData });
    await deployer.send({
      to: wtonWalletAddr,
      value: 100_000_000n,
      init: { code: codes.wtonWallet, data: wtonWalletData },
      body: beginCell().endCell(),
    });

    const targets = [
      {
        name: 'isolated_pool',
        addr: pool.address,
        lowOp: Opcodes.LOCK_EXPIRED_NOTIFY,
        lowBody: beginCell().storeUint(Opcodes.LOCK_EXPIRED_NOTIFY, 32).storeUint(1n, 64).endCell(),
      },
      {
        name: 'oracle_epoch',
        addr: oracle.address,
        lowOp: Opcodes.ORACLE_ROTATE_SIGNER,
        lowBody: beginCell().storeUint(Opcodes.ORACLE_ROTATE_SIGNER, 32).storeUint(1n, 64).endCell(),
      },
      {
        name: 'guardian_timelock',
        addr: guardianContract.address,
        lowOp: Opcodes.GOV_EXECUTE,
        lowBody: beginCell().storeUint(Opcodes.GOV_EXECUTE, 32).storeUint(1n, 64).endCell(),
      },
      {
        name: 'user_position',
        addr: pos.address,
        lowOp: Opcodes.POS_INIT,
        lowBody: beginCell().storeUint(Opcodes.POS_INIT, 32).storeUint(1n, 64).endCell(),
      },
      {
        name: 'protocol_registry',
        addr: registry.address,
        lowOp: Opcodes.REG_SET_STATUS,
        lowBody: beginCell().storeUint(Opcodes.REG_SET_STATUS, 32).storeUint(1n, 64).endCell(),
      },
      {
        name: 'wton_master',
        addr: wtonMaster.address,
        lowOp: Opcodes.WTON_WRAP,
        lowBody: beginCell().storeUint(Opcodes.WTON_WRAP, 32).storeUint(1n, 64).endCell(),
      },
      {
        name: 'wton_wallet',
        addr: wtonWalletAddr,
        lowOp: Opcodes.JETTON_TRANSFER,
        lowBody: beginCell().storeUint(Opcodes.JETTON_TRANSFER, 32).storeUint(1n, 64).endCell(),
      },
    ];

    for (const t of targets) {
      // (1) True 1-nanoTON dust: TON skips compute (no-gas) and the reserve is not drained.
      const before = await getTonBalance(bc, t.addr);
      for (let i = 0; i < 8; i++) {
        const spamBody = beginCell()
          .storeUint(0xdeadbeef, 32)
          .storeUint(BigInt(100 + i), 64)
          .endCell();
        const res = await sendRawInternal(bc, relayer.address, t.addr, 1n, spamBody);
        const tx = findTx(res.transactions, t.addr, 0xdeadbeef);
        expect(tx).toBeDefined();
        const phase = (tx!.description as any).computePhase;
        expect((tx!.description as any).aborted).toBe(true);
        expect(phase.type === 'skipped' || txExitCode(tx!) === 0xffff).toBe(true);
      }
      const lowRes1n = await sendRawInternal(bc, relayer.address, t.addr, 1n, t.lowBody);
      const lowTx1n = findTx(lowRes1n.transactions, t.addr, t.lowOp);
      expect(lowTx1n).toBeDefined();
      expect((lowTx1n!.description as any).aborted).toBe(true);
      const after = await getTonBalance(bc, t.addr);
      expect(before - after).toBeLessThanOrEqual(1_000_000n);

      // (2) Dust value sufficient to run compute (0.001 TON): unknown op reverts before
      // Storage.load() (cheap gas) and low-value known op returns ERR_INSUFFICIENT_GAS (206).
      const dustValue = 1_000_000n;
      const spamBody = beginCell()
        .storeUint(0xdeadbeef, 32)
        .storeUint(777n, 64)
        .endCell();
      const spamRes = await sendRawInternal(bc, relayer.address, t.addr, dustValue, spamBody);
      const spamTx = findTx(spamRes.transactions, t.addr, 0xdeadbeef);
      expect(spamTx).toBeDefined();
      expect(txExitCode(spamTx!)).toBe(0xffff);
      expect((spamTx!.description as any).computePhase.gasUsed).toBeLessThanOrEqual(10_000n);

      const lowRes = await sendRawInternal(bc, relayer.address, t.addr, dustValue, t.lowBody);
      const lowTx = findTx(lowRes.transactions, t.addr, t.lowOp);
      expect(lowTx).toBeDefined();
      expect(txExitCode(lowTx!)).toBe(ErrorCodes.ERR_INSUFFICIENT_GAS);
      expect((lowTx!.description as any).computePhase.gasUsed).toBeLessThanOrEqual(10_000n);
      const afterDust = await getTonBalance(bc, t.addr);
      expect(after - afterDust).toBeLessThanOrEqual(10_000_000n);

      // Empty-body plain TON top-up remains free (accepted with exit code 0).
      const topup = await sendRawInternal(bc, relayer.address, t.addr, 1_000_000n, beginCell().endCell());
      const topupTx = findTx(topup.transactions, t.addr);
      expect(topupTx).toBeDefined();
      expect(txExitCode(topupTx!)).toBe(0);
    }
  });

  // -------------------------------------------------------------------------
  // 5. H-2 + M-4 + M-5 + L-6 regression suite
  // -------------------------------------------------------------------------
  it('H-2/M-4/M-5/L-6: dust bounce rejection (5 contracts), excesses floor, short text-comment top-ups, and persisted struct cell bounds', async () => {
    const bc = await Blockchain.create();
    bc.now = BASE_NOW;
    const deployer = await bc.treasury('h2-deployer');
    const guardian = await bc.treasury('h2-guardian');
    const oracleAdmin = await bc.treasury('h2-oracle');
    const user = await bc.treasury('h2-user');
    const attacker = await bc.treasury('h2-attacker');

    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market: MARKET_TON_USDT,
          guardianAddr: guardian.address,
          oracleAddr: oracleAdmin.address,
          deployerAddr: deployer.address,
          userPosCode: codes.pos,
          initialLastAccrualTs: BASE_NOW,
          initialRStarWad: 100_000_000_000_000_000n,
        },
        codes.pool
      )
    );
    await pool.sendDeploy(deployer.getSender(), 300_000_000n);

    const pos = bc.openContract(
      UserPosition.createFromConfig(
        { poolAddr: pool.address, ownerHash: addrHashBigInt(user.address) },
        codes.pos
      )
    );
    await pos.sendInit(user.getSender(), 100_000_000n, {
      opId: 1n,
      xmssRoot: 12345n,
      pkSeed: 67890n,
      height: 4,
      networkId: NETWORK_ID,
      tep911BackupHash: 0n,
    });

    const guardianContract = bc.openContract(
      GuardianTimelock.createFromConfig(
        {
          networkId: NETWORK_ID,
          threshold: 1,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: [],
        },
        codes.guardian
      )
    );
    await guardianContract.sendDeploy(deployer.getSender(), 300_000_000n);

    const registry = bc.openContract(
      ProtocolRegistry.createFromConfig(
        {
          guardianAddr: guardian.address,
          oracleAddr: oracleAdmin.address,
          wtonMasterAddr: deployer.address,
          minClientVersion: 1,
        },
        codes.registry
      )
    );
    await registry.sendDeploy(deployer.getSender(), 300_000_000n);

    const wtonMaster = bc.openContract(
      WtonMaster.createFromConfig(
        {
          content: beginCell().storeStringTail('wTON').endCell(),
          walletCode: codes.wtonWallet,
        },
        codes.wtonMaster
      )
    );
    await wtonMaster.sendDeploy(deployer.getSender(), 100_000_000n);

    const wtonWalletData = wtonWalletInitData(user.address, wtonMaster.address, codes.wtonWallet);
    const wtonWalletAddr = contractAddress(0, { code: codes.wtonWallet, data: wtonWalletData });
    await deployer.send({
      to: wtonWalletAddr,
      value: 100_000_000n,
      init: { code: codes.wtonWallet, data: wtonWalletData },
      body: beginCell().endCell(),
    });

    // H-2: 1-nanoTON & 0.001 TON dust bounces + forged-body bounces across all 5 handlers
    const bounceTargets = [
      { name: 'isolated_pool', addr: pool.address },
      { name: 'guardian_timelock', addr: guardianContract.address },
      { name: 'user_position', addr: pos.address },
      { name: 'wton_master', addr: wtonMaster.address },
      { name: 'wton_wallet', addr: wtonWalletAddr },
    ];
    const forgedRich = makeRichBounceBody(
      beginCell().storeUint(0xdeadbeef, 32).storeUint(999n, 64).endCell()
    );
    for (const t of bounceTargets) {
      const before = await getTonBalance(bc, t.addr);
      // 1-nanoTON dust bounce
      const b1 = await sendRawInternal(bc, attacker.address, t.addr, 1n, forgedRich, { bounced: true });
      const tx1 = findTx(b1.transactions, t.addr);
      expect(tx1).toBeDefined();
      const phase1 = (tx1!.description as any).computePhase;
      expect(phase1.type === 'skipped' || phase1.exitCode === 0).toBe(true);

      // 0.001 TON dust bounce (< MIN_OP_GAS_BOUNCE = 0.002 TON)
      const bDust = await sendRawInternal(bc, attacker.address, t.addr, 1_000_000n, forgedRich, { bounced: true });
      const txDust = findTx(bDust.transactions, t.addr);
      expect(txDust).toBeDefined();
      expect(txExitCode(txDust!)).toBe(0);
      expect((txDust!.description as any).computePhase.gasUsed).toBeLessThanOrEqual(10_000n);

      // Forged unknown-op bounce with full gas exits cleanly before Storage.load()
      const bFull = await sendRawInternal(bc, attacker.address, t.addr, 50_000_000n, forgedRich, { bounced: true });
      const txFull = findTx(bFull.transactions, t.addr);
      expect(txFull).toBeDefined();
      expect(txExitCode(txFull!)).toBe(0);
      expect((txFull!.description as any).computePhase.gasUsed).toBeLessThanOrEqual(10_000n);

      const after = await getTonBalance(bc, t.addr);
      expect(before - after).toBeLessThanOrEqual(1_000_000n);
    }

    // M-4: OP_JETTON_EXCESSES below MIN_OP_GAS_EXCESSES (0.002 TON) reverts with ERR_INSUFFICIENT_GAS
    const exBody = beginCell().storeUint(Opcodes.JETTON_EXCESSES, 32).storeUint(42n, 64).endCell();
    const exDust = await sendRawInternal(bc, attacker.address, pool.address, 1_000_000n, exBody);
    const exTx = findTx(exDust.transactions, pool.address, Opcodes.JETTON_EXCESSES);
    expect(exTx).toBeDefined();
    expect(txExitCode(exTx!)).toBe(ErrorCodes.ERR_INSUFFICIENT_GAS);
    expect((exTx!.description as any).computePhase.gasUsed).toBeLessThanOrEqual(10_000n);

    // M-5: Short text-comment top-ups (op == 0 and < 96 bits) accepted on UserPosition & ProtocolRegistry
    const textComment = beginCell().storeUint(0, 32).storeStringTail('topup for storage reserve').endCell();
    const shortBody = beginCell().storeUint(0x1234, 16).endCell();
    for (const addr of [pos.address, registry.address]) {
      const rText = await sendRawInternal(bc, user.address, addr, 10_000_000n, textComment);
      expect(txExitCode(findTx(rText.transactions, addr)!)).toBe(0);
      const rShort = await sendRawInternal(bc, user.address, addr, 10_000_000n, shortBody);
      expect(txExitCode(findTx(rShort.transactions, addr)!)).toBe(0);
    }

    // L-6: Explicit cell bit/ref-count assertions (<= 1023 bits, <= 4 refs) for all persisted structs
    const checkCellBounds = (label: string, c: Cell) => {
      expect({ label, bits: c.bits.length }).toEqual({
        label,
        bits: c.bits.length <= 1023 ? c.bits.length : -1,
      });
      expect({ label, refs: c.refs.length }).toEqual({
        label,
        refs: c.refs.length <= 4 ? c.refs.length : -1,
      });
      for (const r of c.refs) {
        checkCellBounds(`${label}->ref`, r);
      }
    };
    const maxU256 = (1n << 256n) - 1n;
    const maxU128 = (1n << 128n) - 1n;
    const maxU64 = (1n << 64n) - 1n;
    const maxAddr = new Address(0, Buffer.alloc(32, 0xff));

    // Inline hashmap values inside 256-bit key Dictionary (worst-case 256-bit key label)
    const escrowOutCell = beginCell()
      .storeBit(true)
      .storeUint(maxU256, 256)
      .storeUint(maxU128, 128)
      .storeUint(maxU128, 128)
      .storeUint(0xff, 8)
      .storeBit(true)
      .storeUint(0xff, 8)
      .storeUint(0xffffffff, 32)
      .storeUint(0xffffffff, 32)
      .storeUint(maxU64, 64)
      .endCell();
    const escrowOutDict = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Cell());
    escrowOutDict.set(0xfedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210n, escrowOutCell);
    const outLeaf = beginCell().storeDictDirect(escrowOutDict).endCell();
    // Verify raw inline leaf (value bits + 256-bit key + label overhead) fits strictly <= 1023 bits
    expect(escrowOutCell.bits.length + 256 + 16).toBeLessThanOrEqual(1023);
    checkCellBounds('EscrowOutEntry(inline)', escrowOutCell);
    checkCellBounds('EscrowOutEntry(dict)', outLeaf);

    const escrowLiqCell = beginCell()
      .storeUint(maxU256, 256)
      .storeUint(maxU256, 256)
      .storeUint(maxU128, 128)
      .storeUint(maxU64, 64)
      .storeUint(0xffffffff, 32)
      .endCell();
    expect(escrowLiqCell.bits.length + 256 + 16).toBeLessThanOrEqual(1023);
    checkCellBounds('EscrowLiqEntry(inline)', escrowLiqCell);

    const escrowInCell = beginCell()
      .storeBit(true)
      .storeUint(maxU256, 256)
      .storeUint(maxU256, 256)
      .storeUint(maxU128, 128)
      .storeUint(maxU128, 128)
      .storeUint(maxU64, 64)
      .endCell();
    checkCellBounds('EscrowInEntry', escrowInCell);

    const quarantineCell = beginCell()
      .storeBit(true)
      .storeUint(maxU256, 256)
      .storeUint(maxU256, 256)
      .storeUint(maxU128, 128)
      .storeUint(maxU128, 128)
      .storeUint(maxU128, 128)
      .storeUint(0xff, 8)
      .storeBit(true)
      .storeUint(0xff, 8)
      .storeUint(0xffffffff, 32)
      .storeUint(maxU64, 64)
      .endCell();
    checkCellBounds('QuarantineEntry', quarantineCell);

    const recentSettledCell = beginCell()
      .storeUint(maxU64, 64)
      .storeBit(true)
      .storeUint(maxU256, 256)
      .storeUint(maxU128, 128)
      .storeUint(0xffffffff, 32)
      .storeUint(maxU256, 256)
      .storeUint(0xffffffff, 32)
      .endCell();
    expect(recentSettledCell.bits.length + 64 + 16).toBeLessThanOrEqual(1023);
    checkCellBounds('RecentSettledEntry', recentSettledCell);

    const securityGuardsCell = beginCell()
      .storeUint(0xffff, 16)
      .storeUint(maxU128, 128)
      .storeUint(maxU128, 128)
      .storeCoins((1n << 120n) - 1n)
      .storeCoins((1n << 120n) - 1n)
      .storeUint(0xffff, 16)
      .endCell();
    checkCellBounds('SecurityGuards', securityGuardsCell);

    const queuedTxCell = beginCell()
      .storeAddress(maxAddr)
      .storeRef(beginCell().endCell())
      .storeUint(0xffffffff, 32)
      .storeCoins((1n << 120n) - 1n)
      .storeBit(true)
      .storeBit(true)
      .storeUint(0xffffffff, 32)
      .endCell();
    checkCellBounds('QueuedTx', queuedTxCell);

    const marketVersionCell = beginCell()
      .storeAddress(maxAddr)
      .storeUint(0xff, 8)
      .storeBit(true)
      .storeAddress(maxAddr)
      .storeUint(maxU256, 256)
      .storeUint(0xffffffff, 32)
      .storeUint(0xffffffff, 32)
      .endCell();
    checkCellBounds('MarketVersionEntry', marketVersionCell);

    const poolStateCell = (await bc.getContract(pool.address)).accountState;
    if (poolStateCell?.type === 'active' && poolStateCell.state.data) {
      checkCellBounds('PoolStorage', poolStateCell.state.data);
    }
    const posStateCell = (await bc.getContract(pos.address)).accountState;
    if (posStateCell?.type === 'active' && posStateCell.state.data) {
      checkCellBounds('UserPosStorage', posStateCell.state.data);
    }
  });
});
