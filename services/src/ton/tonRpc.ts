/**
 * Aegis TON-PQ — Typed TON RPC bridge & deterministic BOC payload builders.
 *
 * Transport is injectable (`TonRpcTransport.runGetMethod` / `sendBoc`) so all
 * readers, decoders and builders are fully testable offline without live RPC.
 *
 * Getter layouts are matched 1:1 against the contract ABI:
 *   - contracts/wrappers/IsolatedPool.ts
 *   - contracts/wrappers/UserPosition.ts
 *   - contracts/wrappers/OracleEpoch.ts
 *   - contracts/wrappers/GuardianTimelock.ts
 *   - contracts/contracts/*.tolk
 */
import { createHash } from 'crypto';
import {
  Address,
  beginCell,
  Cell,
  TupleItem,
  TupleReader,
} from '@ton/core';
import type { TonClient } from '@ton/ton';
import { DOM_ORACLE } from '../config/markets';

// ============================================================
// Opcodes / sub-ops (mirrors contracts/contracts/common/opcodes.tolk)
// ============================================================

export const OP_ORACLE_UPDATE_EPOCH = 0xae400001;
export const OP_JETTON_TRANSFER = 0x0f8a7ea5;
export const SUBOP_LIQUIDATE = 0x04;

const MAX_U32 = (1n << 32n) - 1n;
const MAX_U64 = (1n << 64n) - 1n;
const MAX_U128 = (1n << 128n) - 1n;
const MAX_U256 = (1n << 256n) - 1n;
const MAX_COINS = (1n << 120n) - 1n;

// ============================================================
// Transport abstraction
// ============================================================

export interface TonGetMethodResult {
  exitCode: number;
  stack: TupleReader;
  gasUsed?: bigint;
}

export interface TonSendBocResult {
  accepted?: boolean;
  hash?: string;
}

/**
 * Injectable TON transport. Live implementers wrap `@ton/ton` `TonClient`
 * (`createTonClientTransport`); tests inject a deterministic in-memory fake.
 */
export interface TonRpcTransport {
  runGetMethod(
    address: Address | string,
    method: string,
    stack?: TupleItem[]
  ): Promise<TonGetMethodResult>;
  sendBoc(boc: Buffer | string): Promise<TonSendBocResult>;
}

export class TonRpcError extends Error {
  constructor(
    readonly method: string,
    readonly exitCode: number
  ) {
    super(`TON get-method "${method}" failed with exit code ${exitCode}`);
    this.name = 'TonRpcError';
  }
}

function toAddress(address: Address | string): Address {
  return typeof address === 'string' ? Address.parse(address) : address;
}

/**
 * Wraps a real `@ton/ton` TonClient into the offline-testable transport.
 */
export function createTonClientTransport(client: TonClient): TonRpcTransport {
  return {
    async runGetMethod(address, method, stack = []): Promise<TonGetMethodResult> {
      const res = await client.runMethodWithError(toAddress(address), method, stack);
      return {
        exitCode: res.exit_code,
        stack: res.stack,
        gasUsed: BigInt(res.gas_used),
      };
    },
    async sendBoc(boc: Buffer | string): Promise<TonSendBocResult> {
      const buf = Buffer.isBuffer(boc) ? boc : Buffer.from(boc, 'base64');
      await client.sendFile(buf);
      return { accepted: true };
    },
  };
}

// ============================================================
// Decoded getter state types (1:1 with wrappers)
// ============================================================

export interface PoolState {
  marketId: number;
  paused: boolean;
  haltedInsolvent: boolean;
  sTotal: bigint;
  sShares: bigint;
  bTotal: bigint;
  bShares: bigint;
  rReserve: bigint;
  badDebtSocialized: bigint;
  cTotal: bigint;
  cShares: bigint;
  accountedLExtra: bigint;
  accountedCExtra: bigint;
}

export interface PoolOracleState {
  epochId: bigint;
  epochTs: number;
  epochPriceRoot: bigint;
}

export interface PoolIrmState {
  lastAccrualTs: number;
  rStarWad: bigint;
  reserveFactorWad: bigint;
  utilizationWad: bigint;
}

export interface PoolCircuitBreakerState {
  outflowEwma: bigint;
  tvlRefEma: bigint;
  lastCbTs: number;
  cbGammaWad: bigint;
  cbWindowSec: number;
  cbBetaInWad: bigint;
}

export interface PoolEscrowCounts {
  escrowIn: number;
  escrowOut: number;
  escrowLiq: number;
  quarantine: number;
  processed: number;
}

export interface PositionState {
  initialized: boolean;
  poolAddr: Address;
  ownerHash: bigint;
  supShares: bigint;
  colShares: bigint;
  debtShares: bigint;
  pendingWdCol: bigint;
  pendingWdSup: bigint;
  activeOpId: bigint;
  activeOpKind: number;
  activeOpDeadline: number;
}

export interface SlotStateView {
  nextLeaf: number;
  bitmap: bigint;
}

export interface PqState {
  xmssRoot: bigint;
  pkSeed: bigint;
  xmssHeight: number;
  networkId: number;
  tep911BackupHash: bigint;
  slots: [SlotStateView, SlotStateView, SlotStateView, SlotStateView];
}

export interface EpochState {
  epochId: bigint;
  epochTs: number;
  epochPriceRoot: bigint;
  threshold: number;
  signerCount: number;
}

export interface GovState {
  threshold: number;
  signerCount: number;
  delaySec: number;
  nextTxId: bigint;
}

// ============================================================
// Raw stack decoders
// ============================================================

export type StackInput = TupleReader | TupleItem[];

function readerOf(stack: StackInput): TupleReader {
  return stack instanceof TupleReader ? stack : new TupleReader(stack);
}

function assertConsumed(reader: TupleReader, name: string): void {
  if (reader.remaining !== 0) {
    throw new Error(`TON getter ${name}: unexpected trailing stack items (${reader.remaining})`);
  }
}

function readUint(
  r: TupleReader,
  getter: string,
  field: string,
  bits: 8 | 16 | 32 | 64 | 128 | 256
): bigint {
  const raw = r.readBigNumber();
  const v = typeof raw === 'bigint' ? raw : BigInt(raw as number);
  const max = (1n << BigInt(bits)) - 1n;
  if (v < 0n || v > max) {
    throw new Error(`TON getter ${getter}: ${field} out of u${bits} range: ${v}`);
  }
  return v;
}

function readUintNumber(
  r: TupleReader,
  getter: string,
  field: string,
  bits: 8 | 16 | 32 | 64
): number {
  return Number(readUint(r, getter, field, bits));
}

function readInt32(r: TupleReader, getter: string, field: string): number {
  const raw = r.readBigNumber();
  const v = typeof raw === 'bigint' ? raw : BigInt(raw as number);
  if (v < -(1n << 31n) || v > (1n << 31n) - 1n) {
    throw new Error(`TON getter ${getter}: ${field} out of i32 range: ${v}`);
  }
  return Number(v);
}

function readBasechainAddress(
  r: TupleReader,
  getter: string,
  field: string
): Address {
  const addr = r.readAddress();
  if (addr.workChain !== 0) {
    throw new Error(
      `TON getter ${getter}: ${field} must be Basechain (workchain 0), got workchain ${addr.workChain}`
    );
  }
  return addr;
}

export function decodePoolState(stack: StackInput): PoolState {
  const r = readerOf(stack);
  const g = 'getPoolState';
  const state: PoolState = {
    marketId: readUintNumber(r, g, 'marketId', 16),
    paused: r.readBoolean(),
    haltedInsolvent: r.readBoolean(),
    sTotal: readUint(r, g, 'sTotal', 128),
    sShares: readUint(r, g, 'sShares', 128),
    bTotal: readUint(r, g, 'bTotal', 128),
    bShares: readUint(r, g, 'bShares', 128),
    rReserve: readUint(r, g, 'rReserve', 128),
    badDebtSocialized: readUint(r, g, 'badDebtSocialized', 128),
    cTotal: readUint(r, g, 'cTotal', 128),
    cShares: readUint(r, g, 'cShares', 128),
    accountedLExtra: readUint(r, g, 'accountedLExtra', 128),
    accountedCExtra: readUint(r, g, 'accountedCExtra', 128),
  };
  assertConsumed(r, g);
  return state;
}

export function decodeOracleState(stack: StackInput): PoolOracleState {
  const r = readerOf(stack);
  const g = 'getOracleState';
  const state: PoolOracleState = {
    epochId: readUint(r, g, 'epochId', 64),
    epochTs: readUintNumber(r, g, 'epochTs', 32),
    epochPriceRoot: readUint(r, g, 'epochPriceRoot', 256),
  };
  assertConsumed(r, g);
  return state;
}

export function decodeIrmState(stack: StackInput): PoolIrmState {
  const r = readerOf(stack);
  const g = 'getIrmState';
  const state: PoolIrmState = {
    lastAccrualTs: readUintNumber(r, g, 'lastAccrualTs', 32),
    rStarWad: readUint(r, g, 'rStarWad', 128),
    reserveFactorWad: readUint(r, g, 'reserveFactorWad', 128),
    utilizationWad: readUint(r, g, 'utilizationWad', 128),
  };
  assertConsumed(r, g);
  return state;
}

export function decodeCircuitBreakerState(stack: StackInput): PoolCircuitBreakerState {
  const r = readerOf(stack);
  const g = 'getCircuitBreakerState';
  const state: PoolCircuitBreakerState = {
    outflowEwma: readUint(r, g, 'outflowEwma', 128),
    tvlRefEma: readUint(r, g, 'tvlRefEma', 128),
    lastCbTs: readUintNumber(r, g, 'lastCbTs', 32),
    cbGammaWad: readUint(r, g, 'cbGammaWad', 128),
    cbWindowSec: readUintNumber(r, g, 'cbWindowSec', 32),
    cbBetaInWad: readUint(r, g, 'cbBetaInWad', 128),
  };
  assertConsumed(r, g);
  return state;
}

export function decodeEscrowCounts(stack: StackInput): PoolEscrowCounts {
  const r = readerOf(stack);
  const g = 'getEscrowCounts';
  const state: PoolEscrowCounts = {
    escrowIn: readUintNumber(r, g, 'escrowIn', 64),
    escrowOut: readUintNumber(r, g, 'escrowOut', 64),
    escrowLiq: readUintNumber(r, g, 'escrowLiq', 64),
    quarantine: readUintNumber(r, g, 'quarantine', 64),
    processed: readUintNumber(r, g, 'processed', 64),
  };
  assertConsumed(r, g);
  return state;
}

export function decodePositionState(stack: StackInput): PositionState {
  const r = readerOf(stack);
  const g = 'getPositionState';
  const state: PositionState = {
    initialized: r.readBoolean(),
    poolAddr: readBasechainAddress(r, g, 'poolAddr'),
    ownerHash: readUint(r, g, 'ownerHash', 256),
    supShares: readUint(r, g, 'supShares', 128),
    colShares: readUint(r, g, 'colShares', 128),
    debtShares: readUint(r, g, 'debtShares', 128),
    pendingWdCol: readUint(r, g, 'pendingWdCol', 128),
    pendingWdSup: readUint(r, g, 'pendingWdSup', 128),
    activeOpId: readUint(r, g, 'activeOpId', 64),
    activeOpKind: readUintNumber(r, g, 'activeOpKind', 8),
    activeOpDeadline: readUintNumber(r, g, 'activeOpDeadline', 32),
  };
  assertConsumed(r, g);
  return state;
}

export function decodePqState(stack: StackInput): PqState {
  const r = readerOf(stack);
  const g = 'getPqState';
  const xmssRoot = readUint(r, g, 'xmssRoot', 256);
  const pkSeed = readUint(r, g, 'pkSeed', 256);
  const xmssHeight = readUintNumber(r, g, 'xmssHeight', 8);
  const networkId = readInt32(r, g, 'networkId');
  const tep911BackupHash = readUint(r, g, 'tep911BackupHash', 256);
  const readSlot = (idx: number): SlotStateView => ({
    nextLeaf: readUintNumber(r, g, `slots[${idx}].nextLeaf`, 16),
    bitmap: readUint(r, g, `slots[${idx}].bitmap`, 64),
  });
  const state: PqState = {
    xmssRoot,
    pkSeed,
    xmssHeight,
    networkId,
    tep911BackupHash,
    slots: [readSlot(0), readSlot(1), readSlot(2), readSlot(3)],
  };
  assertConsumed(r, g);
  return state;
}

export function decodeEpochState(stack: StackInput): EpochState {
  const r = readerOf(stack);
  const g = 'getEpochState';
  const state: EpochState = {
    epochId: readUint(r, g, 'epochId', 64),
    epochTs: readUintNumber(r, g, 'epochTs', 32),
    epochPriceRoot: readUint(r, g, 'epochPriceRoot', 256),
    threshold: readUintNumber(r, g, 'threshold', 8),
    signerCount: readUintNumber(r, g, 'signerCount', 8),
  };
  assertConsumed(r, g);
  return state;
}

export function decodeGovState(stack: StackInput): GovState {
  const r = readerOf(stack);
  const g = 'getGovState';
  const state: GovState = {
    threshold: readUintNumber(r, g, 'threshold', 8),
    signerCount: readUintNumber(r, g, 'signerCount', 8),
    delaySec: readUintNumber(r, g, 'delaySec', 32),
    nextTxId: readUint(r, g, 'nextTxId', 64),
  };
  assertConsumed(r, g);
  return state;
}

// ============================================================
// Typed RPC reader client
// ============================================================

export interface AegisTonRpcOptions {
  transport: TonRpcTransport;
  poolAddress: Address | string;
  oracleEpochAddress?: Address | string;
  guardianTimelockAddress?: Address | string;
}

export interface ExecutedMessage {
  accepted: boolean;
  hash?: string;
}

export class AegisTonRpc {
  private readonly transport: TonRpcTransport;
  private readonly poolAddress: Address | string;
  private readonly oracleEpochAddress?: Address | string;
  private readonly guardianTimelockAddress?: Address | string;

  constructor(opts: AegisTonRpcOptions) {
    this.transport = opts.transport;
    this.poolAddress = opts.poolAddress;
    this.oracleEpochAddress = opts.oracleEpochAddress;
    this.guardianTimelockAddress = opts.guardianTimelockAddress;
  }

  private async get(
    address: Address | string,
    method: string,
    stack: TupleItem[] = []
  ): Promise<TupleReader> {
    const res = await this.transport.runGetMethod(address, method, stack);
    if (res.exitCode !== 0) {
      throw new TonRpcError(method, res.exitCode);
    }
    return res.stack;
  }

  private requireAddress(value: Address | string | undefined, label: string): Address | string {
    if (!value) {
      throw new Error(`AegisTonRpc: ${label} address is not configured`);
    }
    return value;
  }

  async getPoolState(): Promise<PoolState> {
    return decodePoolState(await this.get(this.poolAddress, 'getPoolState'));
  }

  async getOracleState(): Promise<PoolOracleState> {
    return decodeOracleState(await this.get(this.poolAddress, 'getOracleState'));
  }

  async getIrmState(): Promise<PoolIrmState> {
    return decodeIrmState(await this.get(this.poolAddress, 'getIrmState'));
  }

  async getCircuitBreakerState(): Promise<PoolCircuitBreakerState> {
    return decodeCircuitBreakerState(await this.get(this.poolAddress, 'getCircuitBreakerState'));
  }

  async getEscrowCounts(): Promise<PoolEscrowCounts> {
    return decodeEscrowCounts(await this.get(this.poolAddress, 'getEscrowCounts'));
  }

  async getPositionState(positionAddress: Address | string): Promise<PositionState> {
    return decodePositionState(
      await this.get(positionAddress, 'getPositionState')
    );
  }

  async getPqState(positionAddress: Address | string): Promise<PqState> {
    return decodePqState(await this.get(positionAddress, 'getPqState'));
  }

  async getEpochState(): Promise<EpochState> {
    return decodeEpochState(
      await this.get(
        this.requireAddress(this.oracleEpochAddress, 'oracleEpoch'),
        'getEpochState'
      )
    );
  }

  async getGovState(): Promise<GovState> {
    return decodeGovState(
      await this.get(
        this.requireAddress(this.guardianTimelockAddress, 'guardianTimelock'),
        'getGovState'
      )
    );
  }

  async sendBoc(boc: Buffer | string): Promise<ExecutedMessage> {
    const res = await this.transport.sendBoc(boc);
    return { accepted: res.accepted ?? true, hash: res.hash };
  }

  async sendCell(cell: Cell): Promise<ExecutedMessage> {
    return this.sendBoc(cell.toBoc());
  }
}

// ============================================================
// Bounded numeric helpers & hashing
// ============================================================

function assertIntInRange(
  name: string,
  value: bigint | number,
  min: bigint,
  max: bigint
): bigint {
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value)) {
      throw new Error(`${name} must be an integer`);
    }
    value = BigInt(value);
  }
  if (value < min || value > max) {
    throw new Error(`${name} out of range [${min}, ${max}]: ${value}`);
  }
  return value;
}

function assertUint(name: string, value: bigint | number, max: bigint): bigint {
  return assertIntInRange(name, value, 0n, max);
}

function toUint256(name: string, value: Buffer | bigint): bigint {
  if (typeof value === 'bigint') {
    return assertUint(name, value, MAX_U256);
  }
  if (!Buffer.isBuffer(value) || value.length !== 32) {
    throw new Error(`${name} must be a 32-byte Buffer or uint256 bigint`);
  }
  return BigInt('0x' + value.toString('hex'));
}

function uint256ToBuffer(value: bigint): Buffer {
  return Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
}

function u32BE(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function u64BE(n: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(n, 0);
  return b;
}

function sha256(...parts: Buffer[]): Buffer {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
}

export function assertOracleEpochTimestampBounds(params: {
  epochTs: number;
  nowTs: number;
  prevEpochTs?: number;
  maxFutureSkewSec?: number;
}): void {
  const prev = params.prevEpochTs ?? 0;
  const maxFuture = params.maxFutureSkewSec ?? 5;
  if (!Number.isInteger(params.epochTs) || params.epochTs < 0) {
    throw new Error('epochTs must be a non-negative integer');
  }
  if (params.epochTs > Number(MAX_U32)) {
    throw new Error('epochTs exceeds uint32');
  }
  if (!Number.isFinite(params.nowTs) || !Number.isFinite(prev) || prev < 0) {
    throw new Error('nowTs/prevEpochTs must be finite');
  }
  if (params.epochTs < prev) {
    throw new Error('epochTs is older than previous epoch');
  }
  if (params.epochTs > params.nowTs + maxFuture) {
    throw new Error('epochTs is in the future beyond allowed skew');
  }
}

/**
 * `DOM_ORACLE || epochId(64) || epochTs(32) || epochPriceRoot(256)` (no inline pools).
 */
export function computeOracleEpochPayloadHash(
  epochId: bigint,
  epochTs: number,
  epochPriceRoot: Buffer | bigint
): Buffer {
  const eid = assertUint('epochId', epochId, MAX_U64);
  const ts = assertIntInRange('epochTs', epochTs, 0n, MAX_U32);
  const root = uint256ToBuffer(toUint256('epochPriceRoot', epochPriceRoot));
  return sha256(DOM_ORACLE, u64BE(eid), u32BE(Number(ts)), root);
}

/**
 * Post-fix inline-pool payload hash:
 * `DOM_ORACLE || epochId(64) || epochTs(32) || epochPriceRoot(256) || hash(inlinePoolCell)(256)`.
 */
export function computeOracleEpochPayloadHashWithInlinePools(
  epochId: bigint,
  epochTs: number,
  epochPriceRoot: Buffer | bigint,
  inlinePoolsOrCell: Address[] | Cell
): Buffer {
  const eid = assertUint('epochId', epochId, MAX_U64);
  const ts = assertIntInRange('epochTs', epochTs, 0n, MAX_U32);
  const root = uint256ToBuffer(toUint256('epochPriceRoot', epochPriceRoot));
  const inlineCell =
    inlinePoolsOrCell instanceof Cell
      ? inlinePoolsOrCell
      : packAddressListCell(inlinePoolsOrCell);
  return sha256(
    DOM_ORACLE,
    u64BE(eid),
    u32BE(Number(ts)),
    root,
    inlineCell.hash()
  );
}

// ============================================================
// BOC builders
// ============================================================

export interface WotsSignature {
  leafIdx: number;
  validUntil: number;
  counter: number;
  chains: Buffer[]; // exactly 136 × 32-byte chain endpoints
  authPath: Buffer[]; // 2..16 × 32-byte siblings
}

export interface QuorumSigEntry {
  signerId: number;
  signature: WotsSignature;
}

function assertBuffer32(name: string, value: Buffer): void {
  if (!Buffer.isBuffer(value) || value.length !== 32) {
    throw new Error(`${name} must be a 32-byte Buffer`);
  }
}

/**
 * Matches contracts/wrappers/WotsC256.ts `packWotsSignatureCell` byte-for-byte:
 * root: counter(32) | ref chainCell(46-cell linked list) | [ref authCell].
 */
export function packWotsSignatureCell(sig: WotsSignature): Cell {
  if (sig.chains.length !== 136) {
    throw new Error(`WOTS signature chains must have 136 entries, got ${sig.chains.length}`);
  }
  if (sig.authPath.length < 2 || sig.authPath.length > 16) {
    throw new Error(`WOTS authPath length must be in [2, 16], got ${sig.authPath.length}`);
  }
  for (let i = 0; i < sig.chains.length; i++) {
    assertBuffer32(`chains[${i}]`, sig.chains[i]);
  }
  for (let i = 0; i < sig.authPath.length; i++) {
    assertBuffer32(`authPath[${i}]`, sig.authPath[i]);
  }
  const counter = assertUint('counter', sig.counter, MAX_U32);
  const leafIdx = assertUint('signature.leafIdx', sig.leafIdx, MAX_U32);
  const validUntil = assertUint('signature.validUntil', sig.validUntil, MAX_U32);

  let chainCell = beginCell().storeBuffer(sig.chains[135], 32).endCell();
  for (let c = 44; c >= 0; c--) {
    chainCell = beginCell()
      .storeBuffer(sig.chains[3 * c], 32)
      .storeBuffer(sig.chains[3 * c + 1], 32)
      .storeBuffer(sig.chains[3 * c + 2], 32)
      .storeRef(chainCell)
      .endCell();
  }

  const authGroups: Buffer[][] = [];
  for (let i = 0; i < sig.authPath.length; i += 3) {
    authGroups.push(sig.authPath.slice(i, i + 3));
  }
  let authCell: Cell | null = null;
  for (let g = authGroups.length - 1; g >= 0; g--) {
    const b = beginCell();
    for (const sib of authGroups[g]) {
      b.storeBuffer(sib, 32);
    }
    if (authCell) b.storeRef(authCell);
    authCell = b.endCell();
  }

  const root = beginCell()
    .storeUint(Number(counter), 32)
    .storeRef(chainCell);
  if (authCell) root.storeRef(authCell);
  // leafIdx/validUntil are carried in the quorum list entry (not the WOTS cell)
  void leafIdx;
  void validUntil;
  return root.endCell();
}

/**
 * Linked list of quorum signature entries. Each entry cell:
 *   signerId(8) | leafIdx(32) | validUntil(32) | ref sigCell | [ref nextEntryCell]
 */
export function packQuorumSigListCell(sigs: QuorumSigEntry[]): Cell {
  if (sigs.length === 0) throw new Error('Quorum signature list must be non-empty');
  if (sigs.length > 32) throw new Error('Quorum signature list exceeds max 32 signers');
  let cur: Cell | null = null;
  for (let i = sigs.length - 1; i >= 0; i--) {
    const entry = sigs[i];
    const signerId = Number(assertUint('signerId', entry.signerId, 255n));
    const leafIdx = Number(assertUint('leafIdx', entry.signature.leafIdx, MAX_U32));
    const validUntil = Number(assertUint('validUntil', entry.signature.validUntil, MAX_U32));
    const b = beginCell()
      .storeUint(signerId, 8)
      .storeUint(leafIdx, 32)
      .storeUint(validUntil, 32)
      .storeRef(packWotsSignatureCell(entry.signature));
    if (cur) b.storeRef(cur);
    cur = b.endCell();
  }
  return cur!;
}

/**
 * Linked list of addresses. Each cell: storeAddress(addr) | [ref nextCell].
 */
export function packAddressListCell(addrs: Address[]): Cell {
  if (!Array.isArray(addrs)) throw new Error('Address list must be an array');
  if (addrs.length === 0) throw new Error('Address list must be non-empty');
  if (addrs.length > 32) throw new Error('Address list exceeds max 32 entries');
  for (let i = 0; i < addrs.length; i++) {
    const addr = addrs[i];
    if (!(addr instanceof Address)) {
      throw new Error(`Address list entry ${i} must be an Address`);
    }
    if (addr.workChain !== 0) {
      throw new Error(
        `Address list entry ${i} must be Basechain (workchain 0), got workchain ${addr.workChain}`
      );
    }
  }
  let cur: Cell | null = null;
  for (let i = addrs.length - 1; i >= 0; i--) {
    const b = beginCell().storeAddress(addrs[i]);
    if (cur) b.storeRef(cur);
    cur = b.endCell();
  }
  return cur!;
}

export interface OracleEpochUpdateParams {
  opId: bigint;
  newEpoch: bigint;
  epochTs: number;
  epochPriceRoot: Buffer | bigint;
  sigs: QuorumSigEntry[];
  inlinePools?: Address[];
}

export interface BuiltOracleEpochUpdate {
  body: Cell;
  payloadHash: Buffer;
  inlinePoolCell: Cell | null;
  inlinePoolCellHash: Buffer | null;
  hasInlinePools: boolean;
}

/**
 * Builds the exact OP_ORACLE_UPDATE_EPOCH body + signed payload hash.
 *
 * Layout (post-fix H2/H3):
 *   op(32) | opId(64) | newEpoch(64) | epochTs(32) | epochPriceRoot(256) |
 *   sigCount(8) | hasInlinePools(bool) | ref sigList | [ref inlinePoolCell]
 */
export function buildOracleUpdateEpoch(params: OracleEpochUpdateParams): BuiltOracleEpochUpdate {
  const opId = assertUint('opId', params.opId, MAX_U64);
  const newEpoch = assertUint('newEpoch', params.newEpoch, MAX_U64);
  const epochTs = Number(assertUint('epochTs', params.epochTs, MAX_U32));
  const rootInt = toUint256('epochPriceRoot', params.epochPriceRoot);
  if (!Number.isInteger(epochTs)) {
    throw new Error('epochTs must be an integer');
  }
  if (params.sigs.length === 0) throw new Error('At least one quorum signature is required');
  if (params.sigs.length > 32) throw new Error('sigCount exceeds max 32');

  const hasInlinePools = !!params.inlinePools && params.inlinePools.length > 0;
  const sigListCell = packQuorumSigListCell(params.sigs);
  let inlinePoolCell: Cell | null = null;
  if (hasInlinePools) {
    inlinePoolCell = packAddressListCell(params.inlinePools!);
  }

  const b = beginCell()
    .storeUint(OP_ORACLE_UPDATE_EPOCH, 32)
    // Pass validated bigint values directly: Number(opId) / Number(newEpoch)
    // loses precision above 2^53-1 and corrupts the 64-bit header fields.
    .storeUint(opId, 64)
    .storeUint(newEpoch, 64)
    .storeUint(epochTs, 32)
    .storeUint(rootInt, 256)
    .storeUint(params.sigs.length, 8)
    .storeBit(hasInlinePools)
    .storeRef(sigListCell);
  if (inlinePoolCell) {
    b.storeRef(inlinePoolCell);
  }
  const body = b.endCell();

  const rootBuf = uint256ToBuffer(rootInt);
  const payloadHash = inlinePoolCell
    ? computeOracleEpochPayloadHashWithInlinePools(newEpoch, epochTs, rootBuf, inlinePoolCell)
    : computeOracleEpochPayloadHash(newEpoch, epochTs, rootBuf);

  return {
    body,
    payloadHash,
    inlinePoolCell,
    inlinePoolCellHash: inlinePoolCell ? inlinePoolCell.hash() : null,
    hasInlinePools,
  };
}

export function buildOracleUpdateEpochBody(params: OracleEpochUpdateParams): Cell {
  return buildOracleUpdateEpoch(params).body;
}

export interface OracleProofStepLike {
  isRight: boolean;
  sibling: Buffer;
}

export interface OracleProofLike {
  feedId: number;
  priceWad: bigint;
  sigmaWad: bigint;
  sampleTs: number;
  steps: OracleProofStepLike[];
}

/**
 * Matches contracts/wrappers/OracleMerkle.ts `packOracleProofCell`.
 */
export function packOracleProofCell(proof: OracleProofLike): Cell {
  if (proof.steps.length > 16) {
    throw new Error(`Oracle proof exceeds max 16 steps: ${proof.steps.length}`);
  }
  const chunks: OracleProofStepLike[][] = [];
  for (let i = 0; i < proof.steps.length; i += 3) {
    chunks.push(proof.steps.slice(i, i + 3));
  }
  let pathCell: Cell | null = null;
  for (let c = chunks.length - 1; c >= 0; c--) {
    const b = beginCell().storeUint(chunks[c].length, 8);
    for (const s of chunks[c]) {
      assertBuffer32('oracle proof sibling', s.sibling);
      b.storeBit(s.isRight).storeBuffer(s.sibling, 32);
    }
    if (pathCell) b.storeRef(pathCell);
    pathCell = b.endCell();
  }
  const root = beginCell()
    .storeUint(Number(assertUint('feedId', proof.feedId, 0xffffn)), 16)
    .storeUint(assertUint('priceWad', proof.priceWad, MAX_U128), 128)
    .storeUint(assertUint('sigmaWad', proof.sigmaWad, MAX_U128), 128)
    .storeUint(Number(assertUint('sampleTs', proof.sampleTs, MAX_U32)), 32)
    .storeUint(proof.steps.length, 8);
  if (pathCell) root.storeRef(pathCell);
  return root.endCell();
}

export function packDualOracleProofCell(colProof: OracleProofLike, loanProof: OracleProofLike): Cell {
  return beginCell()
    .storeRef(packOracleProofCell(colProof))
    .storeRef(packOracleProofCell(loanProof))
    .endCell();
}

export interface LiquidateForwardPayloadParams {
  opId: bigint;
  targetOwner: Address;
  minSeize: bigint;
  oracleDualProof: Cell;
}

/**
 * Builds the exact TEP-74 forward_payload for `SUBOP_LIQUIDATE`:
 *   subop(8)=0x04 | opId(64) | targetOwner(address) | minSeize(coins) | ref dualProof
 */
export function buildLiquidateForwardPayload(params: LiquidateForwardPayloadParams): Cell {
  const opId = assertUint('opId', params.opId, MAX_U64);
  const minSeize = assertUint('minSeize', params.minSeize, MAX_COINS);
  if (!(params.targetOwner instanceof Address)) {
    throw new Error('targetOwner must be an Address');
  }
  if (params.targetOwner.workChain !== 0) {
    throw new Error(
      `targetOwner must be Basechain (workchain 0), got workchain ${params.targetOwner.workChain}`
    );
  }
  if (!(params.oracleDualProof instanceof Cell)) {
    throw new Error('oracleDualProof must be a Cell');
  }
  return beginCell()
    .storeUint(SUBOP_LIQUIDATE, 8)
    .storeUint(opId, 64)
    .storeAddress(params.targetOwner)
    .storeCoins(minSeize)
    .storeRef(params.oracleDualProof)
    .endCell();
}

export const packLiquidateForwardPayload = buildLiquidateForwardPayload;

export function cellToBoc(cell: Cell): Buffer {
  return cell.toBoc();
}

export function computeCellHash(cell: Cell): Buffer {
  return cell.hash();
}
