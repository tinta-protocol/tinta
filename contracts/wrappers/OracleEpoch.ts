import { createHash } from 'crypto';
import {
  Address,
  beginCell,
  Cell,
  Contract,
  contractAddress,
  ContractProvider,
  Dictionary,
  Sender,
  SendMode,
} from '@ton/core';
import { Opcodes } from './MarketConfigs';
import { packWotsSignatureCell, WotsSignature } from './WotsC256';

export const ORACLE_ADMIN_SUBOP = {
  SET_SIGNER: 0,
  REMOVE_SIGNER: 1,
  SET_THRESHOLD: 2,
  SET_POOL: 3,
  SET_GUARDIAN: 4,
} as const;

export interface SlotStateConfig {
  nextLeaf: number;
  bitmap: bigint;
}

export interface FourSlotsConfig {
  s0: SlotStateConfig;
  s1: SlotStateConfig;
  s2: SlotStateConfig;
  s3: SlotStateConfig;
}

export interface SignerInitConfig {
  signerId: number;
  xmssRoot: Buffer | bigint;
  pkSeed: Buffer | bigint;
  height: number;
  slots?: FourSlotsConfig;
}

export interface QuorumSigEntry {
  signerId: number;
  signature: WotsSignature;
}

export interface OracleEpochConfig {
  guardianAddr: Address;
  networkId: number;
  threshold: number;
  signers: SignerInitConfig[];
  pools?: Array<{ marketId: number; address: Address }>;
  epochId?: bigint;
  epochTs?: number;
  epochPriceRoot?: Buffer | bigint;
}

function toBigInt256(v: Buffer | bigint): bigint {
  if (typeof v === 'bigint') return v;
  if (v.length !== 32) throw new Error(`Expected 32-byte buffer, got ${v.length}`);
  return BigInt('0x' + v.toString('hex'));
}

export function packEmptyFourSlotsCell(): Cell {
  return beginCell()
    .storeUint(0, 16)
    .storeUint(0, 64)
    .storeUint(0, 16)
    .storeUint(0, 64)
    .storeUint(0, 16)
    .storeUint(0, 64)
    .storeUint(0, 16)
    .storeUint(0, 64)
    .endCell();
}

export function packFourSlotsCell(slots?: FourSlotsConfig): Cell {
  if (!slots) return packEmptyFourSlotsCell();
  return beginCell()
    .storeUint(slots.s0.nextLeaf, 16)
    .storeUint(slots.s0.bitmap, 64)
    .storeUint(slots.s1.nextLeaf, 16)
    .storeUint(slots.s1.bitmap, 64)
    .storeUint(slots.s2.nextLeaf, 16)
    .storeUint(slots.s2.bitmap, 64)
    .storeUint(slots.s3.nextLeaf, 16)
    .storeUint(slots.s3.bitmap, 64)
    .endCell();
}

export function packSignerRecordCell(signer: SignerInitConfig): Cell {
  return beginCell()
    .storeUint(toBigInt256(signer.xmssRoot), 256)
    .storeUint(toBigInt256(signer.pkSeed), 256)
    .storeUint(signer.height, 8)
    .storeRef(packFourSlotsCell(signer.slots))
    .endCell();
}

export function packQuorumSigListCell(sigs: QuorumSigEntry[]): Cell {
  if (sigs.length === 0) throw new Error('Quorum signature list must be non-empty');
  if (sigs.length > 32) throw new Error(`Quorum signature count ${sigs.length} exceeds 32`);
  let cur: Cell | null = null;
  for (let i = sigs.length - 1; i >= 0; i--) {
    const entry = sigs[i];
    const b = beginCell()
      .storeUint(entry.signerId, 8)
      .storeUint(entry.signature.leafIdx, 32)
      .storeUint(entry.signature.validUntil, 32)
      .storeRef(packWotsSignatureCell(entry.signature));
    if (cur) b.storeRef(cur);
    cur = b.endCell();
  }
  return cur!;
}

export function packAddressListCell(addrs: Address[]): Cell {
  if (addrs.length === 0) throw new Error('Address list must be non-empty');
  let cur: Cell | null = null;
  for (let i = addrs.length - 1; i >= 0; i--) {
    const b = beginCell().storeAddress(addrs[i]);
    if (cur) b.storeRef(cur);
    cur = b.endCell();
  }
  return cur!;
}

export function oracleEpochConfigToCell(config: OracleEpochConfig): Cell {
  if (config.signers.length >= 2 && config.threshold < 2) {
    throw new Error(
      `OracleEpoch threshold ${config.threshold} must be >= 2 when signerCount ${config.signers.length} >= 2`
    );
  }
  const signersDict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Cell());
  const retiredRootsDict = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool());
  for (const s of config.signers) {
    signersDict.set(s.signerId, packSignerRecordCell(s));
    // R-7: seed initial signer roots as already retired so they can never be re-added later.
    retiredRootsDict.set(toBigInt256(s.xmssRoot), true);
  }
  const poolsDict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Address());
  if (config.pools) {
    for (const p of config.pools) {
      poolsDict.set(p.marketId, p.address);
    }
  }
  return beginCell()
    .storeAddress(config.guardianAddr)
    .storeInt(config.networkId, 32)
    .storeUint(config.threshold, 8)
    .storeUint(config.signers.length, 8)
    .storeUint(config.epochId ?? 0n, 64)
    .storeUint(config.epochTs ?? 0, 32)
    .storeUint(toBigInt256(config.epochPriceRoot ?? 0n), 256)
    .storeDict(signersDict)
    .storeDict(poolsDict)
    .storeDict(retiredRootsDict)
    .endCell();
}

export function buildOracleUpdateEpochBody(params: {
  opId: bigint;
  newEpoch: bigint;
  epochTs: number;
  epochPriceRoot: Buffer | bigint;
  sigs: QuorumSigEntry[];
  inlinePools?: Address[];
}): Cell {
  if (params.sigs.length > 32) {
    throw new Error(`sigCount ${params.sigs.length} exceeds max 32`);
  }
  if (params.inlinePools && params.inlinePools.length > 32) {
    throw new Error(`inlinePools fan-out ${params.inlinePools.length} exceeds max 32`);
  }
  const hasInline = !!params.inlinePools && params.inlinePools.length > 0;
  const b = beginCell()
    .storeUint(Opcodes.ORACLE_UPDATE_EPOCH, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.newEpoch, 64)
    .storeUint(params.epochTs, 32)
    .storeUint(toBigInt256(params.epochPriceRoot), 256)
    .storeUint(params.sigs.length, 8)
    .storeBit(hasInline)
    .storeRef(packQuorumSigListCell(params.sigs));
  if (hasInline) {
    b.storeRef(packAddressListCell(params.inlinePools!));
  }
  return b.endCell();
}

export function buildOracleRotateSetSignerBody(params: {
  opId: bigint;
  signerId: number;
  xmssRoot: Buffer | bigint;
  pkSeed: Buffer | bigint;
  height: number;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.ORACLE_ROTATE_SIGNER, 32)
    .storeUint(params.opId, 64)
    .storeUint(ORACLE_ADMIN_SUBOP.SET_SIGNER, 8)
    .storeUint(params.signerId, 8)
    .storeUint(toBigInt256(params.xmssRoot), 256)
    .storeUint(toBigInt256(params.pkSeed), 256)
    .storeUint(params.height, 8)
    .endCell();
}

export function buildOracleRotateRemoveSignerBody(opId: bigint, signerId: number): Cell {
  return beginCell()
    .storeUint(Opcodes.ORACLE_ROTATE_SIGNER, 32)
    .storeUint(opId, 64)
    .storeUint(ORACLE_ADMIN_SUBOP.REMOVE_SIGNER, 8)
    .storeUint(signerId, 8)
    .endCell();
}

export function buildOracleRotateSetThresholdBody(opId: bigint, newThreshold: number): Cell {
  return beginCell()
    .storeUint(Opcodes.ORACLE_ROTATE_SIGNER, 32)
    .storeUint(opId, 64)
    .storeUint(ORACLE_ADMIN_SUBOP.SET_THRESHOLD, 8)
    .storeUint(newThreshold, 8)
    .endCell();
}

export function buildOracleRotateSetPoolBody(opId: bigint, marketId: number, poolAddr: Address | null): Cell {
  const b = beginCell()
    .storeUint(Opcodes.ORACLE_ROTATE_SIGNER, 32)
    .storeUint(opId, 64)
    .storeUint(ORACLE_ADMIN_SUBOP.SET_POOL, 8)
    .storeUint(marketId, 8)
    .storeBit(poolAddr !== null);
  if (poolAddr) b.storeAddress(poolAddr);
  return b.endCell();
}

export function buildOracleRotateSetGuardianBody(opId: bigint, newGuardian: Address): Cell {
  return beginCell()
    .storeUint(Opcodes.ORACLE_ROTATE_SIGNER, 32)
    .storeUint(opId, 64)
    .storeUint(ORACLE_ADMIN_SUBOP.SET_GUARDIAN, 8)
    .storeAddress(newGuardian)
    .endCell();
}

export function parseFourSlotsCell(c: Cell): FourSlotsConfig {
  const s = c.beginParse();
  return {
    s0: { nextLeaf: s.loadUint(16), bitmap: s.loadUintBig(64) },
    s1: { nextLeaf: s.loadUint(16), bitmap: s.loadUintBig(64) },
    s2: { nextLeaf: s.loadUint(16), bitmap: s.loadUintBig(64) },
    s3: { nextLeaf: s.loadUint(16), bitmap: s.loadUintBig(64) },
  };
}

export function sha256OracleEpochPayload(epochId: bigint, epochTs: number, root: Buffer): Buffer {
  const eb = Buffer.alloc(8);
  eb.writeBigUInt64BE(epochId, 0);
  const tb = Buffer.alloc(4);
  tb.writeUInt32BE(epochTs >>> 0, 0);
  return createHash('sha256')
    .update(Buffer.from('AEGISORC', 'ascii'))
    .update(eb)
    .update(tb)
    .update(root)
    .digest();
}

/**
 * Signed payload hash when `hasInlinePools == true`:
 * DOM_ORACLE || epochId(64) || epochTs(32) || root(256) || hash(inlinePoolCell)(256).
 * `hashOracleEpochPayload` / `sha256OracleEpochPayload` remain byte-exact for the
 * `hasInlinePools == false` crypto-rs golden vector.
 */
export function hashOracleEpochPayloadWithInlinePools(
  epochId: bigint,
  epochTs: number,
  root: Buffer,
  inlinePools: Address[]
): Buffer {
  const inlineCell = packAddressListCell(inlinePools);
  const eb = Buffer.alloc(8);
  eb.writeBigUInt64BE(epochId, 0);
  const tb = Buffer.alloc(4);
  tb.writeUInt32BE(epochTs >>> 0, 0);
  return createHash('sha256')
    .update(Buffer.from('AEGISORC', 'ascii'))
    .update(eb)
    .update(tb)
    .update(root)
    .update(inlineCell.hash())
    .digest();
}

export class OracleEpoch implements Contract {
  constructor(
    readonly address: Address,
    readonly init?: { code: Cell; data: Cell }
  ) {}

  static createFromConfig(config: OracleEpochConfig, code: Cell, workchain = 0): OracleEpoch {
    const data = oracleEpochConfigToCell(config);
    const init = { code, data };
    return new OracleEpoch(contractAddress(workchain, init), init);
  }

  static createFromAddress(address: Address): OracleEpoch {
    return new OracleEpoch(address);
  }

  async sendDeploy(provider: ContractProvider, via: Sender, value: bigint) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: beginCell().endCell(),
    });
  }

  async sendUpdateEpoch(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof buildOracleUpdateEpochBody>[0]
  ) {
    let body: Cell;
    try {
      body = buildOracleUpdateEpochBody(params);
    } catch (e) {
      // Preserve on-chain rejection behavior for oversized inline fan-out tests:
      // buildOracleUpdateEpochBody exposes the strict wrapper guard, while sendUpdateEpoch
      // still lets callers deliver the raw body so the contract rejects with ERR_INVALID_PARAM.
      if (params.inlinePools && params.inlinePools.length > 32) {
        const hasInline = params.inlinePools.length > 0;
        const b = beginCell()
          .storeUint(Opcodes.ORACLE_UPDATE_EPOCH, 32)
          .storeUint(params.opId, 64)
          .storeUint(params.newEpoch, 64)
          .storeUint(params.epochTs, 32)
          .storeUint(toBigInt256(params.epochPriceRoot), 256)
          .storeUint(params.sigs.length, 8)
          .storeBit(hasInline)
          .storeRef(packQuorumSigListCell(params.sigs));
        b.storeRef(packAddressListCell(params.inlinePools));
        body = b.endCell();
      } else {
        throw e;
      }
    }
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body,
    });
  }

  async sendRotateSigner(provider: ContractProvider, via: Sender, value: bigint, body: Cell) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body,
    });
  }

  async getEpochState(provider: ContractProvider) {
    const res = await provider.get('getEpochState', []);
    return {
      epochId: res.stack.readBigNumber(),
      epochTs: res.stack.readNumber(),
      epochPriceRoot: res.stack.readBigNumber(),
      threshold: res.stack.readNumber(),
      signerCount: res.stack.readNumber(),
    };
  }

  async getSignerInfo(provider: ContractProvider, signerId: number) {
    const res = await provider.get('getSignerInfo', [{ type: 'int', value: BigInt(signerId) }]);
    const found = res.stack.readBoolean();
    const xmssRoot = res.stack.readBigNumber();
    const pkSeed = res.stack.readBigNumber();
    const height = res.stack.readNumber();
    const slotsCell = res.stack.readCellOpt();
    return {
      found,
      xmssRoot,
      pkSeed,
      height,
      slots: slotsCell ? parseFourSlotsCell(slotsCell) : null,
    };
  }

  async getThreshold(provider: ContractProvider): Promise<number> {
    const res = await provider.get('getThreshold', []);
    return res.stack.readNumber();
  }

  async getRegisteredPool(provider: ContractProvider, marketId: number): Promise<Address | null> {
    const res = await provider.get('getRegisteredPool', [{ type: 'int', value: BigInt(marketId) }]);
    return res.stack.readAddressOpt();
  }

  async getGuardianAddress(provider: ContractProvider): Promise<Address> {
    const res = await provider.get('getGuardianAddress', []);
    return res.stack.readAddress();
  }
}
