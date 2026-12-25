import { createHash } from 'crypto';
import {
  Address,
  beginCell,
  Cell,
  Contract,
  contractAddress,
  ContractProvider,
  Sender,
  SendMode,
} from '@ton/core';
import { Opcodes } from './MarketConfigs';
import { packWotsSignatureCell, WotsSignature } from './WotsC256';

export interface UserPosInitConfig {
  poolAddr: Address;
  ownerHash: bigint;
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

export function addrHashBigInt(addr: Address): bigint {
  return BigInt('0x' + addr.hash.toString('hex'));
}

export function bufToUint256(buf: Buffer): bigint {
  if (buf.length !== 32) throw new Error(`Expected 32-byte buffer, got ${buf.length}`);
  return BigInt('0x' + buf.toString('hex'));
}

export function buildEmptyUserPosData(poolAddr: Address, ownerHash: bigint): Cell {
  const emptyBal = beginCell()
    .storeUint(0, 128) // supShares
    .storeUint(0, 128) // colShares
    .storeUint(0, 128) // debtShares
    .storeUint(0, 128) // pendingWdCol
    .storeUint(0, 128) // pendingWdSup
    .storeUint(0, 64)  // pendingBrwOpId
    .endCell();
  const emptyAct = beginCell()
    .storeUint(0, 64)  // opId
    .storeUint(0, 8)   // kind
    .storeUint(0, 32)  // deadline
    .storeUint(0, 256) // pendingRecipientHash
    .storeUint(0, 128) // pendingAmount
    .storeUint(0, 128) // pendingShares
    .storeBit(false)   // isCol
    .storeBit(false)   // hasPending
    .endCell();
  const emptySlots = beginCell()
    .storeUint(0, 16).storeUint(0, 64)
    .storeUint(0, 16).storeUint(0, 64)
    .storeUint(0, 16).storeUint(0, 64)
    .storeUint(0, 16).storeUint(0, 64)
    .endCell();
  const emptyPq = beginCell()
    .storeUint(0, 256) // xmssRoot
    .storeUint(0, 256) // pkSeed
    .storeUint(0, 8)   // xmssHeight
    .storeInt(0, 32)   // networkId
    .storeUint(0, 256) // tep911BackupHash
    .storeRef(emptySlots)
    .storeBit(false)   // retiredRoots map<uint256, bool>
    .endCell();
  return beginCell()
    .storeBit(false)
    .storeAddress(poolAddr)
    .storeUint(ownerHash, 256)
    .storeRef(emptyBal)
    .storeRef(emptyAct)
    .storeRef(emptyPq)
    .storeBit(false) // empty pendingReleaseOps map
    .endCell();
}

function u8Buf(n: number): Buffer {
  return Buffer.from([n & 0xff]);
}

function i8Buf(n: number): Buffer {
  const b = Buffer.alloc(1);
  b.writeInt8(n, 0);
  return b;
}

function u32Buf(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function u64Buf(n: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(n, 0);
  return b;
}

function u128Buf(n: bigint): Buffer {
  return Buffer.from(n.toString(16).padStart(32, '0'), 'hex');
}

function u256Buf(n: bigint): Buffer {
  return Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
}

function sha256(...parts: Buffer[]): Buffer {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
}

// Canonical byte-aligned payload hashes matching user_position.tolk bit-for-bit
export function hashWithdrawColPayload(
  opId: bigint,
  shares: bigint,
  recipient: Address,
  minAssetsOut: bigint
): Buffer {
  return sha256(
    u32Buf(Opcodes.POS_WITHDRAW_COL),
    u64Buf(opId),
    u128Buf(shares),
    i8Buf(recipient.workChain),
    recipient.hash,
    u128Buf(minAssetsOut)
  );
}

export function hashWithdrawSupPayload(
  opId: bigint,
  shares: bigint,
  recipient: Address,
  minAssetsOut: bigint
): Buffer {
  return sha256(
    u32Buf(Opcodes.POS_WITHDRAW_SUP),
    u64Buf(opId),
    u128Buf(shares),
    i8Buf(recipient.workChain),
    recipient.hash,
    u128Buf(minAssetsOut)
  );
}

export function hashBorrowPayload(
  opId: bigint,
  amount: bigint,
  recipient: Address,
  maxDebtShares: bigint
): Buffer {
  return sha256(
    u32Buf(Opcodes.POS_BORROW),
    u64Buf(opId),
    u128Buf(amount),
    i8Buf(recipient.workChain),
    recipient.hash,
    u128Buf(maxDebtShares)
  );
}

export function hashEmergencyExitPayload(
  opId: bigint,
  isCol: boolean,
  shares: bigint,
  recipient: Address,
  minAssetsOut: bigint
): Buffer {
  return sha256(
    u32Buf(Opcodes.POS_EMERGENCY_EXIT),
    u64Buf(opId),
    u8Buf(isCol ? 1 : 0),
    u128Buf(shares),
    i8Buf(recipient.workChain),
    recipient.hash,
    u128Buf(minAssetsOut)
  );
}

export function hashRotateRootPayload(
  opId: bigint,
  newXmssRoot: bigint,
  newPkSeed: bigint,
  newHeight: number,
  newTep911BackupHash: bigint
): Buffer {
  return sha256(
    u32Buf(Opcodes.POS_ROTATE_ROOT),
    u64Buf(opId),
    u256Buf(newXmssRoot),
    u256Buf(newPkSeed),
    u8Buf(newHeight),
    u256Buf(newTep911BackupHash)
  );
}

export function packPosInit(params: {
  opId: bigint;
  xmssRoot: bigint;
  pkSeed: bigint;
  height: number;
  networkId?: number;
  tep911BackupHash?: bigint;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.POS_INIT, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.xmssRoot, 256)
    .storeUint(params.pkSeed, 256)
    .storeUint(params.height, 8)
    .storeInt(params.networkId ?? -239, 32)
    .storeUint(params.tep911BackupHash ?? 0n, 256)
    .endCell();
}

export function packPosWithdrawCol(params: {
  opId: bigint;
  shares: bigint;
  recipient: Address;
  minAssetsOut: bigint;
  sig: WotsSignature;
  oracleDualProof?: Cell;
}): Cell {
  const b = beginCell()
    .storeUint(Opcodes.POS_WITHDRAW_COL, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.shares, 128)
    .storeAddress(params.recipient)
    .storeUint(params.minAssetsOut, 128)
    .storeUint(params.sig.leafIdx, 32)
    .storeUint(params.sig.validUntil, 32)
    .storeRef(packWotsSignatureCell(params.sig));
  if (params.oracleDualProof) {
    b.storeBit(true).storeRef(params.oracleDualProof);
  } else {
    b.storeBit(false);
  }
  return b.endCell();
}

export function packPosWithdrawSup(params: {
  opId: bigint;
  shares: bigint;
  recipient: Address;
  minAssetsOut: bigint;
  sig: WotsSignature;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.POS_WITHDRAW_SUP, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.shares, 128)
    .storeAddress(params.recipient)
    .storeUint(params.minAssetsOut, 128)
    .storeUint(params.sig.leafIdx, 32)
    .storeUint(params.sig.validUntil, 32)
    .storeRef(packWotsSignatureCell(params.sig))
    .endCell();
}

export function packPosBorrow(params: {
  opId: bigint;
  amount: bigint;
  recipient: Address;
  maxDebtShares: bigint;
  sig: WotsSignature;
  oracleDualProof: Cell;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.POS_BORROW, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.amount, 128)
    .storeAddress(params.recipient)
    .storeUint(params.maxDebtShares, 128)
    .storeUint(params.sig.leafIdx, 32)
    .storeUint(params.sig.validUntil, 32)
    .storeRef(packWotsSignatureCell(params.sig))
    .storeRef(params.oracleDualProof)
    .endCell();
}

export function packPosEmergencyExit(params: {
  opId: bigint;
  isCol: boolean;
  shares: bigint;
  recipient: Address;
  minAssetsOut: bigint;
  sig: WotsSignature;
  oracleDualProof?: Cell;
}): Cell {
  const b = beginCell()
    .storeUint(Opcodes.POS_EMERGENCY_EXIT, 32)
    .storeUint(params.opId, 64)
    .storeBit(params.isCol)
    .storeUint(params.shares, 128)
    .storeAddress(params.recipient)
    .storeUint(params.minAssetsOut, 128)
    .storeUint(params.sig.leafIdx, 32)
    .storeUint(params.sig.validUntil, 32)
    .storeRef(packWotsSignatureCell(params.sig));
  if (params.oracleDualProof) {
    b.storeBit(true).storeRef(params.oracleDualProof);
  } else {
    b.storeBit(false);
  }
  return b.endCell();
}

export function packPosRotateRoot(params: {
  opId: bigint;
  newXmssRoot: bigint;
  newPkSeed: bigint;
  newHeight: number;
  newTep911BackupHash?: bigint;
  sig: WotsSignature;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.POS_ROTATE_ROOT, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.newXmssRoot, 256)
    .storeUint(params.newPkSeed, 256)
    .storeUint(params.newHeight, 8)
    .storeUint(params.newTep911BackupHash ?? 0n, 256)
    .storeUint(params.sig.leafIdx, 32)
    .storeUint(params.sig.validUntil, 32)
    .storeRef(packWotsSignatureCell(params.sig))
    .endCell();
}

export function packPosRetryRelease(opId: bigint, targetOpId: bigint): Cell {
  return beginCell()
    .storeUint(Opcodes.POS_RETRY_RELEASE, 32)
    .storeUint(opId, 64)
    .storeUint(targetOpId, 64)
    .endCell();
}

export function packPosRecoverLock(opId: bigint): Cell {
  return beginCell()
    .storeUint(Opcodes.POS_RECOVER_LOCK, 32)
    .storeUint(opId, 64)
    .endCell();
}

export class UserPosition implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}

  static createFromConfig(config: UserPosInitConfig, code: Cell, workchain = 0): UserPosition {
    const data = buildEmptyUserPosData(config.poolAddr, config.ownerHash);
    const init = { code, data };
    return new UserPosition(contractAddress(workchain, init), init);
  }

  static createFromAddress(address: Address): UserPosition {
    return new UserPosition(address);
  }

  async sendInit(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packPosInit>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPosInit(params),
    });
  }

  async sendWithdrawCol(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packPosWithdrawCol>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPosWithdrawCol(params),
    });
  }

  async sendWithdrawSup(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packPosWithdrawSup>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPosWithdrawSup(params),
    });
  }

  async sendBorrow(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packPosBorrow>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPosBorrow(params),
    });
  }

  async sendEmergencyExit(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packPosEmergencyExit>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPosEmergencyExit(params),
    });
  }

  async sendRotateRoot(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packPosRotateRoot>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPosRotateRoot(params),
    });
  }

  async sendRetryRelease(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    targetOpId: bigint
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPosRetryRelease(opId, targetOpId),
    });
  }

  async sendRecoverLock(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPosRecoverLock(opId),
    });
  }

  async getPositionState(provider: ContractProvider): Promise<PositionState> {
    const res = await provider.get('getPositionState', []);
    return {
      initialized: res.stack.readBoolean(),
      poolAddr: res.stack.readAddress(),
      ownerHash: res.stack.readBigNumber(),
      supShares: res.stack.readBigNumber(),
      colShares: res.stack.readBigNumber(),
      debtShares: res.stack.readBigNumber(),
      pendingWdCol: res.stack.readBigNumber(),
      pendingWdSup: res.stack.readBigNumber(),
      activeOpId: res.stack.readBigNumber(),
      activeOpKind: res.stack.readNumber(),
      activeOpDeadline: res.stack.readNumber(),
    };
  }

  async getPqState(provider: ContractProvider): Promise<PqState> {
    const res = await provider.get('getPqState', []);
    const xmssRoot = res.stack.readBigNumber();
    const pkSeed = res.stack.readBigNumber();
    const xmssHeight = res.stack.readNumber();
    const networkId = res.stack.readNumber();
    const tep911BackupHash = res.stack.readBigNumber();
    const readSlot = (): SlotStateView => ({
      nextLeaf: res.stack.readNumber(),
      bitmap: res.stack.readBigNumber(),
    });
    return {
      xmssRoot,
      pkSeed,
      xmssHeight,
      networkId,
      tep911BackupHash,
      slots: [readSlot(), readSlot(), readSlot(), readSlot()],
    };
  }

  async getPendingReleaseCount(provider: ContractProvider): Promise<number> {
    const res = await provider.get('getPendingReleaseCount', []);
    return res.stack.readNumber();
  }
}
