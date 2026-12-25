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
import {
  packQuorumSigListCell,
  packSignerRecordCell,
  parseFourSlotsCell,
  QuorumSigEntry,
  SignerInitConfig,
} from './OracleEpoch';

export const DOM_GOV = Buffer.from('AEGISGOV', 'ascii'); // 0x4145474953474f56
export const MIN_TIMELOCK_DELAY = 86_400;
export const DEFAULT_TIMELOCK_DELAY = 86_400;
export const MAX_TIMELOCK_DELAY = 172_800;
export const TIMELOCK_GRACE_PERIOD = 604_800; // 7 days after eta before execution expires
// External RichBounce correlation window: only one external queued execution
// may be pending at a time; after this timeout a silent/successful target no
// longer blocks new external executions.
export const PENDING_EXEC_TIMEOUT_SEC = 300; // 5 minutes

export const GOV_ROTATE_SUBOP = {
  SET_SIGNER: 0,
  REMOVE_SIGNER: 1,
  SET_THRESHOLD: 2,
  SET_DELAY: 3,
} as const;

export interface GuardianTimelockConfig {
  networkId: number;
  threshold: number;
  delaySec?: number;
  signers: SignerInitConfig[];
  markets?: Array<{ marketId: number; address: Address }>;
  nextTxId?: bigint;
}

function u8(n: number): Buffer {
  return Buffer.from([n & 0xff]);
}

function i8(n: number): Buffer {
  const b = Buffer.alloc(1);
  b.writeInt8(n, 0);
  return b;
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

function u128BE(n: bigint): Buffer {
  return Buffer.from(n.toString(16).padStart(32, '0'), 'hex');
}

function sha256(...parts: Buffer[]): Buffer {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
}

export function hashGovPausePayload(opId: bigint, targetPool: Address): Buffer {
  return sha256(DOM_GOV, u32BE(Opcodes.GOV_PAUSE_NOW), u64BE(opId), i8(targetPool.workChain), targetPool.hash);
}

export function hashGovUnpausePayload(opId: bigint, targetPool: Address): Buffer {
  return sha256(DOM_GOV, u32BE(Opcodes.GOV_UNPAUSE), u64BE(opId), i8(targetPool.workChain), targetPool.hash);
}

export function hashGovQueuePayload(params: {
  opId: bigint;
  target: Address;
  valueCoins: bigint;
  delayOverride: number;
  opPayload: Cell;
}): Buffer {
  return sha256(
    DOM_GOV,
    u32BE(Opcodes.GOV_QUEUE),
    u64BE(params.opId),
    i8(params.target.workChain),
    params.target.hash,
    u128BE(params.valueCoins),
    u32BE(params.delayOverride),
    params.opPayload.hash()
  );
}

export function hashGovCancelPayload(opId: bigint, txId: bigint): Buffer {
  return sha256(DOM_GOV, u32BE(Opcodes.GOV_CANCEL), u64BE(opId), u64BE(txId));
}

export function hashGovRegisterMarketPayload(opId: bigint, marketId: number, poolAddr: Address): Buffer {
  return sha256(
    DOM_GOV,
    u32BE(Opcodes.GOV_REGISTER_MARKET),
    u64BE(opId),
    u8(marketId),
    i8(poolAddr.workChain),
    poolAddr.hash
  );
}

export function hashGovRotateGuardianPayload(opId: bigint, subAction: number, actionPayload: Cell): Buffer {
  return sha256(
    DOM_GOV,
    u32BE(Opcodes.GOV_ROTATE_GUARDIAN),
    u64BE(opId),
    u8(subAction),
    actionPayload.hash()
  );
}

export function guardianTimelockConfigToCell(config: GuardianTimelockConfig): Cell {
  const delaySec = config.delaySec ?? DEFAULT_TIMELOCK_DELAY;
  if (delaySec < MIN_TIMELOCK_DELAY || delaySec > MAX_TIMELOCK_DELAY) {
    throw new Error(`delaySec ${delaySec} out of bounds [${MIN_TIMELOCK_DELAY}, ${MAX_TIMELOCK_DELAY}]`);
  }
  if (config.signers.length >= 2 && config.threshold < 2) {
    throw new Error(
      `GuardianTimelock threshold ${config.threshold} must be >= 2 when signerCount ${config.signers.length} >= 2`
    );
  }
  const signersDict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Cell());
  const retiredRootsDict = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool());
  for (const s of config.signers) {
    signersDict.set(s.signerId, packSignerRecordCell(s));
    // R-7: seed initial signer roots as already retired so they can never be re-added later.
    const rootBig = typeof s.xmssRoot === 'bigint'
      ? s.xmssRoot
      : BigInt('0x' + s.xmssRoot.toString('hex'));
    retiredRootsDict.set(rootBig, true);
  }
  const marketsDict = Dictionary.empty(Dictionary.Keys.Uint(8), Dictionary.Values.Address());
  if (config.markets) {
    for (const m of config.markets) {
      marketsDict.set(m.marketId, m.address);
    }
  }
  const queueDict = Dictionary.empty(Dictionary.Keys.BigUint(64), Dictionary.Values.Cell());
  return beginCell()
    .storeInt(config.networkId, 32)
    .storeUint(config.threshold, 8)
    .storeUint(config.signers.length, 8)
    .storeUint(delaySec, 32)
    .storeUint(config.nextTxId ?? 1n, 64)
    .storeDict(signersDict)
    .storeDict(marketsDict)
    .storeDict(queueDict)
    .storeDict(retiredRootsDict)
    .storeUint(0, 64) // pendingExecTxId
    .storeUint(0, 256) // pendingExecTargetHash
    .storeUint(0, 256) // pendingExecPayloadHash
    .endCell();
}

export function buildGovPauseNowBody(opId: bigint, targetPool: Address, sigs: QuorumSigEntry[]): Cell {
  return beginCell()
    .storeUint(Opcodes.GOV_PAUSE_NOW, 32)
    .storeUint(opId, 64)
    .storeAddress(targetPool)
    .storeUint(sigs.length, 8)
    .storeRef(packQuorumSigListCell(sigs))
    .endCell();
}

export function buildGovUnpauseBody(opId: bigint, targetPool: Address, sigs: QuorumSigEntry[]): Cell {
  return beginCell()
    .storeUint(Opcodes.GOV_UNPAUSE, 32)
    .storeUint(opId, 64)
    .storeAddress(targetPool)
    .storeUint(sigs.length, 8)
    .storeRef(packQuorumSigListCell(sigs))
    .endCell();
}

export function buildGovQueueBody(params: {
  opId: bigint;
  target: Address;
  valueCoins: bigint;
  delayOverride?: number;
  opPayload: Cell;
  sigs: QuorumSigEntry[];
}): Cell {
  return beginCell()
    .storeUint(Opcodes.GOV_QUEUE, 32)
    .storeUint(params.opId, 64)
    .storeAddress(params.target)
    .storeCoins(params.valueCoins)
    .storeUint(params.delayOverride ?? 0, 32)
    .storeUint(params.sigs.length, 8)
    .storeRef(packQuorumSigListCell(params.sigs))
    .storeRef(params.opPayload)
    .endCell();
}

export function buildGovExecuteBody(opId: bigint, txId: bigint): Cell {
  return beginCell()
    .storeUint(Opcodes.GOV_EXECUTE, 32)
    .storeUint(opId, 64)
    .storeUint(txId, 64)
    .endCell();
}

export function buildGovCancelBody(opId: bigint, txId: bigint, sigs: QuorumSigEntry[]): Cell {
  return beginCell()
    .storeUint(Opcodes.GOV_CANCEL, 32)
    .storeUint(opId, 64)
    .storeUint(txId, 64)
    .storeUint(sigs.length, 8)
    .storeRef(packQuorumSigListCell(sigs))
    .endCell();
}

export function buildGovRegisterMarketBody(
  opId: bigint,
  marketId: number,
  poolAddr: Address,
  sigs: QuorumSigEntry[]
): Cell {
  return beginCell()
    .storeUint(Opcodes.GOV_REGISTER_MARKET, 32)
    .storeUint(opId, 64)
    .storeUint(marketId, 8)
    .storeAddress(poolAddr)
    .storeUint(sigs.length, 8)
    .storeRef(packQuorumSigListCell(sigs))
    .endCell();
}

export function buildGovRotateGuardianBody(
  opId: bigint,
  subAction: number,
  actionPayload: Cell,
  sigs: QuorumSigEntry[]
): Cell {
  return beginCell()
    .storeUint(Opcodes.GOV_ROTATE_GUARDIAN, 32)
    .storeUint(opId, 64)
    .storeUint(subAction, 8)
    .storeUint(sigs.length, 8)
    .storeRef(packQuorumSigListCell(sigs))
    .storeRef(actionPayload)
    .endCell();
}

export function buildGovRotateSetSignerPayload(signer: SignerInitConfig): Cell {
  const root = typeof signer.xmssRoot === 'bigint' ? signer.xmssRoot : BigInt('0x' + signer.xmssRoot.toString('hex'));
  const seed = typeof signer.pkSeed === 'bigint' ? signer.pkSeed : BigInt('0x' + signer.pkSeed.toString('hex'));
  return beginCell()
    .storeUint(signer.signerId, 8)
    .storeUint(root, 256)
    .storeUint(seed, 256)
    .storeUint(signer.height, 8)
    .endCell();
}

export function buildGovRotateSetThresholdPayload(newThreshold: number): Cell {
  return beginCell().storeUint(newThreshold, 8).endCell();
}

export function buildGovRotateSetDelayPayload(newDelaySec: number): Cell {
  return beginCell().storeUint(newDelaySec, 32).endCell();
}

export class GuardianTimelock implements Contract {
  constructor(
    readonly address: Address,
    readonly init?: { code: Cell; data: Cell }
  ) {}

  static createFromConfig(config: GuardianTimelockConfig, code: Cell, workchain = 0): GuardianTimelock {
    const data = guardianTimelockConfigToCell(config);
    const init = { code, data };
    return new GuardianTimelock(contractAddress(workchain, init), init);
  }

  static createFromAddress(address: Address): GuardianTimelock {
    return new GuardianTimelock(address);
  }

  async sendDeploy(provider: ContractProvider, via: Sender, value: bigint) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: beginCell().endCell(),
    });
  }

  async sendBody(provider: ContractProvider, via: Sender, value: bigint, body: Cell) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body,
    });
  }

  async sendPauseNow(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    targetPool: Address,
    sigs: QuorumSigEntry[]
  ) {
    await this.sendBody(provider, via, value, buildGovPauseNowBody(opId, targetPool, sigs));
  }

  async sendUnpause(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    targetPool: Address,
    sigs: QuorumSigEntry[]
  ) {
    await this.sendBody(provider, via, value, buildGovUnpauseBody(opId, targetPool, sigs));
  }

  async sendQueue(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof buildGovQueueBody>[0]
  ) {
    await this.sendBody(provider, via, value, buildGovQueueBody(params));
  }

  async sendExecute(provider: ContractProvider, via: Sender, value: bigint, opId: bigint, txId: bigint) {
    await this.sendBody(provider, via, value, buildGovExecuteBody(opId, txId));
  }

  async sendCancel(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    txId: bigint,
    sigs: QuorumSigEntry[]
  ) {
    await this.sendBody(provider, via, value, buildGovCancelBody(opId, txId, sigs));
  }

  async sendRegisterMarket(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    marketId: number,
    poolAddr: Address,
    sigs: QuorumSigEntry[]
  ) {
    await this.sendBody(provider, via, value, buildGovRegisterMarketBody(opId, marketId, poolAddr, sigs));
  }

  async getGovState(provider: ContractProvider) {
    const res = await provider.get('getGovState', []);
    return {
      threshold: res.stack.readNumber(),
      signerCount: res.stack.readNumber(),
      delaySec: res.stack.readNumber(),
      nextTxId: res.stack.readBigNumber(),
    };
  }

  async getMarketAddress(provider: ContractProvider, marketId: number): Promise<Address | null> {
    const res = await provider.get('getMarketAddress', [{ type: 'int', value: BigInt(marketId) }]);
    return res.stack.readAddressOpt();
  }

  async getQueuedTx(provider: ContractProvider, txId: bigint) {
    const res = await provider.get('getQueuedTx', [{ type: 'int', value: txId }]);
    return {
      found: res.stack.readBoolean(),
      target: res.stack.readAddressOpt(),
      payload: res.stack.readCellOpt(),
      eta: res.stack.readNumber(),
      valueCoins: res.stack.readBigNumber(),
      executed: res.stack.readBoolean(),
      cancelled: res.stack.readBoolean(),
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

  async getTimelockDelay(provider: ContractProvider): Promise<number> {
    const res = await provider.get('getTimelockDelay', []);
    return res.stack.readNumber();
  }
}
