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

export const PROTOCOL_VERSION = 2;
export const DEFAULT_MIN_CLIENT_VERSION = 1;

export const MarketStatus = {
  ACTIVE: 0,
  SUNSET: 1,
  DEPRECATED: 2,
} as const;

export type MarketStatusValue = (typeof MarketStatus)[keyof typeof MarketStatus];

export const ZERO_BASECHAIN_ADDR = new Address(0, Buffer.alloc(32, 0));

export interface InitialRegistryMarket {
  marketId: number;
  version: number;
  poolAddr: Address;
  codeHash: bigint;
  deployedAt?: number;
  migrationDeadline?: number;
}

export interface ProtocolRegistryConfig {
  guardianAddr: Address;
  oracleAddr?: Address;
  wtonMasterAddr?: Address;
  minClientVersion?: number;
  initialMarkets?: InitialRegistryMarket[];
}

export interface RegistryInfo {
  protocolVersion: number;
  minClientVersion: number;
  guardianAddr: Address;
  oracleAddr: Address;
  wtonMasterAddr: Address;
  entryCount: number;
}

export interface MarketVersion {
  found: boolean;
  poolAddr: Address;
  status: number;
  successorAddr: Address | null;
  codeHash: bigint;
  deployedAt: number;
  migrationDeadline: number;
}

export interface LatestMarketVersion {
  found: boolean;
  activeVersion: number;
  activePoolAddr: Address;
  sunsetVersion: number;
  sunsetPoolAddr: Address | null;
  migrationDeadline: number;
}

export function buildProtocolRegistryData(config: ProtocolRegistryConfig): Cell {
  const oracleAddr = config.oracleAddr ?? ZERO_BASECHAIN_ADDR;
  const wtonMasterAddr = config.wtonMasterAddr ?? ZERO_BASECHAIN_ADDR;
  const isZeroHash = (a: Address): boolean => a.hash.every((b) => b === 0);
  if (config.guardianAddr.workChain !== 0 || isZeroHash(config.guardianAddr)) {
    throw new Error('ProtocolRegistry guardianAddr must be a nonzero Basechain (wc=0) address');
  }
  if (oracleAddr.workChain !== 0 || isZeroHash(oracleAddr)) {
    throw new Error('ProtocolRegistry oracleAddr must be a nonzero Basechain (wc=0) address');
  }
  if (wtonMasterAddr.workChain !== 0 || isZeroHash(wtonMasterAddr)) {
    throw new Error('ProtocolRegistry wtonMasterAddr must be a nonzero Basechain (wc=0) address');
  }
  const versionsDict = Dictionary.empty(
    Dictionary.Keys.Uint(32),
    Dictionary.Values.Cell()
  );
  const latestDict = Dictionary.empty(
    Dictionary.Keys.Uint(16),
    Dictionary.Values.Cell()
  );
  const usedPoolsDict = Dictionary.empty(
    Dictionary.Keys.BigUint(256),
    Dictionary.Values.Uint(32)
  );
  const processedOpsDict = Dictionary.empty(
    Dictionary.Keys.BigUint(64),
    Dictionary.Values.Uint(32)
  );
  const seenPools = new Set<string>();
  let entryCount = 0;
  for (const m of config.initialMarkets ?? []) {
    if (!Number.isInteger(m.version) || m.version <= 0 || m.version > 0xffff) {
      throw new Error(
        `ProtocolRegistry initial market ${m.marketId} version must be in 1..65535`
      );
    }
    if (m.poolAddr.workChain !== 0 || isZeroHash(m.poolAddr)) {
      throw new Error(
        `ProtocolRegistry initial market ${m.marketId} v${m.version} poolAddr must be a nonzero Basechain (wc=0) address`
      );
    }
    if (m.codeHash === 0n) {
      throw new Error(
        `ProtocolRegistry initial market ${m.marketId} v${m.version} codeHash must be nonzero`
      );
    }
    const key = (((m.marketId & 0xffff) << 16) | (m.version & 0xffff)) >>> 0;
    if (versionsDict.has(key)) {
      throw new Error(
        `Duplicate initial registry entry for market ${m.marketId} version ${m.version}`
      );
    }
    if (latestDict.has(m.marketId)) {
      throw new Error(
        `Duplicate initial registry market ${m.marketId} (single ACTIVE version allowed)`
      );
    }
    const poolHash = BigInt('0x' + m.poolAddr.hash.toString('hex'));
    const poolKey = poolHash.toString(16);
    if (seenPools.has(poolKey)) {
      throw new Error(
        `Duplicate initial registry poolAddr ${m.poolAddr.toString()} across markets/versions`
      );
    }
    seenPools.add(poolKey);
    const entryCell = beginCell()
      .storeAddress(m.poolAddr)
      .storeUint(MarketStatus.ACTIVE, 8)
      .storeBit(false) // hasSuccessor
      .storeAddress(ZERO_BASECHAIN_ADDR)
      .storeUint(m.codeHash, 256)
      .storeUint(m.deployedAt ?? 0, 32)
      .storeUint(m.migrationDeadline ?? 0, 32)
      .endCell();
    versionsDict.set(key, entryCell);
    usedPoolsDict.set(poolHash, key);
    entryCount += 1;
    const latestCell = beginCell()
      .storeUint(m.version, 16)
      .storeUint(0, 16)
      .storeBit(false) // hasSunset
      .storeUint(m.migrationDeadline ?? 0, 32)
      .endCell();
    latestDict.set(m.marketId, latestCell);
  }
  return beginCell()
    .storeAddress(config.guardianAddr)
    .storeAddress(oracleAddr)
    .storeAddress(wtonMasterAddr)
    .storeUint(config.minClientVersion ?? DEFAULT_MIN_CLIENT_VERSION, 32)
    .storeUint(entryCount, 32)
    .storeDict(versionsDict)
    .storeDict(latestDict)
    .storeDict(usedPoolsDict)
    .storeDict(processedOpsDict)
    .endCell();
}

export function packRegisterMarket(params: {
  opId: bigint;
  marketId: number;
  version: number;
  poolAddr: Address;
  codeHash: bigint;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.REG_REGISTER_MARKET, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.marketId, 16)
    .storeUint(params.version, 16)
    .storeAddress(params.poolAddr)
    .storeUint(params.codeHash, 256)
    .endCell();
}

export function packProposeUpgrade(params: {
  opId: bigint;
  marketId: number;
  oldVersion: number;
  newVersion: number;
  newPoolAddr: Address;
  newCodeHash: bigint;
  migrationDeadline: number;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.REG_PROPOSE_UPGRADE, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.marketId, 16)
    .storeUint(params.oldVersion, 16)
    .storeUint(params.newVersion, 16)
    .storeAddress(params.newPoolAddr)
    .storeUint(params.newCodeHash, 256)
    .storeUint(params.migrationDeadline, 32)
    .endCell();
}

export function packSetStatus(params: {
  opId: bigint;
  marketId: number;
  version: number;
  newStatus: number;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.REG_SET_STATUS, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.marketId, 16)
    .storeUint(params.version, 16)
    .storeUint(params.newStatus, 8)
    .endCell();
}

export function packSetCoreAddresses(params: {
  opId: bigint;
  oracleAddr: Address;
  wtonMasterAddr: Address;
  minClientVersion: number;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.REG_SET_CORE_ADDRESSES, 32)
    .storeUint(params.opId, 64)
    .storeAddress(params.oracleAddr)
    .storeAddress(params.wtonMasterAddr)
    .storeUint(params.minClientVersion, 32)
    .endCell();
}

export class ProtocolRegistry implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}

  static createFromConfig(
    config: ProtocolRegistryConfig,
    code: Cell,
    workchain = 0
  ): ProtocolRegistry {
    if (workchain !== 0) {
      throw new Error('ProtocolRegistry is Basechain-only (wc=0)');
    }
    const data = buildProtocolRegistryData(config);
    const init = { code, data };
    return new ProtocolRegistry(contractAddress(workchain, init), init);
  }

  static createFromAddress(address: Address): ProtocolRegistry {
    return new ProtocolRegistry(address);
  }

  async sendDeploy(provider: ContractProvider, via: Sender, value: bigint) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: beginCell().endCell(),
    });
  }

  async sendRegisterMarket(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packRegisterMarket>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packRegisterMarket(params),
    });
  }

  async sendProposeUpgrade(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packProposeUpgrade>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packProposeUpgrade(params),
    });
  }

  async sendSetStatus(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packSetStatus>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packSetStatus(params),
    });
  }

  async sendSetCoreAddresses(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packSetCoreAddresses>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packSetCoreAddresses(params),
    });
  }

  async getRegistryInfo(provider: ContractProvider): Promise<RegistryInfo> {
    const res = await provider.get('getRegistryInfo', []);
    return {
      protocolVersion: res.stack.readNumber(),
      minClientVersion: res.stack.readNumber(),
      guardianAddr: res.stack.readAddress(),
      oracleAddr: res.stack.readAddress(),
      wtonMasterAddr: res.stack.readAddress(),
      entryCount: res.stack.readNumber(),
    };
  }

  async getMarketVersion(
    provider: ContractProvider,
    marketId: number,
    version: number
  ): Promise<MarketVersion> {
    const res = await provider.get('getMarketVersion', [
      { type: 'int', value: BigInt(marketId) },
      { type: 'int', value: BigInt(version) },
    ]);
    const foundRaw = res.stack.readNumber();
    return {
      found: foundRaw !== 0,
      poolAddr: res.stack.readAddress(),
      status: res.stack.readNumber(),
      successorAddr: res.stack.readAddressOpt(),
      codeHash: res.stack.readBigNumber(),
      deployedAt: res.stack.readNumber(),
      migrationDeadline: res.stack.readNumber(),
    };
  }

  async getLatestMarketVersion(
    provider: ContractProvider,
    marketId: number
  ): Promise<LatestMarketVersion> {
    const res = await provider.get('getLatestMarketVersion', [
      { type: 'int', value: BigInt(marketId) },
    ]);
    const foundRaw = res.stack.readNumber();
    return {
      found: foundRaw !== 0,
      activeVersion: res.stack.readNumber(),
      activePoolAddr: res.stack.readAddress(),
      sunsetVersion: res.stack.readNumber(),
      sunsetPoolAddr: res.stack.readAddressOpt(),
      migrationDeadline: res.stack.readNumber(),
    };
  }
}
