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

export const OP_WTON_WRAP = Opcodes.WTON_WRAP;
export const WTON_INTERNAL_TRANSFER_GAS = 30_000_000n;
export const WTON_WRAP_GAS_RESERVE = 40_000_000n;

export const WTON_MASTER_METADATA = {
  name: 'Wrapped GRAM (Tinta)',
  symbol: 'wTON',
  decimals: '9',
  description: '1:1 native TON/GRAM wrapper for Tinta Protocol',
} as const;

/**
 * Build standard TEP-64 on-chain Jetton metadata content:
 *   0x00 prefix + HashmapE(256) keyed by sha256(field), values are
 *   snake-format 0x00 + UTF-8 strings.
 */
export function buildWtonMasterContentCell(): Cell {
  const dict = Dictionary.empty(
    Dictionary.Keys.Buffer(32),
    Dictionary.Values.Cell()
  );
  for (const [field, value] of Object.entries(WTON_MASTER_METADATA)) {
    const key = createHash('sha256').update(field).digest();
    const valueCell = beginCell()
      .storeUint(0, 8)
      .storeStringTail(value)
      .endCell();
    dict.set(key, valueCell);
  }
  return beginCell().storeUint(0, 8).storeDict(dict).endCell();
}

export interface WtonMasterConfig {
  content?: Cell;
  walletCode: Cell;
}

export function wtonMasterConfigToCell(config: WtonMasterConfig): Cell {
  return beginCell()
    .storeCoins(0n)
    .storeRef(config.content ?? beginCell().endCell())
    .storeRef(config.walletCode)
    .endCell();
}

export interface WtonWrapParams {
  queryId?: bigint;
  recipient?: Address;
  to?: Address;
  owner?: Address;
  toAddress?: Address;
  mintAmount?: bigint;
  amount?: bigint;
  forwardTonAmount?: bigint;
  forwardPayload?: Cell | null;
}

export function buildWtonWrapBody(params: WtonWrapParams): Cell;
export function buildWtonWrapBody(
  opId: bigint,
  recipient: Address,
  mintAmount: bigint,
  forwardTonAmount?: bigint,
  forwardPayload?: Cell | null
): Cell;
export function buildWtonWrapBody(
  paramsOrOpId: WtonWrapParams | bigint,
  recipientArg?: Address,
  mintAmountArg?: bigint,
  forwardTonAmountArg?: bigint,
  forwardPayloadArg?: Cell | null
): Cell {
  const params: WtonWrapParams =
    typeof paramsOrOpId === 'bigint'
      ? {
          queryId: paramsOrOpId,
          recipient: recipientArg,
          mintAmount: mintAmountArg,
          forwardTonAmount: forwardTonAmountArg,
          forwardPayload: forwardPayloadArg,
        }
      : paramsOrOpId;
  const recipient = params.recipient ?? params.to ?? params.owner ?? params.toAddress;
  const mintAmount = params.mintAmount ?? params.amount;
  if (!recipient) throw new Error('WtonMaster wrap requires recipient');
  if (mintAmount === undefined) throw new Error('WtonMaster wrap requires mintAmount');
  const forwardTonAmount = params.forwardTonAmount ?? 0n;
  const b = beginCell()
    .storeUint(Opcodes.WTON_WRAP, 32)
    .storeUint(params.queryId ?? 1n, 64)
    .storeAddress(recipient)
    .storeCoins(mintAmount)
    .storeCoins(forwardTonAmount);
  if (params.forwardPayload) {
    b.storeBit(true).storeRef(params.forwardPayload);
  } else {
    b.storeBit(false);
  }
  return b.endCell();
}

export const packWtonWrap = buildWtonWrapBody;
export const packWtonWrapBody = buildWtonWrapBody;

export function buildWtonBurnNotificationBody(params: {
  queryId?: bigint;
  amount: bigint;
  senderAddress: Address;
  responseDestination: Address;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.JETTON_BURN_NOTIFICATION, 32)
    .storeUint(params.queryId ?? 0n, 64)
    .storeCoins(params.amount)
    .storeAddress(params.senderAddress)
    .storeAddress(params.responseDestination)
    .endCell();
}

export const packWtonBurnNotification = buildWtonBurnNotificationBody;

export function deriveWtonWalletAddressFromCode(
  owner: Address,
  master: Address,
  walletCode: Cell,
  workchain = 0
): Address {
  const data = beginCell()
    .storeCoins(0n)
    .storeAddress(owner)
    .storeAddress(master)
    .storeBit(false)
    .storeRef(walletCode)
    .endCell();
  return contractAddress(workchain, { code: walletCode, data });
}

export class WtonMaster implements Contract {
  constructor(
    readonly address: Address,
    readonly init?: { code: Cell; data: Cell }
  ) {}

  static createFromConfig(config: WtonMasterConfig, code: Cell, workchain = 0): WtonMaster {
    const data = wtonMasterConfigToCell(config);
    const init = { code, data };
    return new WtonMaster(contractAddress(workchain, init), init);
  }

  static createFromAddress(address: Address): WtonMaster {
    return new WtonMaster(address);
  }

  async sendDeploy(provider: ContractProvider, via: Sender, value: bigint) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: beginCell().endCell(),
    });
  }

  async sendWrap(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: WtonWrapParams
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: buildWtonWrapBody(params),
    });
  }

  async getWalletAddress(provider: ContractProvider, owner: Address): Promise<Address> {
    const res = await provider.get('get_wallet_address', [
      { type: 'slice', cell: beginCell().storeAddress(owner).endCell() },
    ]);
    return res.stack.readAddress();
  }

  async getJettonData(provider: ContractProvider) {
    const res = await provider.get('get_jetton_data', []);
    return {
      totalSupply: res.stack.readBigNumber(),
      mintable: res.stack.readNumber() !== 0,
      adminAddress: res.stack.readAddressOpt() as Address | null,
      content: res.stack.readCell(),
      walletCode: res.stack.readCell(),
    };
  }

  async getWtonMasterData(provider: ContractProvider) {
    const res = await provider.get('get_wton_master_data', []);
    return {
      totalSupply: res.stack.readBigNumber(),
      content: res.stack.readCell(),
      walletCode: res.stack.readCell(),
    };
  }

  async getWtonData(provider: ContractProvider) {
    return this.getWtonMasterData(provider);
  }

  async getWtonState(provider: ContractProvider) {
    return this.getJettonData(provider);
  }

  async getWtonConstants(provider: ContractProvider) {
    const res = await provider.get('get_wton_constants', []);
    return {
      internalTransferGas: res.stack.readBigNumber(),
      wrapGasReserve: res.stack.readBigNumber(),
      minStorageReserve: res.stack.readBigNumber(),
    };
  }
}
