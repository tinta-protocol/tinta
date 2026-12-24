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

export function wtonWalletInitData(owner: Address, master: Address, walletCode: Cell): Cell {
  return beginCell()
    .storeCoins(0n)
    .storeAddress(owner)
    .storeAddress(master)
    .storeBit(false) // silentBounceMode = false (optional layout-0 flag)
    .storeRef(walletCode)
    .endCell();
}

export function deriveWtonWalletAddress(
  owner: Address,
  master: Address,
  walletCode: Cell,
  workchain = 0
): Address {
  const data = wtonWalletInitData(owner, master, walletCode);
  return contractAddress(workchain, { code: walletCode, data });
}

export interface WtonTransferParams {
  queryId: bigint;
  amount: bigint;
  destination: Address;
  responseDestination: Address | null;
  customPayload?: Cell | null;
  forwardTonAmount: bigint;
  forwardPayload?: Cell | null;
}

export function buildWtonTransferBody(params: WtonTransferParams): Cell {
  const b = beginCell()
    .storeUint(Opcodes.JETTON_TRANSFER, 32)
    .storeUint(params.queryId, 64)
    .storeCoins(params.amount)
    .storeAddress(params.destination)
    .storeAddress(params.responseDestination)
    .storeMaybeRef(params.customPayload ?? null)
    .storeCoins(params.forwardTonAmount);
  if (params.forwardPayload) {
    b.storeBit(true).storeRef(params.forwardPayload);
  } else {
    b.storeBit(false);
  }
  return b.endCell();
}

export const packWtonTransferBody = buildWtonTransferBody;
export const buildTransferBody = buildWtonTransferBody;

export function buildWtonBurnBody(params: {
  queryId?: bigint;
  amount: bigint;
  responseDestination: Address;
  customPayload?: Cell | null;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.JETTON_BURN, 32)
    .storeUint(params.queryId ?? 0n, 64)
    .storeCoins(params.amount)
    .storeAddress(params.responseDestination)
    .storeMaybeRef(params.customPayload ?? null)
    .endCell();
}

export const packWtonBurnBody = buildWtonBurnBody;
export const packWtonBurn = buildWtonBurnBody;

export class WtonWallet implements Contract {
  constructor(
    readonly address: Address,
    readonly init?: { code: Cell; data: Cell }
  ) {}

  static createFromAddress(address: Address): WtonWallet {
    return new WtonWallet(address);
  }

  async sendTransfer(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: WtonTransferParams
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: buildWtonTransferBody(params),
    });
  }

  async sendBurn(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: {
      queryId?: bigint;
      amount: bigint;
      responseDestination: Address;
      customPayload?: Cell | null;
    }
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: buildWtonBurnBody(params),
    });
  }

  async getWalletData(provider: ContractProvider) {
    const res = await provider.get('get_wallet_data', []);
    return {
      balance: res.stack.readBigNumber(),
      owner: res.stack.readAddress(),
      master: res.stack.readAddress(),
      walletCode: res.stack.readCell(),
    };
  }

  async getWtonWalletData(provider: ContractProvider) {
    return this.getWalletData(provider);
  }
}
