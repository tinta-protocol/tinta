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

export const OP_JETTON_MINT = 21;
export const OP_TEST_SET_SILENT_BOUNCE = 0xdead0001;

export interface MockJettonMasterConfig {
  totalSupply?: bigint;
  admin: Address;
  content?: Cell;
  walletCode: Cell;
}

export function mockJettonMasterConfigToCell(config: MockJettonMasterConfig): Cell {
  return beginCell()
    .storeCoins(config.totalSupply ?? 0n)
    .storeAddress(config.admin)
    .storeRef(config.content ?? beginCell().endCell())
    .storeRef(config.walletCode)
    .endCell();
}

export function mockJettonWalletInitData(owner: Address, master: Address, walletCode: Cell): Cell {
  return beginCell()
    .storeCoins(0n)
    .storeAddress(owner)
    .storeAddress(master)
    .storeBit(false) // silentBounceMode = false
    .storeRef(walletCode)
    .endCell();
}

export function deriveMockJettonWalletAddress(
  owner: Address,
  master: Address,
  walletCode: Cell,
  workchain = 0
): Address {
  const data = mockJettonWalletInitData(owner, master, walletCode);
  return contractAddress(workchain, { code: walletCode, data });
}

// Jetton v2 / TON USDT style StateInit.data:
//   status: uint4 = 0, balance: coins = 0, owner: address, master: address
//   NO embedded walletCode ref!
export function mockJettonV2WalletInitData(owner: Address, master: Address): Cell {
  return beginCell()
    .storeUint(0, 4)
    .storeCoins(0n)
    .storeAddress(owner)
    .storeAddress(master)
    .endCell();
}

export function deriveMockJettonV2WalletAddress(
  owner: Address,
  master: Address,
  walletCode: Cell,
  workchain = 0
): Address {
  const data = mockJettonV2WalletInitData(owner, master);
  return contractAddress(workchain, { code: walletCode, data });
}

export function buildJettonTransferBody(params: {
  queryId: bigint;
  amount: bigint;
  destination: Address;
  responseDestination: Address | null;
  customPayload?: Cell | null;
  forwardTonAmount: bigint;
  forwardPayload?: Cell | null;
}): Cell {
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

export function buildJettonMintBody(params: {
  queryId: bigint;
  toAddress: Address;
  jettonAmount: bigint;
  tonAmount: bigint;
  fromAddress: Address;
  responseDestination: Address | null;
  forwardTonAmount?: bigint;
  forwardPayload?: Cell | null;
}): Cell {
  const inner = beginCell()
    .storeUint(Opcodes.JETTON_INTERNAL_TRANSFER, 32)
    .storeUint(params.queryId, 64)
    .storeCoins(params.jettonAmount)
    .storeAddress(params.fromAddress)
    .storeAddress(params.responseDestination)
    .storeCoins(params.forwardTonAmount ?? 0n);
  if (params.forwardPayload) {
    inner.storeBit(true).storeRef(params.forwardPayload);
  } else {
    inner.storeBit(false);
  }

  return beginCell()
    .storeUint(OP_JETTON_MINT, 32)
    .storeUint(params.queryId, 64)
    .storeAddress(params.toAddress)
    .storeCoins(params.tonAmount)
    .storeRef(inner.endCell())
    .endCell();
}

export class MockJettonMaster implements Contract {
  constructor(
    readonly address: Address,
    readonly init?: { code: Cell; data: Cell }
  ) {}

  static createFromConfig(config: MockJettonMasterConfig, code: Cell, workchain = 0): MockJettonMaster {
    const data = mockJettonMasterConfigToCell(config);
    const init = { code, data };
    return new MockJettonMaster(contractAddress(workchain, init), init);
  }

  async sendDeploy(provider: ContractProvider, via: Sender, value: bigint) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: beginCell().endCell(),
    });
  }

  async sendMint(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: {
      queryId?: bigint;
      toAddress: Address;
      jettonAmount: bigint;
      tonAmount?: bigint;
      responseDestination?: Address | null;
      forwardTonAmount?: bigint;
      forwardPayload?: Cell | null;
    }
  ) {
    const body = buildJettonMintBody({
      queryId: params.queryId ?? 1n,
      toAddress: params.toAddress,
      jettonAmount: params.jettonAmount,
      tonAmount: params.tonAmount ?? 50_000_000n,
      fromAddress: this.address,
      responseDestination: params.responseDestination ?? via.address ?? null,
      forwardTonAmount: params.forwardTonAmount ?? 0n,
      forwardPayload: params.forwardPayload ?? null,
    });
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body,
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
      admin: res.stack.readAddress(),
      content: res.stack.readCell(),
      walletCode: res.stack.readCell(),
    };
  }
}

export class MockJettonWallet implements Contract {
  constructor(
    readonly address: Address,
    readonly init?: { code: Cell; data: Cell }
  ) {}

  static createFromAddress(address: Address): MockJettonWallet {
    return new MockJettonWallet(address);
  }

  async sendTransfer(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof buildJettonTransferBody>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: buildJettonTransferBody(params),
    });
  }

  async sendSetSilentBounce(provider: ContractProvider, via: Sender, enabled: boolean, value = 20_000_000n) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: beginCell().storeUint(OP_TEST_SET_SILENT_BOUNCE, 32).storeBit(enabled).endCell(),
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

  async getSilentBounceMode(provider: ContractProvider): Promise<boolean> {
    const res = await provider.get('get_silent_bounce_mode', []);
    return res.stack.readBoolean();
  }
}

export class MockJettonV2Master implements Contract {
  constructor(
    readonly address: Address,
    readonly init?: { code: Cell; data: Cell }
  ) {}

  static createFromConfig(config: MockJettonMasterConfig, code: Cell, workchain = 0): MockJettonV2Master {
    const data = mockJettonMasterConfigToCell(config);
    const init = { code, data };
    return new MockJettonV2Master(contractAddress(workchain, init), init);
  }

  async sendDeploy(provider: ContractProvider, via: Sender, value: bigint) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: beginCell().endCell(),
    });
  }

  async sendMint(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: {
      queryId?: bigint;
      toAddress: Address;
      jettonAmount: bigint;
      tonAmount?: bigint;
      responseDestination?: Address | null;
      forwardTonAmount?: bigint;
      forwardPayload?: Cell | null;
    }
  ) {
    const body = buildJettonMintBody({
      queryId: params.queryId ?? 1n,
      toAddress: params.toAddress,
      jettonAmount: params.jettonAmount,
      tonAmount: params.tonAmount ?? 50_000_000n,
      fromAddress: this.address,
      responseDestination: params.responseDestination ?? via.address ?? null,
      forwardTonAmount: params.forwardTonAmount ?? 0n,
      forwardPayload: params.forwardPayload ?? null,
    });
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body,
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
      admin: res.stack.readAddress(),
      content: res.stack.readCell(),
      walletCode: res.stack.readCell(),
    };
  }
}

export class MockJettonV2Wallet implements Contract {
  constructor(
    readonly address: Address,
    readonly init?: { code: Cell; data: Cell }
  ) {}

  static createFromAddress(address: Address): MockJettonV2Wallet {
    return new MockJettonV2Wallet(address);
  }

  async sendTransfer(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof buildJettonTransferBody>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: buildJettonTransferBody(params),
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

  async getStatus(provider: ContractProvider): Promise<number> {
    const res = await provider.get('get_status', []);
    return res.stack.readNumber();
  }
}
