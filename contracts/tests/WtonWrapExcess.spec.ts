import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain } from '@ton/sandbox';
import { Address, beginCell, Cell } from '@ton/core';
import { Opcodes } from '../wrappers/MarketConfigs';
import {
  WtonMaster,
  buildWtonMasterContentCell,
  buildWtonWrapBody,
} from '../wrappers/WtonMaster';
import { WtonWallet, deriveWtonWalletAddress } from '../wrappers/WtonWallet';

jest.setTimeout(120_000);

const MIN_STORAGE_RESERVE = 50_000_000n;
const WTON_WALLET_MIN_STORAGE = 10_000_000n;

async function compileTolk(entry: string): Promise<Cell> {
  const res = await runTolkCompiler({
    entrypointFileName: entry,
    fsReadCallback: (p) => require('fs').readFileSync(join(__dirname, '..', p), 'utf8'),
  });
  if (res.status === 'error') {
    throw new Error(`Tolk compile error (${entry}): ${res.message}`);
  }
  return Cell.fromBoc(Buffer.from(res.codeBoc64, 'base64'))[0];
}

function addrHashBigInt(a: Address): bigint {
  return BigInt('0x' + a.hash.toString('hex'));
}

function findExitCode(txs: any[], addr: Address, op?: number): number | null {
  const h = addrHashBigInt(addr);
  for (const tx of txs) {
    if (tx.address !== h) continue;
    if (op !== undefined) {
      const body = tx.inMessage?.body;
      if (!body) continue;
      const s = body.beginParse();
      if (s.remainingBits < 32 || s.loadUint(32) !== op) continue;
    }
    return tx.description?.computePhase?.exitCode ?? null;
  }
  return null;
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

function makeInternalRaw(src: Address, dest: Address, value: bigint, body: Cell, bounced = false) {
  return {
    info: {
      type: 'internal' as const,
      src,
      dest,
      value: { coins: value },
      bounce: false,
      bounced,
      createdLt: 0n,
      createdAt: 1_766_200_000,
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
    .storeUint(1_766_200_000, 32)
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

async function sendFirstTxAndStop(
  bc: Blockchain,
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell
): Promise<any> {
  const iter = await bc.sendMessageIter(
    makeInternalRaw(src, dest, value, body) as any,
    { allowParallel: true }
  );
  const first = await iter.next();
  if (first.done) throw new Error('sendFirstTxAndStop: no transaction produced');
  return first.value;
}

function getOpcode(tx: any): number | null {
  const body = tx.inMessage?.body;
  if (!body) return null;
  const s = body.beginParse();
  if (s.remainingBits < 32) return null;
  return s.loadUint(32);
}

function excessTxsTo(txs: any[], dest: Address): any[] {
  const h = addrHashBigInt(dest);
  return txs.filter(
    (tx) =>
      tx.address === h &&
      tx.inMessage?.info?.type === 'internal' &&
      getOpcode(tx) === Opcodes.JETTON_EXCESSES
  );
}

async function getWtonWalletBalance(bc: Blockchain, walletAddr: Address): Promise<bigint> {
  const st = await bc.getContract(walletAddr);
  if (st.accountState?.type !== 'active') return 0n;
  const w = bc.openContract(WtonWallet.createFromAddress(walletAddr));
  return (await w.getWalletData()).balance;
}

describe('WtonMaster wrap excess retention, prefund preservation, and bounce recovery', () => {
  let wtonMasterCode: Cell;
  let wtonWalletCode: Cell;

  beforeAll(async () => {
    [wtonMasterCode, wtonWalletCode] = await Promise.all([
      compileTolk('contracts/wton_master.tolk'),
      compileTolk('contracts/wton_wallet.tolk'),
    ]);
  });

  it('returns excess attached TON to caller via OP_JETTON_EXCESSES while raising master balance by exact mintAmount', async () => {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('wton-excess-deployer');
    const user = await bc.treasury('wton-excess-user');

    const master = bc.openContract(
      WtonMaster.createFromConfig(
        { content: buildWtonMasterContentCell(), walletCode: wtonWalletCode },
        wtonMasterCode
      )
    );
    await master.sendDeploy(deployer.getSender(), 100_000_000n);

    const userWalletAddr = deriveWtonWalletAddress(user.address, master.address, wtonWalletCode);
    const mintAmount = 200_000_000n;
    let expectedWalletBalance = 0n;

    for (const [i, attach] of [500_000_000n, 1_000_000_000n].entries()) {
      const masterBefore = (await bc.getContract(master.address)).balance;
      const supplyBefore = (await master.getJettonData()).totalSupply;
      const queryId = BigInt(100 + i);

      const res = await master.sendWrap(user.getSender(), attach, {
        queryId,
        recipient: user.address,
        mintAmount,
      });

      expect(findExitCode(res.transactions, master.address, Opcodes.WTON_WRAP)).toBe(0);

      // Master keeps exactly the new 1:1 backing; none of the excess attach sticks.
      const masterAfter = (await bc.getContract(master.address)).balance;
      expect(masterAfter - masterBefore).toBe(mintAmount);
      expect((await master.getJettonData()).totalSupply).toBe(supplyBefore + mintAmount);

      expectedWalletBalance += mintAmount;
      expect(await getWtonWalletBalance(bc, userWalletAddr)).toBe(expectedWalletBalance);

      // Wallet storage reserve remains intact after receiving/refunding excess.
      const walletTonBalance = (await bc.getContract(userWalletAddr)).balance;
      expect(walletTonBalance).toBeGreaterThanOrEqual(WTON_WALLET_MIN_STORAGE);

      // Caller receives the over-attached excess back via standard TEP-74 excesses.
      const excesses = excessTxsTo(res.transactions, user.address);
      expect(excesses.length).toBeGreaterThanOrEqual(2); // master over-attach refund + wallet gas change
      const totalExcessReturned = excesses.reduce(
        (sum, tx) => sum + (tx.inMessage.info.value.coins as bigint),
        0n
      );
      expect(totalExcessReturned).toBeGreaterThan(attach - mintAmount - 50_000_000n);
      expect(totalExcessReturned).toBeLessThanOrEqual(attach - mintAmount);

      // The master's own OP_JETTON_EXCESSES refund carries the bulk of the excess attach.
      const masterExcess = excesses.filter((tx) =>
        (tx.inMessage.info.src as Address).equals(master.address)
      );
      expect(masterExcess.length).toBe(1);
      expect(masterExcess[0].inMessage.info.value.coins as bigint).toBeGreaterThan(
        attach - mintAmount - 40_000_000n
      );
      expect(masterExcess[0].inMessage.info.value.coins as bigint).toBeLessThanOrEqual(
        attach - mintAmount
      );
    }
  });

  it('preserves a 0.50 TON prefunded WtonMaster balance across wrap and unwrap with strict 1:1 backing', async () => {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('wton-prefund-deployer');
    const user = await bc.treasury('wton-prefund-user');
    const burnRecipient = await bc.treasury('wton-prefund-burn-recipient');

    const master = bc.openContract(
      WtonMaster.createFromConfig(
        { content: buildWtonMasterContentCell(), walletCode: wtonWalletCode },
        wtonMasterCode
      )
    );
    await master.sendDeploy(deployer.getSender(), 100_000_000n);

    const balAfterDeploy = (await bc.getContract(master.address)).balance;
    // Top up to at least 0.50 TON prefund including the 0.05 TON storage reserve.
    await deployer.send({
      to: master.address,
      value: 500_000_000n - balAfterDeploy + 1_000_000n,
      body: beginCell().endCell(),
    });
    const preBal = (await bc.getContract(master.address)).balance;
    expect(preBal).toBeGreaterThanOrEqual(500_000_000n);

    const userWalletAddr = deriveWtonWalletAddress(user.address, master.address, wtonWalletCode);
    const mintAmount = 200_000_000n;
    const attach = 500_000_000n;

    const wrapRes = await master.sendWrap(user.getSender(), attach, {
      queryId: 1n,
      recipient: user.address,
      mintAmount,
    });
    expect(findExitCode(wrapRes.transactions, master.address, Opcodes.WTON_WRAP)).toBe(0);

    // Wrap adds exact 1:1 backing and does not consume or sweep any prefund.
    const masterAfterWrap = (await bc.getContract(master.address)).balance;
    expect(masterAfterWrap - preBal).toBe(mintAmount);
    expect((await master.getJettonData()).totalSupply).toBe(mintAmount);
    expect(masterAfterWrap).toBeGreaterThanOrEqual(mintAmount + MIN_STORAGE_RESERVE);

    // Unwrap the full balance through the wallet burn path.
    const wallet = bc.openContract(WtonWallet.createFromAddress(userWalletAddr));
    const burnRes = await wallet.sendBurn(user.getSender(), 100_000_000n, {
      queryId: 2n,
      amount: mintAmount,
      responseDestination: burnRecipient.address,
    });
    expect(findExitCode(burnRes.transactions, userWalletAddr, Opcodes.JETTON_BURN)).toBe(0);
    const notifTx = findTx(burnRes.transactions, master.address, Opcodes.JETTON_BURN_NOTIFICATION);
    expect(notifTx).toBeDefined();
    expect(notifTx!.description.computePhase.exitCode).toBe(0);
    expect((await master.getJettonData()).totalSupply).toBe(0n);

    const burnDestTx = burnRes.transactions.find(
      (tx: any) => tx.address === addrHashBigInt(burnRecipient.address)
    );
    expect(burnDestTx).toBeDefined();
    expect((burnDestTx as any).inMessage.info.value.coins).toBe(mintAmount);

    // Prefund (>=0.50 TON) and strict backing reserve remain intact after unwrap.
    const masterAfterBurn = (await bc.getContract(master.address)).balance;
    expect(masterAfterBurn).toBeGreaterThanOrEqual(preBal);
    expect(masterAfterBurn).toBeGreaterThanOrEqual(MIN_STORAGE_RESERVE);
    expect(masterAfterBurn - MIN_STORAGE_RESERVE).toBeGreaterThanOrEqual(
      preBal - MIN_STORAGE_RESERVE
    );
  });

  it('RichBounce failed wrap rolls back totalSupply and refunds wrapperSender while keeping requiredBacking', async () => {
    const bc = await Blockchain.create();
    bc.now = 1_766_200_000;
    const deployer = await bc.treasury('wton-bounce-deployer');
    const user = await bc.treasury('wton-bounce-user');

    const master = bc.openContract(
      WtonMaster.createFromConfig(
        { content: buildWtonMasterContentCell(), walletCode: wtonWalletCode },
        wtonMasterCode
      )
    );
    await master.sendDeploy(deployer.getSender(), 100_000_000n);
    const balAfterDeploy = (await bc.getContract(master.address)).balance;
    await deployer.send({
      to: master.address,
      value: 500_000_000n - balAfterDeploy + 1_000_000n,
      body: beginCell().endCell(),
    });
    const preBal = (await bc.getContract(master.address)).balance;

    const mintAmount = 200_000_000n;
    const attach = 500_000_000n;
    const queryId = 7n;
    const wrapBody = buildWtonWrapBody({
      queryId,
      recipient: user.address,
      mintAmount,
      forwardTonAmount: 0n,
    });

    // Execute only the master wrap transaction, then simulate the mint failing.
    const wrapTx = await sendFirstTxAndStop(
      bc,
      user.address,
      master.address,
      attach,
      wrapBody
    );
    expect(wrapTx.description.computePhase.exitCode).toBe(0);
    expect((await master.getJettonData()).totalSupply).toBe(mintAmount);
    const masterAfterWrap = (await bc.getContract(master.address)).balance;
    expect(masterAfterWrap - preBal).toBe(mintAmount);

    const expectedUserWallet = deriveWtonWalletAddress(user.address, master.address, wtonWalletCode);
    const originalMintBody = beginCell()
      .storeUint(Opcodes.JETTON_INTERNAL_TRANSFER, 32)
      .storeUint(queryId, 64)
      .storeCoins(mintAmount)
      .storeAddress(user.address)
      .storeAddress(user.address)
      .storeCoins(0n)
      .storeBit(false)
      .storeRef(beginCell().storeAddress(user.address).endCell())
      .endCell();

    const bounceRes = await bc.sendMessage(
      makeInternalRaw(
        expectedUserWallet,
        master.address,
        50_000_000n,
        makeRichBounceBody(originalMintBody),
        true
      ) as any
    );
    const bounceTx = findTx(bounceRes.transactions, master.address);
    expect(bounceTx).toBeDefined();
    expect(bounceTx!.description.computePhase.exitCode).toBe(0);

    // Mint rollback + refund to wrapperSender.
    expect((await master.getJettonData()).totalSupply).toBe(0n);
    const refundTx = bounceRes.transactions.find((tx: any) => {
      if (tx.address !== addrHashBigInt(user.address)) return false;
      return tx.inMessage?.info?.type === 'internal';
    });
    expect(refundTx).toBeDefined();
    expect((refundTx as any).inMessage.info.value.coins).toBe(mintAmount);

    // Required backing + prefund remain intact after refund.
    const masterAfterBounce = (await bc.getContract(master.address)).balance;
    expect(masterAfterBounce).toBeGreaterThanOrEqual(MIN_STORAGE_RESERVE);
    expect(masterAfterBounce).toBeGreaterThanOrEqual(preBal);
  });
});
