import { createHash } from 'crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain, SandboxContract, TreasuryContract } from '@ton/sandbox';
import { Address, beginCell, Cell, contractAddress, toNano } from '@ton/core';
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
import { OracleMerkleTree, packDualOracleProofCell } from '../wrappers/OracleMerkle';
import {
  IsolatedPool,
  SecurityGuardsConfig,
  buildIsolatedPoolData,
  packDepositColForwardPayload,
  packJettonDerivation,
  packLiquidateForwardPayload,
  packPoolSetSecurityGuards,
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
  buildDeploymentPlan,
  computeManifestChecksum,
  fingerprintForSigner,
  parseBasechainAddressFromEnv,
} from '../scripts/deployTestnet';
import { loadDeployedMarkets } from '../scripts/smokeTestnet';
import {
  DEFAULT_TIMELOCK_DELAY,
  GuardianTimelock,
  guardianTimelockConfigToCell,
  hashGovQueuePayload,
} from '../wrappers/GuardianTimelock';
import { OracleEpoch, oracleEpochConfigToCell } from '../wrappers/OracleEpoch';

jest.setTimeout(120_000);

const NETWORK_ID = -239;
const BASE_NOW = 1_766_200_000;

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

function makeSeed(label: string): Buffer {
  return createHash('sha256').update(label).digest();
}

function pow10(d: number): bigint {
  return 10n ** BigInt(d);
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

async function getTonBalance(bc: Blockchain, addr: Address): Promise<bigint> {
  const st = await bc.getContract(addr);
  return BigInt((st.balance as any) ?? 0n);
}

async function getWalletBalance(bc: Blockchain, walletAddr: Address): Promise<bigint> {
  const st = await bc.getContract(walletAddr);
  if (st.accountState?.type !== 'active') return 0n;
  const w = bc.openContract(MockJettonWallet.createFromAddress(walletAddr));
  return (await w.getWalletData()).balance;
}

async function sendWalletTransfer(
  bc: Blockchain,
  walletAddr: Address,
  sender: SandboxContract<TreasuryContract>,
  params: Parameters<typeof buildJettonTransferBody>[0],
  value = 300_000_000n
) {
  const w = bc.openContract(MockJettonWallet.createFromAddress(walletAddr));
  return w.sendTransfer(sender.getSender(), value, params);
}

function packNotificationForTest(
  queryId: bigint,
  amount: bigint,
  fromAddr: Address,
  fwd: Cell
): Cell {
  return beginCell()
    .storeUint(Opcodes.JETTON_TRANSFER_NOTIFICATION, 32)
    .storeUint(queryId, 64)
    .storeCoins(amount)
    .storeAddress(fromAddr)
    .storeBit(true)
    .storeRef(fwd)
    .endCell();
}

function packRepayFwdForTest(opId: bigint, target: Address): Cell {
  return beginCell().storeUint(SubOps.REPAY, 8).storeUint(opId, 64).storeAddress(target).endCell();
}

function makeInternalMsg(
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell
) {
  return {
    info: {
      type: 'internal' as const,
      src,
      dest,
      value: { coins: value },
      bounce: false,
      bounced: false,
      createdLt: 0n,
      createdAt: BASE_NOW,
      ihrDisabled: true,
      ihrFee: 0n,
      forwardFee: 0n,
    },
    body,
  };
}

async function sendRawIsolated(
  bc: Blockchain,
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell
) {
  const iter = await bc.sendMessageIter(makeInternalMsg(src, dest, value, body), {
    allowParallel: true,
  });
  const transactions: any[] = [];
  for await (const tx of iter) transactions.push(tx);
  return { transactions };
}

async function sendFirstTxAndStop(
  bc: Blockchain,
  src: Address,
  dest: Address,
  value: bigint,
  body: Cell
): Promise<any> {
  const iter = await bc.sendMessageIter(makeInternalMsg(src, dest, value, body), {
    allowParallel: true,
  });
  const first = await iter.next();
  if (first.done) throw new Error('no transaction produced');
  return first.value;
}

interface Codes {
  pool: Cell;
  pos: Cell;
  registry: Cell;
  jettonMaster: Cell;
  jettonWallet: Cell;
}

interface PoolEnv {
  bc: Blockchain;
  deployer: SandboxContract<TreasuryContract>;
  guardian: SandboxContract<TreasuryContract>;
  oracleTreasury: SandboxContract<TreasuryContract>;
  supplier: SandboxContract<TreasuryContract>;
  alice: SandboxContract<TreasuryContract>;
  bob: SandboxContract<TreasuryContract>;
  carol: SandboxContract<TreasuryContract>;
  liquidator: SandboxContract<TreasuryContract>;
  pool: SandboxContract<IsolatedPool>;
  loanMaster: SandboxContract<MockJettonMaster>;
  colMaster: SandboxContract<MockJettonMaster>;
  poolLoanJW: Address;
  poolColJW: Address;
  posCode: Cell;
  walletCode: Cell;
  opCounter: bigint;
}

interface PosHandle {
  pos: SandboxContract<UserPosition>;
  pq: ReturnType<typeof XmssKeypair.createFastForTesting>;
  pkSeed: Buffer;
  nextLeaf: number;
}

async function setupPoolEnv(codes: Codes, label: string): Promise<PoolEnv> {
  const bc = await Blockchain.create();
  bc.now = BASE_NOW;
  const deployer = await bc.treasury(`${label}-deployer`);
  const guardian = await bc.treasury(`${label}-guardian`);
  const oracleTreasury = await bc.treasury(`${label}-oracle`);
  const supplier = await bc.treasury(`${label}-supplier`);
  const alice = await bc.treasury(`${label}-alice`);
  const bob = await bc.treasury(`${label}-bob`);
  const carol = await bc.treasury(`${label}-carol`);
  const liquidator = await bc.treasury(`${label}-liq`);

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
  await pool.sendDeploy(deployer.getSender(), 300_000_000n);

  const poolLoanJW = deriveMockJettonWalletAddress(pool.address, loanMaster.address, codes.jettonWallet);
  const poolColJW = deriveMockJettonWalletAddress(pool.address, colMaster.address, codes.jettonWallet);
  await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
    opId: 1n,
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

  return {
    bc,
    deployer,
    guardian,
    oracleTreasury,
    supplier,
    alice,
    bob,
    carol,
    liquidator,
    pool,
    loanMaster,
    colMaster,
    poolLoanJW,
    poolColJW,
    posCode: codes.pos,
    walletCode: codes.jettonWallet,
    opCounter: 100n,
  };
}

async function mintJettons(
  env: PoolEnv,
  master: SandboxContract<MockJettonMaster>,
  to: Address,
  amount: bigint
): Promise<void> {
  await master.sendMint(env.deployer.getSender(), 120_000_000n, {
    queryId: env.opCounter++,
    toAddress: to,
    jettonAmount: amount,
  });
}

async function supplyLoan(env: PoolEnv, user: SandboxContract<TreasuryContract>, amount: bigint) {
  await mintJettons(env, env.loanMaster, user.address, amount);
  const jw = deriveMockJettonWalletAddress(user.address, env.loanMaster.address, env.walletCode);
  const op = env.opCounter++;
  await sendWalletTransfer(env.bc, jw, user, {
    queryId: op,
    amount,
    destination: env.pool.address,
    responseDestination: user.address,
    forwardTonAmount: 150_000_000n,
    forwardPayload: packSupplyForwardPayload(op, user.address),
  });
}

async function depositCol(env: PoolEnv, user: SandboxContract<TreasuryContract>, amount: bigint) {
  await mintJettons(env, env.colMaster, user.address, amount);
  const jw = deriveMockJettonWalletAddress(user.address, env.colMaster.address, env.walletCode);
  const op = env.opCounter++;
  await sendWalletTransfer(env.bc, jw, user, {
    queryId: op,
    amount,
    destination: env.pool.address,
    responseDestination: user.address,
    forwardTonAmount: 150_000_000n,
    forwardPayload: packDepositColForwardPayload(op, user.address),
  });
}

async function initPos(
  env: PoolEnv,
  owner: SandboxContract<TreasuryContract>,
  label: string,
  activeLeaves: number[] = [0, 1, 2, 3, 4, 5, 6, 7]
): Promise<PosHandle> {
  const pkSeed = makeSeed(`${label}-pk`);
  const pq = XmssKeypair.createFastForTesting(makeSeed(`${label}-ms`), pkSeed, 12, activeLeaves);
  const pos = env.bc.openContract(
    UserPosition.createFromConfig(
      { poolAddr: env.pool.address, ownerHash: addrHashBigInt(owner.address) },
      env.posCode
    )
  );
  await pos.sendInit(owner.getSender(), 80_000_000n, {
    opId: env.opCounter++,
    xmssRoot: bufToUint256(pq.root),
    pkSeed: bufToUint256(pkSeed),
    height: 12,
    networkId: NETWORK_ID,
    tep911BackupHash: bufToUint256(makeSeed(`${label}-tep911`)),
  });
  return { pos, pq, pkSeed, nextLeaf: 0 };
}

async function pushOracleEpoch(
  env: PoolEnv,
  epochId: bigint,
  colPriceWad: bigint,
  loanPriceWad: bigint,
  colSigmaWad = 10_000_000_000_000_000n,
  loanSigmaWad = 1_000_000_000_000_000n
) {
  const tree = new OracleMerkleTree([
    { feedId: 0, priceWad: colPriceWad, sigmaWad: colSigmaWad, sampleTs: env.bc.now! },
    { feedId: 1, priceWad: loanPriceWad, sigmaWad: loanSigmaWad, sampleTs: env.bc.now! },
  ]);
  await env.pool.sendUpdateOracleRoot(
    env.oracleTreasury.getSender(),
    50_000_000n,
    env.opCounter++,
    epochId,
    env.bc.now!,
    bufToUint256(tree.root)
  );
  return packDualOracleProofCell(tree.proofForFeed(0), tree.proofForFeed(1));
}

async function doBorrow(
  env: PoolEnv,
  owner: SandboxContract<TreasuryContract>,
  handle: PosHandle,
  amount: bigint,
  proof: Cell,
  leaf?: number
) {
  const opId = env.opCounter++;
  const li = leaf ?? handle.nextLeaf++;
  const validUntil = env.bc.now! + 120;
  const sig = handle.pq.sign(
    li,
    validUntil,
    computeMsgHashForAddress(
      handle.pos.address,
      NETWORK_ID,
      li,
      validUntil,
      hashBorrowPayload(opId, amount, owner.address, 0n)
    )
  );
  return handle.pos.sendBorrow(owner.getSender(), 400_000_000n, {
    opId,
    amount,
    recipient: owner.address,
    maxDebtShares: 0n,
    sig,
    oracleDualProof: proof,
  });
}

async function doWithdrawCol(
  env: PoolEnv,
  owner: SandboxContract<TreasuryContract>,
  handle: PosHandle,
  shares: bigint,
  recipient: Address,
  proof?: Cell
) {
  const opId = env.opCounter++;
  const li = handle.nextLeaf++;
  const validUntil = env.bc.now! + 120;
  const sig = handle.pq.sign(
    li,
    validUntil,
    computeMsgHashForAddress(
      handle.pos.address,
      NETWORK_ID,
      li,
      validUntil,
      hashWithdrawColPayload(opId, shares, recipient, 0n)
    )
  );
  return handle.pos.sendWithdrawCol(owner.getSender(), 400_000_000n, {
    opId,
    shares,
    recipient,
    minAssetsOut: 0n,
    sig,
    oracleDualProof: proof,
  });
}

async function doWithdrawSup(
  env: PoolEnv,
  owner: SandboxContract<TreasuryContract>,
  handle: PosHandle,
  shares: bigint,
  recipient: Address
) {
  const opId = env.opCounter++;
  const li = handle.nextLeaf++;
  const validUntil = env.bc.now! + 120;
  const sig = handle.pq.sign(
    li,
    validUntil,
    computeMsgHashForAddress(
      handle.pos.address,
      NETWORK_ID,
      li,
      validUntil,
      hashWithdrawSupPayload(opId, shares, recipient, 0n)
    )
  );
  return handle.pos.sendWithdrawSup(owner.getSender(), 400_000_000n, {
    opId,
    shares,
    recipient,
    minAssetsOut: 0n,
    sig,
  });
}

async function doEmergencyExit(
  env: PoolEnv,
  owner: SandboxContract<TreasuryContract>,
  handle: PosHandle,
  shares: bigint,
  recipient: Address,
  isCol = true,
  oracleDualProof?: Cell
) {
  const opId = env.opCounter++;
  const li = handle.nextLeaf++;
  const validUntil = env.bc.now! + 120;
  const sig = handle.pq.sign(
    li,
    validUntil,
    computeMsgHashForAddress(
      handle.pos.address,
      NETWORK_ID,
      li,
      validUntil,
      hashEmergencyExitPayload(opId, isCol, shares, recipient, 0n)
    )
  );
  return handle.pos.sendEmergencyExit(owner.getSender(), 400_000_000n, {
    opId,
    isCol,
    shares,
    recipient,
    minAssetsOut: 0n,
    sig,
    oracleDualProof,
  });
}

async function setGuards(
  env: PoolEnv,
  guards: Partial<SecurityGuardsConfig> = {}
): Promise<void> {
  const g: SecurityGuardsConfig = {
    maxPriceJumpBps: guards.maxPriceJumpBps ?? 0,
    anchorColPriceWad: guards.anchorColPriceWad ?? 0n,
    anchorLoanPriceWad: guards.anchorLoanPriceWad ?? 0n,
    maxSingleBorrow: guards.maxSingleBorrow ?? 0n,
    maxSingleWithdraw: guards.maxSingleWithdraw ?? 0n,
    badDebtAutoPauseBps: guards.badDebtAutoPauseBps ?? 0,
  };
  await env.pool.sendSetSecurityGuards(env.guardian.getSender(), 80_000_000n, {
    opId: env.opCounter++,
    ...g,
  });
}

describe('ProtocolRegistry & Lazy On-Chain Security Guards', () => {
  let codes: Codes;

  beforeAll(async () => {
    const [pool, pos, registry, jettonMaster, jettonWallet] = await Promise.all([
      compileTolk('contracts/isolated_pool.tolk'),
      compileTolk('contracts/user_position.tolk'),
      compileTolk('contracts/protocol_registry.tolk'),
      compileTolk('contracts/test/mock_jetton_master.tolk'),
      compileTolk('contracts/test/mock_jetton_wallet.tolk'),
    ]);
    codes = { pool, pos, registry, jettonMaster, jettonWallet };
  });

  describe('Immutable ProtocolRegistry (V1 -> V2)', () => {
    it('registers V1 markets, enforces guardian/validation rules, supports V1->V2 upgrade and monotonic status', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('reg-deployer');
      const guardian = await bc.treasury('reg-guardian');
      const guardian2 = await bc.treasury('reg-guardian2');
      const poolA = new Address(0, Buffer.alloc(32, 0xa1));
      const poolB = new Address(0, Buffer.alloc(32, 0xb2));
      const poolC = new Address(0, Buffer.alloc(32, 0xc3));
      const poolD = new Address(0, Buffer.alloc(32, 0xd4));
      const poolE = new Address(0, Buffer.alloc(32, 0xe5));
      const poolF = new Address(0, Buffer.alloc(32, 0xf6));
      const oracleAddr = new Address(0, Buffer.alloc(32, 0x11));
      const wtonAddr = new Address(0, Buffer.alloc(32, 0x22));
      const newOracleAddr = new Address(0, Buffer.alloc(32, 0x33));
      const newWtonAddr = new Address(0, Buffer.alloc(32, 0x44));
      const masterchainAddr = new Address(-1, Buffer.alloc(32, 0x55));

      const codeHashA = 0xaaaa_bbbb_cccc_dddd_0000_1111_2222_3333n;
      const codeHashB = (1n << 255n) | 0x1234n; // high-bit code hash exercises signed stack encoding

      const registry = bc.openContract(
        ProtocolRegistry.createFromConfig(
          {
            guardianAddr: guardian.address,
            oracleAddr,
            wtonMasterAddr: wtonAddr,
            minClientVersion: 1,
          },
          codes.registry
        )
      );
      await registry.sendDeploy(deployer.getSender(), 300_000_000n);

      // Pre-funded TON must never be swept by registry operations.
      const fundedBefore = await getTonBalance(bc, registry.address);
      await deployer.send({ to: registry.address, value: toNano('2'), body: beginCell().endCell() });
      const prefundedBalance = await getTonBalance(bc, registry.address);
      expect(prefundedBalance).toBeGreaterThan(fundedBefore + toNano('1.9'));

      const info0 = await registry.getRegistryInfo();
      expect(info0.protocolVersion).toBe(2);
      expect(info0.minClientVersion).toBe(1);
      expect(info0.guardianAddr.equals(guardian.address)).toBe(true);
      expect(info0.oracleAddr.equals(oracleAddr)).toBe(true);
      expect(info0.wtonMasterAddr.equals(wtonAddr)).toBe(true);
      expect(info0.entryCount).toBe(0);

      // Not-found getters return found=false, zero Basechain address and addr_none successors.
      const notFound = await registry.getMarketVersion(9, 1);
      expect(notFound.found).toBe(false);
      expect(notFound.poolAddr.equals(ZERO_BASECHAIN_ADDR)).toBe(true);
      expect(notFound.successorAddr).toBeNull();
      expect(notFound.codeHash).toBe(0n);
      const notFoundLatest = await registry.getLatestMarketVersion(9);
      expect(notFoundLatest.found).toBe(false);
      expect(notFoundLatest.activePoolAddr.equals(ZERO_BASECHAIN_ADDR)).toBe(true);
      expect(notFoundLatest.sunsetPoolAddr).toBeNull();

      // External messages rejected before acceptExternalMessage (ERR_EXTERNAL_FORBIDDEN = 107)
      await expect(
        bc.sendMessage({
          info: { type: 'external-in', src: null, dest: registry.address, importFee: 0n },
          body: beginCell().storeUint(Opcodes.REG_REGISTER_MARKET, 32).endCell(),
        } as any)
      ).rejects.toThrow(/Exit code: 107/);

      // Non-guardian cannot register
      const unauth = await registry.sendRegisterMarket(guardian2.getSender(), 80_000_000n, {
        opId: 1n,
        marketId: 0,
        version: 1,
        poolAddr: poolA,
        codeHash: codeHashA,
      });
      expect(findExitCode(unauth.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)).toBe(
        ErrorCodes.ERR_UNAUTHORIZED
      );

      // Zero codeHash rejected
      const zeroHash = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 2n,
        marketId: 0,
        version: 1,
        poolAddr: poolA,
        codeHash: 0n,
      });
      expect(findExitCode(zeroHash.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)).toBe(
        ErrorCodes.ERR_INVALID_PARAM
      );

      // Masterchain poolAddr rejected
      const mcPool = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 3n,
        marketId: 0,
        version: 1,
        poolAddr: masterchainAddr,
        codeHash: codeHashA,
      });
      expect(findExitCode(mcPool.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)).toBe(
        ErrorCodes.ERR_INVALID_PARAM
      );

      // Register V1 markets 0, 1, 2
      const reg0 = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 4n,
        marketId: 0,
        version: 1,
        poolAddr: poolA,
        codeHash: codeHashA,
      });
      expect(findExitCode(reg0.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)).toBe(0);
      bc.now! += 10;
      const reg1 = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 5n,
        marketId: 1,
        version: 1,
        poolAddr: poolB,
        codeHash: codeHashA,
      });
      expect(findExitCode(reg1.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)).toBe(0);
      const reg2 = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 6n,
        marketId: 2,
        version: 1,
        poolAddr: poolC,
        codeHash: codeHashB,
      });
      expect(findExitCode(reg2.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)).toBe(0);

      const info1 = await registry.getRegistryInfo();
      expect(info1.entryCount).toBe(3);

      const mv01 = await registry.getMarketVersion(0, 1);
      expect(mv01.found).toBe(true);
      expect(mv01.poolAddr.equals(poolA)).toBe(true);
      expect(mv01.status).toBe(MarketStatus.ACTIVE);
      expect(mv01.successorAddr).toBeNull();
      expect(mv01.codeHash).toBe(codeHashA);
      expect(mv01.deployedAt).toBe(BASE_NOW);
      expect(mv01.migrationDeadline).toBe(0);

      const mv21 = await registry.getMarketVersion(2, 1);
      expect(mv21.codeHash).toBe(codeHashB);

      const latest01 = await registry.getLatestMarketVersion(0);
      expect(latest01.found).toBe(true);
      expect(latest01.activeVersion).toBe(1);
      expect(latest01.activePoolAddr.equals(poolA)).toBe(true);
      expect(latest01.sunsetVersion).toBe(0);
      expect(latest01.sunsetPoolAddr).toBeNull();
      expect(latest01.migrationDeadline).toBe(0);

      // Duplicate (marketId, version) / overwrite rejected; original entry unchanged
      const dup = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 7n,
        marketId: 0,
        version: 1,
        poolAddr: poolC,
        codeHash: codeHashB,
      });
      expect(findExitCode(dup.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)).toBe(
        ErrorCodes.ERR_DUPLICATE_OP
      );
      const mv01AfterDup = await registry.getMarketVersion(0, 1);
      expect(mv01AfterDup.poolAddr.equals(poolA)).toBe(true);
      expect(mv01AfterDup.codeHash).toBe(codeHashA);

      // V1 -> V2 upgrade (immutable V1 codeHash, SUNSET + successor, V2 ACTIVE, latest pointers)
      bc.now! += 100;
      const upgradeAt = bc.now!;
      const deadline = upgradeAt + 30 * 86400;
      const upgrade = await registry.sendProposeUpgrade(guardian.getSender(), 80_000_000n, {
        opId: 8n,
        marketId: 0,
        oldVersion: 1,
        newVersion: 2,
        newPoolAddr: poolD,
        newCodeHash: codeHashB,
        migrationDeadline: deadline,
      });
      expect(findExitCode(upgrade.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)).toBe(0);

      const v1 = await registry.getMarketVersion(0, 1);
      expect(v1.found).toBe(true);
      expect(v1.poolAddr.equals(poolA)).toBe(true);
      expect(v1.codeHash).toBe(codeHashA); // immutable
      expect(v1.status).toBe(MarketStatus.SUNSET);
      expect(v1.successorAddr?.equals(poolD)).toBe(true);
      expect(v1.deployedAt).toBe(BASE_NOW);
      expect(v1.migrationDeadline).toBe(deadline);

      const v2 = await registry.getMarketVersion(0, 2);
      expect(v2.found).toBe(true);
      expect(v2.poolAddr.equals(poolD)).toBe(true);
      expect(v2.status).toBe(MarketStatus.ACTIVE);
      expect(v2.successorAddr).toBeNull();
      expect(v2.codeHash).toBe(codeHashB);
      expect(v2.deployedAt).toBe(upgradeAt);
      expect(v2.migrationDeadline).toBe(deadline);

      const latestAfterUpgrade = await registry.getLatestMarketVersion(0);
      expect(latestAfterUpgrade.found).toBe(true);
      expect(latestAfterUpgrade.activeVersion).toBe(2);
      expect(latestAfterUpgrade.activePoolAddr.equals(poolD)).toBe(true);
      expect(latestAfterUpgrade.sunsetVersion).toBe(1);
      expect(latestAfterUpgrade.sunsetPoolAddr?.equals(poolA)).toBe(true);
      expect(latestAfterUpgrade.migrationDeadline).toBe(deadline);
      expect((await registry.getRegistryInfo()).entryCount).toBe(4);

      // Upgrade validation rejections
      const upgradeAgainOldSunset = await registry.sendProposeUpgrade(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 9n,
          marketId: 0,
          oldVersion: 1,
          newVersion: 3,
          newPoolAddr: poolC,
          newCodeHash: codeHashB,
          migrationDeadline: deadline,
        }
      );
      expect(
        findExitCode(upgradeAgainOldSunset.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);

      const upgradeNonIncreasing = await registry.sendProposeUpgrade(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 10n,
          marketId: 0,
          oldVersion: 2,
          newVersion: 2,
          newPoolAddr: poolC,
          newCodeHash: codeHashB,
          migrationDeadline: deadline,
        }
      );
      expect(
        findExitCode(upgradeNonIncreasing.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);

      const upgradeSamePool = await registry.sendProposeUpgrade(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 11n,
          marketId: 0,
          oldVersion: 2,
          newVersion: 3,
          newPoolAddr: poolD,
          newCodeHash: codeHashA,
          migrationDeadline: deadline,
        }
      );
      expect(
        findExitCode(upgradeSamePool.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);

      const upgradeZeroHash = await registry.sendProposeUpgrade(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 12n,
          marketId: 0,
          oldVersion: 2,
          newVersion: 3,
          newPoolAddr: poolC,
          newCodeHash: 0n,
          migrationDeadline: deadline,
        }
      );
      expect(
        findExitCode(upgradeZeroHash.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);

      const upgradeMasterchain = await registry.sendProposeUpgrade(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 13n,
          marketId: 0,
          oldVersion: 2,
          newVersion: 3,
          newPoolAddr: masterchainAddr,
          newCodeHash: codeHashA,
          migrationDeadline: deadline,
        }
      );
      expect(
        findExitCode(upgradeMasterchain.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);

      const upgradeUnauth = await registry.sendProposeUpgrade(guardian2.getSender(), 80_000_000n, {
        opId: 14n,
        marketId: 0,
        oldVersion: 2,
        newVersion: 3,
        newPoolAddr: poolC,
        newCodeHash: codeHashA,
        migrationDeadline: deadline,
      });
      expect(
        findExitCode(upgradeUnauth.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)
      ).toBe(ErrorCodes.ERR_UNAUTHORIZED);

      // AUD1-M2/L2 guard matrix: version 0, zero Basechain addresses,
      // duplicate pools across markets/versions, parallel ACTIVE registration,
      // invalid migration deadlines, and replayed opIds.
      const zeroPoolReg = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 30n,
        marketId: 5,
        version: 1,
        poolAddr: ZERO_BASECHAIN_ADDR,
        codeHash: codeHashA,
      });
      expect(findExitCode(zeroPoolReg.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)).toBe(
        ErrorCodes.ERR_INVALID_PARAM
      );
      const versionZeroReg = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 31n,
        marketId: 5,
        version: 0,
        poolAddr: poolE,
        codeHash: codeHashA,
      });
      expect(
        findExitCode(versionZeroReg.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);
      const dupPoolAcrossMarkets = await registry.sendRegisterMarket(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 32n,
          marketId: 5,
          version: 1,
          poolAddr: poolA,
          codeHash: codeHashA,
        }
      );
      expect(
        findExitCode(dupPoolAcrossMarkets.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)
      ).toBe(ErrorCodes.ERR_DUPLICATE_OP);
      const parallelActiveReg = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 33n,
        marketId: 0,
        version: 3,
        poolAddr: poolE,
        codeHash: codeHashA,
      });
      expect(
        findExitCode(parallelActiveReg.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)
      ).toBe(ErrorCodes.ERR_DUPLICATE_OP);
      const dupPoolUpgrade = await registry.sendProposeUpgrade(guardian.getSender(), 80_000_000n, {
        opId: 34n,
        marketId: 1,
        oldVersion: 1,
        newVersion: 2,
        newPoolAddr: poolA,
        newCodeHash: codeHashB,
        migrationDeadline: deadline,
      });
      expect(findExitCode(dupPoolUpgrade.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)).toBe(
        ErrorCodes.ERR_DUPLICATE_OP
      );
      const zeroOracleCore = await registry.sendSetCoreAddresses(guardian.getSender(), 80_000_000n, {
        opId: 35n,
        oracleAddr: ZERO_BASECHAIN_ADDR,
        wtonMasterAddr: newWtonAddr,
        minClientVersion: 1,
      });
      expect(
        findExitCode(zeroOracleCore.transactions, registry.address, Opcodes.REG_SET_CORE_ADDRESSES)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);
      const zeroWtonCore = await registry.sendSetCoreAddresses(guardian.getSender(), 80_000_000n, {
        opId: 36n,
        oracleAddr: newOracleAddr,
        wtonMasterAddr: ZERO_BASECHAIN_ADDR,
        minClientVersion: 1,
      });
      expect(
        findExitCode(zeroWtonCore.transactions, registry.address, Opcodes.REG_SET_CORE_ADDRESSES)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);
      const deadlineZero = await registry.sendProposeUpgrade(guardian.getSender(), 80_000_000n, {
        opId: 37n,
        marketId: 1,
        oldVersion: 1,
        newVersion: 2,
        newPoolAddr: poolF,
        newCodeHash: codeHashB,
        migrationDeadline: 0,
      });
      expect(findExitCode(deadlineZero.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)).toBe(
        ErrorCodes.ERR_INVALID_PARAM
      );
      const deadlinePast = await registry.sendProposeUpgrade(guardian.getSender(), 80_000_000n, {
        opId: 38n,
        marketId: 1,
        oldVersion: 1,
        newVersion: 2,
        newPoolAddr: poolF,
        newCodeHash: codeHashB,
        migrationDeadline: bc.now! - 1,
      });
      expect(findExitCode(deadlinePast.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)).toBe(
        ErrorCodes.ERR_INVALID_PARAM
      );
      // Replay of already-processed opId=4 (market 0 v1 registration) rejected.
      const replayReg = await registry.sendRegisterMarket(guardian.getSender(), 80_000_000n, {
        opId: 4n,
        marketId: 6,
        version: 1,
        poolAddr: poolF,
        codeHash: codeHashA,
      });
      expect(findExitCode(replayReg.transactions, registry.address, Opcodes.REG_REGISTER_MARKET)).toBe(
        ErrorCodes.ERR_DUPLICATE_OP
      );

      // PARITY-1: 1:1 with Lean RegistryInvariant.latestActive — the latest
      // ACTIVE version can only leave ACTIVE via OP_REG_PROPOSE_UPGRADE, never
      // via OP_REG_SET_STATUS (prevents stranding latest.activeVersion / bricking marketId).
      const setActiveSunset = await registry.sendSetStatus(guardian.getSender(), 80_000_000n, {
        opId: 15n,
        marketId: 1,
        version: 1,
        newStatus: MarketStatus.SUNSET,
      });
      expect(
        findExitCode(setActiveSunset.transactions, registry.address, Opcodes.REG_SET_STATUS)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);
      const setActiveDeprecated = await registry.sendSetStatus(guardian.getSender(), 80_000_000n, {
        opId: 16n,
        marketId: 1,
        version: 1,
        newStatus: MarketStatus.DEPRECATED,
      });
      expect(
        findExitCode(setActiveDeprecated.transactions, registry.address, Opcodes.REG_SET_STATUS)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);
      expect((await registry.getMarketVersion(1, 1)).status).toBe(MarketStatus.ACTIVE);

      // Upgrade market 2 V1 -> V2 to produce an upgraded SUNSET version (V1).
      const upgradeM2 = await registry.sendProposeUpgrade(guardian.getSender(), 80_000_000n, {
        opId: 42n,
        marketId: 2,
        oldVersion: 1,
        newVersion: 2,
        newPoolAddr: poolF,
        newCodeHash: codeHashA,
        migrationDeadline: deadline,
      });
      expect(findExitCode(upgradeM2.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)).toBe(0);
      expect((await registry.getMarketVersion(2, 1)).status).toBe(MarketStatus.SUNSET);
      expect((await registry.getMarketVersion(2, 2)).status).toBe(MarketStatus.ACTIVE);
      const m2Latest = await registry.getLatestMarketVersion(2);
      expect(m2Latest.activeVersion).toBe(2);
      expect(m2Latest.sunsetVersion).toBe(1);
      expect(m2Latest.sunsetPoolAddr?.equals(poolC)).toBe(true);

      // Latest active V2 is also protected from status mutation.
      for (const [idx, badStatus] of [MarketStatus.SUNSET, MarketStatus.DEPRECATED].entries()) {
        const setActiveM2 = await registry.sendSetStatus(guardian.getSender(), 80_000_000n, {
          opId: 43n + BigInt(idx),
          marketId: 2,
          version: 2,
          newStatus: badStatus,
        });
        expect(
          findExitCode(setActiveM2.transactions, registry.address, Opcodes.REG_SET_STATUS)
        ).toBe(ErrorCodes.ERR_INVALID_PARAM);
      }
      expect((await registry.getMarketVersion(2, 2)).status).toBe(MarketStatus.ACTIVE);

      // Monotonic SUNSET(1) -> DEPRECATED(2) on upgraded V1, never altering
      // poolAddr/successor/codeHash/deployedAt; same/reversal/invalid rejected.
      const m21Before = await registry.getMarketVersion(2, 1);
      for (const badStatus of [MarketStatus.SUNSET, MarketStatus.ACTIVE, 3]) {
        const bad = await registry.sendSetStatus(guardian.getSender(), 80_000_000n, {
          opId: 45n + BigInt(badStatus),
          marketId: 2,
          version: 1,
          newStatus: badStatus,
        });
        expect(findExitCode(bad.transactions, registry.address, Opcodes.REG_SET_STATUS)).toBe(
          ErrorCodes.ERR_INVALID_PARAM
        );
      }
      expect((await registry.getMarketVersion(2, 1)).status).toBe(MarketStatus.SUNSET);
      const deprecateM21 = await registry.sendSetStatus(guardian.getSender(), 80_000_000n, {
        opId: 49n,
        marketId: 2,
        version: 1,
        newStatus: MarketStatus.DEPRECATED,
      });
      expect(
        findExitCode(deprecateM21.transactions, registry.address, Opcodes.REG_SET_STATUS)
      ).toBe(0);
      const m21Dep = await registry.getMarketVersion(2, 1);
      expect(m21Dep.status).toBe(MarketStatus.DEPRECATED);
      expect(m21Dep.codeHash).toBe(codeHashB);
      expect(m21Dep.poolAddr.equals(poolC)).toBe(true);
      expect(m21Dep.deployedAt).toBe(m21Before.deployedAt);
      expect(m21Dep.successorAddr?.equals(poolF)).toBe(true);
      for (const badStatus of [
        MarketStatus.SUNSET,
        MarketStatus.ACTIVE,
        MarketStatus.DEPRECATED,
        3,
      ]) {
        const rev = await registry.sendSetStatus(guardian.getSender(), 80_000_000n, {
          opId: 50n + BigInt(badStatus),
          marketId: 2,
          version: 1,
          newStatus: badStatus,
        });
        expect(findExitCode(rev.transactions, registry.address, Opcodes.REG_SET_STATUS)).toBe(
          ErrorCodes.ERR_INVALID_PARAM
        );
      }
      expect((await registry.getMarketVersion(2, 1)).status).toBe(MarketStatus.DEPRECATED);

      const setStatusUnauth = await registry.sendSetStatus(guardian2.getSender(), 80_000_000n, {
        opId: 25n,
        marketId: 2,
        version: 1,
        newStatus: MarketStatus.SUNSET,
      });
      expect(findExitCode(setStatusUnauth.transactions, registry.address, Opcodes.REG_SET_STATUS)).toBe(
        ErrorCodes.ERR_UNAUTHORIZED
      );

      // V1 -> V2 -> V3: V3 upgrade must fail while the single latest sunset
      // entry (V1) is still SUNSET, and succeed only after V1 is DEPRECATED.
      const v2v3WhileV1Sunset = await registry.sendProposeUpgrade(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 39n,
          marketId: 0,
          oldVersion: 2,
          newVersion: 3,
          newPoolAddr: poolE,
          newCodeHash: codeHashB,
          migrationDeadline: deadline,
        }
      );
      expect(
        findExitCode(v2v3WhileV1Sunset.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);
      const deprecateV1 = await registry.sendSetStatus(guardian.getSender(), 80_000_000n, {
        opId: 40n,
        marketId: 0,
        version: 1,
        newStatus: MarketStatus.DEPRECATED,
      });
      expect(findExitCode(deprecateV1.transactions, registry.address, Opcodes.REG_SET_STATUS)).toBe(0);
      const v2v3AfterDep = await registry.sendProposeUpgrade(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 41n,
          marketId: 0,
          oldVersion: 2,
          newVersion: 3,
          newPoolAddr: poolE,
          newCodeHash: codeHashB,
          migrationDeadline: deadline,
        }
      );
      expect(
        findExitCode(v2v3AfterDep.transactions, registry.address, Opcodes.REG_PROPOSE_UPGRADE)
      ).toBe(0);
      const latestV3 = await registry.getLatestMarketVersion(0);
      expect(latestV3.activeVersion).toBe(3);
      expect(latestV3.activePoolAddr.equals(poolE)).toBe(true);
      expect(latestV3.sunsetVersion).toBe(2);
      expect(latestV3.sunsetPoolAddr?.equals(poolD)).toBe(true);
      expect((await registry.getMarketVersion(0, 1)).status).toBe(MarketStatus.DEPRECATED);
      expect((await registry.getMarketVersion(0, 2)).status).toBe(MarketStatus.SUNSET);
      expect((await registry.getRegistryInfo()).entryCount).toBe(6);

      // Core address governance
      const setCore = await registry.sendSetCoreAddresses(guardian.getSender(), 80_000_000n, {
        opId: 26n,
        oracleAddr: newOracleAddr,
        wtonMasterAddr: newWtonAddr,
        minClientVersion: 3,
      });
      expect(findExitCode(setCore.transactions, registry.address, Opcodes.REG_SET_CORE_ADDRESSES)).toBe(0);
      const info2 = await registry.getRegistryInfo();
      expect(info2.oracleAddr.equals(newOracleAddr)).toBe(true);
      expect(info2.wtonMasterAddr.equals(newWtonAddr)).toBe(true);
      expect(info2.minClientVersion).toBe(3);
      expect(info2.guardianAddr.equals(guardian.address)).toBe(true);
      expect(info2.protocolVersion).toBe(2);

      // Replay of processed opId=26 (SET_CORE_ADDRESSES) rejected; state unchanged.
      const replayCore = await registry.sendSetCoreAddresses(guardian.getSender(), 80_000_000n, {
        opId: 26n,
        oracleAddr: oracleAddr,
        wtonMasterAddr: wtonAddr,
        minClientVersion: 1,
      });
      expect(
        findExitCode(replayCore.transactions, registry.address, Opcodes.REG_SET_CORE_ADDRESSES)
      ).toBe(ErrorCodes.ERR_DUPLICATE_OP);
      expect((await registry.getRegistryInfo()).minClientVersion).toBe(3);

      const setCoreMasterchain = await registry.sendSetCoreAddresses(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 27n,
          oracleAddr: masterchainAddr,
          wtonMasterAddr: newWtonAddr,
          minClientVersion: 3,
        }
      );
      expect(
        findExitCode(setCoreMasterchain.transactions, registry.address, Opcodes.REG_SET_CORE_ADDRESSES)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);

      const setCoreMasterchainWton = await registry.sendSetCoreAddresses(
        guardian.getSender(),
        80_000_000n,
        {
          opId: 28n,
          oracleAddr: newOracleAddr,
          wtonMasterAddr: masterchainAddr,
          minClientVersion: 3,
        }
      );
      expect(
        findExitCode(
          setCoreMasterchainWton.transactions,
          registry.address,
          Opcodes.REG_SET_CORE_ADDRESSES
        )
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);

      const setCoreUnauth = await registry.sendSetCoreAddresses(guardian2.getSender(), 80_000_000n, {
        opId: 29n,
        oracleAddr: oracleAddr,
        wtonMasterAddr: wtonAddr,
        minClientVersion: 1,
      });
      expect(
        findExitCode(setCoreUnauth.transactions, registry.address, Opcodes.REG_SET_CORE_ADDRESSES)
      ).toBe(ErrorCodes.ERR_UNAUTHORIZED);

      // Pre-funded TON preserved (zero sweep)
      const finalBalance = await getTonBalance(bc, registry.address);
      expect(finalBalance).toBeGreaterThan(prefundedBalance - toNano('0.05'));
    });

    it('rejects zero Basechain addresses, version 0, duplicate pools, and multiple initial ACTIVE versions in wrapper config', () => {
      const guardian = new Address(0, Buffer.alloc(32, 0x01));
      const oracle = new Address(0, Buffer.alloc(32, 0x02));
      const wton = new Address(0, Buffer.alloc(32, 0x03));
      const pool1 = new Address(0, Buffer.alloc(32, 0x11));
      const pool2 = new Address(0, Buffer.alloc(32, 0x12));
      const mc = new Address(-1, Buffer.alloc(32, 0x01));
      const base = {
        guardianAddr: guardian,
        oracleAddr: oracle,
        wtonMasterAddr: wton,
        minClientVersion: 1,
      };
      const codeHash = 0x1234n;
      expect(() => ProtocolRegistry.createFromConfig({ ...base, guardianAddr: ZERO_BASECHAIN_ADDR }, codes.registry)).toThrow(/guardianAddr/);
      expect(() => ProtocolRegistry.createFromConfig({ ...base, guardianAddr: mc }, codes.registry)).toThrow(/guardianAddr/);
      expect(() => ProtocolRegistry.createFromConfig({ ...base, oracleAddr: ZERO_BASECHAIN_ADDR }, codes.registry)).toThrow(/oracleAddr/);
      expect(() => ProtocolRegistry.createFromConfig({ ...base, wtonMasterAddr: ZERO_BASECHAIN_ADDR }, codes.registry)).toThrow(/wtonMasterAddr/);
      expect(() =>
        ProtocolRegistry.createFromConfig(
          {
            ...base,
            initialMarkets: [{ marketId: 0, version: 1, poolAddr: ZERO_BASECHAIN_ADDR, codeHash }],
          },
          codes.registry
        )
      ).toThrow(/poolAddr/);
      expect(() =>
        ProtocolRegistry.createFromConfig(
          {
            ...base,
            initialMarkets: [{ marketId: 0, version: 0, poolAddr: pool1, codeHash }],
          },
          codes.registry
        )
      ).toThrow(/version/);
      expect(() =>
        ProtocolRegistry.createFromConfig(
          {
            ...base,
            initialMarkets: [
              { marketId: 0, version: 1, poolAddr: pool1, codeHash },
              { marketId: 1, version: 1, poolAddr: pool1, codeHash },
            ],
          },
          codes.registry
        )
      ).toThrow(/Duplicate initial registry poolAddr/);
      expect(() =>
        ProtocolRegistry.createFromConfig(
          {
            ...base,
            initialMarkets: [
              { marketId: 0, version: 1, poolAddr: pool1, codeHash },
              { marketId: 0, version: 2, poolAddr: pool2, codeHash },
            ],
          },
          codes.registry
        )
      ).toThrow(/Duplicate initial registry market/);
    });
  });

  describe('IsolatedPool Lazy Security Guards', () => {
    it('enforces guardian-only OP_POOL_SET_SECURITY_GUARDS, bounds checks, and null-default getter', async () => {
      const env = await setupPoolEnv(codes, 'guards-admin');
      // Default null guards return all zeros
      expect(await env.pool.getSecurityGuards()).toEqual({
        maxPriceJumpBps: 0,
        anchorColPriceWad: 0n,
        anchorLoanPriceWad: 0n,
        maxSingleBorrow: 0n,
        maxSingleWithdraw: 0n,
        badDebtAutoPauseBps: 0,
      });

      // Non-guardian rejected
      const unauth = await env.pool.sendSetSecurityGuards(env.deployer.getSender(), 80_000_000n, {
        opId: 1n,
        maxPriceJumpBps: 500,
        anchorColPriceWad: 0n,
        anchorLoanPriceWad: 0n,
        maxSingleBorrow: 0n,
        maxSingleWithdraw: 0n,
        badDebtAutoPauseBps: 0,
      });
      expect(findExitCode(unauth.transactions, env.pool.address, Opcodes.POOL_SET_SECURITY_GUARDS)).toBe(
        ErrorCodes.ERR_UNAUTHORIZED
      );

      // Bounds: maxPriceJumpBps <= 5000, badDebtAutoPauseBps <= 10000
      const tooHighJump = await env.pool.sendSetSecurityGuards(env.guardian.getSender(), 80_000_000n, {
        opId: 2n,
        maxPriceJumpBps: 5001,
        anchorColPriceWad: 0n,
        anchorLoanPriceWad: 0n,
        maxSingleBorrow: 0n,
        maxSingleWithdraw: 0n,
        badDebtAutoPauseBps: 0,
      });
      expect(
        findExitCode(tooHighJump.transactions, env.pool.address, Opcodes.POOL_SET_SECURITY_GUARDS)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);

      const tooHighPause = await env.pool.sendSetSecurityGuards(env.guardian.getSender(), 80_000_000n, {
        opId: 3n,
        maxPriceJumpBps: 0,
        anchorColPriceWad: 0n,
        anchorLoanPriceWad: 0n,
        maxSingleBorrow: 0n,
        maxSingleWithdraw: 0n,
        badDebtAutoPauseBps: 10_001,
      });
      expect(
        findExitCode(tooHighPause.transactions, env.pool.address, Opcodes.POOL_SET_SECURITY_GUARDS)
      ).toBe(ErrorCodes.ERR_INVALID_PARAM);

      // Boundary values accepted
      const maxJump = await env.pool.sendSetSecurityGuards(env.guardian.getSender(), 80_000_000n, {
        opId: 4n,
        maxPriceJumpBps: 5000,
        anchorColPriceWad: 1n,
        anchorLoanPriceWad: 2n,
        maxSingleBorrow: 3n,
        maxSingleWithdraw: 4n,
        badDebtAutoPauseBps: 10_000,
      });
      expect(findExitCode(maxJump.transactions, env.pool.address, Opcodes.POOL_SET_SECURITY_GUARDS)).toBe(0);
      expect(await env.pool.getSecurityGuards()).toEqual({
        maxPriceJumpBps: 5000,
        anchorColPriceWad: 1n,
        anchorLoanPriceWad: 2n,
        maxSingleBorrow: 3n,
        maxSingleWithdraw: 4n,
        badDebtAutoPauseBps: 10_000,
      });
    });

    it('backward-compatible with legacy pool cells lacking the optional SecurityGuards ref', async () => {
      const env = await setupPoolEnv(codes, 'legacy');
      const rawData = buildIsolatedPoolData({
        market: MARKET_TON_USDT,
        guardianAddr: env.guardian.address,
        oracleAddr: env.oracleTreasury.address,
        deployerAddr: env.deployer.address,
        userPosCode: codes.pos,
        initialLastAccrualTs: env.bc.now!,
        initialRStarWad: 100_000_000_000_000_000n,
      });
      const s = rawData.beginParse();
      const marketId = s.loadUint(16);
      const paused = s.loadBit();
      const halted = s.loadBit();
      const stateGroup = s.loadRef();
      const configGroup = s.loadRef();
      const escrows = s.loadRef();
      const aux = s.loadRef();
      const cs = configGroup.beginParse();
      const addresses = cs.loadRef();
      const jettons = cs.loadRef();
      const params = cs.loadRef();
      // Legacy PoolConfigGroup: 3 refs only, no trailing optional guards bit.
      const legacyConfig = beginCell()
        .storeRef(addresses)
        .storeRef(jettons)
        .storeRef(params)
        .endCell();
      const legacyData = beginCell()
        .storeUint(marketId, 16)
        .storeBit(paused)
        .storeBit(halted)
        .storeRef(stateGroup)
        .storeRef(legacyConfig)
        .storeRef(escrows)
        .storeRef(aux)
        .endCell();
      const init = { code: codes.pool, data: legacyData };
      const legacyPool = env.bc.openContract(new IsolatedPool(contractAddress(0, init), init));
      await legacyPool.sendDeploy(env.deployer.getSender(), 300_000_000n);

      // Legacy cell decodes as guards == null -> all-zero pinned getter.
      expect(await legacyPool.getSecurityGuards()).toEqual({
        maxPriceJumpBps: 0,
        anchorColPriceWad: 0n,
        anchorLoanPriceWad: 0n,
        maxSingleBorrow: 0n,
        maxSingleWithdraw: 0n,
        badDebtAutoPauseBps: 0,
      });
      // Normal handler works on legacy cell (no cell underflow).
      await legacyPool.sendSetPause(env.guardian.getSender(), 80_000_000n, 1n, true);
      expect((await legacyPool.getPoolState()).paused).toBe(true);
      // Writing guards upgrades the config cell cleanly.
      await legacyPool.sendSetSecurityGuards(env.guardian.getSender(), 80_000_000n, {
        opId: 2n,
        maxPriceJumpBps: 1500,
        anchorColPriceWad: 0n,
        anchorLoanPriceWad: 0n,
        maxSingleBorrow: 0n,
        maxSingleWithdraw: 0n,
        badDebtAutoPauseBps: 500,
      });
      expect(await legacyPool.getSecurityGuards()).toEqual({
        maxPriceJumpBps: 1500,
        anchorColPriceWad: 0n,
        anchorLoanPriceWad: 0n,
        maxSingleBorrow: 0n,
        maxSingleWithdraw: 0n,
        badDebtAutoPauseBps: 500,
      });
    });

    it('AUD1-H1: price-jump CB blocks only risk-increasing borrow/withdraw, never crash liquidations or emergency exit, and never poisons anchors', async () => {
      const env = await setupPoolEnv(codes, 'price-jump');
      const dave = await env.bc.treasury('pj-dave');

      await supplyLoan(env, env.supplier, 500_000n * pow10(6));
      await depositCol(env, env.carol, 10_000n * pow10(9));
      await depositCol(env, env.alice, 1_000n * pow10(9));
      await depositCol(env, env.bob, 1_000n * pow10(9));
      await depositCol(env, dave, 100n * pow10(9));
      const alicePos = await initPos(env, env.alice, 'pj-alice');
      const bobPos = await initPos(env, env.bob, 'pj-bob');
      const carolPos = await initPos(env, env.carol, 'pj-carol');
      const davePos = await initPos(env, dave, 'pj-dave');

      const proof1 = await pushOracleEpoch(env, 1n, 5n * WAD, 1n * WAD);
      await setGuards(env, { maxPriceJumpBps: 2000 });
      expect(await env.pool.getSecurityGuards()).toEqual({
        maxPriceJumpBps: 2000,
        anchorColPriceWad: 0n,
        anchorLoanPriceWad: 0n,
        maxSingleBorrow: 0n,
        maxSingleWithdraw: 0n,
        badDebtAutoPauseBps: 0,
      });

      // First verified oracle read auto-seeds anchors (unseeded anchor == 0)
      const seedBorrow = await doBorrow(env, env.alice, alicePos, 100n * pow10(6), proof1);
      expect(findExitCode(seedBorrow.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      expect((await alicePos.pos.getPositionState()).debtShares).toBeGreaterThan(0n);
      let guards = await env.pool.getSecurityGuards();
      expect(guards.anchorColPriceWad).toBe(5n * WAD);
      expect(guards.anchorLoanPriceWad).toBe(1n * WAD);

      // Normal move (+10%, within 20% band) passes and updates anchors
      const proof2 = await pushOracleEpoch(env, 2n, 5_500_000_000_000_000_000n, 1n * WAD);
      const normalBorrow = await doBorrow(env, env.alice, alicePos, 100n * pow10(6), proof2);
      expect(findExitCode(normalBorrow.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      guards = await env.pool.getSecurityGuards();
      expect(guards.anchorColPriceWad).toBe(5_500_000_000_000_000_000n);
      expect(guards.anchorLoanPriceWad).toBe(1n * WAD);

      // Establish near-max-LTV borrowers at the current anchor: Bob (4k USDT
      // debt on 1k tsTON) and Carol (35k USDT debt on 10k tsTON).
      const bobBorrow = await doBorrow(env, env.bob, bobPos, 4_000n * pow10(6), proof2);
      expect(findExitCode(bobBorrow.transactions, bobPos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      const carolBorrow = await doBorrow(env, env.carol, carolPos, 35_000n * pow10(6), proof2);
      expect(findExitCode(carolBorrow.transactions, carolPos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      expect((await bobPos.pos.getPositionState()).debtShares).toBeGreaterThan(0n);
      expect((await carolPos.pos.getPositionState()).debtShares).toBeGreaterThan(0n);
      const aliceDebtBefore = (await alicePos.pos.getPositionState()).debtShares;
      const aliceColBefore = (await alicePos.pos.getPositionState()).colShares;

      // Flash-spike collateral 2000x: risk-increasing borrow rejected cleanly
      const spikeCol = 5_500_000_000_000_000_000n * 2000n;
      const proofSpike = await pushOracleEpoch(env, 3n, spikeCol, 1n * WAD);
      const spikeBorrow = await doBorrow(env, env.alice, alicePos, 100n * pow10(6), proofSpike);
      expect(findExitCode(spikeBorrow.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      expect((await alicePos.pos.getPositionState()).debtShares).toBe(aliceDebtBefore);
      guards = await env.pool.getSecurityGuards();
      expect(guards.anchorColPriceWad).toBe(5_500_000_000_000_000_000n); // anchor unchanged on breach
      expect(guards.anchorLoanPriceWad).toBe(1n * WAD);

      // 2000x loan-price crash: risk-increasing borrow rejected cleanly
      const proofLoanCrash = await pushOracleEpoch(env, 4n, 5_500_000_000_000_000_000n, 500_000_000_000_000n);
      const crashBorrow = await doBorrow(env, env.alice, alicePos, 100n * pow10(6), proofLoanCrash);
      expect(findExitCode(crashBorrow.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      expect((await alicePos.pos.getPositionState()).debtShares).toBe(aliceDebtBefore);
      guards = await env.pool.getSecurityGuards();
      expect(guards.anchorColPriceWad).toBe(5_500_000_000_000_000_000n);
      expect(guards.anchorLoanPriceWad).toBe(1n * WAD);

      // Normal collateral withdraw WITH debt is risk-increasing: price-jump CB
      // rejects cleanly via NACK and MUST NOT poison anchors.
      const wdShares = aliceColBefore / 100n;
      const badWd = await doWithdrawCol(
        env,
        env.alice,
        alicePos,
        wdShares,
        env.alice.address,
        proofSpike
      );
      expect(findExitCode(badWd.transactions, alicePos.pos.address, Opcodes.POS_WITHDRAW_COL)).toBe(0);
      const aliceAfterBadWd = await alicePos.pos.getPositionState();
      expect(aliceAfterBadWd.colShares).toBe(aliceColBefore);
      expect(aliceAfterBadWd.pendingWdCol).toBe(0n);
      guards = await env.pool.getSecurityGuards();
      expect(guards.anchorColPriceWad).toBe(5_500_000_000_000_000_000n);
      expect(guards.anchorLoanPriceWad).toBe(1n * WAD);

      // Genuine within-band (-18.2%, <=20%) crash: liquidations are risk-reducing,
      // succeed with the fresh signed dual-oracle proof, and advance anchors.
      const crash15Price = 4_500_000_000_000_000_000n;
      const proofCrash15 = await pushOracleEpoch(env, 5n, crash15Price, 1n * WAD);
      await mintJettons(env, env.loanMaster, env.liquidator.address, 5_000n * pow10(6));
      const liqJW = deriveMockJettonWalletAddress(
        env.liquidator.address,
        env.loanMaster.address,
        codes.jettonWallet
      );
      const bobDebtBefore = (await bobPos.pos.getPositionState()).debtShares;
      const bobColBefore = (await bobPos.pos.getPositionState()).colShares;
      const liqOp = env.opCounter++;
      const liqRes = await sendWalletTransfer(env.bc, liqJW, env.liquidator, {
        queryId: liqOp,
        amount: 3_000n * pow10(6),
        destination: env.pool.address,
        responseDestination: env.liquidator.address,
        forwardTonAmount: 200_000_000n,
        forwardPayload: packLiquidateForwardPayload(liqOp, env.bob.address, 1n, proofCrash15),
      });
      expect(findExitCode(liqRes.transactions, env.pool.address, Opcodes.LIQ_SETTLE)).toBe(0);
      const bobAfterLiq = await bobPos.pos.getPositionState();
      expect(bobAfterLiq.debtShares).toBeLessThan(bobDebtBefore);
      expect(bobAfterLiq.colShares).toBeLessThan(bobColBefore);
      expect((await env.pool.getEscrowCounts()).escrowLiq).toBe(0);
      guards = await env.pool.getSecurityGuards();
      expect(guards.anchorColPriceWad).toBe(crash15Price);
      expect(guards.anchorLoanPriceWad).toBe(1n * WAD);

      // Genuine >50% crash liquidation of Carol's 35k USDT debt also succeeds,
      // but out-of-band risk-reducing prices MUST preserve anchors (no poison).
      const crash50Price = 1_800_000_000_000_000_000n;
      const proofCrash50 = await pushOracleEpoch(env, 6n, crash50Price, 1n * WAD);
      await mintJettons(env, env.loanMaster, env.liquidator.address, 50_000n * pow10(6));
      const carolDebtBefore = (await carolPos.pos.getPositionState()).debtShares;
      const carolColBefore = (await carolPos.pos.getPositionState()).colShares;
      const liq2Op = env.opCounter++;
      const liq2Res = await sendWalletTransfer(env.bc, liqJW, env.liquidator, {
        queryId: liq2Op,
        amount: 35_000n * pow10(6),
        destination: env.pool.address,
        responseDestination: env.liquidator.address,
        forwardTonAmount: 200_000_000n,
        forwardPayload: packLiquidateForwardPayload(liq2Op, env.carol.address, 1n, proofCrash50),
      });
      expect(findExitCode(liq2Res.transactions, env.pool.address, Opcodes.LIQ_SETTLE)).toBe(0);
      const carolAfterLiq = await carolPos.pos.getPositionState();
      expect(carolAfterLiq.debtShares).toBeLessThan(carolDebtBefore);
      expect(carolAfterLiq.colShares).toBeLessThan(carolColBefore);
      expect((await env.pool.getEscrowCounts()).escrowLiq).toBe(0);
      guards = await env.pool.getSecurityGuards();
      expect(guards.anchorColPriceWad).toBe(crash15Price);
      expect(guards.anchorLoanPriceWad).toBe(1n * WAD);

      // Emergency exit (0-debt) with a fresh signed proof succeeds even on a
      // >50% crash, but out-of-band prices MUST preserve anchors.
      const crashExitPrice = 1_500_000_000_000_000_000n;
      const proofCrashExit = await pushOracleEpoch(env, 7n, crashExitPrice, 1n * WAD);
      const daveShares = (await davePos.pos.getPositionState()).colShares;
      const exitRes = await doEmergencyExit(
        env,
        dave,
        davePos,
        daveShares,
        dave.address,
        true,
        proofCrashExit
      );
      expect(findExitCode(exitRes.transactions, davePos.pos.address, Opcodes.POS_EMERGENCY_EXIT)).toBe(0);
      expect((await davePos.pos.getPositionState()).colShares).toBe(0n);
      guards = await env.pool.getSecurityGuards();
      expect(guards.anchorColPriceWad).toBe(crash15Price);
      expect(guards.anchorLoanPriceWad).toBe(1n * WAD);

      // Regression R-9: after out-of-band liquidations/emergency exits, a subsequent
      // borrow at the preserved within-band price still passes (anchors were not poisoned).
      const proofRecover = await pushOracleEpoch(env, 8n, crash15Price, 1n * WAD);
      const recoverBorrow = await doBorrow(env, env.alice, alicePos, 100n * pow10(6), proofRecover);
      expect(findExitCode(recoverBorrow.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      guards = await env.pool.getSecurityGuards();
      expect(guards.anchorColPriceWad).toBe(crash15Price);
      expect(guards.anchorLoanPriceWad).toBe(1n * WAD);
    });

    it('AUD1-M1: malformed/truncated notification payloads refund cleanly with intact escrows', async () => {
      const env = await setupPoolEnv(codes, 'malformed-notif');
      const sender = env.alice;
      const senderHash = addrHashBigInt(sender.address);
      const initState = await env.pool.getPoolState();

      const sendNotif = async (wallet: Address, amount: bigint, fromAddr: Address, fwd: Cell) => {
        const body = beginCell()
          .storeUint(Opcodes.JETTON_TRANSFER_NOTIFICATION, 32)
          .storeUint(env.opCounter++, 64)
          .storeCoins(amount)
          .storeAddress(fromAddr)
          .storeBit(true)
          .storeRef(fwd)
          .endCell();
        const msg = {
          info: {
            type: 'internal' as const,
            src: wallet,
            dest: env.pool.address,
            value: { coins: 200_000_000n },
            bounce: false,
            bounced: false,
            createdLt: 0n,
            createdAt: BASE_NOW,
            ihrDisabled: true,
            ihrFee: 0n,
            forwardFee: 0n,
          },
          body,
        };
        const res = await env.bc.sendMessage(msg as any);
        const tx = findTx(
          res.transactions as any[],
          env.pool.address,
          Opcodes.JETTON_TRANSFER_NOTIFICATION
        );
        expect(tx).toBeDefined();
        expect(tx!.description.computePhase.exitCode).toBe(0);
      };

      let expectedRefundL = 0n;
      let expectedRefundC = 0n;

      // Supply: truncated onBehalf address (only 3 bits present)
      const supAmt = 1_000n * pow10(6);
      const truncatedSupplyFwd = beginCell()
        .storeUint(SubOps.SUPPLY, 8)
        .storeUint(101n, 64)
        .storeUint(4, 3)
        .endCell();
      await sendNotif(env.poolLoanJW, supAmt, sender.address, truncatedSupplyFwd);
      expectedRefundL += supAmt;

      // DepositCol: full 267-bit address with invalid std tag (tag != 100)
      const depAmt = 500n * pow10(9);
      const invalidTagFwd = beginCell()
        .storeUint(SubOps.DEPOSIT_COL, 8)
        .storeUint(102n, 64)
        .storeUint(0, 3)
        .storeUint(0, 264)
        .endCell();
      await sendNotif(env.poolColJW, depAmt, sender.address, invalidTagFwd);
      expectedRefundC += depAmt;

      // Repay: malformed/truncated target address routes to refund
      const repayAmt1 = 700n * pow10(6);
      const repayTruncated = beginCell()
        .storeUint(SubOps.REPAY, 8)
        .storeUint(103n, 64)
        .storeUint(4, 3)
        .endCell();
      await sendNotif(env.poolLoanJW, repayAmt1, sender.address, repayTruncated);
      expectedRefundL += repayAmt1;

      // Repay: wrong-workchain target routes to refund (non-throwing)
      const masterTarget = new Address(-1, sender.address.hash);
      const repayAmt2 = 600n * pow10(6);
      const repayWrongWc = beginCell()
        .storeUint(SubOps.REPAY, 8)
        .storeUint(104n, 64)
        .storeAddress(masterTarget)
        .endCell();
      await sendNotif(env.poolLoanJW, repayAmt2, sender.address, repayWrongWc);
      expectedRefundL += repayAmt2;

      // Liquidate: valid target but truncated minSeize (< 4 bits) with ref present
      const liqAmt1 = 900n * pow10(6);
      const liqTruncatedMinSeize = beginCell()
        .storeUint(SubOps.LIQUIDATE, 8)
        .storeUint(105n, 64)
        .storeAddress(sender.address)
        .storeUint(0, 2)
        .storeRef(beginCell().endCell())
        .endCell();
      await sendNotif(env.poolLoanJW, liqAmt1, sender.address, liqTruncatedMinSeize);
      expectedRefundL += liqAmt1;

      // Liquidate: malformed target tag + valid coins + ref
      const liqAmt2 = 800n * pow10(6);
      const liqInvalidTag = beginCell()
        .storeUint(SubOps.LIQUIDATE, 8)
        .storeUint(106n, 64)
        .storeUint(0, 3)
        .storeUint(0, 264)
        .storeCoins(1n)
        .storeRef(beginCell().endCell())
        .endCell();
      await sendNotif(env.poolLoanJW, liqAmt2, sender.address, liqInvalidTag);
      expectedRefundL += liqAmt2;

      // Liquidate: wrong-workchain target routes to refund (non-throwing)
      const liqAmt3 = 400n * pow10(6);
      const liqWrongWc = beginCell()
        .storeUint(SubOps.LIQUIDATE, 8)
        .storeUint(107n, 64)
        .storeAddress(masterTarget)
        .storeCoins(1n)
        .storeRef(beginCell().endCell())
        .endCell();
      await sendNotif(env.poolLoanJW, liqAmt3, sender.address, liqWrongWc);
      expectedRefundL += liqAmt3;

      const refunds = await env.pool.getRefundBalances(senderHash);
      expect(refunds.refundL).toBe(expectedRefundL);
      expect(refunds.refundC).toBe(expectedRefundC);
      const escrowCounts = await env.pool.getEscrowCounts();
      expect(escrowCounts.escrowIn).toBe(0);
      expect(escrowCounts.escrowOut).toBe(0);
      expect(escrowCounts.escrowLiq).toBe(0);
      expect(escrowCounts.quarantine).toBe(0);
      expect(escrowCounts.processed).toBe(0);
      const afterState = await env.pool.getPoolState();
      expect(afterState.sTotal).toBe(initState.sTotal);
      expect(afterState.cTotal).toBe(initState.cTotal);
      expect(afterState.bTotal).toBe(initState.bTotal);
      expect(afterState.sShares).toBe(initState.sShares);
      expect(afterState.cShares).toBe(initState.cShares);
    });

    it('Per-tx borrow/withdraw caps NACK cleanly while repay and emergency exit remain open', async () => {
      const env = await setupPoolEnv(codes, 'per-tx');

      await supplyLoan(env, env.supplier, 5_000n * pow10(6));
      const supplierPos = await initPos(env, env.supplier, 'pt-supplier');
      // Deep collateral TVL keeps the oracle-independent EWMA collateral CB from
      // masking the per-tx cap bypass on OP_EMERGENCY_EXIT_REQ.
      await depositCol(env, env.carol, 10_000n * pow10(9));
      await depositCol(env, env.alice, 1_000n * pow10(9));
      const alicePos = await initPos(env, env.alice, 'pt-alice');
      const proof = await pushOracleEpoch(env, 1n, 5n * WAD, 1n * WAD);

      await setGuards(env, {
        maxSingleBorrow: 500n * pow10(6),
        maxSingleWithdraw: 100n * pow10(9),
      });

      // Borrow above maxSingleBorrow -> clean NACK, no debt minted
      const overBorrow = await doBorrow(env, env.alice, alicePos, 600n * pow10(6), proof);
      expect(findExitCode(overBorrow.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      expect((await alicePos.pos.getPositionState()).debtShares).toBe(0n);
      const aliceLoanJW = deriveMockJettonWalletAddress(
        env.alice.address,
        env.loanMaster.address,
        codes.jettonWallet
      );
      expect(await getWalletBalance(env.bc, aliceLoanJW)).toBe(0n);

      // Borrow within cap succeeds
      const okBorrow = await doBorrow(env, env.alice, alicePos, 400n * pow10(6), proof);
      expect(findExitCode(okBorrow.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      const aliceStateAfterBorrow = await alicePos.pos.getPositionState();
      expect(aliceStateAfterBorrow.debtShares).toBeGreaterThan(0n);

      // Withdraw collateral above maxSingleWithdraw -> clean NACK (shares untouched)
      const overShares = (200n * pow10(9) * 1_000_000n);
      const overWd = await doWithdrawCol(env, env.alice, alicePos, overShares, env.alice.address);
      expect(findExitCode(overWd.transactions, alicePos.pos.address, Opcodes.POS_WITHDRAW_COL)).toBe(0);
      expect((await alicePos.pos.getPositionState()).colShares).toBe(aliceStateAfterBorrow.colShares);

      // Withdraw within cap succeeds (requires oracle proof because debtShares > 0)
      const smallShares = 50n * pow10(9) * 1_000_000n;
      const okWd = await doWithdrawCol(
        env,
        env.alice,
        alicePos,
        smallShares,
        env.alice.address,
        proof
      );
      expect(findExitCode(okWd.transactions, alicePos.pos.address, Opcodes.POS_WITHDRAW_COL)).toBe(0);
      const aliceAfterWd = await alicePos.pos.getPositionState();
      expect(aliceAfterWd.colShares).toBeLessThan(aliceStateAfterBorrow.colShares);

      // Supply withdrawal cap on OP_WD_SUP_REQ: tighten maxSingleWithdraw to 500 USDT units
      await setGuards(env, { maxSingleWithdraw: 500n * pow10(6) });
      const supShares = (await supplierPos.pos.getPositionState()).supShares;
      expect(supShares).toBeGreaterThan(0n);
      const overSupShares = (1_000n * pow10(6) * 1_000_000n);
      const overSupWd = await doWithdrawSup(
        env,
        env.supplier,
        supplierPos,
        overSupShares,
        env.supplier.address
      );
      expect(findExitCode(overSupWd.transactions, supplierPos.pos.address, Opcodes.POS_WITHDRAW_SUP)).toBe(0);
      expect((await supplierPos.pos.getPositionState()).supShares).toBe(supShares);

      const okSupShares = 100n * pow10(6) * 1_000_000n;
      const okSupWd = await doWithdrawSup(
        env,
        env.supplier,
        supplierPos,
        okSupShares,
        env.supplier.address
      );
      expect(findExitCode(okSupWd.transactions, supplierPos.pos.address, Opcodes.POS_WITHDRAW_SUP)).toBe(0);
      expect((await supplierPos.pos.getPositionState()).supShares).toBe(supShares - okSupShares);

      // Repay is never blocked by outflow caps: repay full debt (overpay to clear dust)
      await mintJettons(env, env.loanMaster, env.alice.address, 1_000n * pow10(6));
      const repayOp = env.opCounter++;
      const repayRes = await sendWalletTransfer(env.bc, aliceLoanJW, env.alice, {
        queryId: repayOp,
        amount: 1_000n * pow10(6),
        destination: env.pool.address,
        responseDestination: env.alice.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packRepayForwardPayload(repayOp, env.alice.address),
      });
      expect(findExitCode(repayRes.transactions, env.pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)).toBe(0);
      expect((await alicePos.pos.getPositionState()).debtShares).toBe(0n);

      // Emergency exit remains open even though remaining col > maxSingleWithdraw
      await setGuards(env, { maxSingleWithdraw: 100n * pow10(9) });
      const exitRecipient = await env.bc.treasury('pt-exit-recipient');
      const remainingCol = (await alicePos.pos.getPositionState()).colShares;
      expect(remainingCol).toBeGreaterThan(overShares);
      const exitRes = await doEmergencyExit(
        env,
        env.alice,
        alicePos,
        remainingCol,
        exitRecipient.address,
        true
      );
      expect(findExitCode(exitRes.transactions, alicePos.pos.address, Opcodes.POS_EMERGENCY_EXIT)).toBe(0);
      expect((await alicePos.pos.getPositionState()).colShares).toBe(0n);
      const exitJW = deriveMockJettonWalletAddress(
        exitRecipient.address,
        env.colMaster.address,
        codes.jettonWallet
      );
      expect(await getWalletBalance(env.bc, exitJW)).toBeGreaterThan(0n);
    });

    it('Bad-Debt Auto-Pause pauses on severe socialized bad debt while keeping Repay/Liquidate/EmergencyExit open', async () => {
      const env = await setupPoolEnv(codes, 'bad-debt');

      await supplyLoan(env, env.supplier, 40_000n * pow10(6));
      await depositCol(env, env.alice, 1_000n * pow10(9));
      await depositCol(env, env.bob, 1_000n * pow10(9));
      await depositCol(env, env.carol, 100n * pow10(9));
      const alicePos = await initPos(env, env.alice, 'bd-alice');
      const bobPos = await initPos(env, env.bob, 'bd-bob');
      const carolPos = await initPos(env, env.carol, 'bd-carol');

      const proof = await pushOracleEpoch(env, 1n, 5n * WAD, 1n * WAD);
      await setGuards(env, { badDebtAutoPauseBps: 200 }); // 2% of pre-socialization S_total

      // Borrow 2,500 each (total 5,000 < 15% CB limit of 40,000 = 6,000)
      const aliceBorrow = await doBorrow(env, env.alice, alicePos, 2_500n * pow10(6), proof);
      expect(findExitCode(aliceBorrow.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      const bobBorrow = await doBorrow(env, env.bob, bobPos, 2_500n * pow10(6), proof);
      expect(findExitCode(bobBorrow.transactions, bobPos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      expect((await env.pool.getPoolState()).paused).toBe(false);

      // Crash TON to $1.20; bad debt socialized > 2% of S_total triggers auto-pause
      const crashProof = await pushOracleEpoch(env, 2n, 1_200_000_000_000_000_000n, 1n * WAD);
      await mintJettons(env, env.loanMaster, env.liquidator.address, 10_000n * pow10(6));
      const liqJW = deriveMockJettonWalletAddress(
        env.liquidator.address,
        env.loanMaster.address,
        codes.jettonWallet
      );
      const liqOp = env.opCounter++;
      const liqRes = await sendWalletTransfer(env.bc, liqJW, env.liquidator, {
        queryId: liqOp,
        amount: 3_000n * pow10(6),
        destination: env.pool.address,
        responseDestination: env.liquidator.address,
        forwardTonAmount: 200_000_000n,
        forwardPayload: packLiquidateForwardPayload(liqOp, env.bob.address, 1n, crashProof),
      });
      expect(findExitCode(liqRes.transactions, env.pool.address, Opcodes.LIQ_SETTLE)).toBe(0);
      const stPaused = await env.pool.getPoolState();
      expect(stPaused.paused).toBe(true);
      expect(stPaused.badDebtSocialized).toBeGreaterThan(0n);

      // Repay stays open while paused
      const aliceLoanJW = deriveMockJettonWalletAddress(
        env.alice.address,
        env.loanMaster.address,
        codes.jettonWallet
      );
      const debtBeforeRepay = (await alicePos.pos.getPositionState()).debtShares;
      expect(debtBeforeRepay).toBeGreaterThan(0n);
      const repayOp = env.opCounter++;
      const repayRes = await sendWalletTransfer(env.bc, aliceLoanJW, env.alice, {
        queryId: repayOp,
        amount: 500n * pow10(6),
        destination: env.pool.address,
        responseDestination: env.alice.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packRepayForwardPayload(repayOp, env.alice.address),
      });
      expect(findExitCode(repayRes.transactions, env.pool.address, Opcodes.REP_SETTLE)).toBe(0);
      expect((await alicePos.pos.getPositionState()).debtShares).toBeLessThan(debtBeforeRepay);

      // Liquidate stays open while paused
      const aliceColBefore = (await alicePos.pos.getPositionState()).colShares;
      const liq2Op = env.opCounter++;
      const liq2Res = await sendWalletTransfer(env.bc, liqJW, env.liquidator, {
        queryId: liq2Op,
        amount: 3_000n * pow10(6),
        destination: env.pool.address,
        responseDestination: env.liquidator.address,
        forwardTonAmount: 200_000_000n,
        forwardPayload: packLiquidateForwardPayload(liq2Op, env.alice.address, 1n, crashProof),
      });
      expect(findExitCode(liq2Res.transactions, env.pool.address, Opcodes.LIQ_SETTLE)).toBe(0);
      expect((await alicePos.pos.getPositionState()).colShares).toBeLessThan(aliceColBefore);

      // Emergency exit stays open while paused (Carol has no debt)
      const exitRecipient = await env.bc.treasury('bd-exit-recipient');
      const carolShares = (await carolPos.pos.getPositionState()).colShares;
      const exitRes = await doEmergencyExit(
        env,
        env.carol,
        carolPos,
        carolShares,
        exitRecipient.address,
        true
      );
      expect(findExitCode(exitRes.transactions, carolPos.pos.address, Opcodes.POS_EMERGENCY_EXIT)).toBe(0);
      expect((await carolPos.pos.getPositionState()).colShares).toBe(0n);
      const exitJW = deriveMockJettonWalletAddress(
        exitRecipient.address,
        env.colMaster.address,
        codes.jettonWallet
      );
      expect(await getWalletBalance(env.bc, exitJW)).toBeGreaterThan(0n);
      expect((await env.pool.getPoolState()).paused).toBe(true);
    });

    it('M-1: split small bad-debt liquidations trigger cumulative badDebtAutoPauseBps identically to one large event', async () => {
      const env = await setupPoolEnv(codes, 'bad-debt-split');
      await supplyLoan(env, env.supplier, 100_000n * pow10(6));
      await depositCol(env, env.alice, 1_000n * pow10(9));
      await depositCol(env, env.bob, 1_000n * pow10(9));
      const alicePos = await initPos(env, env.alice, 'bds-alice');
      const bobPos = await initPos(env, env.bob, 'bds-bob');

      const proof = await pushOracleEpoch(env, 1n, 5n * WAD, 1n * WAD);
      await setGuards(env, { badDebtAutoPauseBps: 200 }); // 2% of 100,000 USDT = 2,000 USDT
      const aliceBorrow = await doBorrow(env, env.alice, alicePos, 2_500n * pow10(6), proof);
      expect(findExitCode(aliceBorrow.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      const bobBorrow = await doBorrow(env, env.bob, bobPos, 2_500n * pow10(6), proof);
      expect(findExitCode(bobBorrow.transactions, bobPos.pos.address, Opcodes.POS_BORROW)).toBe(0);

      const crashProof = await pushOracleEpoch(env, 2n, 1_200_000_000_000_000_000n, 1n * WAD);
      await mintJettons(env, env.loanMaster, env.liquidator.address, 10_000n * pow10(6));
      const liqJW = deriveMockJettonWalletAddress(
        env.liquidator.address,
        env.loanMaster.address,
        codes.jettonWallet
      );

      // First small bad-debt liquidation socializes some debt, but stays below 2%.
      const liq1Op = env.opCounter++;
      const liq1 = await sendWalletTransfer(env.bc, liqJW, env.liquidator, {
        queryId: liq1Op,
        amount: 3_000n * pow10(6),
        destination: env.pool.address,
        responseDestination: env.liquidator.address,
        forwardTonAmount: 200_000_000n,
        forwardPayload: packLiquidateForwardPayload(liq1Op, env.bob.address, 1n, crashProof),
      });
      expect(findExitCode(liq1.transactions, env.pool.address, Opcodes.LIQ_SETTLE)).toBe(0);
      const st1 = await env.pool.getPoolState();
      expect(st1.badDebtSocialized).toBeGreaterThan(0n);
      expect(st1.badDebtSocialized * 10_000n).toBeLessThanOrEqual(100_000n * pow10(6) * 200n);
      expect(st1.paused).toBe(false);

      // Second small bad-debt liquidation pushes cumulative socialized bad debt above 2%.
      const liq2Op = env.opCounter++;
      const liq2 = await sendWalletTransfer(env.bc, liqJW, env.liquidator, {
        queryId: liq2Op,
        amount: 3_000n * pow10(6),
        destination: env.pool.address,
        responseDestination: env.liquidator.address,
        forwardTonAmount: 200_000_000n,
        forwardPayload: packLiquidateForwardPayload(liq2Op, env.alice.address, 1n, crashProof),
      });
      expect(findExitCode(liq2.transactions, env.pool.address, Opcodes.LIQ_SETTLE)).toBe(0);
      const st2 = await env.pool.getPoolState();
      expect(st2.badDebtSocialized).toBeGreaterThan(st1.badDebtSocialized);
      expect(st2.badDebtSocialized * 10_000n).toBeGreaterThan(100_000n * pow10(6) * 200n);
      expect(st2.paused).toBe(true);
    });

    it('R-5: resettable badDebtPauseBaseline on unpause: small new bad debt does not re-pause while cumulative threshold does', async () => {
      const env = await setupPoolEnv(codes, 'bad-debt-baseline');
      const dave = await env.bc.treasury('r5-dave');
      await supplyLoan(env, env.supplier, 100_000n * pow10(6));
      await depositCol(env, env.alice, 1_000n * pow10(9));
      await depositCol(env, env.bob, 1_000n * pow10(9));
      await depositCol(env, env.carol, 50n * pow10(9));
      await depositCol(env, dave, 1_000n * pow10(9));
      const alicePos = await initPos(env, env.alice, 'r5-alice');
      const bobPos = await initPos(env, env.bob, 'r5-bob');
      const carolPos = await initPos(env, env.carol, 'r5-carol');
      const davePos = await initPos(env, dave, 'r5-dave');

      const proof = await pushOracleEpoch(env, 1n, 5n * WAD, 1n * WAD);
      await setGuards(env, { badDebtAutoPauseBps: 200 }); // 2%
      for (const [owner, pos, amt] of [
        [env.alice, alicePos, 2_500n * pow10(6)],
        [env.bob, bobPos, 2_500n * pow10(6)],
        [env.carol, carolPos, 100n * pow10(6)],
        [dave, davePos, 3_500n * pow10(6)],
      ] as Array<[any, any, bigint]>) {
        const brw = await doBorrow(env, owner, pos, amt, proof);
        expect(findExitCode(brw.transactions, pos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      }

      const crashProof = await pushOracleEpoch(env, 2n, 1_200_000_000_000_000_000n, 1n * WAD);
      await mintJettons(env, env.loanMaster, env.liquidator.address, 30_000n * pow10(6));
      const liqJW = deriveMockJettonWalletAddress(
        env.liquidator.address,
        env.loanMaster.address,
        codes.jettonWallet
      );
      const liquidate = async (target: Address, payAmt: bigint) => {
        const op = env.opCounter++;
        const res = await sendWalletTransfer(env.bc, liqJW, env.liquidator, {
          queryId: op,
          amount: payAmt,
          destination: env.pool.address,
          responseDestination: env.liquidator.address,
          forwardTonAmount: 200_000_000n,
          forwardPayload: packLiquidateForwardPayload(op, target, 1n, crashProof),
        });
        expect(findExitCode(res.transactions, env.pool.address, Opcodes.LIQ_SETTLE)).toBe(0);
      };

      // Two split bad-debt liquidations accumulate and trip the 2% auto-pause.
      await liquidate(env.bob.address, 3_000n * pow10(6));
      expect((await env.pool.getPoolState()).paused).toBe(false);
      await liquidate(env.alice.address, 3_000n * pow10(6));
      const stPaused = await env.pool.getPoolState();
      expect(stPaused.paused).toBe(true);
      const baselineBefore = stPaused.badDebtSocialized;
      expect(baselineBefore).toBeGreaterThan(0n);
      expect(await env.pool.getBadDebtPauseBaseline()).toBe(0n);

      // Guardian unpauses; baseline resets to cumulative socialized bad debt.
      await env.pool.sendSetPause(env.guardian.getSender(), 80_000_000n, env.opCounter++, false);
      expect((await env.pool.getPoolState()).paused).toBe(false);
      expect(await env.pool.getBadDebtPauseBaseline()).toBe(baselineBefore);

      // Small new bad debt (Carol ~54 USDT) stays below 2% of ~97k -> must NOT re-pause.
      await liquidate(env.carol.address, 1_000n * pow10(6));
      const stSmall = await env.pool.getPoolState();
      expect(stSmall.badDebtSocialized).toBeGreaterThan(baselineBefore);
      expect(stSmall.paused).toBe(false);

      // New cumulative bad debt since baseline (Dave ~2.5k USDT) exceeds 2% -> MUST re-pause.
      await liquidate(dave.address, 4_000n * pow10(6));
      const stRepaused = await env.pool.getPoolState();
      expect(stRepaused.badDebtSocialized).toBeGreaterThan(
        baselineBefore + 2_000n * pow10(6)
      );
      expect(stRepaused.paused).toBe(true);
    });

    it('SIM-H4: standard 0.15 TON forward liquidates with direct collateral delivery while low-gas settle falls back to refundC', async () => {
      const env = await setupPoolEnv(codes, 'sim-h4-direct');
      await supplyLoan(env, env.supplier, 20_000n * pow10(6));
      await depositCol(env, env.alice, 1_000n * pow10(9));
      const alicePos = await initPos(env, env.alice, 'sim-h4-alice');
      const proof1 = await pushOracleEpoch(env, 1n, 5n * WAD, 1n * WAD);
      const borrowRes = await doBorrow(env, env.alice, alicePos, 2_500n * pow10(6), proof1);
      expect(findExitCode(borrowRes.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      const aliceColBefore = (await alicePos.pos.getPositionState()).colShares;
      expect(aliceColBefore).toBeGreaterThan(0n);

      const crashPrice = 1_200_000_000_000_000_000n;
      const crashProof = await pushOracleEpoch(env, 2n, crashPrice, 1n * WAD);
      await mintJettons(env, env.loanMaster, env.liquidator.address, 3_000n * pow10(6));
      const liqLoanJW = deriveMockJettonWalletAddress(
        env.liquidator.address,
        env.loanMaster.address,
        codes.jettonWallet
      );
      const liqColJW = deriveMockJettonWalletAddress(
        env.liquidator.address,
        env.colMaster.address,
        codes.jettonWallet
      );
      const liqColBefore = await getWalletBalance(env.bc, liqColJW);
      const liqHash = addrHashBigInt(env.liquidator.address);
      const liqOp = env.opCounter++;
      const liqRes = await sendWalletTransfer(env.bc, liqLoanJW, env.liquidator, {
        queryId: liqOp,
        amount: 3_000n * pow10(6),
        destination: env.pool.address,
        responseDestination: env.liquidator.address,
        forwardTonAmount: 150_000_000n,
        forwardPayload: packLiquidateForwardPayload(liqOp, env.alice.address, 1n, crashProof),
      });
      expect(findExitCode(liqRes.transactions, env.pool.address, Opcodes.LIQ_SETTLE)).toBe(0);
      expect(await getWalletBalance(env.bc, liqColJW)).toBeGreaterThan(liqColBefore);
      expect((await alicePos.pos.getPositionState()).colShares).toBeLessThan(aliceColBefore);
      // Direct delivery must not book the seized collateral as refundC.
      expect((await env.pool.getPendingRefund(liqHash)).refundC).toBe(0n);
      expect((await env.pool.getRefundBalances(liqHash)).refundC).toBe(0n);
      expect((await env.pool.getEscrowCounts()).escrowLiq).toBe(0);
      expect((await env.pool.getEscrowCounts()).escrowOut).toBe(0);

      // Low-gas OP_LIQ_SETTLE (< LIQ_SETTLE_DIRECT_GAS) stays on the clean refundC fallback.
      const env2 = await setupPoolEnv(codes, 'sim-h4-lowgas');
      await depositCol(env2, env2.bob, 1_000n * pow10(9));
      const bobHash = addrHashBigInt(env2.bob.address);
      const bobPosAddr = await env2.pool.getUserPositionAddress(bobHash);
      const liq2Hash = addrHashBigInt(env2.liquidator.address);
      const notifTx = await sendFirstTxAndStop(
        env2.bc,
        env2.poolLoanJW,
        env2.pool.address,
        300_000_000n,
        packNotificationForTest(
          20n,
          1_000_000n,
          env2.liquidator.address,
          packRepayFwdForTest(20n, env2.bob.address)
        )
      );
      expect(findExitCode([notifTx], env2.pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)).toBe(0);
      expect((await env2.pool.getEscrowCounts()).escrowLiq).toBe(1);
      const settleBody = beginCell()
        .storeUint(Opcodes.LIQ_SETTLE, 32)
        .storeUint(20n, 64)
        .storeUint(bobHash, 256)
        .storeUint(0n, 128) // dsb
        .storeUint(0n, 128) // actualRepay
        .storeUint(1n, 128) // seizeCs
        .storeUint(1_000n, 128) // seizeAmt
        .storeUint(0n, 128) // refundAmt
        .storeRef(beginCell().storeUint(0n, 128).storeUint(0n, 128).endCell())
        .endCell();
      const settleRes = await sendRawIsolated(
        env2.bc,
        bobPosAddr,
        env2.pool.address,
        50_000_000n,
        settleBody
      );
      expect(findExitCode(settleRes.transactions, env2.pool.address, Opcodes.LIQ_SETTLE)).toBe(0);
      expect((await env2.pool.getPendingRefund(liq2Hash)).refundC).toBe(1_000n);
      expect((await env2.pool.getRefundBalances(liq2Hash)).refundC).toBe(1_000n);
      expect((await env2.pool.getEscrowCounts()).escrowOut).toBe(0);
      expect((await env2.pool.getEscrowCounts()).escrowLiq).toBe(0);
    });

    it('SIM-H8: getPendingRefund returns nonzero refundL/refundC and zero when absent', async () => {
      const env = await setupPoolEnv(codes, 'sim-h8-pending');
      const aliceHash = addrHashBigInt(env.alice.address);
      const bobHash = addrHashBigInt(env.bob.address);
      expect(await env.pool.getPendingRefund(aliceHash)).toEqual({ refundL: 0n, refundC: 0n });
      expect(await env.pool.getPendingRefund(bobHash)).toEqual({ refundL: 0n, refundC: 0n });

      const lowLoan = await sendRawIsolated(
        env.bc,
        env.poolLoanJW,
        env.pool.address,
        50_000_000n,
        packNotificationForTest(
          30n,
          1_234n,
          env.alice.address,
          packSupplyForwardPayload(30n, env.alice.address)
        )
      );
      expect(
        findExitCode(lowLoan.transactions, env.pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)
      ).toBe(0);
      const lowCol = await sendRawIsolated(
        env.bc,
        env.poolColJW,
        env.pool.address,
        50_000_000n,
        packNotificationForTest(
          31n,
          4_321n,
          env.alice.address,
          packDepositColForwardPayload(31n, env.alice.address)
        )
      );
      expect(
        findExitCode(lowCol.transactions, env.pool.address, Opcodes.JETTON_TRANSFER_NOTIFICATION)
      ).toBe(0);

      const pendingAlice = await env.pool.getPendingRefund(aliceHash);
      expect(pendingAlice).toEqual({ refundL: 1_234n, refundC: 4_321n });
      expect(await env.pool.getRefundBalances(aliceHash)).toEqual(pendingAlice);
      expect(await env.pool.getPendingRefund(bobHash)).toEqual({ refundL: 0n, refundC: 0n });
      expect(await env.pool.getPendingRefund(0n)).toEqual({ refundL: 0n, refundC: 0n });
    });

    it('M-3: timelocked OP_POOL_SET_SECURITY_GUARDS via GuardianTimelock re-anchors and unblocks OP_BRW_REQ after >20% price jump', async () => {
      const bc = await Blockchain.create();
      bc.now = BASE_NOW;
      const deployer = await bc.treasury('m3-deployer');
      const oracleTreasury = await bc.treasury('m3-oracle');
      const supplier = await bc.treasury('m3-supplier');
      const alice = await bc.treasury('m3-alice');
      const relayer = await bc.treasury('m3-relayer');

      const guardianCode = await compileTolk('contracts/guardian_timelock.tolk');
      const govSeed0 = makeSeed('m3-gov-pk-0');
      const govSeed1 = makeSeed('m3-gov-pk-1');
      const govKey0 = XmssKeypair.createFastForTesting(makeSeed('m3-gov-ms-0'), govSeed0, 4, [0, 1]);
      const govKey1 = XmssKeypair.createFastForTesting(makeSeed('m3-gov-ms-1'), govSeed1, 4, [0, 1]);
      const guardianContract = bc.openContract(
        GuardianTimelock.createFromConfig(
          {
            networkId: NETWORK_ID,
            threshold: 2,
            delaySec: DEFAULT_TIMELOCK_DELAY,
            signers: [
              { signerId: 0, xmssRoot: govKey0.root, pkSeed: govSeed0, height: 4 },
              { signerId: 1, xmssRoot: govKey1.root, pkSeed: govSeed1, height: 4 },
            ],
          },
          guardianCode
        )
      );
      await guardianContract.sendDeploy(deployer.getSender(), 500_000_000n);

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
            guardianAddr: guardianContract.address,
            oracleAddr: oracleTreasury.address,
            deployerAddr: deployer.address,
            userPosCode: codes.pos,
            initialLastAccrualTs: bc.now!,
            initialRStarWad: 100_000_000_000_000_000n,
            initialSecurityGuards: {
              maxPriceJumpBps: 2000, // 20%
              anchorColPriceWad: 5n * WAD,
              anchorLoanPriceWad: 1n * WAD,
              maxSingleBorrow: 0n,
              maxSingleWithdraw: 0n,
              badDebtAutoPauseBps: 0,
            },
          },
          codes.pool
        )
      );
      await pool.sendDeploy(deployer.getSender(), 300_000_000n);
      const poolLoanJW = deriveMockJettonWalletAddress(pool.address, loanMaster.address, codes.jettonWallet);
      const poolColJW = deriveMockJettonWalletAddress(pool.address, colMaster.address, codes.jettonWallet);
      await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
        opId: 1n,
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

      const env: PoolEnv = {
        bc,
        deployer,
        guardian: relayer,
        oracleTreasury,
        supplier,
        alice,
        bob: relayer,
        carol: relayer,
        liquidator: relayer,
        loanMaster,
        colMaster,
        pool,
        poolLoanJW,
        poolColJW,
        posCode: codes.pos,
        walletCode: codes.jettonWallet,
        opCounter: 10n,
      };
      await supplyLoan(env, supplier, 20_000n * pow10(6));
      await depositCol(env, alice, 1_000n * pow10(9));
      const alicePos = await initPos(env, alice, 'm3-alice-pos');

      // Jump price +40% (5 WAD -> 7 WAD, > 20% maxPriceJumpBps)
      const jumpProof = await pushOracleEpoch(env, 1n, 7n * WAD, 1n * WAD);

      // Borrow is blocked (pool sends OP_BRW_NACK, debt remains 0)
      const blockedBrw = await doBorrow(env, alice, alicePos, 500n * pow10(6), jumpProof);
      expect(findTx(blockedBrw.transactions, alicePos.pos.address, Opcodes.BRW_NACK)).toBeDefined();
      expect((await alicePos.pos.getPositionState()).debtShares).toBe(0n);

      // Queue timelocked OP_POOL_SET_SECURITY_GUARDS re-anchoring to 7 WAD
      const reanchorPayload = packPoolSetSecurityGuards({
        opId: 9001n,
        maxPriceJumpBps: 2000,
        anchorColPriceWad: 7n * WAD,
        anchorLoanPriceWad: 1n * WAD,
        maxSingleBorrow: 0n,
        maxSingleWithdraw: 0n,
        badDebtAutoPauseBps: 0,
      });
      const vu = bc.now! + 600;
      const qHash = hashGovQueuePayload({
        opId: 9002n,
        target: pool.address,
        valueCoins: 80_000_000n,
        delayOverride: 0,
        opPayload: reanchorPayload,
      });
      const sig0 = govKey0.sign(0, vu, computeMsgHashForAddress(guardianContract.address, NETWORK_ID, 0, vu, qHash));
      const sig1 = govKey1.sign(0, vu, computeMsgHashForAddress(guardianContract.address, NETWORK_ID, 0, vu, qHash));
      const qRes = await guardianContract.sendQueue(relayer.getSender(), 600_000_000n, {
        opId: 9002n,
        target: pool.address,
        valueCoins: 80_000_000n,
        delayOverride: 0,
        opPayload: reanchorPayload,
        sigs: [
          { signerId: 0, signature: sig0 },
          { signerId: 1, signature: sig1 },
        ],
      });
      expect(findExitCode(qRes.transactions, guardianContract.address, Opcodes.GOV_QUEUE)).toBe(0);

      // Advance past timelock delay and execute permissionlessly
      bc.now! += DEFAULT_TIMELOCK_DELAY + 1;
      const execRes = await guardianContract.sendExecute(relayer.getSender(), 250_000_000n, 9003n, 1n);
      expect(findExitCode(execRes.transactions, guardianContract.address, Opcodes.GOV_EXECUTE)).toBe(0);
      expect(findExitCode(execRes.transactions, pool.address, Opcodes.POOL_SET_SECURITY_GUARDS)).toBe(0);
      expect((await pool.getSecurityGuards()).anchorColPriceWad).toBe(7n * WAD);

      // Push fresh oracle epoch at 7 WAD (after timelock warp) and confirm borrow now succeeds!
      const freshProof = await pushOracleEpoch(env, 2n, 7n * WAD, 1n * WAD);
      const okBrw = await doBorrow(env, alice, alicePos, 500n * pow10(6), freshProof);
      expect(findExitCode(okBrw.transactions, alicePos.pos.address, Opcodes.POS_BORROW)).toBe(0);
      expect(findTx(okBrw.transactions, pool.address, Opcodes.BRW_RELEASE)).toBeDefined();
      expect((await alicePos.pos.getPositionState()).debtShares).toBeGreaterThan(0n);
    });
  });

  describe('Deployment & Smoke Wiring', () => {
    it('deployTestnet dry-run plan includes ProtocolRegistry and smoke manifest accepts protocolRegistry', () => {
      const makeManifest = (role: 'oracle' | 'guardian', n = 3, k = 2) => {
        const signers = Array.from({ length: n }, (_, i) => {
          const seed = createHash('sha256').update(`${role}-${i}`).digest('hex');
          const root = createHash('sha256').update(`${role}-root-${i}`).digest('hex');
          return {
            signer_id: `${role}-${i}`,
            role,
            height: 12,
            root_hex: root,
            pk_seed_hex: seed,
            fingerprint_sha256: fingerprintForSigner(root, seed, 12),
          };
        });
        const manifest = {
          format: 'aegis-pq-deployment-manifest',
          version: 1,
          scheme: 'WOTS+C-256-Fast',
          role,
          threshold: k,
          total_signers: n,
          height: 12,
          signers,
          checksum_sha256: '',
        };
        manifest.checksum_sha256 = computeManifestChecksum(manifest as any);
        return manifest;
      };

      const dir = mkdtempSync(join(tmpdir(), 'aegis-registry-'));
      try {
        const oraclePath = join(dir, 'oracle.json');
        const guardianPath = join(dir, 'guardian.json');
        writeFileSync(oraclePath, JSON.stringify(makeManifest('oracle')), 'utf8');
        writeFileSync(guardianPath, JSON.stringify(makeManifest('guardian')), 'utf8');
        const plan = buildDeploymentPlan({
          ORACLE_MANIFEST_PATH: oraclePath,
          GUARDIAN_MANIFEST_PATH: guardianPath,
        } as NodeJS.ProcessEnv);
        expect(plan.protocolRegistry).toBeDefined();
        expect(plan.protocolRegistry.deploy).toBe(true);
        expect(plan.protocolRegistry.protocolVersion).toBe(2);
        expect(plan.protocolRegistry.minClientVersion).toBe(1);
        expect(plan.protocolRegistry.registerV1Markets).toEqual([0, 1, 2]);
        expect(plan.protocolRegistryDeploy).toBe(true);

        // deployed-markets.json smoke loader accepts contracts.protocolRegistry
        const fakeAddr = (b: number) => new Address(0, Buffer.alloc(32, b)).toString();
        const deployed = {
          format: 'aegis-ton-pq-deployed-markets',
          version: 1,
          networkId: -3,
          protocolRegistry: fakeAddr(4),
          contracts: {
            guardianTimelock: fakeAddr(1),
            oracleEpochVerifier: fakeAddr(2),
            wtonMaster: fakeAddr(3),
            protocolRegistry: fakeAddr(4),
          },
          markets: [0, 1, 2].map((marketId) => ({
            marketId,
            name: `M${marketId}`,
            poolAddress: fakeAddr(10 + marketId),
            loanJettonMaster: fakeAddr(20 + marketId),
            loanJettonWallet: fakeAddr(30 + marketId),
            loanLayout: 0,
            colJettonMaster: fakeAddr(40 + marketId),
            colJettonWallet: fakeAddr(50 + marketId),
            colLayout: 0,
            maxSupplyCap: '0',
            maxColCap: '0',
            sunsetMode: false,
          })),
        };
        const deployedPath = join(dir, 'deployed-markets.json');
        writeFileSync(deployedPath, JSON.stringify(deployed), 'utf8');
        const loaded = loadDeployedMarkets(deployedPath);
        expect(loaded.contracts.protocolRegistry).toBe(fakeAddr(4));

        // top-level protocolRegistry must match contracts.protocolRegistry
        const mismatched = { ...deployed, protocolRegistry: fakeAddr(5) };
        writeFileSync(deployedPath, JSON.stringify(mismatched), 'utf8');
        expect(() => loadDeployedMarkets(deployedPath)).toThrow(/protocolRegistry/);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    it('rejects cross-role Guardian/Oracle key reuse and non-Basechain Jetton masters', () => {
      const makeManifest = (role: 'oracle' | 'guardian', n = 3, k = 2) => {
        const signers = Array.from({ length: n }, (_, i) => {
          const seed = createHash('sha256').update(`${role}-seed-${i}`).digest('hex');
          const root = createHash('sha256').update(`${role}-root-${i}`).digest('hex');
          return {
            signer_id: `${role}-${i}`,
            role,
            height: 12,
            root_hex: root,
            pk_seed_hex: seed,
            fingerprint_sha256: fingerprintForSigner(root, seed, 12),
          };
        });
        const manifest: any = {
          format: 'aegis-pq-deployment-manifest',
          version: 1,
          scheme: 'WOTS+C-256-Fast',
          role,
          threshold: k,
          total_signers: n,
          height: 12,
          signers,
          checksum_sha256: '',
        };
        manifest.checksum_sha256 = computeManifestChecksum(manifest);
        return manifest;
      };
      const rehash = (m: any) => {
        m.checksum_sha256 = computeManifestChecksum(m);
        return m;
      };

      const dir = mkdtempSync(join(tmpdir(), 'aegis-cross-role-'));
      try {
        const oraclePath = join(dir, 'oracle.json');
        const guardianPath = join(dir, 'guardian.json');
        const guardian = makeManifest('guardian');
        const oracle = makeManifest('oracle');
        writeFileSync(guardianPath, JSON.stringify(guardian), 'utf8');

        // Shared root_hex across roles rejected
        const reuseRoot = makeManifest('oracle');
        reuseRoot.signers[0].root_hex = guardian.signers[0].root_hex;
        reuseRoot.signers[0].fingerprint_sha256 = fingerprintForSigner(
          reuseRoot.signers[0].root_hex,
          reuseRoot.signers[0].pk_seed_hex,
          12
        );
        rehash(reuseRoot);
        writeFileSync(oraclePath, JSON.stringify(reuseRoot), 'utf8');
        expect(() =>
          buildDeploymentPlan({
            ORACLE_MANIFEST_PATH: oraclePath,
            GUARDIAN_MANIFEST_PATH: guardianPath,
          } as NodeJS.ProcessEnv)
        ).toThrow(/Cross-role key reuse/);

        // Shared pk_seed_hex across roles rejected
        const reuseSeed = makeManifest('oracle');
        reuseSeed.signers[0].pk_seed_hex = guardian.signers[0].pk_seed_hex;
        reuseSeed.signers[0].fingerprint_sha256 = fingerprintForSigner(
          reuseSeed.signers[0].root_hex,
          reuseSeed.signers[0].pk_seed_hex,
          12
        );
        rehash(reuseSeed);
        writeFileSync(oraclePath, JSON.stringify(reuseSeed), 'utf8');
        expect(() =>
          buildDeploymentPlan({
            ORACLE_MANIFEST_PATH: oraclePath,
            GUARDIAN_MANIFEST_PATH: guardianPath,
          } as NodeJS.ProcessEnv)
        ).toThrow(/Cross-role key reuse/);

        // Disjoint manifests succeed, but masterchain token masters rejected
        writeFileSync(oraclePath, JSON.stringify(oracle), 'utf8');
        const mcAddr = new Address(-1, Buffer.alloc(32, 0x11)).toString();
        expect(() =>
          buildDeploymentPlan({
            ORACLE_MANIFEST_PATH: oraclePath,
            GUARDIAN_MANIFEST_PATH: guardianPath,
            USDT_JETTON_MASTER: mcAddr,
          } as NodeJS.ProcessEnv)
        ).toThrow(/Basechain/);
        expect(() =>
          buildDeploymentPlan({
            ORACLE_MANIFEST_PATH: oraclePath,
            GUARDIAN_MANIFEST_PATH: guardianPath,
            TSTON_JETTON_MASTER: mcAddr,
          } as NodeJS.ProcessEnv)
        ).toThrow(/Basechain/);
        expect(() =>
          parseBasechainAddressFromEnv('USDT_JETTON_MASTER', {
            USDT_JETTON_MASTER: mcAddr,
          } as NodeJS.ProcessEnv)
        ).toThrow(/Basechain/);
        expect(
          parseBasechainAddressFromEnv('USDT_JETTON_MASTER', {
            USDT_JETTON_MASTER: new Address(0, Buffer.alloc(32, 0x22)).toString(),
          } as NodeJS.ProcessEnv).workChain
        ).toBe(0);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    it('AUD1-M5: wrapper config builders reject weak threshold 1-of-2 and 1-of-3 quorums', () => {
      const signer = (id: number) => ({
        signerId: id,
        xmssRoot: BigInt(id + 1),
        pkSeed: BigInt(id + 100),
        height: 12,
      });
      const guardian = new Address(0, Buffer.alloc(32, 0x51));
      expect(() =>
        guardianTimelockConfigToCell({
          networkId: -239,
          threshold: 1,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: [signer(0), signer(1)],
        })
      ).toThrow(/threshold/);
      expect(() =>
        guardianTimelockConfigToCell({
          networkId: -239,
          threshold: 1,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: [signer(0), signer(1), signer(2)],
        })
      ).toThrow(/threshold/);
      expect(() =>
        guardianTimelockConfigToCell({
          networkId: -239,
          threshold: 1,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: [signer(0)],
        })
      ).not.toThrow();
      expect(() =>
        oracleEpochConfigToCell({
          guardianAddr: guardian,
          networkId: -239,
          threshold: 1,
          signers: [signer(0), signer(1)],
        })
      ).toThrow(/threshold/);
      expect(() =>
        oracleEpochConfigToCell({
          guardianAddr: guardian,
          networkId: -239,
          threshold: 1,
          signers: [signer(0), signer(1), signer(2)],
        })
      ).toThrow(/threshold/);
      expect(() =>
        oracleEpochConfigToCell({
          guardianAddr: guardian,
          networkId: -239,
          threshold: 1,
          signers: [signer(0)],
        })
      ).not.toThrow();
    });
  });
});
