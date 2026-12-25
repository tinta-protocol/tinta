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
import { MarketConfig, Opcodes, SubOps } from './MarketConfigs';

export interface IsolatedPoolInitConfig {
  market: MarketConfig;
  guardianAddr: Address;
  oracleAddr: Address;
  deployerAddr: Address;
  userPosCode: Cell;
  initialRStarWad?: bigint;
  initialEpochId?: bigint;
  initialEpochTs?: number;
  initialEpochPriceRoot?: bigint;
  initialTvlRefEma?: bigint;
  initialLastAccrualTs?: number;
  paused?: boolean;
  loanJettonWallet?: Address;
  colJettonWallet?: Address;
  initialMaxSupplyCap?: bigint;
  initialMaxColCap?: bigint;
  initialSunsetMode?: boolean;
  initialSecurityGuards?: SecurityGuardsConfig;
}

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

export interface PoolRiskParams {
  colDecimals: number;
  loanDecimals: number;
  colFeedId: number;
  loanFeedId: number;
  lltvWad: bigint;
  hfTargetWad: bigint;
  hfCritWad: bigint;
  lifMinWad: bigint;
  lifMaxWad: bigint;
  epsilonWad: bigint;
  phiLiqWad: bigint;
  dustLoanUnits: bigint;
  tLockSec: number;
}

export interface PoolEscrowCounts {
  escrowIn: number;
  escrowOut: number;
  escrowLiq: number;
  quarantine: number;
  processed: number;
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

export const CAP_SUPPLY_KEY =
  0xc0de000000000000000000000000000000000000000000000000000000000001n;
export const CAP_COL_KEY =
  0xc0de000000000000000000000000000000000000000000000000000000000002n;
export const OP_POOL_WITHDRAW_RESERVE = Opcodes.POOL_WITHDRAW_RESERVE;

export const ZERO_ADDR = new Address(0, Buffer.alloc(32, 0));

export function buildIsolatedPoolData(cfg: IsolatedPoolInitConfig): Cell {
  const m = cfg.market;
  const ledgers = beginCell()
    .storeUint(0, 128) // sTotal
    .storeUint(0, 128) // sShares
    .storeUint(0, 128) // bTotal
    .storeUint(0, 128) // bShares
    .storeUint(0, 128) // rReserve
    .storeUint(0, 128) // badDebtSocialized
    .storeUint(0, 128) // cTotal
    .endCell();

  const extraLedgers = beginCell()
    .storeUint(0, 128) // cShares
    .storeUint(0, 128) // accountedLExtra
    .storeUint(0, 128) // accountedCExtra
    .storeUint(0, 32)  // skimSeq
    .storeUint(0n, 128) // badDebtPauseBaseline
    .storeUint(0n, 128) // reserveWithdrawnCumulative
    .storeBit(false)   // recentSettled map<uint64, RecentSettledEntry>
    .storeBit(false)   // settledArchive map<uint64, RecentSettledEntry>
    .endCell();

  const nowFallback = cfg.initialLastAccrualTs ?? Math.floor(Date.now() / 1000);
  const colDyn = beginCell()
    .storeUint(0, 128) // outflowEwmaCol
    .storeUint(0, 128) // tvlRefEmaCol
    .storeUint(nowFallback, 32) // lastCbTsCol
    .endCell();
  const dynamic = beginCell()
    .storeUint(nowFallback, 32) // lastAccrualTs
    .storeUint(cfg.initialRStarWad ?? 50_000_000_000_000_000n, 128) // default 5% rStar
    .storeUint(0, 128) // outflowEwma
    .storeUint(cfg.initialTvlRefEma ?? 0n, 128) // tvlRefEma
    .storeUint(nowFallback, 32) // lastCbTs
    .storeUint(cfg.initialEpochId ?? 0n, 64)
    .storeUint(cfg.initialEpochTs ?? 0, 32)
    .storeUint(cfg.initialEpochPriceRoot ?? 0n, 256)
    .storeRef(colDyn)
    .endCell();

  const stateGroup = beginCell()
    .storeRef(ledgers)
    .storeRef(extraLedgers)
    .storeRef(dynamic)
    .endCell();

  // Prebuilt canonical empty UserPosition ref cells (identical content to UserPosition.ts buildEmptyUserPosData)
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

  const addresses = beginCell()
    .storeAddress(cfg.guardianAddr)
    .storeAddress(cfg.oracleAddr)
    .storeAddress(cfg.deployerAddr)
    .storeRef(cfg.userPosCode)
    .storeRef(emptyBal)
    .storeRef(emptyAct)
    .storeRef(emptyPq)
    .endCell();

  const emptyDerivation = beginCell()
    .storeAddress(ZERO_ADDR)
    .storeAddress(ZERO_ADDR)
    .storeBit(false)
    .storeUint(0, 8) // loanLayout = 0 (Standard TEP-74)
    .storeUint(0, 8) // colLayout = 0 (Standard TEP-74)
    .storeRef(beginCell().endCell())
    .storeRef(beginCell().endCell())
    .endCell();

  const jettons = beginCell()
    .storeAddress(cfg.loanJettonWallet ?? ZERO_ADDR)
    .storeAddress(cfg.colJettonWallet ?? ZERO_ADDR)
    .storeBit(false) // walletsLocked = false
    .storeRef(emptyDerivation) // mandatory non-nullable JettonDerivation (placeholder until set)
    .endCell();

  const risk = beginCell()
    .storeUint(m.colDecimals, 8)
    .storeUint(m.loanDecimals, 8)
    .storeUint(m.colFeedId, 16)
    .storeUint(m.loanFeedId, 16)
    .storeUint(m.lltvWad, 128)
    .storeUint(m.hfTargetWad, 128)
    .storeUint(m.hfCritWad, 128)
    .storeUint(m.lifMinWad, 128)
    .storeUint(m.lifMaxWad, 128)
    .storeUint(m.epsilonWad, 128)
    .storeUint(m.phiLiqWad, 128)
    .endCell();

  const irm1 = beginCell()
    .storeUint(m.reserveFactorWad, 128)
    .storeUint(m.uStarWad, 128)
    .storeUint(m.kDWad, 128)
    .storeUint(m.kUWad, 128)
    .storeUint(m.kPWad, 128)
    .storeUint(m.dzMaxWad, 128)
    .storeUint(m.rStarMinWad, 128)
    .endCell();

  const irm2 = beginCell()
    .storeUint(m.rStarMaxWad, 128)
    .storeUint(m.rMinWad, 128)
    .storeUint(m.rMaxWad, 128)
    .storeUint(m.alphaBwWad, 128)
    .storeUint(m.alphaLiqWad, 128)
    .storeUint(m.gammaOracleWad, 128)
    .storeUint(m.tMaxBw, 32)
    .storeUint(m.tMaxLiq, 32)
    .endCell();

  const cb = beginCell()
    .storeUint(m.deltaMaxLiqWad, 128)
    .storeUint(m.cbGammaWad, 128)
    .storeUint(m.cbWindowSec, 32)
    .storeUint(m.cbBetaInWad, 128)
    .storeUint(m.tLockSec, 32)
    .storeUint(m.dustLoanUnits, 128)
    .endCell();

  const allParams = beginCell()
    .storeRef(risk)
    .storeRef(irm1)
    .storeRef(irm2)
    .storeRef(cb)
    .endCell();

  const configGroupBuilder = beginCell()
    .storeRef(addresses)
    .storeRef(jettons)
    .storeRef(allParams);
  if (cfg.initialSecurityGuards) {
    configGroupBuilder
      .storeBit(true)
      .storeRef(buildSecurityGuardsCell(cfg.initialSecurityGuards));
  } else {
    configGroupBuilder.storeBit(false);
  }
  const configGroup = configGroupBuilder.endCell();

  const escrows = beginCell()
    .storeBit(false) // escrowIn
    .storeBit(false) // escrowOut
    .storeBit(false) // escrowLiq
    .storeBit(false) // quarantine
    .endCell();

  const maxSupplyCapInit = cfg.initialMaxSupplyCap ?? 0n;
  const maxColCapInit = cfg.initialMaxColCap ?? 0n;
  const aux = beginCell();
  if (maxSupplyCapInit > 0n || maxColCapInit > 0n) {
    const capsMap = Dictionary.empty(
      Dictionary.Keys.BigUint(256),
      Dictionary.Values.BigUint(128)
    );
    if (maxSupplyCapInit > 0n) capsMap.set(CAP_SUPPLY_KEY, maxSupplyCapInit);
    if (maxColCapInit > 0n) capsMap.set(CAP_COL_KEY, maxColCapInit);
    aux.storeDict(capsMap);
  } else {
    aux.storeBit(false); // refundL empty
  }
  aux
    .storeBit(false) // refundC
    .storeBit(false) // processedOps (map<uint256, uint32>)
    .storeUint(0, 32) // processedCount
    .storeUint(1n, 64) // nextTransferTag
    .storeBit(false) // transferTags (map<uint64, uint256>)
    .endCell();

  const sunsetBit = cfg.initialSunsetMode ? 0x8000 : 0;
  return beginCell()
    .storeUint((m.marketId & 0x7fff) | sunsetBit, 16)
    .storeBit(cfg.paused ?? false)
    .storeBit(false) // haltedInsolvent
    .storeRef(stateGroup)
    .storeRef(configGroup)
    .storeRef(escrows)
    .storeRef(aux)
    .endCell();
}

export interface PoolCapState {
  maxSupplyCap: bigint;
  maxColCap: bigint;
  sunsetMode: boolean;
}

export interface PoolJettonLayouts {
  loanLayout: number;
  colLayout: number;
}

export interface SecurityGuardsConfig {
  maxPriceJumpBps: number;
  anchorColPriceWad: bigint;
  anchorLoanPriceWad: bigint;
  maxSingleBorrow: bigint;
  maxSingleWithdraw: bigint;
  badDebtAutoPauseBps: number;
}

export interface PoolSecurityGuards {
  maxPriceJumpBps: number;
  anchorColPriceWad: bigint;
  anchorLoanPriceWad: bigint;
  maxSingleBorrow: bigint;
  maxSingleWithdraw: bigint;
  badDebtAutoPauseBps: number;
}

export function buildSecurityGuardsCell(guards: SecurityGuardsConfig): Cell {
  return beginCell()
    .storeUint(guards.maxPriceJumpBps, 16)
    .storeUint(guards.anchorColPriceWad, 128)
    .storeUint(guards.anchorLoanPriceWad, 128)
    .storeCoins(guards.maxSingleBorrow)
    .storeCoins(guards.maxSingleWithdraw)
    .storeUint(guards.badDebtAutoPauseBps, 16)
    .endCell();
}

export function buildJettonDerivationData(params: {
  loanJettonMaster: Address;
  colJettonMaster: Address;
  loanWalletCode: Cell;
  colWalletCode: Cell;
  hasSilentBounceFlag?: boolean;
  layout?: number;
  loanLayout?: number;
  colLayout?: number;
  /** Optional per-side compatible silentBounceMode flag override (layout 0). */
  loanSilentBounceFlag?: boolean;
  colSilentBounceFlag?: boolean;
}): Cell {
  const commonLayout = params.layout ?? 0;
  const loanLayout = params.loanLayout ?? commonLayout;
  const colLayout = params.colLayout ?? commonLayout;
  if (loanLayout < 0 || loanLayout > 1 || colLayout < 0 || colLayout > 1) {
    throw new Error(`Unsupported Jetton layout: loan=${loanLayout}, col=${colLayout}`);
  }
  const encodeLayoutByte = (layout: number, flagOverride?: boolean): number => {
    if (flagOverride === undefined) return layout;
    return 0x40 | (flagOverride ? 0x80 : 0) | layout;
  };
  return beginCell()
    .storeAddress(params.loanJettonMaster)
    .storeAddress(params.colJettonMaster)
    .storeBit(params.hasSilentBounceFlag ?? false)
    .storeUint(encodeLayoutByte(loanLayout, params.loanSilentBounceFlag), 8)
    .storeUint(encodeLayoutByte(colLayout, params.colSilentBounceFlag), 8)
    .storeRef(params.loanWalletCode)
    .storeRef(params.colWalletCode)
    .endCell();
}

export function packJettonDerivation(params: {
  loanJettonMaster: Address;
  colJettonMaster: Address;
  loanWalletCode: Cell;
  colWalletCode: Cell;
  hasSilentBounceFlag?: boolean;
  /** Explicit layout byte: 0 = Standard TEP-74, 1 = Jetton v2 (TON USDT). Defaults to 0. */
  layout?: number;
  /** Optional per-side overrides for mixed markets (e.g. Jetton v2 loan + standard collateral). */
  loanLayout?: number;
  colLayout?: number;
  /** Optional per-side compatible silentBounceMode flag override (layout 0). */
  loanSilentBounceFlag?: boolean;
  colSilentBounceFlag?: boolean;
}): Cell {
  return buildJettonDerivationData(params);
}

/**
 * Derive deterministic Jetton wallet address matching IsolatedPool.calcExpectedJettonWallet.
 * layout=0: standard TEP-74; layout=1: Jetton v2 (status uint4=0, coins=0, owner, master; no code ref).
 */
export function deriveJettonWalletAddress(params: {
  owner: Address;
  master: Address;
  walletCode: Cell;
  hasSilentBounceFlag?: boolean;
  layout?: number;
  workchain?: number;
}): Address {
  const layout = params.layout ?? 0;
  const b = beginCell();
  if (layout === 1) {
    b.storeUint(0, 4).storeCoins(0).storeAddress(params.owner).storeAddress(params.master);
  } else {
    b.storeCoins(0).storeAddress(params.owner).storeAddress(params.master);
    if (params.hasSilentBounceFlag) {
      b.storeBit(false);
    }
    b.storeRef(params.walletCode);
  }
  return contractAddress(params.workchain ?? 0, {
    code: params.walletCode,
    data: b.endCell(),
  });
}

export function packPoolSetJettonWallets(params: {
  opId: bigint;
  loanJettonWallet: Address;
  colJettonWallet: Address;
  derivation: Cell; // mandatory non-nullable JettonDerivation
}): Cell {
  return beginCell()
    .storeUint(Opcodes.POOL_SET_JETTON_WALLETS, 32)
    .storeUint(params.opId, 64)
    .storeAddress(params.loanJettonWallet)
    .storeAddress(params.colJettonWallet)
    .storeRef(params.derivation)
    .endCell();
}

export function packPoolSetCaps(
  opIdOrParams:
    | bigint
    | { opId: bigint; maxSupplyCap: bigint; maxColCap: bigint; sunsetMode: boolean },
  maxSupplyCap?: bigint,
  maxColCap?: bigint,
  sunsetMode?: boolean
): Cell {
  const p =
    typeof opIdOrParams === 'bigint'
      ? {
          opId: opIdOrParams,
          maxSupplyCap: maxSupplyCap ?? 0n,
          maxColCap: maxColCap ?? 0n,
          sunsetMode: sunsetMode ?? false,
        }
      : opIdOrParams;
  return beginCell()
    .storeUint(Opcodes.POOL_SET_CAPS, 32)
    .storeUint(p.opId, 64)
    .storeCoins(p.maxSupplyCap)
    .storeCoins(p.maxColCap)
    .storeBit(p.sunsetMode)
    .endCell();
}

export function packPoolSetSecurityGuards(params: {
  opId: bigint;
  maxPriceJumpBps: number;
  anchorColPriceWad: bigint;
  anchorLoanPriceWad: bigint;
  maxSingleBorrow: bigint;
  maxSingleWithdraw: bigint;
  badDebtAutoPauseBps: number;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.POOL_SET_SECURITY_GUARDS, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.maxPriceJumpBps, 16)
    .storeUint(params.anchorColPriceWad, 128)
    .storeUint(params.anchorLoanPriceWad, 128)
    .storeCoins(params.maxSingleBorrow)
    .storeCoins(params.maxSingleWithdraw)
    .storeUint(params.badDebtAutoPauseBps, 16)
    .endCell();
}

export function packPoolUpdateOracleRoot(
  opId: bigint,
  epochId: bigint,
  epochTs: number,
  epochPriceRoot: bigint
): Cell {
  return beginCell()
    .storeUint(Opcodes.POOL_UPDATE_ORACLE_ROOT, 32)
    .storeUint(opId, 64)
    .storeUint(epochId, 64)
    .storeUint(epochTs, 32)
    .storeUint(epochPriceRoot, 256)
    .endCell();
}

export function packPoolSetPause(opId: bigint, paused: boolean): Cell {
  return beginCell()
    .storeUint(Opcodes.POOL_SET_PAUSE, 32)
    .storeUint(opId, 64)
    .storeBit(paused)
    .endCell();
}

export function packPoolUpdateParams(params: {
  opId: bigint;
  lltvWad: bigint;
  hfTargetWad: bigint;
  hfCritWad: bigint;
  lifMinWad: bigint;
  lifMaxWad: bigint;
  reserveFactorWad: bigint;
}): Cell {
  return beginCell()
    .storeUint(Opcodes.POOL_UPDATE_PARAMS, 32)
    .storeUint(params.opId, 64)
    .storeUint(params.lltvWad, 128)
    .storeUint(params.hfTargetWad, 128)
    .storeUint(params.hfCritWad, 128)
    .storeUint(params.lifMinWad, 128)
    .storeUint(params.lifMaxWad, 128)
    .storeUint(params.reserveFactorWad, 128)
    .endCell();
}

export function packPoolClaimRefund(opId: bigint, isCol: boolean): Cell {
  return beginCell()
    .storeUint(Opcodes.POOL_CLAIM_REFUND, 32)
    .storeUint(opId, 64)
    .storeBit(isCol)
    .endCell();
}

export function packPoolReconcileQuarantine(
  opId: bigint,
  targetOpId: bigint,
  ownerHash: bigint,
  toRefund: boolean
): Cell {
  return beginCell()
    .storeUint(Opcodes.POOL_RECONCILE_QUARANTINE, 32)
    .storeUint(opId, 64)
    .storeUint(targetOpId, 64)
    .storeUint(ownerHash, 256)
    .storeBit(toRefund)
    .endCell();
}

/**
 * OP_POOL_SKIM_EXCESS requires an explicit attested Loan-side (L) balance snapshot.
 * `actualBalanceL` MUST be the current balance of the Pool's deterministic loan Jetton wallet,
 * `tokenWallet` MUST be that loan Jetton wallet (never collateral C), and the contract verifies
 * `actualBalanceL >= (sTotal - bTotal) + rReserve + accountedLExtra + excessAmount`.
 */
export function packPoolSkimExcess(
  opId: bigint,
  excessAmount: bigint,
  actualBalanceL: bigint,
  tokenWallet: Address,
  isCol = false
): Cell {
  return beginCell()
    .storeUint(Opcodes.POOL_SKIM_EXCESS, 32)
    .storeUint(opId, 64)
    .storeCoins(excessAmount)
    .storeCoins(actualBalanceL)
    .storeBit(isCol)
    .storeAddress(tokenWallet)
    .endCell();
}

export function packLockExpiredNotify(targetOpId: bigint, ownerHash: bigint): Cell {
  return beginCell()
    .storeUint(Opcodes.LOCK_EXPIRED_NOTIFY, 32)
    .storeUint(targetOpId, 64)
    .storeUint(ownerHash, 256)
    .endCell();
}

export function packPoolRecoverSilentBounce(opId: bigint, tag: bigint): Cell {
  return beginCell()
    .storeUint(Opcodes.POOL_RECOVER_SILENT_BOUNCE, 32)
    .storeUint(opId, 64)
    .storeUint(tag, 64)
    .endCell();
}

export function packPoolWithdrawReserve(
  opId: bigint,
  recipient: Address,
  amount: bigint
): Cell {
  return beginCell()
    .storeUint(OP_POOL_WITHDRAW_RESERVE, 32)
    .storeUint(opId, 64)
    .storeAddress(recipient)
    .storeCoins(amount)
    .endCell();
}

// Forward payload builders for TEP-74 OP_JETTON_TRANSFER
export function packSupplyForwardPayload(opId: bigint, onBehalfOf: Address): Cell {
  return beginCell()
    .storeUint(SubOps.SUPPLY, 8)
    .storeUint(opId, 64)
    .storeAddress(onBehalfOf)
    .endCell();
}

export function packDepositColForwardPayload(opId: bigint, onBehalfOf: Address): Cell {
  return beginCell()
    .storeUint(SubOps.DEPOSIT_COL, 8)
    .storeUint(opId, 64)
    .storeAddress(onBehalfOf)
    .endCell();
}

export function packRepayForwardPayload(opId: bigint, targetOwner: Address): Cell {
  return beginCell()
    .storeUint(SubOps.REPAY, 8)
    .storeUint(opId, 64)
    .storeAddress(targetOwner)
    .endCell();
}

export function packLiquidateForwardPayload(
  opId: bigint,
  targetOwner: Address,
  minSeize: bigint,
  oracleDualProof: Cell
): Cell {
  return beginCell()
    .storeUint(SubOps.LIQUIDATE, 8)
    .storeUint(opId, 64)
    .storeAddress(targetOwner)
    .storeCoins(minSeize)
    .storeRef(oracleDualProof)
    .endCell();
}

export class IsolatedPool implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}

  static createFromConfig(cfg: IsolatedPoolInitConfig, code: Cell, workchain = 0): IsolatedPool {
    const data = buildIsolatedPoolData(cfg);
    const init = { code, data };
    return new IsolatedPool(contractAddress(workchain, init), init);
  }

  static createFromAddress(address: Address): IsolatedPool {
    return new IsolatedPool(address);
  }

  async sendDeploy(provider: ContractProvider, via: Sender, value: bigint) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: beginCell().endCell(),
    });
  }

  async sendSetJettonWallets(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packPoolSetJettonWallets>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolSetJettonWallets(params),
    });
  }

  async sendUpdateOracleRoot(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    epochId: bigint,
    epochTs: number,
    epochPriceRoot: bigint
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolUpdateOracleRoot(opId, epochId, epochTs, epochPriceRoot),
    });
  }

  async sendSetPause(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    paused: boolean
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolSetPause(opId, paused),
    });
  }

  async sendSetCaps(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opIdOrParams:
      | bigint
      | { opId: bigint; maxSupplyCap: bigint; maxColCap: bigint; sunsetMode: boolean },
    maxSupplyCap?: bigint,
    maxColCap?: bigint,
    sunsetMode?: boolean
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolSetCaps(opIdOrParams, maxSupplyCap, maxColCap, sunsetMode),
    });
  }

  async sendSetSecurityGuards(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packPoolSetSecurityGuards>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolSetSecurityGuards(params),
    });
  }

  async sendUpdateParams(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    params: Parameters<typeof packPoolUpdateParams>[0]
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolUpdateParams(params),
    });
  }

  async sendClaimRefund(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    isCol: boolean
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolClaimRefund(opId, isCol),
    });
  }

  async sendReconcileQuarantine(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    targetOpId: bigint,
    ownerHash: bigint,
    toRefund: boolean
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolReconcileQuarantine(opId, targetOpId, ownerHash, toRefund),
    });
  }

  async sendSkimExcess(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    excessAmount: bigint,
    actualBalanceL: bigint,
    tokenWallet: Address,
    isCol = false
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolSkimExcess(opId, excessAmount, actualBalanceL, tokenWallet, isCol),
    });
  }

  async sendLockExpiredNotify(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    targetOpId: bigint,
    ownerHash: bigint
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packLockExpiredNotify(targetOpId, ownerHash),
    });
  }

  async sendRecoverSilentBounce(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    tag: bigint
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolRecoverSilentBounce(opId, tag),
    });
  }

  async sendWithdrawReserve(
    provider: ContractProvider,
    via: Sender,
    value: bigint,
    opId: bigint,
    recipient: Address,
    amount: bigint
  ) {
    await provider.internal(via, {
      value,
      sendMode: SendMode.PAY_GAS_SEPARATELY,
      body: packPoolWithdrawReserve(opId, recipient, amount),
    });
  }

  async getPoolState(provider: ContractProvider): Promise<PoolState> {
    const res = await provider.get('getPoolState', []);
    return {
      marketId: res.stack.readNumber(),
      paused: res.stack.readBoolean(),
      haltedInsolvent: res.stack.readBoolean(),
      sTotal: res.stack.readBigNumber(),
      sShares: res.stack.readBigNumber(),
      bTotal: res.stack.readBigNumber(),
      bShares: res.stack.readBigNumber(),
      rReserve: res.stack.readBigNumber(),
      badDebtSocialized: res.stack.readBigNumber(),
      cTotal: res.stack.readBigNumber(),
      cShares: res.stack.readBigNumber(),
      accountedLExtra: res.stack.readBigNumber(),
      accountedCExtra: res.stack.readBigNumber(),
    };
  }

  async getRiskParams(provider: ContractProvider): Promise<PoolRiskParams> {
    const res = await provider.get('getRiskParams', []);
    return {
      colDecimals: res.stack.readNumber(),
      loanDecimals: res.stack.readNumber(),
      colFeedId: res.stack.readNumber(),
      loanFeedId: res.stack.readNumber(),
      lltvWad: res.stack.readBigNumber(),
      hfTargetWad: res.stack.readBigNumber(),
      hfCritWad: res.stack.readBigNumber(),
      lifMinWad: res.stack.readBigNumber(),
      lifMaxWad: res.stack.readBigNumber(),
      epsilonWad: res.stack.readBigNumber(),
      phiLiqWad: res.stack.readBigNumber(),
      dustLoanUnits: res.stack.readBigNumber(),
      tLockSec: res.stack.readNumber(),
    };
  }

  async getUserPositionAddress(provider: ContractProvider, ownerHash: bigint): Promise<Address> {
    const res = await provider.get('getUserPositionAddress', [{ type: 'int', value: ownerHash }]);
    return res.stack.readAddress();
  }

  async getEscrowCounts(provider: ContractProvider): Promise<PoolEscrowCounts> {
    const res = await provider.get('getEscrowCounts', []);
    return {
      escrowIn: res.stack.readNumber(),
      escrowOut: res.stack.readNumber(),
      escrowLiq: res.stack.readNumber(),
      quarantine: res.stack.readNumber(),
      processed: res.stack.readNumber(),
    };
  }

  async getRefundBalances(
    provider: ContractProvider,
    ownerHash: bigint
  ): Promise<{ refundL: bigint; refundC: bigint }> {
    const res = await provider.get('getRefundBalances', [{ type: 'int', value: ownerHash }]);
    return {
      refundL: res.stack.readBigNumber(),
      refundC: res.stack.readBigNumber(),
    };
  }

  async getPendingRefund(
    provider: ContractProvider,
    ownerHash: bigint
  ): Promise<{ refundL: bigint; refundC: bigint }> {
    const res = await provider.get('getPendingRefund', [{ type: 'int', value: ownerHash }]);
    return {
      refundL: res.stack.readBigNumber(),
      refundC: res.stack.readBigNumber(),
    };
  }

  async getOracleState(provider: ContractProvider): Promise<PoolOracleState> {
    const res = await provider.get('getOracleState', []);
    return {
      epochId: res.stack.readBigNumber(),
      epochTs: res.stack.readNumber(),
      epochPriceRoot: res.stack.readBigNumber(),
    };
  }

  async getIrmState(provider: ContractProvider): Promise<PoolIrmState> {
    const res = await provider.get('getIrmState', []);
    return {
      lastAccrualTs: res.stack.readNumber(),
      rStarWad: res.stack.readBigNumber(),
      reserveFactorWad: res.stack.readBigNumber(),
      utilizationWad: res.stack.readBigNumber(),
    };
  }

  async getCircuitBreakerState(provider: ContractProvider): Promise<PoolCircuitBreakerState> {
    const res = await provider.get('getCircuitBreakerState', []);
    return {
      outflowEwma: res.stack.readBigNumber(),
      tvlRefEma: res.stack.readBigNumber(),
      lastCbTs: res.stack.readNumber(),
      cbGammaWad: res.stack.readBigNumber(),
      cbWindowSec: res.stack.readNumber(),
      cbBetaInWad: res.stack.readBigNumber(),
    };
  }

  async getCollateralCircuitBreakerState(
    provider: ContractProvider
  ): Promise<{ outflowEwmaCol: bigint; tvlRefEmaCol: bigint; lastCbTsCol: number }> {
    const res = await provider.get('getCollateralCircuitBreakerState', []);
    return {
      outflowEwmaCol: res.stack.readBigNumber(),
      tvlRefEmaCol: res.stack.readBigNumber(),
      lastCbTsCol: res.stack.readNumber(),
    };
  }

  async getQuarantineEntry(provider: ContractProvider, opId: bigint) {
    const res = await provider.get('getQuarantineEntry', [{ type: 'int', value: opId }]);
    return {
      found: res.stack.readBoolean(),
      isCol: res.stack.readBoolean(),
      ownerHash: res.stack.readBigNumber(),
      recipientHash: res.stack.readBigNumber(),
      amount: res.stack.readBigNumber(),
      shares: res.stack.readBigNumber(),
      debtShares: res.stack.readBigNumber(),
      kind: res.stack.readNumber(),
      posCommitted: res.stack.readBoolean(),
      jwState: res.stack.readNumber(),
      createdAt: res.stack.readNumber(),
    };
  }

  async getQuarantineEntryScoped(provider: ContractProvider, ownerHash: bigint, opId: bigint) {
    const res = await provider.get('getQuarantineEntryScoped', [
      { type: 'int', value: ownerHash },
      { type: 'int', value: opId },
    ]);
    return {
      found: res.stack.readBoolean(),
      isCol: res.stack.readBoolean(),
      ownerHash: res.stack.readBigNumber(),
      recipientHash: res.stack.readBigNumber(),
      amount: res.stack.readBigNumber(),
      shares: res.stack.readBigNumber(),
      debtShares: res.stack.readBigNumber(),
      kind: res.stack.readNumber(),
      posCommitted: res.stack.readBoolean(),
      jwState: res.stack.readNumber(),
      createdAt: res.stack.readNumber(),
    };
  }

  async getRecentSettledEntry(provider: ContractProvider, tag: bigint) {
    const res = await provider.get('getRecentSettledEntry', [{ type: 'int', value: tag }]);
    return {
      found: res.stack.readBoolean(),
      isCol: res.stack.readBoolean(),
      ownerHash: res.stack.readBigNumber(),
      amount: res.stack.readBigNumber(),
      settledAt: res.stack.readNumber(),
    };
  }

  async getRecentSettledCount(provider: ContractProvider): Promise<number> {
    const res = await provider.get('getRecentSettledCount', []);
    return res.stack.readNumber();
  }

  async getSettledArchiveEntry(provider: ContractProvider, tag: bigint) {
    const res = await provider.get('getSettledArchiveEntry', [{ type: 'int', value: tag }]);
    return {
      found: res.stack.readBoolean(),
      isCol: res.stack.readBoolean(),
      ownerHash: res.stack.readBigNumber(),
      amount: res.stack.readBigNumber(),
      settledAt: res.stack.readNumber(),
      createdAt: res.stack.readNumber(),
    };
  }

  async getSettledArchiveCount(provider: ContractProvider): Promise<number> {
    const res = await provider.get('getSettledArchiveCount', []);
    return res.stack.readNumber();
  }

  async getSkimSeq(provider: ContractProvider): Promise<number> {
    const res = await provider.get('getSkimSeq', []);
    return res.stack.readNumber();
  }

  async getBadDebtPauseBaseline(provider: ContractProvider): Promise<bigint> {
    const res = await provider.get('getBadDebtPauseBaseline', []);
    return res.stack.readBigNumber();
  }

  async getJettonWallets(
    provider: ContractProvider
  ): Promise<{ loanJettonWallet: Address; colJettonWallet: Address; walletsLocked: boolean }> {
    const res = await provider.get('getJettonWallets', []);
    return {
      loanJettonWallet: res.stack.readAddress(),
      colJettonWallet: res.stack.readAddress(),
      walletsLocked: res.stack.readBoolean(),
    };
  }

  async getCapState(provider: ContractProvider): Promise<PoolCapState> {
    const res = await provider.get('getCapState', []);
    return {
      maxSupplyCap: res.stack.readBigNumber(),
      maxColCap: res.stack.readBigNumber(),
      sunsetMode: res.stack.readBoolean(),
    };
  }

  async getJettonLayouts(provider: ContractProvider): Promise<PoolJettonLayouts> {
    const res = await provider.get('getJettonLayouts', []);
    return {
      loanLayout: res.stack.readNumber(),
      colLayout: res.stack.readNumber(),
    };
  }

  async getSecurityGuards(provider: ContractProvider): Promise<PoolSecurityGuards> {
    const res = await provider.get('getSecurityGuards', []);
    return {
      maxPriceJumpBps: res.stack.readNumber(),
      anchorColPriceWad: res.stack.readBigNumber(),
      anchorLoanPriceWad: res.stack.readBigNumber(),
      maxSingleBorrow: res.stack.readBigNumber(),
      maxSingleWithdraw: res.stack.readBigNumber(),
      badDebtAutoPauseBps: res.stack.readNumber(),
    };
  }

  async getWithdrawableReserve(
    provider: ContractProvider
  ): Promise<{ withdrawable: bigint; minCushion: bigint }> {
    const res = await provider.get('getWithdrawableReserve', []);
    return {
      withdrawable: res.stack.readBigNumber(),
      minCushion: res.stack.readBigNumber(),
    };
  }
}
