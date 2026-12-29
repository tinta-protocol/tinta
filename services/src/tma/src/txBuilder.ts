/**
 * Aegis TON-PQ — exact 3-market transaction payload/BOC builder and
 * C1 Health-Factor simulator.
 *
 * Every user action maps to the canonical on-chain wire format from
 * `contracts/wrappers/IsolatedPool.ts`, `contracts/wrappers/UserPosition.ts`,
 * and `contracts/contracts/common/opcodes.tolk`:
 *
 *   - Supply            -> TEP-74 transfer + SUBOP_SUPPLY (0x01)
 *   - Deposit Collateral-> TEP-74 transfer + SUBOP_DEPOSIT_COL (0x02)
 *   - Repay             -> TEP-74 transfer + SUBOP_REPAY (0x03)
 *   - Borrow            -> OP_POS_BORROW (0xae100012) + WOTS sig + oracle proof ref
 *   - Withdraw Collateral -> OP_POS_WITHDRAW_COL (0xae100010) + WOTS sig
 *   - Withdraw Supply   -> OP_POS_WITHDRAW_SUP (0xae100011) + WOTS sig
 *   - Emergency Exit    -> OP_POS_EMERGENCY_EXIT (0xae100014) + WOTS sig
 *
 * All contract addresses are validated as Basechain (workchain 0); masterchain
 * (wc=-1) inputs are rejected. All health-factor math is exact bigint math
 * mirroring `services/src/liquidator/scanner.ts` and the on-chain C1 fix:
 *   effectiveColShares = colShares + pendingWdCol
 */

import './bufferShim';
import { Address, beginCell, Cell, contractAddress } from '@ton/core';
import { bytesToHexLower, sha256Bytes } from './pqKeystore';
import { canonicalizeTonAddress, resolveBasechainAddress } from './walletAdapter';
import { displayTokenSymbol } from './app/format';

export const WAD = 1_000_000_000_000_000_000n;
export const VIRTUAL_SHARES = 1_000_000n;
export const VIRTUAL_ASSETS = 1n;
export const HF_INFINITY_WAD = 10n ** 30n;
export const TON_MAINNET_NETWORK_ID = -239;
export const TON_TESTNET_NETWORK_ID = -3;
export const DEFAULT_NETWORK_ID = TON_MAINNET_NETWORK_ID;
export const DEFAULT_SIGNATURE_HEIGHT = 12;

export const OP_POOL_CLAIM_REFUND = 0xae300001;
export const OP_WTON_WRAP = 0xae600001;
export const OP_POS_INIT = 0xae100001;
export const OP_POS_ROTATE_ROOT = 0xae100013;

export const TX_OPCODES = {
  JETTON_TRANSFER: 0x0f8a7ea5,
  SUBOP_SUPPLY: 0x01,
  SUBOP_DEPOSIT_COL: 0x02,
  SUBOP_REPAY: 0x03,
  POS_WITHDRAW_COL: 0xae100010,
  POS_WITHDRAW_SUP: 0xae100011,
  POS_BORROW: 0xae100012,
  POS_ROTATE_ROOT: OP_POS_ROTATE_ROOT,
  POS_EMERGENCY_EXIT: 0xae100014,
  POOL_CLAIM_REFUND: OP_POOL_CLAIM_REFUND,
  WTON_WRAP: OP_WTON_WRAP,
} as const;

/** TON gas floors/attachments in nanoTON from `opcodes.tolk` + contract tests. */
export const TX_GAS = {
  MIN_STORAGE_RESERVE: 50_000_000n,
  JETTON_TRANSFER_GAS: 80_000_000n,
  MIN_OP_GAS_SUPPLY: 100_000_000n,
  MIN_OP_GAS_REP: 100_000_000n,
  MIN_OP_GAS_USER: 220_000_000n,
  MIN_OP_GAS_CONFIRM: 55_000_000n,
  MIN_OP_GAS_RETRY: 160_000_000n,
  JETTON_FORWARD_TON: 150_000_000n,
  JETTON_TOTAL_ATTACHED_TON: 250_000_000n,
  USER_OP_ATTACHED_TON: 400_000_000n,
  WTON_WRAP_GAS_RESERVE: 50_000_000n,
  WTON_INTERNAL_TRANSFER_GAS: 40_000_000n,
  CLAIM_REFUND_ATTACHED_TON: 150_000_000n,
  CLAIM_REFUND_GAS_FLOOR: 120_000_000n,
} as const;

export const MIN_OP_GAS_USER = TX_GAS.MIN_OP_GAS_USER;
export const JETTON_TRANSFER_GAS = TX_GAS.JETTON_TRANSFER_GAS;
export const MIN_OP_GAS_SUPPLY = TX_GAS.MIN_OP_GAS_SUPPLY;
export const MIN_OP_GAS_REP = TX_GAS.MIN_OP_GAS_REP;
export const WTON_WRAP_GAS_RESERVE = TX_GAS.WTON_WRAP_GAS_RESERVE;
export const WTON_INTERNAL_TRANSFER_GAS = TX_GAS.WTON_INTERNAL_TRANSFER_GAS;

export interface TxMarketConfig {
  marketId: number;
  name: string;
  colSymbol: string;
  loanSymbol: string;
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
  reserveFactorWad: bigint;
  uStarWad: bigint;
  dustLoanUnits: bigint;
  /** On-chain liquidation oracle age bound (seconds) for this market. */
  tMaxLiq: number;
  /** On-chain liquidation relative-sigma spread bound (WAD). */
  deltaMaxLiqWad: bigint;
}

export const TX_MARKETS: readonly TxMarketConfig[] = [
  {
    marketId: 0,
    name: 'TON / USDT',
    colSymbol: 'TON',
    loanSymbol: 'USDT',
    colDecimals: 9,
    loanDecimals: 6,
    colFeedId: 0,
    loanFeedId: 1,
    lltvWad: 770_000_000_000_000_000n,
    hfTargetWad: 1_050_000_000_000_000_000n,
    hfCritWad: 940_000_000_000_000_000n,
    lifMinWad: 1_030_000_000_000_000_000n,
    lifMaxWad: 1_100_000_000_000_000_000n,
    epsilonWad: 20_000_000_000_000_000n,
    phiLiqWad: 100_000_000_000_000_000n,
    reserveFactorWad: 100_000_000_000_000_000n,
    uStarWad: 850_000_000_000_000_000n,
    dustLoanUnits: 50_000_000n,
    tMaxLiq: 120,
    deltaMaxLiqWad: 20_000_000_000_000_000n,
  },
  {
    marketId: 1,
    name: 'tsTON / USDT',
    colSymbol: 'tsTON',
    loanSymbol: 'USDT',
    colDecimals: 9,
    loanDecimals: 6,
    colFeedId: 2,
    loanFeedId: 1,
    lltvWad: 750_000_000_000_000_000n,
    hfTargetWad: 1_050_000_000_000_000_000n,
    hfCritWad: 940_000_000_000_000_000n,
    lifMinWad: 1_030_000_000_000_000_000n,
    lifMaxWad: 1_100_000_000_000_000_000n,
    epsilonWad: 20_000_000_000_000_000n,
    phiLiqWad: 100_000_000_000_000_000n,
    reserveFactorWad: 100_000_000_000_000_000n,
    uStarWad: 880_000_000_000_000_000n,
    dustLoanUnits: 50_000_000n,
    tMaxLiq: 120,
    deltaMaxLiqWad: 15_000_000_000_000_000n,
  },
  {
    marketId: 2,
    name: 'tsTON / TON',
    colSymbol: 'tsTON',
    loanSymbol: 'TON',
    colDecimals: 9,
    loanDecimals: 9,
    colFeedId: 2,
    loanFeedId: 0,
    lltvWad: 940_000_000_000_000_000n,
    hfTargetWad: 1_030_000_000_000_000_000n,
    hfCritWad: 970_000_000_000_000_000n,
    lifMinWad: 1_010_000_000_000_000_000n,
    lifMaxWad: 1_040_000_000_000_000_000n,
    epsilonWad: 20_000_000_000_000_000n,
    phiLiqWad: 100_000_000_000_000_000n,
    reserveFactorWad: 50_000_000_000_000_000n,
    uStarWad: 920_000_000_000_000_000n,
    dustLoanUnits: 10_000_000_000n,
    tMaxLiq: 120,
    deltaMaxLiqWad: 10_000_000_000_000_000n,
  },
] as const;

export function getTxMarketConfig(marketId: number): TxMarketConfig {
  if (!Number.isInteger(marketId) || marketId < 0 || marketId > 2) {
    throw new RangeError(`Unknown marketId ${String(marketId)} (expected 0, 1 or 2)`);
  }
  const cfg = TX_MARKETS[marketId];
  if (!cfg) throw new RangeError(`Unknown marketId ${String(marketId)}`);
  return cfg;
}

function isNativeGramSymbol(symbol: string): boolean {
  const normalized = typeof symbol === 'string' ? symbol.trim().toUpperCase() : '';
  return normalized === 'TON' || normalized === 'GRAM';
}

export type TxAction =
  | 'supply'
  | 'deposit_col'
  | 'borrow'
  | 'repay'
  | 'withdraw_col'
  | 'withdraw_sup'
  | 'emergency_exit'
  | 'claim_refund'
  | 'wton_wrap';

export type UserAction = TxAction;

export type OneClickWtonSubOp = 'supply' | 'deposit_col' | 'repay';

export const TX_ACTIONS: readonly TxAction[] = [
  'supply',
  'deposit_col',
  'borrow',
  'repay',
  'withdraw_col',
  'withdraw_sup',
  'emergency_exit',
  'claim_refund',
  'wton_wrap',
] as const;

export const TX_ACTION_LABELS: Record<TxAction, string> = {
  supply: 'Supply',
  deposit_col: 'Deposit Collateral',
  borrow: 'Borrow',
  repay: 'Repay',
  withdraw_col: 'Withdraw Collateral',
  withdraw_sup: 'Withdraw Supply',
  emergency_exit: 'Emergency Exit',
  claim_refund: 'Claim Refund',
  wton_wrap: 'Wrap TON → wTON',
};

export function isJettonAction(action: TxAction): boolean {
  return action === 'supply' || action === 'deposit_col' || action === 'repay';
}

export function isShareAction(action: TxAction): boolean {
  return action === 'withdraw_col' || action === 'withdraw_sup' || action === 'emergency_exit';
}

export function isDirectPoolAction(action: TxAction): boolean {
  return action === 'claim_refund';
}

/**
 * Pure eligibility check for 1-click native GRAM -> wTON wrap + Pool deposit:
 *   - native GRAM collateral (colSymbol TON): deposit_col uses native GRAM
 *   - native GRAM loan (loanSymbol TON): supply and repay use native GRAM
 * Derived from the market config metadata so it stays identical for markets
 * 0/1/2 without hardcoding market ids.
 */
export function canUseOneClickWtonWrap(marketId: number, action: TxAction): boolean {
  if (!Number.isInteger(marketId)) return false;
  let market: TxMarketConfig;
  try {
    market = getTxMarketConfig(marketId);
  } catch {
    return false;
  }
  const colSymbol = market.colSymbol.trim().toUpperCase();
  const loanSymbol = market.loanSymbol.trim().toUpperCase();
  if (colSymbol === 'TON' || colSymbol === 'GRAM') return action === 'deposit_col';
  if (loanSymbol === 'TON' || loanSymbol === 'GRAM') {
    return action === 'supply' || action === 'repay';
  }
  return false;
}

export function actionRequiresPqSignature(action: TxAction): boolean {
  return (
    action === 'borrow' ||
    action === 'withdraw_col' ||
    action === 'withdraw_sup' ||
    action === 'emergency_exit'
  );
}

/**
 * Pure TON Connect chain guard for the legacy landing send paths: returns
 * true when the wallet reports no chain or a chain that differs from the
 * expected app network id (e.g. a Testnet -3 wallet on Mainnet -239).
 */
export function isTonConnectChainMismatch(opts: {
  connectedChain: string | null | undefined;
  expectedNetworkId: number;
}): boolean {
  if (!opts.connectedChain) return true;
  return opts.connectedChain !== String(opts.expectedNetworkId);
}

/** Expected off-chain PQ network id for the active UI/API network mode. */
export function expectedNetworkIdForMode(
  mode?: 'demo' | 'local' | 'mainnet' | 'testnet' | 'custom'
): number {
  return mode === 'testnet' ? TON_TESTNET_NETWORK_ID : TON_MAINNET_NETWORK_ID;
}

/**
 * Resolves the off-chain PQ network id. On-chain getPqState metadata is
 * authoritative only when it matches the active UI/network mode (testnet -3 /
 * mainnet -239); a stale or wrong-chain indexer value is ignored so the
 * transaction is built for the network selected in the app. Configured
 * values are likewise only accepted when consistent with the mode, or when
 * no mode is supplied (legacy callers). Legacy `custom`/`local` callers that
 * know an explicit `expectedMode` get the same strict chain guard instead of
 * silently falling back to Mainnet -239.
 */
export function resolveNetworkId(opts: {
  mode?: 'demo' | 'local' | 'mainnet' | 'testnet' | 'custom';
  expectedMode?: 'mainnet' | 'testnet' | null;
  onChainNetworkId?: number | null;
  configuredNetworkId?: number | null;
} = {}): number {
  const valid = (v: unknown): v is number =>
    typeof v === 'number' && Number.isInteger(v) && v >= -2147483648 && v <= 2147483647;
  const effectiveMode =
    opts.expectedMode === 'mainnet' || opts.expectedMode === 'testnet'
      ? opts.expectedMode
      : opts.mode;
  const expected = expectedNetworkIdForMode(effectiveMode);
  // Strict chain guard whenever an explicit mainnet/testnet network mode is
  // known, including custom/local callers that supply expectedMode. Legacy
  // local/custom/demo modes without expectedMode keep accepting valid
  // on-chain/configured ids (e.g. testnet -3) so root index.html works
  // against a testnet indexer.
  const strictMode =
    effectiveMode === 'mainnet' || effectiveMode === 'testnet';
  if (valid(opts.onChainNetworkId)) {
    if (!strictMode || opts.onChainNetworkId === expected) {
      return opts.onChainNetworkId;
    }
  }
  if (valid(opts.configuredNetworkId)) {
    if (!strictMode || opts.configuredNetworkId === expected) {
      return opts.configuredNetworkId;
    }
  }
  return expected;
}

/** CSPRNG 64-bit opId (never timestamp-derived); caller can exclude used ids. */
export function generateRandomOpId(excluded?: Set<bigint>): bigint {
  const cryptoObj = (globalThis as { crypto?: Crypto }).crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('CSPRNG crypto.getRandomValues is unavailable for opId generation');
  }
  for (let attempt = 0; attempt < 64; attempt++) {
    const bytes = new Uint8Array(8);
    cryptoObj.getRandomValues(bytes);
    let value = 0n;
    for (const b of bytes) value = (value << 8n) | BigInt(b);
    if (value === 0n) value = 1n;
    if (!excluded || !excluded.has(value)) return value;
  }
  throw new Error('Could not generate a unique CSPRNG opId');
}

export const nextUniqueOpId = generateRandomOpId;

// ---------------------------------------------------------------------------
// Low-level byte / hash helpers
// ---------------------------------------------------------------------------

function toTonBuffer(bytes: Uint8Array): Buffer {
  const Ctor = (globalThis as unknown as {
    Buffer?: { from(input: Uint8Array): Buffer };
  }).Buffer;
  if (!Ctor) throw new Error('Buffer runtime is unavailable');
  return Ctor.from(bytes);
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u8BE(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xff) {
    throw new RangeError(`uint8 out of range: ${value}`);
  }
  return new Uint8Array([value & 0xff]);
}

function u256BE(value: bigint): Uint8Array {
  if (value < 0n || value > (1n << 256n) - 1n) {
    throw new RangeError('uint256 out of range');
  }
  const out = new Uint8Array(32);
  let x = value;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function i8BE(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < -128 || value > 127) {
    throw new RangeError(`int8 out of range: ${value}`);
  }
  return new Uint8Array([value & 0xff]);
}

function u32BE(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`uint32 out of range: ${value}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function u64BE(value: bigint): Uint8Array {
  if (value < 0n || value > 0xffffffffffffffffn) {
    throw new RangeError('uint64 out of range');
  }
  const out = new Uint8Array(8);
  let x = value;
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function u128BE(value: bigint): Uint8Array {
  if (value < 0n || value > (1n << 128n) - 1n) {
    throw new RangeError('uint128 out of range');
  }
  const out = new Uint8Array(16);
  let x = value;
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function addressHashBytes(address: Address): Uint8Array {
  return Uint8Array.from(address.hash);
}

/**
 * Canonical WOTS+C-256 payload hash for `OP_POS_WITHDRAW_COL` and
 * `OP_POS_WITHDRAW_SUP` (matches `hashWithdrawColPayload` /
 * `hashWithdrawSupPayload` in `contracts/wrappers/UserPosition.ts`):
 *   SHA256(op:u32 || opId:u64 || shares:u128 || recipient_wc:i8 ||
 *          recipient_hash:256 || minAssetsOut:u128)
 */
export function computeWithdrawPayloadHash(params: {
  kind: 'withdraw_col' | 'withdraw_sup';
  opId: bigint;
  shares: bigint;
  recipient: Address;
  minAssetsOut: bigint;
}): Uint8Array {
  const op = params.kind === 'withdraw_col' ? TX_OPCODES.POS_WITHDRAW_COL : TX_OPCODES.POS_WITHDRAW_SUP;
  return sha256Bytes(
    concatBytes([
      u32BE(op),
      u64BE(params.opId),
      u128BE(params.shares),
      i8BE(params.recipient.workChain),
      addressHashBytes(params.recipient),
      u128BE(params.minAssetsOut),
    ])
  );
}

/**
 * Canonical WOTS+C-256 payload hash for `OP_POS_BORROW`:
 *   SHA256(op:u32 || opId:u64 || amount:u128 || recipient_wc:i8 ||
 *          recipient_hash:256 || maxDebtShares:u128)
 */
export function computeBorrowPayloadHash(params: {
  opId: bigint;
  amount: bigint;
  recipient: Address;
  maxDebtShares: bigint;
}): Uint8Array {
  return sha256Bytes(
    concatBytes([
      u32BE(TX_OPCODES.POS_BORROW),
      u64BE(params.opId),
      u128BE(params.amount),
      i8BE(params.recipient.workChain),
      addressHashBytes(params.recipient),
      u128BE(params.maxDebtShares),
    ])
  );
}

/**
 * Canonical WOTS+C-256 payload hash for `OP_POS_EMERGENCY_EXIT`:
 *   SHA256(op:u32 || opId:u64 || isCol:u8 || shares:u128 ||
 *          recipient_wc:i8 || recipient_hash:256 || minAssetsOut:u128)
 */
export function computeEmergencyExitPayloadHash(params: {
  opId: bigint;
  isCol: boolean;
  shares: bigint;
  recipient: Address;
  minAssetsOut: bigint;
}): Uint8Array {
  return sha256Bytes(
    concatBytes([
      u32BE(TX_OPCODES.POS_EMERGENCY_EXIT),
      u64BE(params.opId),
      u8BE(params.isCol ? 1 : 0),
      u128BE(params.shares),
      i8BE(params.recipient.workChain),
      addressHashBytes(params.recipient),
      u128BE(params.minAssetsOut),
    ])
  );
}

// ---------------------------------------------------------------------------
// WOTS+C signature cell packing (matches contracts/wrappers/WotsC256.ts)
// ---------------------------------------------------------------------------

export interface WotsSignatureInput {
  leafIdx?: number;
  validUntil?: number;
  counter: number;
  chains: Uint8Array[]; // 136 x 32 bytes
  authPath: Uint8Array[]; // height x 32 bytes
}

function normalizeBytes32(value: unknown, field: string): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) throw new RangeError(`${field} must be exactly 32 bytes`);
    return value;
  }
  if (ArrayBuffer.isView(value)) {
    const view = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    if (view.length !== 32) throw new RangeError(`${field} must be exactly 32 bytes`);
    return view;
  }
  throw new TypeError(`${field} must be a 32-byte Uint8Array`);
}

export function packWotsSignatureCell(sig: WotsSignatureInput): Cell {
  if (!sig || typeof sig !== 'object') {
    throw new TypeError('WOTS signature is required');
  }
  if (typeof sig.counter !== 'number' || !Number.isInteger(sig.counter) || sig.counter < 0 || sig.counter > 0xffffffff) {
    throw new RangeError('WOTS signature counter must be a uint32');
  }
  if (!Array.isArray(sig.chains) || sig.chains.length !== 136) {
    throw new RangeError('WOTS signature requires exactly 136 chains');
  }
  if (!Array.isArray(sig.authPath)) {
    throw new TypeError('WOTS signature authPath must be an array');
  }
  const chains = sig.chains.map((c, i) => normalizeBytes32(c, `chains[${i}]`));
  const authPath = sig.authPath.map((p, i) => normalizeBytes32(p, `authPath[${i}]`));

  // 46-cell linear hash chain: cell 45 has 1 chain value; cells 0..44 hold 3 + ref.
  let chainCell = beginCell().storeBuffer(toTonBuffer(chains[135])).endCell();
  for (let c = 44; c >= 0; c--) {
    chainCell = beginCell()
      .storeBuffer(toTonBuffer(chains[3 * c]))
      .storeBuffer(toTonBuffer(chains[3 * c + 1]))
      .storeBuffer(toTonBuffer(chains[3 * c + 2]))
      .storeRef(chainCell)
      .endCell();
  }

  const authGroups: Uint8Array[][] = [];
  for (let i = 0; i < authPath.length; i += 3) {
    authGroups.push(authPath.slice(i, i + 3));
  }
  let authCell: Cell | null = null;
  for (let g = authGroups.length - 1; g >= 0; g--) {
    const b = beginCell();
    for (const sibling of authGroups[g]) {
      b.storeBuffer(toTonBuffer(sibling));
    }
    if (authCell) b.storeRef(authCell);
    authCell = b.endCell();
  }

  const root = beginCell().storeUint(sig.counter, 32).storeRef(chainCell);
  if (authCell) root.storeRef(authCell);
  return root.endCell();
}

// ---------------------------------------------------------------------------
// Transaction builder
// ---------------------------------------------------------------------------

export type AddressInput = Address | string;

export interface BuildTransactionParams {
  marketId: number;
  action: TxAction;
  opId: bigint;
  /** Token smallest units for supply/deposit_col/borrow/repay; for withdraw/exit
   *  actions `shares` is preferred, falling back to `amount` as raw shares. */
  amount: bigint;
  shares?: bigint;
  owner: AddressInput;
  recipient?: AddressInput;
  poolAddress?: AddressInput;
  userPositionAddress?: AddressInput;
  minAssetsOut?: bigint;
  maxDebtShares?: bigint;
  leafIdx?: number;
  validUntil?: number;
  signature?: WotsSignatureInput | null;
  signatureHeight?: number;
  oracleDualProof?: Cell | null;
  isCol?: boolean;
  workchain?: number;
  networkId?: number;
  /** Must be true for unsigned preview builds of PQ actions; broadcast-ready
   *  PQ actions require explicit leafIdx + future validUntil (SIM-L1). */
  preview?: boolean;
  /** Explicit user TEP-74 jetton wallet override (TON Connect Send target). */
  userJettonWalletAddress?: AddressInput;
  /** Optional jetton metadata for deriving the user jetton wallet address. */
  jettonMasterAddress?: AddressInput;
  jettonMaster?: AddressInput;
  jettonMasterAddr?: AddressInput;
  jettonWalletCode?: Cell | Uint8Array | string;
  jettonWalletCodeBase64?: string;
  jettonLayout?: number;
  jettonHasSilentBounceFlag?: boolean;
  /** wTON wrapper master (ProtocolRegistry.wtonMasterAddr or explicit). */
  wtonMasterAddress?: AddressInput;
  wtonMasterAddr?: AddressInput;
  forwardTonAmount?: bigint;
  forwardPayload?: Cell | null;
  /** One-click Market 0 collateral deposit: mint to Pool + SUBOP_DEPOSIT_COL notification. */
  oneClickDepositCol?: boolean;
  /** One-click native GRAM wrap + Pool deposit for any eligible market/action:
   *  mint to Pool + SUBOP_SUPPLY / SUBOP_DEPOSIT_COL / SUBOP_REPAY notification. */
  oneClickWtonSubOp?: OneClickWtonSubOp | null;
}

export interface BuiltTxBreakdownItem {
  label: string;
  value: string;
}

export interface BuiltPqMessage {
  workchain: number;
  contractAddr: Uint8Array;
  contractAddrHex: string;
  networkId: number;
  leafIdx: number;
  validUntil: number;
  payloadHash: Uint8Array;
  payloadHashHex: string;
}

export interface BuiltTransaction {
  action: TxAction;
  actionLabel: string;
  marketId: number;
  marketName: string;
  opcode: number;
  opcodeHex: string;
  subOp: number | null;
  subOpHex: string | null;
  opId: bigint;
  payloadCell: Cell;
  cell: Cell;
  payloadHash: Uint8Array;
  payloadHashHex: string;
  bocHex: string;
  bocBase64: string;
  attachedTonNano: bigint;
  attachedTon: string;
  gasFloorNano: bigint;
  gasFloor: string;
  requiresPqSignature: boolean;
  signed: boolean;
  /** True only for explicit `preview: true` unsigned preview builds. */
  isPreview: boolean;
  breakdown: BuiltTxBreakdownItem[];
  pqMessage: BuiltPqMessage | null;
  owner: Address;
  recipient: Address;
  poolAddress: Address | null;
  userPositionAddress: Address | null;
  userJettonWalletAddress: Address | null;
  wtonMasterAddress: Address | null;
  oneClickDepositCol: boolean;
  oneClickWtonSubOp: OneClickWtonSubOp | null;
  /** Address TON Connect Send must deliver the message to (never the Pool
   *  contract for TEP-74 jetton actions). */
  destinationAddress: Address | null;
  amount: bigint | null;
  /** Asset-denominated amount for share actions (withdraw_col / withdraw_sup / emergency_exit). */
  assetAmount?: bigint | null;
  shares: bigint | null;
  leafIdx: number | null;
  validUntil: number | null;
  isCol: boolean | null;
  oracleProofPlaceholder: boolean;
}

function deterministicAddress(tag: number, marketId: number): Address {
  const bytes = new Uint8Array(32);
  bytes[0] = tag;
  bytes[31] = marketId;
  return new Address(0, toTonBuffer(bytes));
}

export function getDefaultPoolAddress(marketId: number): Address {
  getTxMarketConfig(marketId);
  return deterministicAddress(0xa0, marketId);
}

export function getDefaultUserPositionAddress(marketId: number): Address {
  getTxMarketConfig(marketId);
  return deterministicAddress(0xb0, marketId);
}

export function isDeterministicUserPositionPlaceholder(
  input: AddressInput | null | undefined,
  marketId?: number
): boolean {
  if (input === null || input === undefined) return false;
  try {
    const addr =
      input instanceof Address ? input : resolveBasechainAddress(input, 'userPositionAddress');
    if (addr.workChain !== 0) return false;
    const hex = addr.hash.toString('hex');
    if (marketId !== undefined) return addr.equals(getDefaultUserPositionAddress(marketId));
    return /^b0(0{60})[0-9a-f]{2}$/.test(hex);
  } catch {
    return false;
  }
}

const PLACEHOLDER_REPEATED_BYTE_HEX = new Set([
  '00',
  'a0',
  'a1',
  'a2',
  'a3',
  'a4',
  'aa',
  'b0',
  'b1',
  'b2',
  'c0',
  'c1',
  'c2',
  'cc',
  'd0',
  'd1',
  'd2',
]);

/**
 * True for null/undefined/empty/malformed addresses and known deterministic
 * placeholder/demo raw addresses (0xa0/0xb0 zero-padded txBuilder defaults,
 * all-zero, and repeated-byte demo fixtures such as 0:b0b0…, 0:aaaa…, 0:cccc…).
 * Real deployed Basechain addresses return false.
 */
export function isPlaceholderAddress(address: string | null | undefined): boolean {
  if (typeof address !== 'string') return true;
  const trimmed = address.trim();
  if (trimmed.length === 0) return true;
  let raw: string;
  try {
    raw = canonicalizeTonAddress(trimmed).raw.toLowerCase();
  } catch {
    return true;
  }
  const hex = raw.slice(2);
  if (!/^[0-9a-f]{64}$/.test(hex)) return true;
  if (/^0{64}$/.test(hex)) return true;
  // Deterministic txBuilder pool/UserPosition placeholders:
  // 0xa0/0xb0 + 60 zero hex chars + marketId byte.
  if (/^[ab]0(0{60})[0-9a-f]{2}$/.test(hex)) return true;
  // Repeated-byte demo/placeholder fixtures (e.g. 0:b0b0…, 0:aaaa…, 0:cccc…).
  const byte = hex.slice(0, 2);
  if (PLACEHOLDER_REPEATED_BYTE_HEX.has(byte) && hex === byte.repeat(32)) return true;
  return false;
}

export interface BuildPosInitTxParams {
  userPositionAddress: AddressInput;
  opId: bigint;
  xmssRootHex: string;
  pkSeedHex: string;
  height: number;
  networkId: number;
  tep911BackupHashHex?: string | null;
  attachedTonNano?: bigint;
}

export interface BuiltPosInitTx {
  destinationAddress: string;
  attachedTonNano: bigint;
  payloadCell: Cell;
  payloadBocBase64: string;
  networkId: number;
  opId: bigint;
  xmssRootHex: string;
  height: number;
}

function parseStrictHex256(value: string, field: string): { hex: string; bigint: bigint } {
  if (typeof value !== 'string') {
    throw new TypeError(`${field} must be a 64-character hex string`);
  }
  const trimmed = value.trim();
  const withoutPrefix =
    trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
  if (!/^[0-9a-fA-F]{64}$/.test(withoutPrefix)) {
    throw new RangeError(`${field} must be exactly 64 hex characters (32 bytes)`);
  }
  const hex = withoutPrefix.toLowerCase();
  return { hex, bigint: BigInt(`0x${hex}`) };
}

/**
 * Builds the exact `OP_POS_INIT` (0xae100001) payload matching
 * `contracts/wrappers/UserPosition.ts::packPosInit` and
 * `contracts/contracts/user_position.tolk`:
 *   op:u32 || opId:u64 || xmssRoot:u256 || pkSeed:u256 || height:u8 ||
 *   networkId:i32 || tep911BackupHash:u256
 */
export function buildPosInitTx(params: BuildPosInitTxParams): BuiltPosInitTx {
  if (!params || typeof params !== 'object') {
    throw new TypeError('buildPosInitTx expects a parameters object');
  }
  const userPosition = resolveBasechainAddress(params.userPositionAddress, 'userPositionAddress');
  if (userPosition.workChain !== 0) {
    throw new RangeError('userPositionAddress must be a Basechain (workchain 0) address');
  }
  if (isPlaceholderAddress(userPosition.toRawString())) {
    throw new RangeError(
      'userPositionAddress must be a real deployed Basechain address (placeholder addresses are rejected)'
    );
  }
  if (typeof params.opId !== 'bigint') {
    throw new TypeError('opId must be a bigint');
  }
  if (params.opId < 0n || params.opId > 0xffffffffffffffffn) {
    throw new RangeError('opId must be a uint64 (0 <= opId <= 2^64-1)');
  }
  const xmssRoot = parseStrictHex256(params.xmssRootHex, 'xmssRootHex');
  const pkSeed = parseStrictHex256(params.pkSeedHex, 'pkSeedHex');
  const rawBackup = params.tep911BackupHashHex;
  let tep911BackupHash = 0n;
  if (rawBackup !== undefined && rawBackup !== null && String(rawBackup).trim() !== '') {
    tep911BackupHash = parseStrictHex256(rawBackup, 'tep911BackupHashHex').bigint;
  }
  if (
    typeof params.height !== 'number' ||
    !Number.isInteger(params.height) ||
    params.height < 2 ||
    params.height > 16
  ) {
    throw new RangeError('height must be an integer in [2, 16]');
  }
  if (
    typeof params.networkId !== 'number' ||
    !Number.isInteger(params.networkId) ||
    params.networkId < -2147483648 ||
    params.networkId > 2147483647
  ) {
    throw new RangeError('networkId must be an int32');
  }
  const attachedTonNano = params.attachedTonNano ?? 50_000_000n;
  if (typeof attachedTonNano !== 'bigint' || attachedTonNano <= 0n) {
    throw new RangeError('attachedTonNano must be a positive bigint');
  }
  const payloadCell = beginCell()
    .storeUint(OP_POS_INIT, 32)
    .storeUint(params.opId, 64)
    .storeUint(xmssRoot.bigint, 256)
    .storeUint(pkSeed.bigint, 256)
    .storeUint(params.height, 8)
    .storeInt(params.networkId, 32)
    .storeUint(tep911BackupHash, 256)
    .endCell();
  return {
    destinationAddress: userPosition.toString({ bounceable: true, urlSafe: true }),
    attachedTonNano,
    payloadCell,
    payloadBocBase64: payloadCell.toBoc().toString('base64'),
    networkId: params.networkId,
    opId: params.opId,
    xmssRootHex: xmssRoot.hex,
    height: params.height,
  };
}

export interface BuildPosRotateRootPayloadHashParams {
  opId: bigint;
  newXmssRootHex: string;
  newPkSeedHex: string;
  newHeight: number;
  newTep911BackupHashHex?: string | null;
}

/**
 * Canonical WOTS+C-256 payload hash for `OP_POS_ROTATE_ROOT` (0xae100013),
 * matching `contracts/contracts/user_position.tolk::sha256_1b_u` and
 * `contracts/wrappers/UserPosition.ts::hashRotateRootPayload` (exact 872-bit
 * SHA-256, no cell descriptors):
 *   SHA256(op:u32 || opId:u64 || newXmssRoot:u256 || newPkSeed:u256 ||
 *          newHeight:u8 || newTep911BackupHash:u256)
 */
export function buildPosRotateRootPayloadHash(
  params: BuildPosRotateRootPayloadHashParams
): Uint8Array {
  if (!params || typeof params !== 'object') {
    throw new TypeError('buildPosRotateRootPayloadHash expects a parameters object');
  }
  if (typeof params.opId !== 'bigint' || params.opId < 0n || params.opId > 0xffffffffffffffffn) {
    throw new RangeError('opId must be a uint64 (0 <= opId <= 2^64-1)');
  }
  const newXmssRoot = parseStrictHex256(params.newXmssRootHex, 'newXmssRootHex');
  const newPkSeed = parseStrictHex256(params.newPkSeedHex, 'newPkSeedHex');
  if (newXmssRoot.bigint === 0n) {
    throw new RangeError('newXmssRootHex must be non-zero');
  }
  if (newPkSeed.bigint === 0n) {
    throw new RangeError('newPkSeedHex must be non-zero');
  }
  if (
    typeof params.newHeight !== 'number' ||
    !Number.isInteger(params.newHeight) ||
    params.newHeight < 2 ||
    params.newHeight > 16
  ) {
    throw new RangeError('newHeight must be an integer in [2, 16]');
  }
  let newTep911BackupHash = 0n;
  const rawBackup = params.newTep911BackupHashHex;
  if (rawBackup !== undefined && rawBackup !== null && String(rawBackup).trim() !== '') {
    newTep911BackupHash = parseStrictHex256(rawBackup, 'newTep911BackupHashHex').bigint;
  }
  return sha256Bytes(
    concatBytes([
      u32BE(OP_POS_ROTATE_ROOT),
      u64BE(params.opId),
      u256BE(newXmssRoot.bigint),
      u256BE(newPkSeed.bigint),
      u8BE(params.newHeight),
      u256BE(newTep911BackupHash),
    ])
  );
}

export interface PosRotateRootMetadata {
  opId?: bigint;
  newXmssRootHex?: string;
  newPkSeedHex?: string;
  newHeight?: number;
  newTep911BackupHashHex?: string | null;
  leafIdx?: number;
  validUntil?: number;
  expectedOpId?: bigint;
  expectedNewXmssRootHex?: string;
  expectedNewPkSeedHex?: string;
  expectedNewHeight?: number;
  expectedNewTep911BackupHashHex?: string | null;
  expectedLeafIdx?: number;
  expectedValidUntil?: number;
}

export interface BuildPosRotateRootTxParams extends BuildPosRotateRootPayloadHashParams {
  userPositionAddress: AddressInput;
  currentXmssRootHex?: string | null;
  currentPkSeedHex?: string | null;
  leafIdx: number;
  validUntil: number;
  nowSec?: number;
  currentHeight?: number;
  sigCell: Cell;
  attachedTonNano?: bigint;
  /** Optional metadata that must exactly match the built payload fields. */
  metadata?: PosRotateRootMetadata | null;
  /** Optional signature metadata that must exactly match leafIdx/validUntil. */
  signatureMetadata?: {
    leafIdx?: number;
    validUntil?: number;
  } | null;
  /** Optional signature object whose leafIdx/validUntil metadata must match. */
  signature?: {
    leafIdx?: number;
    validUntil?: number;
  } | null;
}

export interface BuiltPosRotateRootTx {
  destinationAddress: string;
  attachedTonNano: bigint;
  payloadCell: Cell;
  payloadBocBase64: string;
  payloadHash: Uint8Array;
  payloadHashHex: string;
  opId: bigint;
  newXmssRootHex: string;
  newPkSeedHex: string;
  newHeight: number;
  leafIdx: number;
  validUntil: number;
}

/**
 * Builds the exact `OP_POS_ROTATE_ROOT` (0xae100013) internal message matching
 * `contracts/wrappers/UserPosition.ts::packPosRotateRoot` and
 * `contracts/contracts/user_position.tolk`.
 */
export function buildPosRotateRootTx(
  params: BuildPosRotateRootTxParams
): BuiltPosRotateRootTx {
  if (!params || typeof params !== 'object') {
    throw new TypeError('buildPosRotateRootTx expects a parameters object');
  }
  const userPosition = resolveBasechainAddress(params.userPositionAddress, 'userPositionAddress');
  if (userPosition.workChain !== 0) {
    throw new RangeError('userPositionAddress must be a Basechain (workchain 0) address');
  }
  if (isPlaceholderAddress(userPosition.toRawString())) {
    throw new RangeError(
      'userPositionAddress must be a real deployed Basechain address (placeholder addresses are rejected)'
    );
  }
  const newXmssRoot = parseStrictHex256(params.newXmssRootHex, 'newXmssRootHex');
  const newPkSeed = parseStrictHex256(params.newPkSeedHex, 'newPkSeedHex');
  if (newXmssRoot.bigint === 0n) {
    throw new RangeError('newXmssRootHex must be non-zero');
  }
  if (newPkSeed.bigint === 0n) {
    throw new RangeError('newPkSeedHex must be non-zero');
  }
  const rawCurrent = params.currentXmssRootHex;
  if (
    rawCurrent !== undefined &&
    rawCurrent !== null &&
    typeof rawCurrent !== 'string'
  ) {
    throw new TypeError('currentXmssRootHex must be a hex string when provided');
  }
  if (typeof rawCurrent === 'string' && rawCurrent.trim().length > 0) {
    const currentRoot = parseStrictHex256(rawCurrent, 'currentXmssRootHex');
    if (newXmssRoot.bigint === currentRoot.bigint) {
      throw new RangeError('newXmssRootHex must differ from currentXmssRootHex');
    }
  }
  const rawCurrentPkSeed = params.currentPkSeedHex;
  if (
    rawCurrentPkSeed !== undefined &&
    rawCurrentPkSeed !== null &&
    typeof rawCurrentPkSeed !== 'string'
  ) {
    throw new TypeError('currentPkSeedHex must be a hex string when provided');
  }
  if (typeof rawCurrentPkSeed === 'string' && rawCurrentPkSeed.trim().length > 0) {
    const currentPkSeed = parseStrictHex256(rawCurrentPkSeed, 'currentPkSeedHex');
    if (newPkSeed.bigint === currentPkSeed.bigint) {
      throw new RangeError('newPkSeedHex must differ from currentPkSeedHex');
    }
  }
  if (
    typeof params.leafIdx !== 'number' ||
    !Number.isInteger(params.leafIdx) ||
    params.leafIdx < 0 ||
    params.leafIdx > 0xffffffff
  ) {
    throw new RangeError('leafIdx must be a uint32');
  }
  if (params.currentHeight !== undefined) {
    if (
      typeof params.currentHeight !== 'number' ||
      !Number.isInteger(params.currentHeight) ||
      params.currentHeight < 2 ||
      params.currentHeight > 16
    ) {
      throw new RangeError('currentHeight must be an integer in [2, 16]');
    }
    if (params.leafIdx >= 1 << params.currentHeight) {
      throw new RangeError(
        `leafIdx must be less than ${1 << params.currentHeight} for currentHeight ${params.currentHeight}`
      );
    }
  }
  if (
    typeof params.validUntil !== 'number' ||
    !Number.isInteger(params.validUntil) ||
    params.validUntil <= 0 ||
    params.validUntil > 0xffffffff
  ) {
    throw new RangeError('validUntil must be a positive uint32');
  }
  if (params.nowSec !== undefined) {
    if (
      typeof params.nowSec !== 'number' ||
      !Number.isInteger(params.nowSec) ||
      params.nowSec < 0 ||
      params.nowSec > 0xffffffff
    ) {
      throw new RangeError('nowSec must be an integer in [0, 0xffffffff]');
    }
    if (params.validUntil <= params.nowSec) {
      throw new RangeError('validUntil must be greater than nowSec');
    }
  }
  if (!(params.sigCell instanceof Cell)) {
    throw new TypeError('sigCell must be a @ton/core Cell');
  }
  if (params.sigCell.bits.length === 0 && params.sigCell.refs.length === 0) {
    throw new RangeError('sigCell must not be an empty Cell');
  }
  if (params.metadata !== undefined && params.metadata !== null) {
    const meta = params.metadata;
    if (typeof meta !== 'object') {
      throw new TypeError('metadata must be an object when provided');
    }
    const metaOpId = meta.opId ?? meta.expectedOpId;
    if (metaOpId !== undefined && metaOpId !== params.opId) {
      throw new RangeError('metadata.opId does not match opId');
    }
    const metaRootHex = meta.newXmssRootHex ?? meta.expectedNewXmssRootHex;
    if (metaRootHex !== undefined) {
      const metaRoot = parseStrictHex256(metaRootHex, 'metadata.newXmssRootHex');
      if (metaRoot.bigint !== newXmssRoot.bigint) {
        throw new RangeError('metadata.newXmssRootHex does not match newXmssRootHex');
      }
    }
    const metaSeedHex = meta.newPkSeedHex ?? meta.expectedNewPkSeedHex;
    if (metaSeedHex !== undefined) {
      const metaSeed = parseStrictHex256(metaSeedHex, 'metadata.newPkSeedHex');
      if (metaSeed.bigint !== newPkSeed.bigint) {
        throw new RangeError('metadata.newPkSeedHex does not match newPkSeedHex');
      }
    }
    const metaHeight = meta.newHeight ?? meta.expectedNewHeight;
    if (metaHeight !== undefined && metaHeight !== params.newHeight) {
      throw new RangeError('metadata.newHeight does not match newHeight');
    }
    if (
      meta.newTep911BackupHashHex !== undefined ||
      meta.expectedNewTep911BackupHashHex !== undefined
    ) {
      const metaBackupHex =
        meta.newTep911BackupHashHex !== undefined
          ? meta.newTep911BackupHashHex
          : meta.expectedNewTep911BackupHashHex;
      let metaBackup = 0n;
      if (metaBackupHex !== null && typeof metaBackupHex !== 'string') {
        throw new TypeError('metadata.newTep911BackupHashHex must be a hex string or null');
      }
      if (typeof metaBackupHex === 'string' && metaBackupHex.trim().length > 0) {
        metaBackup = parseStrictHex256(
          metaBackupHex,
          'metadata.newTep911BackupHashHex'
        ).bigint;
      }
      let expectedBackup = 0n;
      const rawExpected = params.newTep911BackupHashHex;
      if (typeof rawExpected === 'string' && rawExpected.trim().length > 0) {
        expectedBackup = parseStrictHex256(
          rawExpected,
          'newTep911BackupHashHex'
        ).bigint;
      }
      if (metaBackup !== expectedBackup) {
        throw new RangeError(
          'metadata.newTep911BackupHashHex does not match newTep911BackupHashHex'
        );
      }
    }
    const metaLeafIdx = meta.leafIdx ?? meta.expectedLeafIdx;
    if (metaLeafIdx !== undefined && metaLeafIdx !== params.leafIdx) {
      throw new RangeError('metadata.leafIdx does not match leafIdx');
    }
    const metaValidUntil = meta.validUntil ?? meta.expectedValidUntil;
    if (metaValidUntil !== undefined && metaValidUntil !== params.validUntil) {
      throw new RangeError('metadata.validUntil does not match validUntil');
    }
  }
  const signatureMetadata =
    params.signatureMetadata === undefined || params.signatureMetadata === null
      ? params.signature
      : params.signatureMetadata;
  if (signatureMetadata !== undefined && signatureMetadata !== null) {
    const meta = signatureMetadata;
    if (typeof meta !== 'object') {
      throw new TypeError('signatureMetadata must be an object when provided');
    }
    if (
      meta.leafIdx !== undefined &&
      (typeof meta.leafIdx !== 'number' ||
        !Number.isInteger(meta.leafIdx) ||
        meta.leafIdx !== params.leafIdx)
    ) {
      throw new RangeError('signatureMetadata.leafIdx must match leafIdx');
    }
    if (
      meta.validUntil !== undefined &&
      (typeof meta.validUntil !== 'number' ||
        !Number.isInteger(meta.validUntil) ||
        meta.validUntil !== params.validUntil)
    ) {
      throw new RangeError('signatureMetadata.validUntil must match validUntil');
    }
  }
  const attachedTonNano = params.attachedTonNano ?? TX_GAS.USER_OP_ATTACHED_TON;
  if (typeof attachedTonNano !== 'bigint' || attachedTonNano < MIN_OP_GAS_USER) {
    throw new RangeError(`attachedTonNano must be >= MIN_OP_GAS_USER (${MIN_OP_GAS_USER})`);
  }
  let newTep911BackupHash = 0n;
  const rawBackup = params.newTep911BackupHashHex;
  if (rawBackup !== undefined && rawBackup !== null && String(rawBackup).trim() !== '') {
    newTep911BackupHash = parseStrictHex256(rawBackup, 'newTep911BackupHashHex').bigint;
  }
  const payloadHash = buildPosRotateRootPayloadHash(params);
  const payloadCell = beginCell()
    .storeUint(OP_POS_ROTATE_ROOT, 32)
    .storeUint(params.opId, 64)
    .storeUint(newXmssRoot.bigint, 256)
    .storeUint(newPkSeed.bigint, 256)
    .storeUint(params.newHeight, 8)
    .storeUint(newTep911BackupHash, 256)
    .storeUint(params.leafIdx, 32)
    .storeUint(params.validUntil, 32)
    .storeRef(params.sigCell)
    .endCell();
  return {
    destinationAddress: userPosition.toString({ bounceable: true, urlSafe: true }),
    attachedTonNano,
    payloadCell,
    payloadBocBase64: payloadCell.toBoc().toString('base64'),
    payloadHash,
    payloadHashHex: bytesToHexLower(payloadHash),
    opId: params.opId,
    newXmssRootHex: newXmssRoot.hex,
    newPkSeedHex: newPkSeed.hex,
    newHeight: params.newHeight,
    leafIdx: params.leafIdx,
    validUntil: params.validUntil,
  };
}

function normalizeJettonWalletCode(input: Cell | Uint8Array | string): Cell {
  if (input instanceof Cell) return input;
  let bytes: Uint8Array;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (trimmed.length === 0) throw new RangeError('jettonWalletCode must not be empty');
    const hexCandidate = trimmed.startsWith('0x') || trimmed.startsWith('0X')
      ? trimmed.slice(2)
      : trimmed;
    const tryHex =
      /^[0-9a-fA-F]+$/.test(hexCandidate) && hexCandidate.length % 2 === 0
        ? (() => {
            try {
              return Uint8Array.from(Buffer.from(hexCandidate, 'hex'));
            } catch {
              return null;
            }
          })()
        : null;
    let decoded: Uint8Array | null = null;
    if (tryHex && tryHex.length >= 4 && tryHex[0] === 0xb5 && tryHex[1] === 0xee) {
      decoded = tryHex;
    } else {
      try {
        const b64 = Buffer.from(trimmed, 'base64');
        if (b64.length >= 4 && b64[0] === 0xb5 && b64[1] === 0xee) decoded = b64;
      } catch {
        decoded = null;
      }
      if (!decoded) {
        try {
          const b64u = Buffer.from(trimmed, 'base64url');
          if (b64u.length >= 4 && b64u[0] === 0xb5 && b64u[1] === 0xee) decoded = b64u;
        } catch {
          decoded = null;
        }
      }
      if (!decoded) decoded = tryHex;
    }
    if (!decoded || decoded.length < 4) {
      throw new RangeError('jettonWalletCode must be a base64 or hex BOC of a wallet code cell');
    }
    bytes = decoded;
  } else if (input instanceof Uint8Array) {
    bytes = input;
  } else {
    throw new TypeError('jettonWalletCode must be a Cell, Uint8Array or BOC string');
  }
  const cells = Cell.fromBoc(toTonBuffer(bytes));
  if (cells.length !== 1) {
    throw new RangeError('jettonWalletCode BOC must contain exactly one code cell');
  }
  return cells[0];
}

/**
 * Derives the deterministic jetton wallet address matching
 * `contracts/wrappers/IsolatedPool.ts::deriveJettonWalletAddress`
 * (`calcExpectedJettonWallet`):
 *   layout 1 (TON USDT Jetton v2): status uint4=0, balance coins=0, owner, master (no code ref)
 *   layout 0 (standard TEP-74): balance coins=0, owner, master,
 *             [optional silentBounceMode bool], ref walletCode
 */
export function deriveUserJettonWalletAddress(params: {
  owner: AddressInput;
  master: AddressInput;
  walletCode: Cell | Uint8Array | string;
  layout?: number;
  hasSilentBounceFlag?: boolean;
  silentBounceMode?: boolean;
  workchain?: number;
}): Address {
  if (!params || typeof params !== 'object') {
    throw new TypeError('deriveUserJettonWalletAddress expects a parameters object');
  }
  const owner = resolveBasechainAddress(params.owner, 'owner');
  const master = resolveBasechainAddress(params.master, 'jettonMasterAddress');
  const walletCode = normalizeJettonWalletCode(params.walletCode);
  const layout = params.layout ?? 0;
  if (!Number.isInteger(layout) || (layout !== 0 && layout !== 1)) {
    throw new RangeError('jetton layout must be 0 (TEP-74) or 1 (Jetton v2)');
  }
  const workchain = params.workchain ?? 0;
  if (workchain !== 0) {
    throw new RangeError('jetton wallet derivation only supports Basechain (workchain 0)');
  }
  const data = beginCell();
  if (layout === 1) {
    data.storeUint(0, 4).storeCoins(0n).storeAddress(owner).storeAddress(master);
  } else {
    data.storeCoins(0n).storeAddress(owner).storeAddress(master);
    if (params.hasSilentBounceFlag ?? params.silentBounceMode ?? false) {
      data.storeBit(false);
    }
    data.storeRef(walletCode);
  }
  return contractAddress(workchain, { code: walletCode, data: data.endCell() });
}

export function buildJettonForwardPayload(
  subOp: number,
  opId: bigint,
  target: AddressInput
): Cell {
  if (!Number.isInteger(subOp) || subOp < 1 || subOp > 0xff) {
    throw new RangeError('subOp must be an 8-bit sub-opcode');
  }
  const targetAddr = resolveBasechainAddress(target, 'forward payload target');
  return beginCell()
    .storeUint(subOp, 8)
    .storeUint(assertUint(opId, 'opId', { min: 0n, max: 0xffffffffffffffffn }), 64)
    .storeAddress(targetAddr)
    .endCell();
}

export interface ActionPreSignContext {
  marketId: number;
  action: TxAction;
  amount: bigint;
  owner?: AddressInput | null;
  userPositionAddress?: AddressInput | null;
  oracleDualProof?: Cell | null;
  requiresOracleProof?: boolean;
  hasDebt?: boolean;
  validUntil?: number;
  leafIdx?: number;
  liveMode?: boolean;
  nowSec?: number;
  /** Emergency exit side: false = supply side (blocked while insolvent/halted). */
  exitIsCol?: boolean;
  /** Optional freshness verdict from the caller's live/oracle price guard. */
  pricesFresh?: boolean;
  /** Optional stale/unavailable price guard error; fails closed before leaf commit. */
  priceGuardError?: string | null;
  market: {
    paused?: boolean;
    haltedInsolvent?: boolean;
    sunsetMode?: boolean;
    securityGuards?: {
      maxSingleBorrow?: string;
      maxSingleWithdraw?: string;
    } | null;
  };
}

function parseGuardCap(raw: string | undefined): bigint | null {
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed) || trimmed.length > 80) return null;
  try {
    const v = BigInt(trimmed);
    return v > 0n ? v : null;
  } catch {
    return null;
  }
}

/**
 * Pure pre-sign validation invoked BEFORE any vault commit / WOTS+C leaf
 * consumption. Returns a human-readable refusal or null when safe to sign.
 */
export function validateActionPreSign(ctx: ActionPreSignContext): string | null {
  if (!ctx || typeof ctx !== 'object') return 'Invalid pre-sign context';
  const guards = ctx.market?.securityGuards ?? null;
  const marketId = ctx.marketId;
  const requiresPq = actionRequiresPqSignature(ctx.action);

  if (requiresPq) {
    const nowSec = ctx.nowSec ?? Math.floor(Date.now() / 1000);
    if (
      ctx.leafIdx === undefined ||
      !Number.isInteger(ctx.leafIdx) ||
      ctx.leafIdx < 0 ||
      ctx.leafIdx >= 1 << 16
    ) {
      return 'Explicit leafIdx is required before signing PQ actions.';
    }
    if (
      ctx.validUntil === undefined ||
      !Number.isInteger(ctx.validUntil) ||
      ctx.validUntil <= nowSec
    ) {
      return 'validUntil must be a future unix timestamp before signing PQ actions.';
    }
    if (
      ctx.liveMode &&
      isDeterministicUserPositionPlaceholder(ctx.userPositionAddress, marketId)
    ) {
      return 'Deterministic UserPosition placeholder 0xb0… is forbidden in Live Mode; load the real indexed UserPosition address.';
    }
  }

  const priceDependent =
    ctx.action === 'borrow' ||
    (ctx.action === 'withdraw_col' && ctx.hasDebt === true);
  if (priceDependent) {
    if (ctx.priceGuardError) return ctx.priceGuardError;
    if (ctx.pricesFresh === false) {
      return 'Live and indexer oracle prices are unavailable or stale; refusing to sign without a fresh health-factor price check.';
    }
  }

  if (ctx.market) {
    if (ctx.action === 'borrow') {
      if (ctx.market.paused) return 'Market is paused; borrow would be NACKed.';
      if (ctx.market.haltedInsolvent) return 'Market is halted insolvent; borrow would be NACKed.';
      if (ctx.market.sunsetMode) return 'Market is in sunset mode; borrow would be NACKed.';
      const cap = parseGuardCap(guards?.maxSingleBorrow);
      if (cap !== null && ctx.amount > cap) {
        return `Borrow amount ${ctx.amount.toString()} exceeds maxSingleBorrow cap ${cap.toString()}.`;
      }
    } else if (ctx.action === 'supply' || ctx.action === 'deposit_col') {
      if (ctx.market.paused) return 'Market is paused; deposit would be refunded.';
      if (ctx.market.haltedInsolvent) return 'Market is halted insolvent; deposit would be refunded.';
      if (ctx.market.sunsetMode) return 'Market is in sunset mode; deposit would be refunded.';
    } else if (ctx.action === 'withdraw_col' || ctx.action === 'withdraw_sup') {
      if (ctx.market.paused && !ctx.market.sunsetMode) {
        return 'Market is paused; withdrawal would be NACKed.';
      }
      if (ctx.market.haltedInsolvent && ctx.action === 'withdraw_sup') {
        return 'Market is halted insolvent; supply withdrawal would be NACKed.';
      }
      const cap = parseGuardCap(guards?.maxSingleWithdraw);
      if (cap !== null && ctx.amount > cap) {
        return `Withdraw amount ${ctx.amount.toString()} exceeds maxSingleWithdraw cap ${cap.toString()}.`;
      }
    } else if (ctx.action === 'emergency_exit') {
      // IsolatedPool blocks supply-side emergency exits while insolvent/halted.
      if (ctx.market.haltedInsolvent && ctx.exitIsCol === false) {
        return 'Market is halted insolvent; supply emergency_exit is blocked while insolvent/halted.';
      }
    }
  }

  const needsProof =
    ctx.requiresOracleProof === true ||
    ctx.action === 'borrow' ||
    ((ctx.action === 'withdraw_col' || ctx.action === 'emergency_exit') && ctx.hasDebt === true);
  if (needsProof && !(ctx.oracleDualProof instanceof Cell)) {
    return 'Oracle dual Merkle proof is required before signing this action (missing proof would burn a WOTS+C leaf on NACK).';
  }
  return null;
}

/** Exact virtual-offset asset -> share conversion (`S0=1e6, A0=1`). */
export function convertAssetsToShares(
  assets: bigint,
  totalAssets: bigint,
  totalShares: bigint
): bigint {
  if (assets <= 0n) return 0n;
  return toSharesFloor(assets, totalAssets, totalShares);
}

/** Default automatic slippage guard buffer when production users leave the
 *  advanced guard input at 0/empty (2% = 200 bps). */
export const DEFAULT_SLIPPAGE_GUARD_BPS = 200;

function parseGuardPoolInt(raw: unknown): bigint | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed) || trimmed.length > 80) return null;
  try {
    return BigInt(trimmed);
  } catch {
    return null;
  }
}

function ceilBpsBuffer(amount: bigint, bps: number = DEFAULT_SLIPPAGE_GUARD_BPS): bigint {
  if (amount <= 0n) return 0n;
  const b = BigInt(Math.max(0, Math.trunc(bps)));
  return (amount * b + 9_999n) / 10_000n;
}

/**
 * Safe automatic borrow slippage guard (`maxDebtShares`) computed from live
 * market borrow ledger totals plus a conservative 2% buffer. Returns 0n only
 * for non-positive amounts.
 */
export function computeAutoBorrowMaxDebtShares(
  amount: bigint,
  market: { bTotal?: string; bShares?: string }
): bigint {
  if (typeof amount !== 'bigint' || amount <= 0n) return 0n;
  const bTotal = parseGuardPoolInt(market?.bTotal) ?? 0n;
  const explicitShares = parseGuardPoolInt(market?.bShares);
  const bShares =
    explicitShares !== null && explicitShares > 0n
      ? explicitShares
      : bTotal > 0n
        ? bTotal * VIRTUAL_SHARES
        : 0n;
  const expectedShares = toSharesCeil(amount, bTotal, bShares);
  if (expectedShares <= 0n) return 0n;
  return expectedShares + ceilBpsBuffer(expectedShares);
}

/**
 * Safe automatic share-withdraw slippage guard (`minAssetsOut`) computed from
 * live pool share totals minus a conservative 2% buffer.
 */
export function computeAutoShareWithdrawMinAssetsOut(
  shares: bigint,
  market: { cTotal?: string; cShares?: string; sTotal?: string; sShares?: string },
  isCol: boolean
): bigint {
  if (typeof shares !== 'bigint' || shares <= 0n) return 0n;
  const totals = resolveMarketShareTotals(market, isCol);
  const expectedAssets = toAssetsFloor(shares, totals.totalAssets, totals.totalShares);
  if (expectedAssets <= 0n) return 0n;
  const buffer = ceilBpsBuffer(expectedAssets);
  return expectedAssets > buffer ? expectedAssets - buffer : 0n;
}

/** Extracts live pool share totals (fallback 1e6 synthetic scale only when the
 *  indexer predates sShares/cShares exposure). */
export function resolveMarketShareTotals(
  market: {
    cTotal?: string;
    cShares?: string;
    sTotal?: string;
    sShares?: string;
  },
  isCol: boolean
): { totalAssets: bigint; totalShares: bigint } {
  const parse = (v: string | undefined): bigint | null => {
    if (typeof v !== 'string' || !/^[0-9]+$/.test(v.trim()) || v.trim().length > 80) {
      return null;
    }
    try {
      return BigInt(v.trim());
    } catch {
      return null;
    }
  };
  const assets =
    parse(isCol ? market.cTotal ?? market.sTotal : market.sTotal) ?? 0n;
  const explicitShares = parse(isCol ? market.cShares : market.sShares);
  const shares =
    explicitShares !== null && explicitShares > 0n
      ? explicitShares
      : assets > 0n
        ? assets * VIRTUAL_SHARES
        : 0n;
  return { totalAssets: assets, totalShares: shares };
}

function resolveAddressOrDefault(
  input: AddressInput | undefined,
  fallback: Address,
  field: string
): Address {
  if (input === undefined || input === null) return fallback;
  return resolveBasechainAddress(input, field);
}

function assertUint(value: bigint, field: string, opts: { min?: bigint; max?: bigint } = {}): bigint {
  if (typeof value !== 'bigint') {
    throw new TypeError(`${field} must be a bigint`);
  }
  const min = opts.min ?? 0n;
  const max = opts.max ?? (1n << 128n) - 1n;
  if (value < min || value > max) {
    throw new RangeError(`${field} out of range [${min}, ${max}]`);
  }
  return value;
}

function assertUint32Number(value: number, field: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`${field} must be a uint32 integer`);
  }
  return value;
}

function hexOpcode(op: number): string {
  return `0x${op.toString(16).padStart(8, '0')}`;
}

function hexByte(value: number): string {
  return `0x${value.toString(16).padStart(2, '0')}`;
}

export function formatTonAmount(nano: bigint): string {
  if (nano < 0n) throw new RangeError('TON amount must be non-negative');
  const whole = nano / 1_000_000_000n;
  const frac = (nano % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
  return frac.length > 0 ? `${whole}.${frac}` : `${whole}`;
}

function buildPlaceholderSignature(height: number): WotsSignatureInput {
  const zero = (): Uint8Array => new Uint8Array(32);
  return {
    counter: 0,
    chains: Array.from({ length: 136 }, zero),
    authPath: Array.from({ length: height }, zero),
  };
}

export function buildTransaction(params: BuildTransactionParams): BuiltTransaction {
  if (!params || typeof params !== 'object') {
    throw new TypeError('buildTransaction expects a parameters object');
  }
  const market = getTxMarketConfig(params.marketId);
  if (!TX_ACTIONS.includes(params.action)) {
    throw new RangeError(`Unsupported action: ${String(params.action)}`);
  }
  const action = params.action;
  // L4: one-click wTON wrap + collateral deposit is valid only for a market
  // whose collateral metadata is native GRAM/TON; other collateral jettons differ.
  if (
    action === 'wton_wrap' &&
    params.oneClickDepositCol === true &&
    !isNativeGramSymbol(market.colSymbol)
  ) {
    throw new RangeError(
      'oneClickDepositCol is only supported for Market 0 (TON wTON collateral)'
    );
  }
  const oneClickWtonSubOpRequested: OneClickWtonSubOp | null =
    params.oneClickWtonSubOp ?? null;
  if (action === 'wton_wrap' && oneClickWtonSubOpRequested !== null) {
    if (
      oneClickWtonSubOpRequested !== 'supply' &&
      oneClickWtonSubOpRequested !== 'deposit_col' &&
      oneClickWtonSubOpRequested !== 'repay'
    ) {
      throw new RangeError(
        `Unsupported oneClickWtonSubOp: ${String(oneClickWtonSubOpRequested)}`
      );
    }
    if (
      params.oneClickDepositCol === true &&
      oneClickWtonSubOpRequested !== 'deposit_col'
    ) {
      throw new RangeError(
        'oneClickDepositCol conflicts with oneClickWtonSubOp (expected deposit_col)'
      );
    }
    if (!canUseOneClickWtonWrap(params.marketId, oneClickWtonSubOpRequested)) {
      throw new RangeError(
        `oneClickWtonSubOp ${oneClickWtonSubOpRequested} is not supported for market ${params.marketId}`
      );
    }
  }
  const oneClickSubOp: OneClickWtonSubOp | null =
    action === 'wton_wrap'
      ? oneClickWtonSubOpRequested ??
        (params.oneClickDepositCol === true ? 'deposit_col' : null)
      : null;
  const workchain = params.workchain ?? 0;
  if (workchain !== 0) {
    throw new RangeError('Only Basechain (workchain 0) transactions are supported; wc=-1 is rejected');
  }
  const networkId = params.networkId ?? DEFAULT_NETWORK_ID;
  if (!Number.isInteger(networkId) || networkId < -2147483648 || networkId > 2147483647) {
    throw new RangeError('networkId must be an int32');
  }
  const isPreview = params.preview === true;

  const opId = assertUint(params.opId, 'opId', { min: 0n, max: 0xffffffffffffffffn });
  const owner = resolveBasechainAddress(params.owner, 'owner');
  const recipient = resolveAddressOrDefault(params.recipient, owner, 'recipient');
  const jetton = isJettonAction(action);
  const requiresPqSignature = actionRequiresPqSignature(action);

  const breakdown: BuiltTxBreakdownItem[] = [];
  let body: Cell;
  let payloadHash: Uint8Array;
  let payloadHashHex: string;
  let opcode: number;
  let subOp: number | null = null;
  let resolvedPool: Address | null = null;
  let resolvedUserPosition: Address | null = null;
  let resolvedUserJettonWallet: Address | null = null;
  let resolvedWtonMaster: Address | null = null;
  let destinationAddress: Address | null = null;
  let attachedOverride: bigint | null = null;
  let gasFloorOverride: bigint | null = null;
  let amountOut: bigint | null = null;
  let assetAmountOut: bigint | null = null;
  let sharesOut: bigint | null = null;
  let leafIdxOut: number | null = null;
  let validUntilOut: number | null = null;
  let isColOut: boolean | null = null;
  let oracleProofPlaceholder = false;
  let sigCounter: number | null = null;
  let signatureHeightUsed: number | null = null;

  if (jetton) {
    resolvedPool = resolveAddressOrDefault(
      params.poolAddress,
      getDefaultPoolAddress(params.marketId),
      'poolAddress'
    );
    const amount = assertUint(params.amount, 'amount', {
      min: 1n,
      max: (1n << 120n) - 1n,
    });
    amountOut = amount;
    subOp =
      action === 'supply'
        ? TX_OPCODES.SUBOP_SUPPLY
        : action === 'deposit_col'
          ? TX_OPCODES.SUBOP_DEPOSIT_COL
          : TX_OPCODES.SUBOP_REPAY;
    if (params.userJettonWalletAddress !== undefined) {
      resolvedUserJettonWallet = resolveBasechainAddress(
        params.userJettonWalletAddress,
        'userJettonWalletAddress'
      );
    } else {
      const master =
        params.jettonMasterAddress ?? params.jettonMaster ?? params.jettonMasterAddr;
      const walletCode = params.jettonWalletCode ?? params.jettonWalletCodeBase64;
      if (master !== undefined && walletCode !== undefined) {
        resolvedUserJettonWallet = deriveUserJettonWalletAddress({
          owner,
          master,
          walletCode,
          layout: params.jettonLayout ?? 0,
          hasSilentBounceFlag: params.jettonHasSilentBounceFlag,
        });
      }
    }
    destinationAddress = resolvedUserJettonWallet;
    const forwardPayload = buildJettonForwardPayload(subOp, opId, recipient);
    body = beginCell()
      .storeUint(TX_OPCODES.JETTON_TRANSFER, 32)
      .storeUint(opId, 64)
      .storeCoins(amount)
      .storeAddress(resolvedPool)
      .storeAddress(owner)
      .storeBit(false) // custom_payload = null
      .storeCoins(TX_GAS.JETTON_FORWARD_TON)
      .storeBit(true)
      .storeRef(forwardPayload)
      .endCell();
    opcode = TX_OPCODES.JETTON_TRANSFER;
    payloadHash = Uint8Array.from(body.hash());
    payloadHashHex = bytesToHexLower(payloadHash);
  } else if (action === 'claim_refund') {
    resolvedPool = resolveAddressOrDefault(
      params.poolAddress,
      getDefaultPoolAddress(params.marketId),
      'poolAddress'
    );
    if (params.isCol !== undefined && typeof params.isCol !== 'boolean') {
      throw new TypeError('isCol must be a boolean');
    }
    const isCol = params.isCol ?? true;
    isColOut = isCol;
    opcode = TX_OPCODES.POOL_CLAIM_REFUND;
    body = beginCell()
      .storeUint(TX_OPCODES.POOL_CLAIM_REFUND, 32)
      .storeUint(opId, 64)
      .storeBit(isCol)
      .endCell();
    payloadHash = Uint8Array.from(body.hash());
    payloadHashHex = bytesToHexLower(payloadHash);
    destinationAddress = resolvedPool;
    attachedOverride = TX_GAS.CLAIM_REFUND_ATTACHED_TON;
    gasFloorOverride = TX_GAS.CLAIM_REFUND_GAS_FLOOR;
  } else if (action === 'wton_wrap') {
    const wtonMasterInput = params.wtonMasterAddress ?? params.wtonMasterAddr;
    if (wtonMasterInput === undefined) {
      throw new RangeError('wtonMasterAddress is required for wton_wrap');
    }
    resolvedWtonMaster = resolveBasechainAddress(
      wtonMasterInput,
      'wtonMasterAddress'
    );
    const mintAmount = assertUint(params.amount, 'amount', {
      min: 1n,
      max: (1n << 120n) - 1n,
    });
    amountOut = mintAmount;
    let wrapRecipient = recipient;
    let forwardPayload: Cell | null =
      params.forwardPayload instanceof Cell ? params.forwardPayload : null;
    if (oneClickSubOp !== null) {
      resolvedPool = resolveAddressOrDefault(
        params.poolAddress,
        getDefaultPoolAddress(params.marketId),
        'poolAddress'
      );
      wrapRecipient = resolvedPool;
      const oneClickSubOpCode =
        oneClickSubOp === 'supply'
          ? TX_OPCODES.SUBOP_SUPPLY
          : oneClickSubOp === 'deposit_col'
            ? TX_OPCODES.SUBOP_DEPOSIT_COL
            : TX_OPCODES.SUBOP_REPAY;
      forwardPayload = buildJettonForwardPayload(
        oneClickSubOpCode,
        opId,
        recipient
      );
      subOp = oneClickSubOpCode;
    }
    const forwardTonAmount = assertUint(
      params.forwardTonAmount ??
        (forwardPayload ? TX_GAS.JETTON_FORWARD_TON : 0n),
      'forwardTonAmount',
      { min: 0n, max: (1n << 120n) - 1n }
    );
    opcode = TX_OPCODES.WTON_WRAP;
    const builder = beginCell()
      .storeUint(TX_OPCODES.WTON_WRAP, 32)
      .storeUint(opId, 64)
      .storeAddress(wrapRecipient)
      .storeCoins(mintAmount)
      .storeCoins(forwardTonAmount);
    if (forwardPayload) builder.storeBit(true).storeRef(forwardPayload);
    else builder.storeBit(false);
    body = builder.endCell();
    payloadHash = Uint8Array.from(body.hash());
    payloadHashHex = bytesToHexLower(payloadHash);
    // wton_master.tolk requires in.valueCoins >= mint + forward + WTON_WRAP_GAS_RESERVE
    // (50M); the 40M WTON_INTERNAL_TRANSFER_GAS + forward fee are paid from that
    // reserve (outValue = forward + 40M), leaving a 10M margin at the master.
    const safeWrapGas =
      forwardTonAmount + TX_GAS.WTON_WRAP_GAS_RESERVE;
    attachedOverride = mintAmount + safeWrapGas;
    gasFloorOverride = TX_GAS.MIN_OP_GAS_SUPPLY;
    destinationAddress = resolvedWtonMaster;
  } else {
    resolvedUserPosition = resolveAddressOrDefault(
      params.userPositionAddress,
      getDefaultUserPositionAddress(params.marketId),
      'userPositionAddress'
    );
    destinationAddress = resolvedUserPosition;
    const minAssetsOut = assertUint(params.minAssetsOut ?? 0n, 'minAssetsOut');
    const maxDebtShares = assertUint(params.maxDebtShares ?? 0n, 'maxDebtShares');
    const height =
      params.signatureHeight !== undefined
        ? params.signatureHeight
        : params.signature && Array.isArray(params.signature.authPath)
          ? params.signature.authPath.length || DEFAULT_SIGNATURE_HEIGHT
          : DEFAULT_SIGNATURE_HEIGHT;
    if (!Number.isInteger(height) || height < 2 || height > 16) {
      throw new RangeError('signatureHeight must be an integer in [2, 16]');
    }
    signatureHeightUsed = height;
    const maxLeaves = 1 << height;
    const nowSec = Math.floor(Date.now() / 1000);
    const explicitLeafIdx = isPreview
      ? params.leafIdx ??
        (params.signature && typeof params.signature.leafIdx === 'number'
          ? params.signature.leafIdx
          : 0)
      : params.leafIdx;
    const explicitValidUntil = isPreview
      ? params.validUntil ??
        (params.signature && typeof params.signature.validUntil === 'number'
          ? params.signature.validUntil
          : 0)
      : params.validUntil;
    if (!isPreview) {
      if (explicitLeafIdx === undefined) {
        throw new RangeError(
          'leafIdx is required for PQ actions (or pass preview: true for an unsigned preview)'
        );
      }
      if (explicitValidUntil === undefined) {
        throw new RangeError(
          'validUntil is required for PQ actions (or pass preview: true for an unsigned preview)'
        );
      }
      if (!Number.isInteger(explicitValidUntil) || explicitValidUntil <= nowSec) {
        throw new RangeError(
          `validUntil ${String(explicitValidUntil)} must be greater than now (${nowSec})`
        );
      }
    }
    const leafIdxRaw = explicitLeafIdx ?? 0;
    const leafIdx = assertUint32Number(leafIdxRaw, 'leafIdx');
    if (leafIdx >= maxLeaves) {
      throw new RangeError(`leafIdx ${leafIdx} is out of range for height ${height}`);
    }
    const validUntilRaw = explicitValidUntil ?? 0;
    const validUntil = assertUint32Number(validUntilRaw, 'validUntil');
    leafIdxOut = leafIdx;
    validUntilOut = validUntil;

    if (requiresPqSignature && !isPreview && !params.signature) {
      // Preserve amount/share range validation precedence for malformed calls.
      if (action === 'borrow') {
        assertUint(params.amount, 'amount', { min: 1n });
      } else {
        assertUint(params.shares ?? params.amount, 'shares', { min: 1n });
      }
      throw new RangeError(
        'signature is required for non-preview PQ actions (pass preview: true for an unsigned preview)'
      );
    }
    const signature = isPreview
      ? buildPlaceholderSignature(height)
      : (params.signature as WotsSignatureInput);
    if (
      !isPreview &&
      params.signature &&
      Array.isArray(params.signature.authPath) &&
      params.signature.authPath.length !== height
    ) {
      throw new RangeError(
        `signature authPath length ${params.signature.authPath.length} does not match height ${height}`
      );
    }
    if (!isPreview && params.signature) {
      if (
        params.signature.leafIdx !== undefined &&
        params.signature.leafIdx !== leafIdx
      ) {
        throw new RangeError(
          `signature.leafIdx ${String(params.signature.leafIdx)} does not match leafIdx ${leafIdx}`
        );
      }
      if (
        params.signature.validUntil !== undefined &&
        params.signature.validUntil !== validUntil
      ) {
        throw new RangeError(
          `signature.validUntil ${String(params.signature.validUntil)} does not match validUntil ${validUntil}`
        );
      }
    }
    sigCounter = signature.counter;
    const sigCell = packWotsSignatureCell(signature);
    const proofProvided = params.oracleDualProof instanceof Cell;
    const proofCell = proofProvided ? (params.oracleDualProof as Cell) : beginCell().endCell();
    oracleProofPlaceholder = !proofProvided;

    if (action === 'borrow') {
      const amount = assertUint(params.amount, 'amount', { min: 1n });
      amountOut = amount;
      opcode = TX_OPCODES.POS_BORROW;
      payloadHash = computeBorrowPayloadHash({
        opId,
        amount,
        recipient,
        maxDebtShares,
      });
      payloadHashHex = bytesToHexLower(payloadHash);
      body = beginCell()
        .storeUint(TX_OPCODES.POS_BORROW, 32)
        .storeUint(opId, 64)
        .storeUint(amount, 128)
        .storeAddress(recipient)
        .storeUint(maxDebtShares, 128)
        .storeUint(leafIdx, 32)
        .storeUint(validUntil, 32)
        .storeRef(sigCell)
        .storeRef(proofCell)
        .endCell();
    } else if (action === 'withdraw_col' || action === 'withdraw_sup') {
      const shares = assertUint(params.shares ?? params.amount, 'shares', { min: 1n });
      sharesOut = shares;
      if (typeof params.amount === 'bigint' && params.amount > 0n) {
        assetAmountOut = params.amount;
      }
      const isCol = action === 'withdraw_col';
      opcode = isCol ? TX_OPCODES.POS_WITHDRAW_COL : TX_OPCODES.POS_WITHDRAW_SUP;
      payloadHash = computeWithdrawPayloadHash({
        kind: isCol ? 'withdraw_col' : 'withdraw_sup',
        opId,
        shares,
        recipient,
        minAssetsOut,
      });
      payloadHashHex = bytesToHexLower(payloadHash);
      const builder = beginCell()
        .storeUint(opcode, 32)
        .storeUint(opId, 64)
        .storeUint(shares, 128)
        .storeAddress(recipient)
        .storeUint(minAssetsOut, 128)
        .storeUint(leafIdx, 32)
        .storeUint(validUntil, 32)
        .storeRef(sigCell);
      if (isCol) {
        if (proofProvided) builder.storeBit(true).storeRef(proofCell);
        else builder.storeBit(false);
      }
      body = builder.endCell();
    } else {
      // emergency_exit
      const shares = assertUint(params.shares ?? params.amount, 'shares', { min: 1n });
      sharesOut = shares;
      if (typeof params.amount === 'bigint' && params.amount > 0n) {
        assetAmountOut = params.amount;
      }
      if (params.isCol !== undefined && typeof params.isCol !== 'boolean') {
        throw new TypeError('isCol must be a boolean');
      }
      const isCol = params.isCol ?? true;
      isColOut = isCol;
      opcode = TX_OPCODES.POS_EMERGENCY_EXIT;
      payloadHash = computeEmergencyExitPayloadHash({
        opId,
        isCol,
        shares,
        recipient,
        minAssetsOut,
      });
      payloadHashHex = bytesToHexLower(payloadHash);
      const builder = beginCell()
        .storeUint(TX_OPCODES.POS_EMERGENCY_EXIT, 32)
        .storeUint(opId, 64)
        .storeBit(isCol)
        .storeUint(shares, 128)
        .storeAddress(recipient)
        .storeUint(minAssetsOut, 128)
        .storeUint(leafIdx, 32)
        .storeUint(validUntil, 32)
        .storeRef(sigCell);
      if (proofProvided) builder.storeBit(true).storeRef(proofCell);
      else builder.storeBit(false);
      body = builder.endCell();
    }
  }

  const isJetton = isJettonAction(action);
  const isClaim = action === 'claim_refund';
  const isWrap = action === 'wton_wrap';
  const attachedTonNano =
    attachedOverride ??
    (isJetton
      ? TX_GAS.JETTON_TOTAL_ATTACHED_TON
      : isClaim
        ? TX_GAS.CLAIM_REFUND_ATTACHED_TON
        : TX_GAS.USER_OP_ATTACHED_TON);
  const gasFloorNano =
    gasFloorOverride ??
    (isJetton
      ? TX_GAS.JETTON_TRANSFER_GAS +
        (action === 'repay' ? TX_GAS.MIN_OP_GAS_REP : TX_GAS.MIN_OP_GAS_SUPPLY) +
        TX_GAS.MIN_STORAGE_RESERVE
      : isClaim
        ? TX_GAS.CLAIM_REFUND_GAS_FLOOR
        : TX_GAS.MIN_OP_GAS_USER);

  const boc = body.toBoc();
  const bocHex = boc.toString('hex');
  const bocBase64 = boc.toString('base64');

  // Human-readable breakdown
  breakdown.push({ label: 'Action', value: `${TX_ACTION_LABELS[action]} (${action})` });
  breakdown.push({
    label: 'Market',
    value: `#${market.marketId} ${market.name} (LLTV ${Number(market.lltvWad / 10_000_000_000_000_000n)}%)`,
  });
  breakdown.push({
    label: 'Header',
    value: isJetton
      ? `OP_JETTON_TRANSFER ${hexOpcode(TX_OPCODES.JETTON_TRANSFER)} · subop ${hexByte(subOp as number)}`
      : `OP ${hexOpcode(opcode!)}`,
  });
  breakdown.push({ label: 'opId / queryId', value: opId.toString() });
  if (amountOut !== null) {
    const isWrapAction = action === 'wton_wrap';
    const decimals = isWrapAction
      ? 9
      : action === 'deposit_col'
        ? market.colDecimals
        : market.loanDecimals;
    const symbol = isWrapAction
      ? displayTokenSymbol('TON')
      : action === 'deposit_col'
        ? market.colSymbol
        : market.loanSymbol;
    breakdown.push({
      label: 'Amount',
      value: `${formatUnitsDisplay(amountOut, decimals)} ${symbol} (${amountOut.toString()} base units)`,
    });
  }
  if (sharesOut !== null) {
    breakdown.push({ label: 'Shares', value: `${sharesOut.toString()} share units` });
  }
  if (isJetton) {
    breakdown.push({
      label: 'Jetton transfer',
      value: `${action === 'deposit_col' ? market.colSymbol : market.loanSymbol} wallet → Pool ${resolvedPool!.toRawString()}`,
    });
    breakdown.push({
      label: 'User jetton wallet (message destination)',
      value: resolvedUserJettonWallet
        ? resolvedUserJettonWallet.toRawString()
        : 'missing — set userJettonWalletAddress or market jetton metadata before TON Connect Send',
    });
    breakdown.push({
      label: 'Forward payload',
      value: `subop ${hexByte(subOp as number)} · opId ${opId.toString()} · target ${recipient.toRawString()}`,
    });
    breakdown.push({
      label: 'Forward GRAM',
      value: `${formatTonAmount(TX_GAS.JETTON_FORWARD_TON)} TON (${TX_GAS.JETTON_FORWARD_TON.toString()} nanoTON)`,
    });
  } else if (isClaim) {
    breakdown.push({
      label: 'IsolatedPool',
      value: `${resolvedPool!.toRawString()}`,
    });
    breakdown.push({
      label: 'Refund asset',
      value: isColOut ? `Collateral (${market.colSymbol}) refundC` : `Loan (${market.loanSymbol}) refundL`,
    });
  } else if (isWrap) {
    breakdown.push({
      label: 'wTON master',
      value: `${resolvedWtonMaster!.toRawString()}`,
    });
    breakdown.push({
      label: 'Wrap recipient',
      value: `${(oneClickSubOp !== null ? resolvedPool! : recipient).toRawString()}`,
    });
    const oneClickSubOpLabel =
      oneClickSubOp === 'supply'
        ? 'SUBOP_SUPPLY'
        : oneClickSubOp === 'deposit_col'
          ? 'SUBOP_DEPOSIT_COL'
          : oneClickSubOp === 'repay'
            ? 'SUBOP_REPAY'
            : null;
    breakdown.push({
      label: '1-click forward',
      value: oneClickSubOp !== null
        ? `${oneClickSubOpLabel} to Pool ${resolvedPool!.toRawString()} onBehalfOf ${recipient.toRawString()}`
        : params.forwardPayload instanceof Cell
          ? 'custom forward payload attached'
          : 'none',
    });
  } else if (requiresPqSignature) {
    breakdown.push({
      label: 'Recipient',
      value: `${recipient.toRawString()}`,
    });
    breakdown.push({
      label: 'UserPosition',
      value: `${resolvedUserPosition!.toRawString()}${params.userPositionAddress === undefined ? ' (deterministic test placeholder)' : ''}`,
    });
    breakdown.push({ label: 'leafIdx', value: String(leafIdxOut) });
    breakdown.push({ label: 'validUntil', value: String(validUntilOut) });
    breakdown.push({
      label: 'Slippage guard',
      value:
        action === 'borrow'
          ? `maxDebtShares = ${(params.maxDebtShares ?? 0n).toString()}`
          : `minAssetsOut = ${(params.minAssetsOut ?? 0n).toString()}`,
    });
    breakdown.push({
      label: 'PQ signature',
      value: !isPreview && params.signature
        ? `WOTS+C-256-Fast attached (H=${signatureHeightUsed}, counter=${sigCounter})`
        : `unsigned preview with zero placeholder signature (H=${signatureHeightUsed})`,
    });
    const needsProof =
      action === 'borrow' || action === 'withdraw_col' || action === 'emergency_exit';
    if (needsProof) {
      breakdown.push({
        label: 'Oracle dual proof',
        value: oracleProofPlaceholder
          ? action === 'borrow'
            ? 'placeholder ref (supply live OracleEpoch Merkle proof before broadcast)'
            : 'not attached (optional for this action)'
          : 'attached ref cell',
      });
    }
  }
  if (isJetton && params.poolAddress === undefined) {
    breakdown.push({
      label: 'Pool address',
      value: `${resolvedPool!.toRawString()} (deterministic test placeholder)`,
    });
  }
  if (requiresPqSignature) {
    breakdown.push({ label: 'Network ID', value: String(networkId) });
  }
  breakdown.push({
    label: 'Attached GRAM',
    value: `${formatTonAmount(attachedTonNano)} TON (${attachedTonNano.toString()} nanoTON; gas floor ${formatTonAmount(gasFloorNano)} TON)`,
  });
  breakdown.push({ label: 'Payload hash', value: payloadHashHex });
  breakdown.push({ label: 'BOC size', value: `${boc.length} bytes` });

  return {
    action,
    actionLabel: TX_ACTION_LABELS[action],
    marketId: market.marketId,
    marketName: market.name,
    opcode: opcode!,
    opcodeHex: hexOpcode(opcode!),
    subOp,
    subOpHex: subOp === null ? null : hexByte(subOp),
    opId,
    payloadCell: body,
    cell: body,
    payloadHash,
    payloadHashHex,
    bocHex,
    bocBase64,
    attachedTonNano,
    attachedTon: formatTonAmount(attachedTonNano),
    gasFloorNano,
    gasFloor: formatTonAmount(gasFloorNano),
    requiresPqSignature,
    signed: requiresPqSignature ? !isPreview && Boolean(params.signature) : false,
    isPreview,
    breakdown,
    pqMessage: requiresPqSignature
      ? {
          workchain,
          contractAddr: addressHashBytes(resolvedUserPosition!),
          contractAddrHex: bytesToHexLower(addressHashBytes(resolvedUserPosition!)),
          networkId,
          leafIdx: leafIdxOut!,
          validUntil: validUntilOut!,
          payloadHash,
          payloadHashHex,
        }
      : null,
    owner,
    recipient,
    poolAddress: resolvedPool,
    userPositionAddress: resolvedUserPosition,
    userJettonWalletAddress: resolvedUserJettonWallet,
    wtonMasterAddress: resolvedWtonMaster,
    oneClickDepositCol:
      action === 'wton_wrap' &&
      oneClickSubOp === 'deposit_col' &&
      resolvedPool !== null,
    oneClickWtonSubOp: action === 'wton_wrap' ? oneClickSubOp : null,
    destinationAddress,
    amount: amountOut,
    assetAmount: assetAmountOut,
    shares: sharesOut,
    leafIdx: leafIdxOut,
    validUntil: validUntilOut,
    isCol: isColOut,
    oracleProofPlaceholder,
  };
}

export const buildTx = buildTransaction;

export function buildSupplyTx(params: Omit<BuildTransactionParams, 'action'>): BuiltTransaction {
  return buildTransaction({ ...params, action: 'supply' });
}
export function buildDepositColTx(params: Omit<BuildTransactionParams, 'action'>): BuiltTransaction {
  return buildTransaction({ ...params, action: 'deposit_col' });
}
export const buildDepositCollateralTx = buildDepositColTx;
export function buildBorrowTx(params: Omit<BuildTransactionParams, 'action'>): BuiltTransaction {
  return buildTransaction({ ...params, action: 'borrow' });
}
export function buildRepayTx(params: Omit<BuildTransactionParams, 'action'>): BuiltTransaction {
  return buildTransaction({ ...params, action: 'repay' });
}
export function buildWithdrawColTx(params: Omit<BuildTransactionParams, 'action'>): BuiltTransaction {
  return buildTransaction({ ...params, action: 'withdraw_col' });
}
export const buildWithdrawCollateralTx = buildWithdrawColTx;
export function buildWithdrawSupTx(params: Omit<BuildTransactionParams, 'action'>): BuiltTransaction {
  return buildTransaction({ ...params, action: 'withdraw_sup' });
}
export const buildWithdrawSupplyTx = buildWithdrawSupTx;
export function buildEmergencyExitTx(params: Omit<BuildTransactionParams, 'action'>): BuiltTransaction {
  return buildTransaction({ ...params, action: 'emergency_exit' });
}

// ---------------------------------------------------------------------------
// Display helpers shared with the Test Web App UI
// ---------------------------------------------------------------------------

export function formatUnitsDisplay(units: bigint, decimals: number): string {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    return units.toString();
  }
  const negative = units < 0n;
  const abs = negative ? -units : units;
  const scale = 10n ** BigInt(decimals);
  const whole = abs / scale;
  const frac = (abs % scale).toString().padStart(decimals, '0').replace(/0+$/, '');
  const text = frac.length > 0 ? `${whole}.${frac}` : whole.toString();
  return negative ? `-${text}` : text;
}

// ---------------------------------------------------------------------------
// C1 Health-Factor simulator (exact bigint integer math)
// ---------------------------------------------------------------------------

export function muldiv(a: bigint, b: bigint, c: bigint): bigint {
  if (c <= 0n) throw new RangeError('muldiv denominator must be positive');
  return (a * b) / c;
}

export function muldivC(a: bigint, b: bigint, c: bigint): bigint {
  if (c <= 0n) throw new RangeError('muldivC denominator must be positive');
  const prod = a * b;
  if (prod === 0n) return 0n;
  return (prod + c - 1n) / c;
}

export function toAssetsFloor(shares: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (shares <= 0n) return 0n;
  return muldiv(shares, totalAssets + VIRTUAL_ASSETS, totalShares + VIRTUAL_SHARES);
}

export function toAssetsCeil(shares: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (shares <= 0n) return 0n;
  return muldivC(shares, totalAssets + VIRTUAL_ASSETS, totalShares + VIRTUAL_SHARES);
}

export function toSharesFloor(assets: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (assets <= 0n) return 0n;
  return muldiv(assets, totalShares + VIRTUAL_SHARES, totalAssets + VIRTUAL_ASSETS);
}

export function toSharesCeil(assets: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (assets <= 0n) return 0n;
  return muldivC(assets, totalShares + VIRTUAL_SHARES, totalAssets + VIRTUAL_ASSETS);
}

export function valueInWad(amount: bigint, priceWad: bigint, decimals: number): bigint {
  if (amount <= 0n) return 0n;
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    throw new RangeError('decimals out of range');
  }
  return muldiv(amount, priceWad, 10n ** BigInt(decimals));
}

export interface SimPoolState {
  marketId: number;
  cTotal: bigint;
  cShares: bigint;
  bTotal: bigint;
  bShares: bigint;
  sTotal?: bigint;
  sShares?: bigint;
}

export interface SimPositionState {
  marketId: number;
  colShares: bigint;
  supShares: bigint;
  debtShares: bigint;
  pendingWdCol: bigint;
  pendingWdSup: bigint;
}

export interface SimPrices {
  colPriceWad: bigint;
  loanPriceWad: bigint;
}

export type HfSimAction =
  | { type: 'none' }
  | { type: 'borrow'; amount: bigint }
  | { type: 'repay'; amount: bigint }
  | { type: 'withdraw_col'; shares: bigint }
  | { type: 'deposit_col'; amount: bigint }
  | { type: 'withdraw_sup'; shares: bigint }
  | { type: 'emergency_exit'; isCol: boolean; shares: bigint };

export interface SimulateHfParams {
  marketId: number;
  pool: SimPoolState;
  position: SimPositionState;
  prices: SimPrices;
  action?: HfSimAction;
  /** Collateral price drop percentage in [0, 100] (e.g. 20 = -20%). */
  priceDropPct?: number;
}

export interface SimulatedHfPoint {
  colShares: bigint;
  pendingWdCol: bigint;
  effectiveColShares: bigint;
  supShares: bigint;
  debtShares: bigint;
  colAssets: bigint;
  freeColAssets: bigint;
  debtAssets: bigint;
  colPriceWad: bigint;
  loanPriceWad: bigint;
  colValueWad: bigint;
  debtValueWad: bigint;
  healthFactorWad: bigint;
  lltvWad: bigint;
  hfTargetWad: bigint;
  isLiquidatable: boolean;
  belowHfTarget: boolean;
  maxBorrowAtHfTarget: bigint;
  liquidationDropBps: number | null;
}

export interface HfSimulationResult {
  marketId: number;
  current: SimulatedHfPoint;
  simulated: SimulatedHfPoint;
  hfDeltaWad: bigint;
  priceDropPct: number;
  priceDropBps: number;
  action: HfSimAction['type'];
}

function assertNonNegativeBigInt(value: bigint, field: string): bigint {
  if (typeof value !== 'bigint' || value < 0n) {
    throw new RangeError(`${field} must be a non-negative bigint`);
  }
  return value;
}

function computeSimPoint(
  market: TxMarketConfig,
  pool: SimPoolState,
  position: SimPositionState,
  colPriceWad: bigint,
  loanPriceWad: bigint
): SimulatedHfPoint {
  const colShares = position.colShares > 0n ? position.colShares : 0n;
  const pendingWdCol = position.pendingWdCol > 0n ? position.pendingWdCol : 0n;
  const effectiveColShares = colShares + pendingWdCol;
  const debtShares = position.debtShares > 0n ? position.debtShares : 0n;

  const colAssets = toAssetsFloor(effectiveColShares, pool.cTotal, pool.cShares);
  const freeColAssets = toAssetsFloor(colShares, pool.cTotal, pool.cShares);
  const debtAssets = toAssetsCeil(debtShares, pool.bTotal, pool.bShares);

  const colValueWad = valueInWad(colAssets, colPriceWad, market.colDecimals);
  const debtValueWad = valueInWad(debtAssets, loanPriceWad, market.loanDecimals);
  const healthFactorWad =
    debtValueWad > 0n
      ? muldiv(muldiv(colValueWad, market.lltvWad, WAD), WAD, debtValueWad)
      : HF_INFINITY_WAD;

  const maxDebtValueAtTarget = muldiv(
    muldiv(colValueWad, market.lltvWad, WAD),
    WAD,
    market.hfTargetWad
  );
  const headroomWad =
    maxDebtValueAtTarget > debtValueWad ? maxDebtValueAtTarget - debtValueWad : 0n;
  const maxBorrowAtHfTarget = muldiv(
    headroomWad,
    10n ** BigInt(market.loanDecimals),
    loanPriceWad
  );

  let liquidationDropBps: number | null = null;
  if (debtValueWad > 0n) {
    if (healthFactorWad <= WAD) {
      liquidationDropBps = 0;
    } else {
      const factorWad = muldiv(WAD, WAD, healthFactorWad);
      const dropWad = WAD - (factorWad > WAD ? WAD : factorWad);
      const bpsBig = (dropWad * 10_000n + WAD - 1n) / WAD;
      const bpsNum = Number(bpsBig);
      liquidationDropBps = bpsNum < 0 ? 0 : bpsNum > 10_000 ? 10_000 : bpsNum;
    }
  }

  return {
    colShares,
    pendingWdCol,
    effectiveColShares,
    supShares: position.supShares > 0n ? position.supShares : 0n,
    debtShares,
    colAssets,
    freeColAssets,
    debtAssets,
    colPriceWad,
    loanPriceWad,
    colValueWad,
    debtValueWad,
    healthFactorWad,
    lltvWad: market.lltvWad,
    hfTargetWad: market.hfTargetWad,
    isLiquidatable: debtValueWad > 0n && healthFactorWad < WAD,
    belowHfTarget: debtValueWad > 0n && healthFactorWad < market.hfTargetWad,
    maxBorrowAtHfTarget,
    liquidationDropBps,
  };
}

/**
 * Computes current vs simulated C1 HF under borrow / repay / withdraw /
 * deposit / collateral-price-drop.
 *
 * C1 invariant: `effectiveColShares = colShares + pendingWdCol` drives
 * collateral assets and HF (mirrors `scanner.ts` and `user_position.tolk`).
 */
export function simulateHealthFactor(params: SimulateHfParams): HfSimulationResult {
  if (!params || typeof params !== 'object') {
    throw new TypeError('simulateHealthFactor expects a parameters object');
  }
  const market = getTxMarketConfig(params.marketId);
  const { pool, position, prices } = params;
  if (!pool || !position || !prices) {
    throw new TypeError('pool, position and prices are required');
  }
  if (pool.marketId !== market.marketId || position.marketId !== market.marketId) {
    throw new RangeError('pool/position marketId does not match marketId');
  }
  assertNonNegativeBigInt(pool.cTotal, 'pool.cTotal');
  assertNonNegativeBigInt(pool.cShares, 'pool.cShares');
  assertNonNegativeBigInt(pool.bTotal, 'pool.bTotal');
  assertNonNegativeBigInt(pool.bShares, 'pool.bShares');
  assertNonNegativeBigInt(position.colShares, 'position.colShares');
  assertNonNegativeBigInt(position.supShares, 'position.supShares');
  assertNonNegativeBigInt(position.debtShares, 'position.debtShares');
  assertNonNegativeBigInt(position.pendingWdCol, 'position.pendingWdCol');
  assertNonNegativeBigInt(position.pendingWdSup, 'position.pendingWdSup');
  if (prices.colPriceWad <= 0n || prices.loanPriceWad <= 0n) {
    throw new RangeError('oracle prices must be strictly positive');
  }

  const priceDropPct = params.priceDropPct ?? 0;
  if (typeof priceDropPct !== 'number' || !Number.isFinite(priceDropPct) || priceDropPct < 0 || priceDropPct > 100) {
    throw new RangeError('priceDropPct must be a finite number in [0, 100]');
  }
  const priceDropBps = Math.round(priceDropPct * 100);
  const dropMultiplierBps = BigInt(10_000 - priceDropBps);
  const simColPriceWad = (prices.colPriceWad * dropMultiplierBps) / 10_000n;
  if (simColPriceWad <= 0n) {
    throw new RangeError('price drop leaves a zero collateral price');
  }

  const current = computeSimPoint(
    market,
    pool,
    position,
    prices.colPriceWad,
    prices.loanPriceWad
  );

  const action: HfSimAction = params.action ?? { type: 'none' };
  let simPool: SimPoolState = { ...pool };
  let simPos: SimPositionState = { ...position };

  switch (action.type) {
    case 'none':
      break;
    case 'borrow': {
      const amount = assertUint(action.amount, 'borrow amount', { min: 1n });
      const mintedDebtShares = toSharesCeil(amount, simPool.bTotal, simPool.bShares);
      simPos = { ...simPos, debtShares: simPos.debtShares + mintedDebtShares };
      simPool = {
        ...simPool,
        bTotal: simPool.bTotal + amount,
        bShares: simPool.bShares + mintedDebtShares,
      };
      break;
    }
    case 'repay': {
      const amount = assertUint(action.amount, 'repay amount', { min: 1n });
      const debtAssetsNow = current.debtAssets;
      const effectivePay = amount > debtAssetsNow ? debtAssetsNow : amount;
      if (effectivePay > 0n) {
        const floorShares = toSharesFloor(effectivePay, simPool.bTotal, simPool.bShares);
        const burnedShares =
          effectivePay >= debtAssetsNow
            ? simPos.debtShares
            : floorShares < simPos.debtShares
              ? floorShares
              : simPos.debtShares;
        const newDebtShares = simPos.debtShares - burnedShares;
        const newBTotal =
          simPool.bTotal > effectivePay ? simPool.bTotal - effectivePay : 0n;
        const newBShares =
          simPool.bShares > burnedShares ? simPool.bShares - burnedShares : 0n;
        simPos = { ...simPos, debtShares: newDebtShares };
        simPool = { ...simPool, bTotal: newBTotal, bShares: newBShares };
      }
      break;
    }
    case 'deposit_col': {
      const amount = assertUint(action.amount, 'deposit amount', { min: 1n });
      const mintedColShares = toSharesFloor(amount, simPool.cTotal, simPool.cShares);
      simPos = { ...simPos, colShares: simPos.colShares + mintedColShares };
      simPool = {
        ...simPool,
        cTotal: simPool.cTotal + amount,
        cShares: simPool.cShares + mintedColShares,
      };
      break;
    }
    case 'withdraw_col': {
      const shares = assertUint(action.shares, 'withdraw shares', { min: 1n });
      if (shares > simPos.colShares) {
        throw new RangeError('withdraw_col shares exceed free colShares');
      }
      simPos = { ...simPos, colShares: simPos.colShares - shares };
      break;
    }
    case 'withdraw_sup': {
      const shares = assertUint(action.shares, 'withdraw supply shares', { min: 1n });
      if (shares > simPos.supShares) {
        throw new RangeError('withdraw_sup shares exceed supShares');
      }
      simPos = { ...simPos, supShares: simPos.supShares - shares };
      break;
    }
    case 'emergency_exit': {
      const shares = assertUint(action.shares, 'emergency exit shares', { min: 1n });
      if (action.isCol) {
        if (shares > simPos.colShares) {
          throw new RangeError('emergency_exit collateral shares exceed free colShares');
        }
        simPos = { ...simPos, colShares: simPos.colShares - shares };
      } else {
        if (shares > simPos.supShares) {
          throw new RangeError('emergency_exit supply shares exceed supShares');
        }
        simPos = { ...simPos, supShares: simPos.supShares - shares };
      }
      break;
    }
    default:
      throw new RangeError(`Unsupported simulation action: ${String((action as { type?: unknown }).type)}`);
  }

  const simulated = computeSimPoint(
    market,
    simPool,
    simPos,
    simColPriceWad,
    prices.loanPriceWad
  );

  return {
    marketId: market.marketId,
    current,
    simulated,
    hfDeltaWad: simulated.healthFactorWad - current.healthFactorWad,
    priceDropPct,
    priceDropBps,
    action: action.type,
  };
}

export const simulateHf = simulateHealthFactor;
