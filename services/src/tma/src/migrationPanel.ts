/**
 * ProtocolRegistry V1 -> V2 Migration Assistant for the Aegis TON-PQ Test Web App.
 *
 * Strict CSP / XSS posture: every DOM node is constructed with
 * document.createElement and populated with textContent (or validated typed
 * form-control properties) only. No markup-string sinks are used anywhere.
 *
 * Security checks enforced before any migration BOC is built:
 *   - V1 sunset pool and V2 active pool must be distinct Basechain (wc=0)
 *     addresses (masterchain / malformed inputs are rejected).
 *   - V2 active codeHash must be a non-zero 32-byte (64 hex char) digest.
 *   - activeVersion must be strictly greater than sunsetVersion (>= 1).
 */

import type { Cell } from '@ton/core';
import {
  DEMO_REGISTRY_UPGRADE,
  MAX_MARKET_ID,
  ProtocolRegistryResponse,
  RegistryMarket,
} from './apiClient';
import { sanitizeAmountInput } from './sanitize';
import {
  getKytDisclaimer,
  getKytDisplayStatus,
  KYT_DISCLAIMER,
  KytActorScreening,
} from './kytClient';
import { canonicalizeTonAddress, resolveBasechainAddress } from './walletAdapter';
import {
  AddressInput,
  buildDepositColTx,
  buildRepayTx,
  buildSupplyTx,
  buildWithdrawColTx,
  buildWithdrawSupTx,
  BuiltTransaction,
  isPlaceholderAddress,
  toSharesFloor,
  WotsSignatureInput,
} from './txBuilder';
import type { UserPositionRecord } from './apiClient';

/** Exact virtual-offset asset -> share conversion for migration exits. */
export function convertMigrationAssetsToShares(
  assets: bigint,
  totalAssets: bigint,
  totalShares: bigint
): bigint {
  return toSharesFloor(assets, totalAssets, totalShares);
}

export type MigrationPanelErrorCode =
  | 'invalid_market'
  | 'invalid_address'
  | 'invalid_code_hash'
  | 'invalid_amount'
  | 'kyt_blocked'
  | 'deadline_expired';

export class MigrationPanelError extends Error {
  constructor(
    message: string,
    readonly code: MigrationPanelErrorCode
  ) {
    super(message);
    this.name = 'MigrationPanelError';
  }
}

export interface VerifiedMigrationMarket {
  marketId: number;
  activeVersion: number;
  sunsetVersion: number;
  /** Canonical raw Basechain address `0:<64 hex>`. */
  v1PoolAddr: string;
  /** Canonical raw Basechain address `0:<64 hex>`. */
  v2PoolAddr: string;
  /** Lowercase non-zero 64-hex code hash of the V2 active pool. */
  v2CodeHash: string;
  migrationDeadline: number;
}

/** Strictly asserts a non-zero 32-byte (64 hex character) code hash. */
export function assertNonZeroCodeHash(codeHash: string, field = 'V2 activeCodeHash'): string {
  if (typeof codeHash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(codeHash)) {
    throw new MigrationPanelError(
      `${field} must be exactly 64 hex characters (32 bytes)`,
      'invalid_code_hash'
    );
  }
  const normalized = codeHash.toLowerCase();
  if (/^0{64}$/.test(normalized)) {
    throw new MigrationPanelError(`${field} must be non-zero`, 'invalid_code_hash');
  }
  return normalized;
}

/** Strictly asserts a Basechain (wc=0) TON address and returns canonical raw form. */
export function assertBasechainPoolAddress(address: string, field: string): string {
  if (typeof address !== 'string' || address.trim().length === 0) {
    throw new MigrationPanelError(
      `${field} is required (Basechain wc=0 address)`,
      'invalid_address'
    );
  }
  try {
    const canonical = canonicalizeTonAddress(address);
    if (canonical.workchain !== 0) {
      throw new MigrationPanelError(`${field} must be Basechain (wc=0)`, 'invalid_address');
    }
    return canonical.raw;
  } catch (err) {
    if (err instanceof MigrationPanelError) throw err;
    const detail = err instanceof Error ? err.message : 'invalid TON address';
    throw new MigrationPanelError(
      `${field} must be a Basechain (wc=0) address: ${detail}`,
      'invalid_address'
    );
  }
}

export function isMigrationDeadlineExpired(
  deadlineSec: number,
  nowSec: number = Math.floor(Date.now() / 1000)
): boolean {
  return (
    Number.isFinite(deadlineSec) &&
    deadlineSec > 0 &&
    Number.isFinite(nowSec) &&
    Math.floor(nowSec) >= deadlineSec
  );
}

/** Fail closed when the registry migration deadline has been reached. */
export function assertMigrationDeadlineOpen(
  verified: Pick<VerifiedMigrationMarket, 'migrationDeadline'>,
  nowSec: number = Math.floor(Date.now() / 1000)
): void {
  if (isMigrationDeadlineExpired(verified.migrationDeadline, nowSec)) {
    throw new MigrationPanelError(
      'Migration deadline has passed — build, sign and send are blocked.',
      'deadline_expired'
    );
  }
}

export interface VerifyRegistryMarketOptions {
  liveMode?: boolean;
  demoMode?: boolean;
}

/** Verifies a registry market row is safe for V1 -> V2 migration. */
export function verifyRegistryMarket(
  market: RegistryMarket,
  mode?: VerifyRegistryMarketOptions | boolean
): VerifiedMigrationMarket {
  if (!market || typeof market !== 'object') {
    throw new MigrationPanelError('Registry market entry is missing', 'invalid_market');
  }
  if (
    !Number.isInteger(market.marketId) ||
    market.marketId < 0 ||
    market.marketId > MAX_MARKET_ID
  ) {
    throw new MigrationPanelError(
      `Registry marketId must be an integer in 0..${MAX_MARKET_ID}`,
      'invalid_market'
    );
  }
  if (!Number.isInteger(market.sunsetVersion) || market.sunsetVersion < 1) {
    throw new MigrationPanelError('sunsetVersion must be >= 1 for a V1 sunset market', 'invalid_market');
  }
  if (!Number.isInteger(market.activeVersion) || market.activeVersion <= market.sunsetVersion) {
    throw new MigrationPanelError(
      'activeVersion must be strictly greater than sunsetVersion',
      'invalid_market'
    );
  }
  if (!Number.isInteger(market.migrationDeadline) || market.migrationDeadline < 0) {
    throw new MigrationPanelError('migrationDeadline must be a non-negative integer', 'invalid_market');
  }
  const v1PoolAddr = assertBasechainPoolAddress(market.sunsetPoolAddr, 'V1 sunsetPoolAddr');
  const v2PoolAddr = assertBasechainPoolAddress(market.activePoolAddr, 'V2 activePoolAddr');
  const liveMode =
    typeof mode === 'boolean'
      ? mode
      : mode !== undefined && (mode.liveMode === true || mode.demoMode === false);
  if (liveMode) {
    if (isPlaceholderAddress(v1PoolAddr)) {
      throw new MigrationPanelError(
        'V1 sunsetPoolAddr is a placeholder/demo address and is forbidden in Live Mode migration',
        'invalid_address'
      );
    }
    if (isPlaceholderAddress(v2PoolAddr)) {
      throw new MigrationPanelError(
        'V2 activePoolAddr is a placeholder/demo address and is forbidden in Live Mode migration',
        'invalid_address'
      );
    }
  }
  if (v1PoolAddr === v2PoolAddr) {
    throw new MigrationPanelError(
      'V1 sunset pool and V2 active pool must be distinct addresses',
      'invalid_market'
    );
  }
  const v2CodeHash = assertNonZeroCodeHash(market.activeCodeHash, 'V2 activeCodeHash');
  return {
    marketId: market.marketId,
    activeVersion: market.activeVersion,
    sunsetVersion: market.sunsetVersion,
    v1PoolAddr,
    v2PoolAddr,
    v2CodeHash,
    migrationDeadline: market.migrationDeadline,
  };
}

export interface UpgradeMarketView {
  market: RegistryMarket;
  verified: VerifiedMigrationMarket | null;
  error: string | null;
}

/** Markets that advertise both a sunset pool and an active successor pool. */
export function selectUpgradeRegistryMarkets(
  registry: ProtocolRegistryResponse | null
): RegistryMarket[] {
  if (!registry || !Array.isArray(registry.markets)) return [];
  return registry.markets.filter(
    (market) =>
      typeof market?.sunsetPoolAddr === 'string' &&
      market.sunsetPoolAddr.trim().length > 0 &&
      typeof market?.activePoolAddr === 'string' &&
      market.activePoolAddr.trim().length > 0
  );
}

export function collectUpgradeMarkets(
  registry: ProtocolRegistryResponse | null,
  mode?: VerifyRegistryMarketOptions | boolean
): UpgradeMarketView[] {
  return selectUpgradeRegistryMarkets(registry).map((market) => {
    try {
      return { market, verified: verifyRegistryMarket(market, mode), error: null };
    } catch (err) {
      return {
        market,
        verified: null,
        error: err instanceof Error ? err.message : 'Invalid registry market entry',
      };
    }
  });
}

export function hasUpgradeAvailable(
  registry: ProtocolRegistryResponse | null,
  demoUpgradeSimulated = false
): boolean {
  if (demoUpgradeSimulated) return true;
  return selectUpgradeRegistryMarkets(registry).length > 0;
}

export function resolveEffectiveRegistry(
  registry: ProtocolRegistryResponse | null,
  demoUpgradeSimulated: boolean
): ProtocolRegistryResponse | null {
  if (registry) return registry;
  return demoUpgradeSimulated ? DEMO_REGISTRY_UPGRADE : null;
}

export function formatMigrationDeadlineRemaining(
  deadlineSec: number,
  nowMs: number = Date.now(),
  lang: 'ru' | 'en' = 'en'
): string {
  const ru = lang === 'ru';
  if (!Number.isFinite(deadlineSec) || deadlineSec <= 0) {
    return ru ? 'Срок не установлен' : 'No deadline set';
  }
  if (!Number.isFinite(nowMs)) return '—';
  const diffSec = Math.floor(deadlineSec - nowMs / 1000);
  const abs = Math.abs(diffSec);
  const days = Math.floor(abs / 86400);
  const hours = Math.floor((abs % 86400) / 3600);
  const minutes = Math.floor((abs % 3600) / 60);
  const seconds = abs % 60;
  const parts: string[] = [];
  if (days > 0) parts.push(ru ? `${days} дн.` : `${days}d`);
  if (hours > 0 || days > 0) parts.push(ru ? `${hours} ч` : `${hours}h`);
  if (minutes > 0 || hours > 0 || days > 0) parts.push(ru ? `${minutes} мин` : `${minutes}m`);
  if (parts.length === 0) parts.push(ru ? `${seconds} с` : `${seconds}s`);
  if (ru) {
    return diffSec >= 0
      ? `осталось ${parts.join(' ')} до дедлайна`
      : `Истёк ${parts.join(' ')} назад`;
  }
  return diffSec >= 0
    ? `${parts.join(' ')} remaining`
    : `Expired ${parts.join(' ')} ago`;
}

export function formatMigrationDeadlineUtc(deadlineSec: number): string {
  if (!Number.isFinite(deadlineSec) || deadlineSec <= 0) return '—';
  const date = new Date(deadlineSec * 1000);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

/**
 * Deterministic Basechain UserPosition placeholder derived from the pool hash.
 * Allowed ONLY in explicit Demo Mode; live/non-demo exits must supply the real
 * V1 UserPosition address (AUD2-L1).
 */
export function derivePlaceholderUserPosition(poolAddr: string, tag: number): string {
  const canonical = assertBasechainPoolAddress(poolAddr, 'pool address');
  const hashHex = canonical.slice(2);
  const first = (parseInt(hashHex.slice(0, 2), 16) ^ (tag & 0xff)) & 0xff;
  return `0:${first.toString(16).padStart(2, '0')}${hashHex.slice(2)}`;
}

/**
 * Strictly selects the UserPosition belonging to a specific pool for a market.
 * NEVER falls back to a position from another pool (e.g. V2 active pool when
 * selecting the V1 sunset position — SIM-H2).
 */
export function selectPositionForPool(
  positions: readonly UserPositionRecord[] | null | undefined,
  marketId: number,
  poolAddress: string
): UserPositionRecord | null {
  if (!Array.isArray(positions)) return null;
  const canonicalPool = assertBasechainPoolAddress(poolAddress, 'pool address');
  for (const position of positions) {
    if (!position || position.marketId !== marketId) continue;
    if (typeof position.poolAddress !== 'string' || position.poolAddress.trim().length === 0) {
      continue;
    }
    try {
      const canonical = assertBasechainPoolAddress(
        position.poolAddress,
        'position.poolAddress'
      );
      if (canonical === canonicalPool) return position;
    } catch {
      continue;
    }
  }
  return null;
}

export function selectV1MigrationPosition(
  positions: readonly UserPositionRecord[] | null | undefined,
  marketId: number,
  v1PoolAddress: string
): UserPositionRecord | null {
  return selectPositionForPool(positions, marketId, v1PoolAddress);
}

export type MigrationExitAsset = 'col' | 'sup' | 'repay';
export type MigrationDepositAsset = 'col' | 'sup';

export interface MigrationDraftSnapshot {
  marketId: number;
  asset: MigrationExitAsset | MigrationDepositAsset;
  amount: string;
  recipient: string;
  owner: string;
}

export interface BuildMigrationExitTxParams {
  registryMarket: RegistryMarket;
  asset: MigrationExitAsset;
  opId: bigint;
  /** For withdraw_col / withdraw_sup this is the raw share count; for repay it is the loan asset amount. */
  amount: bigint;
  owner: AddressInput;
  recipient?: AddressInput;
  /** Exact UI draft snapshot captured when the builder is invoked. */
  draftSnapshot?: MigrationDraftSnapshot;
  /** Optional deterministic clock for deadline checks (unix seconds). */
  nowSec?: number;
  v1UserPositionAddress?: AddressInput;
  /** Live mode (non-demo) MUST supply a real v1UserPositionAddress (AUD2-L1). */
  demoMode?: boolean;
  liveMode?: boolean;
  allowPlaceholderUserPosition?: boolean;
  minAssetsOut?: bigint;
  leafIdx?: number;
  validUntil?: number;
  signature?: WotsSignatureInput | null;
  oracleDualProof?: Cell | null;
  /** Off-chain PQ network id (e.g. -239 mainnet, -3 testnet). */
  networkId?: number;
  /** Explicit unsigned preview (no signature/leafIdx/validUntil required). */
  preview?: boolean;
  /** WOTS+C tree height from the unlocked keystore (overrides default 12). */
  signatureHeight?: number;
  /** Defense-in-depth KYT gate (false refuses migration before any BOC). */
  kytAllowed?: boolean;
  kytReason?: string;
  /** Optional jetton routing metadata forwarded to repay (TEP-74) exits. */
  userJettonWalletAddress?: AddressInput;
  jettonMasterAddress?: AddressInput;
  jettonMaster?: AddressInput;
  jettonMasterAddr?: AddressInput;
  jettonWalletCode?: Cell | Uint8Array | string;
  jettonWalletCodeBase64?: string;
  jettonLayout?: number;
  jettonHasSilentBounceFlag?: boolean;
}

export interface BuildMigrationDepositTxParams {
  registryMarket: RegistryMarket;
  asset: MigrationDepositAsset;
  opId: bigint;
  /** Token smallest-unit amount for SUBOP_SUPPLY / SUBOP_DEPOSIT_COL. */
  amount: bigint;
  owner: AddressInput;
  recipient?: AddressInput;
  /** Exact UI draft snapshot captured when the builder is invoked. */
  draftSnapshot?: MigrationDraftSnapshot;
  /** Optional deterministic clock for deadline checks (unix seconds). */
  nowSec?: number;
  /** Explicit Demo Mode allows placeholder registry fixtures; live mode rejects them. */
  demoMode?: boolean;
  liveMode?: boolean;
  userJettonWalletAddress?: AddressInput;
  jettonMasterAddress?: AddressInput;
  jettonWalletCode?: Cell | Uint8Array | string;
  jettonLayout?: number;
  jettonHasSilentBounceFlag?: boolean;
  /** Defense-in-depth KYT gate (false refuses migration before any BOC). */
  kytAllowed?: boolean;
  kytReason?: string;
}

export interface MigrationTxResult {
  step: 'exit' | 'deposit';
  asset: MigrationExitAsset | MigrationDepositAsset;
  targetPoolAddr: string;
  /** Actual message destination contract (V1 UserPosition for withdrawals, pool otherwise). */
  destinationAddr: string;
  verified: VerifiedMigrationMarket;
  tx: BuiltTransaction;
  /** Exact draft fields (amount/asset/recipient/market/owner) this BOC was built from. */
  draftSnapshot: MigrationDraftSnapshot;
}

function resolveDraftAddressRaw(input: AddressInput | undefined): string {
  if (input === undefined || input === null) return '';
  try {
    return resolveBasechainAddress(input, 'draft address').toRawString();
  } catch {
    return String(input).trim();
  }
}

function normalizeDraftSnapshot(
  paramsDraft: MigrationDraftSnapshot | undefined,
  verified: VerifiedMigrationMarket,
  asset: MigrationExitAsset | MigrationDepositAsset,
  amount: bigint,
  owner: AddressInput,
  recipient: AddressInput | undefined
): MigrationDraftSnapshot {
  if (paramsDraft !== undefined && paramsDraft !== null) {
    if (typeof paramsDraft !== 'object') {
      throw new MigrationPanelError('Migration draftSnapshot must be an object', 'invalid_market');
    }
    if (
      paramsDraft.marketId !== verified.marketId ||
      paramsDraft.asset !== asset ||
      typeof paramsDraft.amount !== 'string' ||
      typeof paramsDraft.recipient !== 'string' ||
      typeof paramsDraft.owner !== 'string'
    ) {
      throw new MigrationPanelError(
        'Migration draftSnapshot does not match the built market/asset/amount/owner',
        'invalid_market'
      );
    }
    return {
      marketId: paramsDraft.marketId,
      asset: paramsDraft.asset,
      amount: paramsDraft.amount,
      recipient: paramsDraft.recipient,
      owner: paramsDraft.owner,
    };
  }
  return {
    marketId: verified.marketId,
    asset,
    amount: amount.toString(),
    recipient: resolveDraftAddressRaw(recipient ?? owner),
    owner: resolveDraftAddressRaw(owner),
  };
}

/**
 * Step 1: build the exact exit BOC from the V1 Sunset pool.
 *   - col  -> OP_POS_WITHDRAW_COL (0xae100010)
 *   - sup  -> OP_POS_WITHDRAW_SUP (0xae100011)
 *   - repay -> TEP-74 transfer + SUBOP_REPAY (0x03) to the V1 sunset pool
 */
export function buildMigrationStep1ExitTx(
  params: BuildMigrationExitTxParams
): MigrationTxResult {
  if (!params || typeof params !== 'object') {
    throw new MigrationPanelError('Migration exit parameters are required', 'invalid_market');
  }
  if (params.kytAllowed === false) {
    throw new MigrationPanelError(
      `KYT screening blocked V1→V2 migration: ${params.kytReason ?? 'address is not clear'}`,
      'kyt_blocked'
    );
  }
  const asset = params.asset;
  if (asset !== 'col' && asset !== 'sup' && asset !== 'repay') {
    throw new MigrationPanelError(
      `Unsupported migration exit asset: ${String(asset)}`,
      'invalid_market'
    );
  }
  const liveMode = !(params.demoMode === true && params.liveMode !== true);
  const poolLiveMode =
    params.liveMode === true ||
    params.demoMode === false ||
    (asset !== 'repay' && liveMode);
  const verified = verifyRegistryMarket(params.registryMarket, { liveMode: poolLiveMode });
  assertMigrationDeadlineOpen(
    verified,
    params.nowSec ?? Math.floor(Date.now() / 1000)
  );
  if (verified.marketId > 2) {
    throw new MigrationPanelError(
      'Execution unavailable for this market yet',
      'invalid_market'
    );
  }
  if (typeof params.amount !== 'bigint' || params.amount <= 0n) {
    throw new MigrationPanelError('Exit amount must be a positive bigint', 'invalid_amount');
  }
  const draftSnapshot = normalizeDraftSnapshot(
    params.draftSnapshot,
    verified,
    asset,
    params.amount,
    params.owner,
    params.recipient
  );
  let tx: BuiltTransaction;
  let destinationAddr: string;
  if (asset === 'repay') {
    tx = buildRepayTx({
      marketId: verified.marketId,
      opId: params.opId,
      amount: params.amount,
      owner: params.owner,
      recipient: params.recipient ?? params.owner,
      poolAddress: verified.v1PoolAddr,
      ...(params.userJettonWalletAddress !== undefined
        ? { userJettonWalletAddress: params.userJettonWalletAddress }
        : {}),
      ...(params.jettonMasterAddress !== undefined
        ? { jettonMasterAddress: params.jettonMasterAddress }
        : {}),
      ...(params.jettonMaster !== undefined ? { jettonMaster: params.jettonMaster } : {}),
      ...(params.jettonMasterAddr !== undefined
        ? { jettonMasterAddr: params.jettonMasterAddr }
        : {}),
      ...(params.jettonWalletCode !== undefined
        ? { jettonWalletCode: params.jettonWalletCode }
        : {}),
      ...(params.jettonWalletCodeBase64 !== undefined
        ? { jettonWalletCodeBase64: params.jettonWalletCodeBase64 }
        : {}),
      ...(params.jettonLayout !== undefined ? { jettonLayout: params.jettonLayout } : {}),
      ...(params.jettonHasSilentBounceFlag !== undefined
        ? { jettonHasSilentBounceFlag: params.jettonHasSilentBounceFlag }
        : {}),
    });
    destinationAddr = verified.v1PoolAddr;
  } else {
    // AUD2-L1: placeholder V1 UserPosition derivation is allowed ONLY in
    // explicit Demo Mode. Live/non-demo mode MUST supply the real V1
    // UserPosition address (from indexer position telemetry or explicit input).
    const placeholderAllowed =
      !liveMode && params.allowPlaceholderUserPosition !== false;
    const supplied = params.v1UserPositionAddress;
    let rawUserPosition: string;
    if (supplied === undefined || String(supplied).trim().length === 0) {
      if (!placeholderAllowed) {
        throw new MigrationPanelError(
          'V1 UserPosition address (v1UserPositionAddress) is required for col/sup migration exits in live mode; placeholder derivation is allowed only in explicit Demo Mode',
          'invalid_address'
        );
      }
      rawUserPosition = derivePlaceholderUserPosition(verified.v1PoolAddr, 0xb1);
    } else {
      rawUserPosition = assertBasechainPoolAddress(
        String(supplied),
        'v1UserPositionAddress'
      );
      if (liveMode && isPlaceholderAddress(rawUserPosition)) {
        throw new MigrationPanelError(
          'V1 UserPosition address (v1UserPositionAddress) is a placeholder/demo address and is forbidden in Live Mode migration exits',
          'invalid_address'
        );
      }
    }
    destinationAddr = rawUserPosition;
    const withdrawParams = {
      marketId: verified.marketId,
      opId: params.opId,
      amount: 0n,
      shares: params.amount,
      owner: params.owner,
      recipient: params.recipient ?? params.owner,
      userPositionAddress: rawUserPosition,
      minAssetsOut: params.minAssetsOut ?? 0n,
      leafIdx: params.leafIdx,
      validUntil: params.validUntil,
      signature: params.signature ?? null,
      oracleDualProof: params.oracleDualProof ?? null,
      networkId: params.networkId,
      signatureHeight: params.signatureHeight,
      preview:
        params.preview ??
        (params.signature == null &&
          params.leafIdx === undefined &&
          params.validUntil === undefined),
    };
    tx =
      asset === 'col'
        ? buildWithdrawColTx(withdrawParams)
        : buildWithdrawSupTx(withdrawParams);
  }
  return {
    step: 'exit',
    asset,
    targetPoolAddr: verified.v1PoolAddr,
    destinationAddr,
    verified,
    tx,
    draftSnapshot,
  };
}

/**
 * Step 2: build the exact deposit BOC into the verified V2 Active pool.
 *   - col -> TEP-74 transfer + SUBOP_DEPOSIT_COL (0x02)
 *   - sup -> TEP-74 transfer + SUBOP_SUPPLY (0x01)
 */
export function buildMigrationStep2DepositTx(
  params: BuildMigrationDepositTxParams
): MigrationTxResult {
  if (!params || typeof params !== 'object') {
    throw new MigrationPanelError('Migration deposit parameters are required', 'invalid_market');
  }
  if (params.kytAllowed === false) {
    throw new MigrationPanelError(
      `KYT screening blocked V1→V2 migration: ${params.kytReason ?? 'address is not clear'}`,
      'kyt_blocked'
    );
  }
  const liveMode = params.liveMode === true || params.demoMode === false;
  const verified = verifyRegistryMarket(params.registryMarket, { liveMode });
  assertMigrationDeadlineOpen(
    verified,
    params.nowSec ?? Math.floor(Date.now() / 1000)
  );
  if (verified.marketId > 2) {
    throw new MigrationPanelError(
      'Execution unavailable for this market yet',
      'invalid_market'
    );
  }
  const asset = params.asset;
  if (asset !== 'col' && asset !== 'sup') {
    throw new MigrationPanelError(
      `Unsupported migration deposit asset: ${String(asset)}`,
      'invalid_market'
    );
  }
  if (typeof params.amount !== 'bigint' || params.amount <= 0n) {
    throw new MigrationPanelError('Deposit amount must be a positive bigint', 'invalid_amount');
  }
  const draftSnapshot = normalizeDraftSnapshot(
    params.draftSnapshot,
    verified,
    asset,
    params.amount,
    params.owner,
    params.recipient
  );
  const common = {
    marketId: verified.marketId,
    opId: params.opId,
    amount: params.amount,
    owner: params.owner,
    recipient: params.recipient ?? params.owner,
    poolAddress: verified.v2PoolAddr,
    ...(params.userJettonWalletAddress !== undefined
      ? { userJettonWalletAddress: params.userJettonWalletAddress }
      : {}),
    ...(params.jettonMasterAddress !== undefined
      ? { jettonMasterAddress: params.jettonMasterAddress }
      : {}),
    ...(params.jettonWalletCode !== undefined
      ? { jettonWalletCode: params.jettonWalletCode }
      : {}),
    ...(params.jettonLayout !== undefined ? { jettonLayout: params.jettonLayout } : {}),
    ...(params.jettonHasSilentBounceFlag !== undefined
      ? { jettonHasSilentBounceFlag: params.jettonHasSilentBounceFlag }
      : {}),
  };
  const tx = asset === 'col' ? buildDepositColTx(common) : buildSupplyTx(common);
  return {
    step: 'deposit',
    asset,
    targetPoolAddr: verified.v2PoolAddr,
    destinationAddr: verified.v2PoolAddr,
    verified,
    tx,
    draftSnapshot,
  };
}

// ---------------------------------------------------------------------------
// DOM rendering (document.createElement + textContent only)
// ---------------------------------------------------------------------------

type Child = Node | string | null | undefined | false;

function createEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function appendChildren(parent: Node, children: Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    parent.appendChild(
      typeof child === 'string' ? document.createTextNode(child) : child
    );
  }
}

function createBadge(
  text: string,
  kind: 'ok' | 'warn' | 'danger' | 'accent' | 'neutral' = 'neutral'
): HTMLSpanElement {
  return createEl('span', `badge ${kind}`, text);
}

function createStatusLine(
  text: string,
  kind: 'ok' | 'error' | 'plain' = 'plain'
): HTMLDivElement {
  return createEl(
    'div',
    kind === 'plain' ? 'status-line' : `status-line ${kind}`,
    text
  );
}

function createField(labelText: string, control: HTMLElement, hintText?: string): HTMLDivElement {
  const wrap = createEl('div', 'field');
  const label = createEl('label', undefined, labelText);
  if (control.id) label.htmlFor = control.id;
  wrap.append(label, control);
  if (hintText) wrap.append(createEl('div', 'hint', hintText));
  return wrap;
}

function createSelect(
  id: string,
  options: Array<{ value: string; label: string }>,
  value: string
): HTMLSelectElement {
  const select = createEl('select', 'select');
  select.id = id;
  for (const option of options) {
    const opt = createEl('option', undefined, option.label);
    opt.value = option.value;
    select.append(opt);
  }
  select.value = value;
  return select;
}

function createTextInput(id: string, value: string, placeholder: string): HTMLInputElement {
  const input = createEl('input', 'input mono');
  input.id = id;
  input.type = 'text';
  input.inputMode = 'decimal';
  input.autocomplete = 'off';
  input.value = value;
  input.placeholder = placeholder;
  return input;
}

function shorten(value: string, head = 14, tail = 8): string {
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

function addKeyValue(parent: HTMLElement, label: string, value: string, mono = false): void {
  const row = createEl('div', 'migration-kv');
  row.append(
    createEl('span', 'migration-k', label),
    createEl('span', mono ? 'migration-v mono' : 'migration-v', value)
  );
  parent.append(row);
}

function addCodeBlock(
  parent: HTMLElement,
  label: string,
  value: string,
  id?: string
): void {
  const section = createEl('div', 'output-section');
  section.append(createEl('span', 'output-label', label));
  const block = createEl('div', 'code-block', value);
  if (id) block.id = id;
  section.append(block);
  parent.append(section);
}

function renderTxResult(result: MigrationTxResult, lang: 'ru' | 'en' = 'en'): HTMLElement {
  const ru = lang === 'ru';
  const box = createEl('div', 'migration-result');
  const badges = createEl('div', 'badge-row');
  badges.append(
    createBadge(
      result.step === 'exit'
        ? ru
          ? 'Шаг 1 · Выход из V1 Sunset'
          : 'Step 1 · V1 Sunset Exit'
        : ru
          ? 'Шаг 2 · Депозит в V2 Active'
          : 'Step 2 · V2 Active Deposit',
      'accent'
    ),
    createBadge(`${result.tx.actionLabel} · ${result.tx.action}`, 'neutral'),
    createBadge(`op ${result.tx.opcodeHex}`, 'neutral')
  );
  if (result.tx.subOpHex) badges.append(createBadge(`subop ${result.tx.subOpHex}`, 'neutral'));
  badges.append(
    createBadge(`${ru ? 'цель' : 'target'} ${shorten(result.targetPoolAddr)}`, 'ok'),
    createBadge(`V2 codeHash ${shorten(result.verified.v2CodeHash)}`, 'ok')
  );
  box.append(badges);
  addKeyValue(box, 'Target pool (wc=0)', result.targetPoolAddr, true);
  addKeyValue(box, 'Message destination (wc=0)', result.destinationAddr, true);
  addKeyValue(box, ru ? 'Хеш payload' : 'Payload hash', result.tx.payloadHashHex, true);
  const codes = createEl('div', 'migration-codes');
  addCodeBlock(codes, 'BOC (hex)', result.tx.bocHex);
  addCodeBlock(codes, 'BOC (base64)', result.tx.bocBase64);
  box.append(codes);
  return box;
}

export interface MigrationPanelCallbacks {
  onSelectMarket(marketId: number): void;
  onStep1AssetChange(asset: MigrationExitAsset): void;
  onStep1AmountInput(value: string): void;
  onBuildStep1(): void;
  onStep2AssetChange(asset: MigrationDepositAsset): void;
  onStep2AmountInput(value: string): void;
  onBuildStep2(): void;
  onTonConnectSendStep1?(): void;
  onTonConnectSendStep2?(): void;
}

export interface MigrationPanelInput {
  registry: ProtocolRegistryResponse | null;
  registryError: string | null;
  demoUpgradeSimulated: boolean;
  demoMode: boolean;
  markets: Array<{ marketId: number; name: string; colSymbol: string; loanSymbol: string }>;
  selectedMarketId: number;
  migrationMarketId: number | null;
  step1Asset: MigrationExitAsset;
  step1Amount: string;
  step2Asset: MigrationDepositAsset;
  step2Amount: string;
  step1Result: MigrationTxResult | null;
  step2Result: MigrationTxResult | null;
  /** True after Step 1 send was submitted and awaits on-chain confirmation. */
  step1Sent?: boolean;
  /** True after Step 2 send was submitted and awaits on-chain confirmation. */
  step2Sent?: boolean;
  tonConnectReady?: boolean;
  error: string | null;
  /** Optional KYT screening summary rendered as status badge + disclaimer. */
  kytScreening?: KytActorScreening | null;
  nowMs: number;
  /** Optional UI language (defaults to 'en'). */
  lang?: 'ru' | 'en';
  callbacks: MigrationPanelCallbacks;
}

export function renderMigrationSection(input: MigrationPanelInput): HTMLElement {
  const lang: 'ru' | 'en' = input.lang === 'ru' ? 'ru' : 'en';
  const ru = lang === 'ru';
  const registry = resolveEffectiveRegistry(input.registry, input.demoUpgradeSimulated);
  const section = createEl('section', 'stack migration-section');
  section.id = 'migration-section';

  const banner = createEl('div', 'banner upgrade');
  banner.id = 'migration-banner';
  const bannerTitle = createEl(
    'div',
    'banner-title',
    ru
      ? 'Доступно обновление протокола: V1 Sunset → V2 Active'
      : 'Protocol Upgrade Available: V1 Sunset → V2 Active'
  );
  const bannerSub = createEl(
    'div',
    'small muted',
    input.demoMode && input.demoUpgradeSimulated
      ? ru
        ? 'Симуляция Demo включена: детерминированный fixture ProtocolRegistry V1 Sunset → V2 Active (офлайн, backend не требуется).'
        : 'Demo simulation is ON: deterministic V1 Sunset → V2 Active ProtocolRegistry fixture (offline, no backend required).'
      : ru
        ? 'ProtocolRegistry сообщает о V1 пуле в режиме sunset с активным преемником V2. Выйдите из V1 пула до дедлайна миграции, затем внесите депозит в проверенный активный пул V2.'
        : 'ProtocolRegistry reports a sunset V1 pool with an active V2 successor. Exit the V1 pool before the migration deadline, then deposit into the verified V2 active pool.'
  );
  banner.append(bannerTitle, bannerSub);
  section.append(banner);

  if (input.registryError) {
    section.append(
      createStatusLine(
        ru ? `Реестр: ${input.registryError}` : `Registry: ${input.registryError}`,
        'error'
      )
    );
  }

  const views = collectUpgradeMarkets(registry, { liveMode: !input.demoMode });
  const marketLookup = new Map(input.markets.map((market) => [market.marketId, market]));

  const head = createEl('div', 'section-head');
  head.append(
    createEl(
      'span',
      'section-title',
      ru ? 'ProtocolRegistry · Миграция V1 → V2' : 'ProtocolRegistry · V1 → V2 Migration'
    ),
    createEl(
      'span',
      'small muted',
      registry
        ? ru
          ? `Протокол v${registry.protocolVersion} · мин. клиент v${registry.minClientVersion} · рынков с обновлением: ${views.length}`
          : `Protocol v${registry.protocolVersion} · min client v${registry.minClientVersion} · ${views.length} upgrade market${views.length === 1 ? '' : 's'}`
        : ru
          ? 'Реестр недоступен'
          : 'Registry unavailable'
    )
  );
  section.append(head);

  if (views.length === 0) {
    section.append(
      createEl(
        'div',
        'empty-state',
        ru
          ? 'Ни один рынок реестра сейчас не содержит одновременно V1 sunset пул и активный V2 пул.'
          : 'No registry market currently advertises both a sunset V1 pool and an active V2 pool.'
      )
    );
    return section;
  }

  // Verified registry market overview
  const cards = createEl('div', 'migration-markets');
  for (const view of views) {
    const info = marketLookup.get(view.market.marketId);
    const name = info?.name ?? (ru ? `Рынок #${view.market.marketId}` : `Market #${view.market.marketId}`);
    const card = createEl('div', 'panel migration-market-card');
    card.id = `migration-market-${view.market.marketId}`;
    const header = createEl('div', 'panel-header');
    const titleWrap = createEl('div');
    titleWrap.append(
      createEl('div', 'panel-title', `#${view.market.marketId} ${name}`),
      createEl(
        'div',
        'panel-sub',
        view.verified
          ? ru
            ? `Проверенные пулы Basechain wc=0 · V${view.verified.sunsetVersion} Sunset → V${view.verified.activeVersion} Active`
            : `Verified Basechain wc=0 pools · V${view.verified.sunsetVersion} Sunset → V${view.verified.activeVersion} Active`
          : ru
            ? 'Запись реестра не прошла строгую проверку миграции'
            : 'Registry entry failed strict migration verification'
      )
    );
    header.append(titleWrap);
    if (view.verified) {
      header.append(
        createBadge(`V${view.verified.sunsetVersion} → V${view.verified.activeVersion}`, 'accent'),
        createBadge(ru ? 'wc=0 проверено' : 'wc=0 verified', 'ok'),
        createBadge('64-hex codeHash', 'ok')
      );
    } else {
      header.append(createBadge(ru ? 'Проверка не пройдена' : 'Verification failed', 'danger'));
    }
    card.append(header);

    if (view.verified) {
      const kv = createEl('div', 'migration-kv-list');
      addKeyValue(kv, 'v1PoolAddr (V1 Sunset)', view.verified.v1PoolAddr, true);
      addKeyValue(kv, 'v2PoolAddr (V2 Active)', view.verified.v2PoolAddr, true);
      addKeyValue(kv, 'v2CodeHash (non-zero 64-hex)', view.verified.v2CodeHash, true);
      const remaining = formatMigrationDeadlineRemaining(
        view.verified.migrationDeadline,
        input.nowMs,
        lang
      );
      const expired = view.verified.migrationDeadline * 1000 <= input.nowMs;
      const deadlineRow = createEl('div', 'migration-kv');
      deadlineRow.append(
        createEl('span', 'migration-k', 'migrationDeadline'),
        createEl(
          'span',
          'migration-v mono',
          `${formatMigrationDeadlineUtc(view.verified.migrationDeadline)} · ${remaining}`
        ),
        createBadge(
          expired ? (ru ? 'Истёк' : 'Expired') : ru ? 'Активен' : 'Active',
          expired ? 'danger' : 'warn'
        )
      );
      kv.append(deadlineRow);
      card.append(kv);
    } else if (view.error) {
      card.append(
        createStatusLine(
          ru ? `Проверка отклонена: ${view.error}` : `Verification rejected: ${view.error}`,
          'error'
        )
      );
    }

    if (input.migrationMarketId !== view.market.marketId) {
      const useBtn = createEl(
        'button',
        'btn ghost sm',
        ru ? 'Использовать в помощнике миграции' : 'Use in Migration Assistant'
      );
      useBtn.type = 'button';
      useBtn.id = `btn-migration-use-${view.market.marketId}`;
      useBtn.addEventListener('click', () =>
        input.callbacks.onSelectMarket(view.market.marketId)
      );
      card.append(useBtn);
    } else {
      card.append(createBadge(ru ? 'Выбрано для помощника' : 'Selected for assistant', 'ok'));
    }
    cards.append(card);
  }
  section.append(cards);

  // 2-step Migration Assistant
  const assistant = createEl('div', 'panel migration-assistant');
  assistant.id = 'migration-assistant';
  const assistantHeader = createEl('div', 'panel-header');
  const assistantTitle = createEl('div');
  assistantTitle.append(
    createEl(
      'div',
      'panel-title',
      ru ? 'Помощник миграции (2 шага)' : 'Migration Assistant (2 steps)'
    ),
    createEl(
      'div',
      'panel-sub',
      ru
        ? 'Шаг 1 — выход из V1 Sunset пула · Шаг 2 — депозит в проверенный V2 Active пул'
        : 'Step 1 exits the V1 Sunset pool · Step 2 deposits into the verified V2 Active pool'
    )
  );
  assistantHeader.append(
    assistantTitle,
    createBadge(
      ru ? 'Точный сборщик BOC @ton/core' : 'Exact @ton/core BOC builder',
      'accent'
    )
  );
  assistant.append(assistantHeader);

  // KYT gate status badge + concise non-custodial gateway disclaimer.
  const kytStatus = getKytDisplayStatus(input.kytScreening, lang);
  const kytRow = createEl('div', 'kyt-status-row');
  const kytBadge = createBadge(kytStatus.label, kytStatus.kind);
  kytBadge.id = 'migration-kyt-status-badge';
  kytRow.append(kytBadge, createEl('span', 'small muted', kytStatus.detail));
  assistant.append(kytRow);
  const kytNote = lang === 'ru' ? getKytDisclaimer('ru') : KYT_DISCLAIMER;
  assistant.append(createEl('div', 'kyt-disclaimer', kytNote));

  const selectedView =
    views.find((view) => view.market.marketId === input.migrationMarketId) ??
    views.find((view) => view.market.marketId === input.selectedMarketId) ??
    views.find((view) => view.verified !== null) ??
    views[0];

  if (views.length > 1) {
    const pickerWrap = createEl('div', 'field migration-market-picker');
    const pickerLabel = createEl('label', undefined, ru ? 'Рынок миграции' : 'Migration market');
    pickerLabel.htmlFor = 'migration-market-select';
    const picker = createSelect(
      'migration-market-select',
      views.map((view) => ({
        value: String(view.market.marketId),
        label: `#${view.market.marketId} ${marketLookup.get(view.market.marketId)?.name ?? (ru ? 'Рынок' : 'Market')}`,
      })),
      String(selectedView.market.marketId)
    );
    picker.addEventListener('change', () => {
      const next = Number(picker.value);
      if (Number.isInteger(next)) input.callbacks.onSelectMarket(next);
    });
    pickerWrap.append(pickerLabel, picker);
    assistant.append(pickerWrap);
  }

  if (!selectedView.verified) {
    assistant.append(
      createStatusLine(
        ru
          ? `Миграция отклонена: ${selectedView.error ?? 'рынок реестра не прошёл проверку'}`
          : `Migration refused: ${selectedView.error ?? 'registry market failed verification'}`,
        'error'
      )
    );
    section.append(assistant);
    return section;
  }

  const verified = selectedView.verified;
  const info = marketLookup.get(verified.marketId);
  const colSymbol = info?.colSymbol ?? 'COL';
  const loanSymbol = info?.loanSymbol ?? 'LOAN';

  const stepsGrid = createEl('div', 'migration-steps');

  // Step 1
  const step1 = createEl('div', 'migration-step');
  step1.id = 'migration-step-1';
  const step1Head = createEl('div', 'row between');
  step1Head.append(
    createEl(
      'div',
      'panel-sub',
      ru
        ? 'Шаг 1 · Выход из V1 Sunset пула (OP_POS_WITHDRAW_COL / OP_POS_WITHDRAW_SUP / SUBOP_REPAY)'
        : 'Step 1 · Exit V1 Sunset pool (OP_POS_WITHDRAW_COL / OP_POS_WITHDRAW_SUP / SUBOP_REPAY)'
    ),
    createBadge(`V1 · ${shorten(verified.v1PoolAddr)}`, 'warn')
  );
  step1.append(step1Head);

  const step1Grid = createEl('div', 'form-grid');
  const step1Symbol = input.step1Asset === 'col' ? colSymbol : loanSymbol;
  const step1AssetSelect = createSelect(
    'migration-step1-asset',
    [
      {
        value: 'col',
        label: ru
          ? `Вывести залог · OP_POS_WITHDRAW_COL (${colSymbol})`
          : `Withdraw Collateral · OP_POS_WITHDRAW_COL (${colSymbol})`,
      },
      {
        value: 'sup',
        label: ru
          ? `Вывести поставку · OP_POS_WITHDRAW_SUP (${loanSymbol})`
          : `Withdraw Supply · OP_POS_WITHDRAW_SUP (${loanSymbol})`,
      },
      {
        value: 'repay',
        label: ru
          ? `Погасить долг · SUBOP_REPAY (${loanSymbol})`
          : `Repay Debt · SUBOP_REPAY (${loanSymbol})`,
      },
    ],
    input.step1Asset
  );
  step1AssetSelect.addEventListener('change', () => {
    const next = step1AssetSelect.value;
    if (next === 'col' || next === 'sup' || next === 'repay') {
      input.callbacks.onStep1AssetChange(next);
    }
  });
  const step1AmountInput = createTextInput(
    'migration-step1-amount',
    input.step1Amount,
    ru ? `напр. 100 ${step1Symbol}` : `e.g. 100 ${step1Symbol}`
  );
  step1AmountInput.addEventListener('input', () => {
    const sanitized = sanitizeAmountInput(step1AmountInput.value);
    if (step1AmountInput.value !== sanitized) step1AmountInput.value = sanitized;
    input.callbacks.onStep1AmountInput(sanitized);
  });
  step1Grid.append(
    createField(ru ? 'Актив выхода' : 'Exit asset', step1AssetSelect),
    createField(ru ? `Сумма (${step1Symbol})` : `Amount (${step1Symbol})`, step1AmountInput)
  );
  step1.append(step1Grid);
  const step1Hint = createEl(
    'div',
    'hint',
    ru
      ? `V1 sunset пул (проверен wc=0): ${verified.v1PoolAddr}. Сообщения вывода залога/поставки доставляются в V1 контракт UserPosition владельца (явный адрес, positionAddress из индексатора или плейсхолдер только в явном Demo Mode) — никогда молча на выдуманный адрес в live-режиме; погашение — это TEP-74 перевод в V1 пул.`
      : `V1 sunset pool (verified wc=0): ${verified.v1PoolAddr}. Collateral/supply withdraw messages are delivered to the owner's V1 UserPosition contract (explicit address, indexer positionAddress, or explicit Demo Mode placeholder only) — never silently to a fabricated address in live mode; repay is a TEP-74 transfer to the V1 pool.`
  );
  step1Hint.id = 'migration-step1-destination-hint';
  step1.append(step1Hint);
  const step1Actions = createEl('div', 'form-actions');
  const buildStep1Btn = createEl(
    'button',
    'btn primary sm',
    ru ? 'Собрать BOC выхода шага 1' : 'Build Step 1 Exit BOC'
  );
  buildStep1Btn.type = 'button';
  buildStep1Btn.id = 'btn-migration-step1';
  buildStep1Btn.addEventListener('click', () => input.callbacks.onBuildStep1());
  step1Actions.append(
    buildStep1Btn,
    createBadge(ru ? 'V1 пул проверен wc=0' : 'V1 pool verified wc=0', 'ok')
  );
  step1.append(step1Actions);
  if (input.step1Result) {
    step1.append(renderTxResult(input.step1Result, lang));
    if (input.tonConnectReady && input.callbacks.onTonConnectSendStep1) {
      const sendStep1 = createEl(
        'button',
        'btn secondary sm',
        ru ? 'Отправить шаг 1 через TON Connect' : 'Send Step 1 via TON Connect'
      );
      sendStep1.type = 'button';
      sendStep1.id = 'btn-migration-step1-send';
      if (input.step1Sent) sendStep1.disabled = true;
      sendStep1.addEventListener('click', () => input.callbacks.onTonConnectSendStep1?.());
      step1Actions.append(sendStep1);
      if (input.step1Sent) {
        step1Actions.append(
          createBadge(
            ru ? 'Отправлено — ожидание подтверждения' : 'Sent — awaiting confirmation',
            'neutral'
          )
        );
      }
      if (input.step1Result.tx.signed) {
        step1Actions.append(
          createBadge(ru ? 'Подписанный PQ BOC готов' : 'Signed PQ BOC ready', 'ok')
        );
      } else if (input.step1Result.tx.requiresPqSignature) {
        step1Actions.append(
          createBadge(
            ru ? 'Перед отправкой требуется подпись' : 'Signature required before send',
            'warn'
          )
        );
      }
    }
  }
  stepsGrid.append(step1);

  // Step 2
  const step2 = createEl('div', 'migration-step');
  step2.id = 'migration-step-2';
  const step2Head = createEl('div', 'row between');
  step2Head.append(
    createEl(
      'div',
      'panel-sub',
      ru
        ? 'Шаг 2 · Депозит в проверенный V2 Active пул (SUBOP_SUPPLY / SUBOP_DEPOSIT_COL)'
        : 'Step 2 · Deposit into verified V2 Active pool (SUBOP_SUPPLY / SUBOP_DEPOSIT_COL)'
    ),
    createBadge(`V2 · ${shorten(verified.v2PoolAddr)}`, 'ok')
  );
  step2.append(step2Head);

  const step2Grid = createEl('div', 'form-grid');
  const step2Symbol = input.step2Asset === 'col' ? colSymbol : loanSymbol;
  const step2AssetSelect = createSelect(
    'migration-step2-asset',
    [
      {
        value: 'col',
        label: ru
          ? `Внести залог · SUBOP_DEPOSIT_COL (${colSymbol})`
          : `Deposit Collateral · SUBOP_DEPOSIT_COL (${colSymbol})`,
      },
      {
        value: 'sup',
        label: ru
          ? `Внести поставку · SUBOP_SUPPLY (${loanSymbol})`
          : `Supply · SUBOP_SUPPLY (${loanSymbol})`,
      },
    ],
    input.step2Asset
  );
  step2AssetSelect.addEventListener('change', () => {
    const next = step2AssetSelect.value;
    if (next === 'col' || next === 'sup') {
      input.callbacks.onStep2AssetChange(next);
    }
  });
  const step2AmountInput = createTextInput(
    'migration-step2-amount',
    input.step2Amount,
    ru ? `напр. 100 ${step2Symbol}` : `e.g. 100 ${step2Symbol}`
  );
  step2AmountInput.addEventListener('input', () => {
    const sanitized = sanitizeAmountInput(step2AmountInput.value);
    if (step2AmountInput.value !== sanitized) step2AmountInput.value = sanitized;
    input.callbacks.onStep2AmountInput(sanitized);
  });
  step2Grid.append(
    createField(ru ? 'Актив депозита' : 'Deposit asset', step2AssetSelect),
    createField(ru ? `Сумма (${step2Symbol})` : `Amount (${step2Symbol})`, step2AmountInput)
  );
  step2.append(step2Grid);
  step2.append(
    createEl(
      'div',
      'hint',
      ru
        ? `Целевой активный пул V2 (проверен wc=0): ${verified.v2PoolAddr} · codeHash ${verified.v2CodeHash} (проверенный non-zero 64-hex).`
        : `Target V2 active pool (verified wc=0): ${verified.v2PoolAddr} · codeHash ${verified.v2CodeHash} (non-zero 64-hex verified).`
    )
  );
  const step2Actions = createEl('div', 'form-actions');
  const buildStep2Btn = createEl(
    'button',
    'btn primary sm',
    ru ? 'Собрать BOC депозита шага 2' : 'Build Step 2 Deposit BOC'
  );
  buildStep2Btn.type = 'button';
  buildStep2Btn.id = 'btn-migration-step2';
  buildStep2Btn.addEventListener('click', () => input.callbacks.onBuildStep2());
  step2Actions.append(
    buildStep2Btn,
    createBadge(ru ? 'V2 codeHash проверен' : 'V2 codeHash verified', 'ok')
  );
  step2.append(step2Actions);
  if (input.step2Result) {
    step2.append(renderTxResult(input.step2Result, lang));
    if (input.tonConnectReady && input.callbacks.onTonConnectSendStep2) {
      const sendStep2 = createEl(
        'button',
        'btn secondary sm',
        ru ? 'Отправить шаг 2 через TON Connect' : 'Send Step 2 via TON Connect'
      );
      sendStep2.type = 'button';
      sendStep2.id = 'btn-migration-step2-send';
      if (input.step2Sent) sendStep2.disabled = true;
      sendStep2.addEventListener('click', () => input.callbacks.onTonConnectSendStep2?.());
      step2Actions.append(sendStep2);
      if (input.step2Sent) {
        step2Actions.append(
          createBadge(
            ru ? 'Отправлено — ожидание подтверждения' : 'Sent — awaiting confirmation',
            'neutral'
          )
        );
      }
    }
  }
  stepsGrid.append(step2);

  assistant.append(stepsGrid);
  if (input.error) assistant.append(createStatusLine(input.error, 'error'));
  section.append(assistant);
  return section;
}
