/**
 * Typed client for the Aegis TON-PQ `aegis-indexer` JSON API plus a built-in
 * deterministic Demo Mode dataset.
 *
 * Endpoints (see services-rs/crates/aegis-indexer/src/server.rs):
 *   GET /health
 *   GET /api/v1/markets
 *   GET /api/v1/markets/:id
 *   GET /api/v1/positions/:owner
 *   GET /api/v1/markets/:id/positions   (graceful fallback on older indexers)
 *   GET /api/v1/registry                (graceful null fallback on older indexers)
 *
 * Security / robustness:
 *   - only http:// and https:// base URLs (rejects javascript:, data:, ftp:, ...)
 *   - AbortController request timeouts
 *   - strict finite / positive schema validation (zero crashes on hostile JSON)
 *   - ProtocolRegistry addresses must be Basechain (wc=0) when non-empty
 */

import './bufferShim';
import { beginCell, Cell } from '@ton/core';
import { canonicalizeTonAddress } from './walletAdapter';
import { TX_MARKETS } from './txBuilder';
import {
  computeIrmRates,
  resolveMarketIrmParams,
  resolveMarketKinkPct,
  type IrmMarketMetadata,
} from './irmChart';

export const DEFAULT_LOCAL_API_BASE_URL = 'http://127.0.0.1:8080';
export const DEFAULT_API_TIMEOUT_MS = 8_000;
export const MAX_RESPONSE_TEXT_LENGTH = 2_000_000;
/** Highest supported marketId (extensible 0..31 window, not a 3-market cap). */
export const MAX_MARKET_ID = 31;
export const MAX_MARKETS = MAX_MARKET_ID + 1;

// D2: remember indexer base URLs whose /history endpoint is explicitly
// unsupported (HTTP 405/501) so the 12s polling loop never repeats the request.
// Transient HTTP 404 is NOT cached so it can recover after a backend upgrade.
const unsupportedHistoryBaseUrls = new Set<string>();

/** Clears the per-base-URL negative history cache (useful for tests/reconnects). */
export function clearUnsupportedHistoryBaseUrls(): void {
  unsupportedHistoryBaseUrls.clear();
}

declare const __VITE_API_BASE_URL__: string | undefined;
declare const __VITE_MAINNET_API_BASE_URL__: string | undefined;
declare const __VITE_TESTNET_API_BASE_URL__: string | undefined;
declare const __VITE_DEFAULT_NETWORK__: string | undefined;
declare const __VITE_ENABLE_DEV_MODE__: string | undefined;
declare const __VITE_TONCONNECT_MANIFEST_URL__: string | undefined;
declare const __VITE_APP_URL__: string | undefined;
declare const __VITE_GITHUB_URL__: string | undefined;

function readGlobalStringConstant(name: string): string {
  try {
    const value = (globalThis as unknown as Record<string, unknown>)[name];
    return typeof value === 'string' ? value.trim() : '';
  } catch {
    return '';
  }
}

export function getConfiguredApiBaseUrl(): string {
  const raw =
    typeof __VITE_API_BASE_URL__ === 'string'
      ? __VITE_API_BASE_URL__
      : readGlobalStringConstant('__VITE_API_BASE_URL__');
  return raw.trim();
}

function getConfiguredMainnetApiBaseUrl(): string {
  const raw =
    typeof __VITE_MAINNET_API_BASE_URL__ === 'string'
      ? __VITE_MAINNET_API_BASE_URL__
      : readGlobalStringConstant('__VITE_MAINNET_API_BASE_URL__');
  return raw.trim();
}

function getConfiguredTestnetApiBaseUrl(): string {
  const raw =
    typeof __VITE_TESTNET_API_BASE_URL__ === 'string'
      ? __VITE_TESTNET_API_BASE_URL__
      : readGlobalStringConstant('__VITE_TESTNET_API_BASE_URL__');
  return raw.trim();
}

export type DefaultNetworkMode = 'mainnet' | 'testnet';

/**
 * Build-time `VITE_DEFAULT_NETWORK` selector (`mainnet` | `testnet`). When
 * unset or invalid the hosted app defaults to Testnet so a Testnet indexer
 * deployment never starts in Mainnet mode (or signs Mainnet chain id -239).
 */
export function getConfiguredDefaultNetwork(): DefaultNetworkMode | null {
  const raw =
    typeof __VITE_DEFAULT_NETWORK__ === 'string'
      ? __VITE_DEFAULT_NETWORK__
      : readGlobalStringConstant('__VITE_DEFAULT_NETWORK__');
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'mainnet' || normalized === 'testnet') return normalized;
  return null;
}

export function resolveDefaultNetworkMode(): DefaultNetworkMode {
  return getConfiguredDefaultNetwork() ?? 'testnet';
}

export function validateApiBaseUrl(raw: string): string {
  if (typeof raw !== 'string') {
    throw new IndexerApiError('API base URL must be a string', 'invalid_url');
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new IndexerApiError('API base URL is empty', 'invalid_url');
  }
  if (trimmed.length > 512) {
    throw new IndexerApiError('API base URL is too long', 'invalid_url');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new IndexerApiError(`Invalid API base URL: ${trimmed}`, 'invalid_url');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new IndexerApiError(
      `Unsupported URL scheme "${parsed.protocol.replace(/:$/, '')}" — only http:// and https:// are allowed`,
      'invalid_url'
    );
  }
  if (parsed.protocol === 'http:') {
    const host = parsed.hostname.toLowerCase();
    const isLoopback =
      host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
    if (!isLoopback) {
      throw new IndexerApiError(
        'Plaintext http:// API base URLs are only allowed for loopback hosts (localhost, 127.0.0.1, [::1]); use https:// for remote hosts',
        'invalid_url'
      );
    }
  }
  if (parsed.username || parsed.password) {
    throw new IndexerApiError('API base URL must not contain credentials', 'invalid_url');
  }
  if (parsed.search || parsed.hash) {
    throw new IndexerApiError('API base URL must not contain query or fragment', 'invalid_url');
  }
  let pathname = parsed.pathname.replace(/\/+$/, '');
  if (pathname === '/') pathname = '';
  return `${parsed.protocol}//${parsed.host}${pathname}`;
}

function resolveProductionSameOriginBaseUrl(): string | null {
  try {
    // Vite statically replaces `process.env.NODE_ENV` in production builds.
    // Local dev & Node tests stay on http://127.0.0.1:8080; a production
    // browser served from a non-loopback origin talks to its own origin.
    // @ts-ignore -- injected by Vite's build define.
    const productionBuild = process.env.NODE_ENV === 'production';
    if (productionBuild && typeof window !== 'undefined' && window.location) {
      const protocol = (window.location.protocol || '').toLowerCase();
      const hostname = (window.location.hostname || '').toLowerCase();
      const isLoopback =
        hostname === 'localhost' ||
        hostname === '127.0.0.1' ||
        hostname === '[::1]' ||
        hostname === '::1';
      if (!isLoopback && (protocol === 'https:' || protocol === 'http:') && window.location.origin) {
        try {
          return validateApiBaseUrl(window.location.origin);
        } catch {
          return DEFAULT_LOCAL_API_BASE_URL;
        }
      }
    }
  } catch {
    // Browser globals / process env unavailable: use the local default.
  }
  return null;
}

export function resolveDefaultApiBaseUrl(): string {
  try {
    const configured = getConfiguredApiBaseUrl();
    if (configured) return validateApiBaseUrl(configured);
  } catch {
    // Invalid build-time env falls back to the local indexer default.
  }
  return resolveProductionSameOriginBaseUrl() ?? DEFAULT_LOCAL_API_BASE_URL;
}

export function resolveMainnetApiBaseUrl(): string {
  try {
    const configured = getConfiguredMainnetApiBaseUrl();
    if (configured) return validateApiBaseUrl(configured);
  } catch {
    // Invalid build-time env falls back to the default API URL.
  }
  return resolveDefaultApiBaseUrl();
}

export function resolveTestnetApiBaseUrl(): string {
  try {
    const configured = getConfiguredTestnetApiBaseUrl();
    if (configured) return validateApiBaseUrl(configured);
  } catch {
    // Fall through to legacy configured URL / same-origin resolution.
  }
  try {
    const legacy = getConfiguredApiBaseUrl();
    if (legacy) return validateApiBaseUrl(legacy);
  } catch {
    // Fall through to same-origin resolution.
  }
  return resolveProductionSameOriginBaseUrl() ?? DEFAULT_LOCAL_API_BASE_URL;
}

export type ApiErrorCode =
  | 'invalid_url'
  | 'invalid_request'
  | 'invalid_schema'
  | 'malformed_json'
  | 'http_error'
  | 'not_found'
  | 'timeout'
  | 'network_error'
  | 'response_too_large';

export class IndexerApiError extends Error {
  constructor(
    message: string,
    readonly code: ApiErrorCode,
    readonly status?: number,
    readonly apiError?: string
  ) {
    super(message);
    this.name = 'IndexerApiError';
  }
}

// ---------------------------------------------------------------------------
// Wire types (exact Rust `#[serde(rename_all = "camelCase")]` shapes)
// ---------------------------------------------------------------------------

export interface HealthResponse {
  status: string;
  ready?: boolean;
  degraded?: boolean;
  degradedReasons?: string[];
  oracleFresh?: boolean;
  oracleAgeSec?: number;
  ticksCompleted?: number;
  uptimeSec: number;
  pqTlsRecommended: string;
  marketsCount: number;
  epochId: string;
  epochTs: number;
  epochRootHex: string;
  kytEnabled?: boolean;
  kytProvider?: string;
  kytDenylistEntries?: number;
  kytReady?: boolean;
}

export interface SecurityGuardsTelemetry {
  maxPriceJumpBps?: number;
  anchorColPriceWad?: string;
  anchorLoanPriceWad?: string;
  maxSingleBorrow?: string;
  maxSingleWithdraw?: string;
  badDebtAutoPauseBps?: number;
}

export interface MarketTelemetry {
  marketId: number;
  name: string;
  colSymbol: string;
  loanSymbol: string;
  /** Optional indexer-supplied token decimals (metadata-driven, defaults by symbol). */
  colDecimals?: number;
  loanDecimals?: number;
  lltvPct: number;
  sTotal: string;
  sShares?: string;
  bTotal: string;
  bShares?: string;
  rReserve: string;
  badDebtSocialized: string;
  cTotal?: string;
  cShares?: string;
  utilizationPct: number;
  ewmaOutflowWad: string;
  tvlRefEmaWad: string;
  cbGammaPct: number;
  cbUtilizationPct: number;
  quarantinedCount: number;
  quarantineAmountLoan: string;
  oracleAgeSec: number;
  haltedInsolvent: boolean;
  paused: boolean;
  // Optional presentation fields (accepted when an indexer/fixture provides them).
  oraclePriceUsd?: number;
  pairPrice?: number;
  supplyAprPct?: number;
  borrowAprPct?: number;
  guardedTvlCapUsd?: number;
  sunset?: boolean;
  maxSupplyCap?: string;
  maxColCap?: string;
  sunsetMode?: boolean;
  /** Optional oracle-bound overrides exposed by newer indexers. */
  tMaxLiq?: number;
  deltaMaxLiqWad?: string | bigint;
  securityGuards?: SecurityGuardsTelemetry;
  networkId?: number;
  loanJettonMaster?: string;
  loanJettonWalletCodeBocBase64?: string;
  loanJettonWalletCode?: string;
  loanJettonLayout?: number;
  loanJettonHasSilentBounceFlag?: boolean;
  colJettonMaster?: string;
  colJettonWalletCodeBocBase64?: string;
  colJettonWalletCode?: string;
  colJettonLayout?: number;
  colJettonHasSilentBounceFlag?: boolean;
  /** Generic aliases accepted from external indexers. */
  jettonMasterAddr?: string;
  jettonMasterAddress?: string;
  jettonMaster?: string;
  jettonWalletCode?: string;
  jettonWalletCodeBase64?: string;
  jettonWalletCodeBocBase64?: string;
  jettonLayout?: number;
  jettonHasSilentBounceFlag?: boolean;
}

export interface RegistryMarket {
  marketId: number;
  activeVersion: number;
  activePoolAddr: string;
  activeCodeHash: string;
  sunsetVersion: number;
  sunsetPoolAddr: string;
  migrationDeadline: number;
}

export interface ProtocolRegistryResponse {
  protocolVersion: number;
  minClientVersion: number;
  guardianAddr: string;
  oracleAddr: string;
  wtonMasterAddr: string;
  markets: RegistryMarket[];
}

export interface MarketsResponse {
  epochId: string;
  epochTs: number;
  epochRootHex: string;
  markets: MarketTelemetry[];
}

export interface DeviceSlotTelemetry {
  slot: number;
  nextLeaf: number;
  capacity: number;
  remaining: number;
}

export interface UserPositionRecord {
  marketId: number;
  marketName: string;
  colAmount: string;
  supAmount: string;
  debtAmount: string;
  healthFactor: number;
  pendingWdCol: string;
  pendingWdSup: string;
  /** Authoritative indexer/on-chain share & HF telemetry when provided. */
  healthFactorWad?: string;
  effectiveColShares?: string;
  colShares?: string;
  supplyShares?: string;
  debtShares?: string;
  isLiquidatable?: boolean;
  positionAddress?: string;
  poolAddress?: string;
  isSunset?: boolean;
  /** Per-market on-chain getPqState initialized flag for this UserPosition. */
  pqInitialized?: boolean;
  /** Per-market on-chain XMSS root hex from getPqState when initialized. */
  pqXmssRootHex?: string | null;
  refundL?: string;
  refundC?: string;
}

export interface UserAccountRecord {
  address: string;
  xmssHeight: number;
  xmssRootHex: string;
  /** On-chain getPqState(position).networkId (-239 mainnet / -3 testnet). */
  networkId?: number;
  tep911BackupHash: string | null;
  slots: DeviceSlotTelemetry[];
  positions: UserPositionRecord[];
}

export interface OracleDualProof {
  marketId: number;
  epochId: string;
  epochRootHex: string;
  colFeedId: number;
  loanFeedId: number;
  colPriceWad: string;
  loanPriceWad: string;
  sampleTs: number;
  dualProofBocBase64: string;
  dualProofCell: Cell;
}

export interface MarketPositionsResponse {
  marketId: number;
  positions: UserPositionRecord[];
  supported: boolean;
  total?: number;
  limit?: number;
  offset?: number;
  hasMore?: boolean;
  nextOffset?: number | null;
}

export interface MarketHistoryPoint {
  timestampSec: number;
  tvlUsd: number;
  supplyAprPct: number;
  borrowAprPct: number;
  utilizationPct: number;
}

export interface RegistryStatusResult {
  /** true = real deployed registry, false = {configured:false} preview, null = older/unknown indexer. */
  configured: boolean | null;
  registry: ProtocolRegistryResponse | null;
}

export interface IndexerClient {
  readonly mode: 'demo' | 'live';
  readonly baseUrl: string | null;
  getHealth(): Promise<HealthResponse>;
  getMarkets(): Promise<MarketsResponse>;
  getMarket(marketId: number): Promise<MarketTelemetry>;
  getPositions(owner: string): Promise<UserAccountRecord>;
  getMarketPositions(marketId: number, owner?: string): Promise<MarketPositionsResponse>;
  /** Returns null when the indexer is too old to expose /api/v1/registry. */
  fetchRegistry(): Promise<ProtocolRegistryResponse | null>;
  /** Distinguishes `{configured:false}` preview indexers from missing registries. */
  fetchRegistryStatus?(): Promise<RegistryStatusResult>;
  /** Live dual oracle Merkle proof JSON (`GET /api/v1/oracle/proof/:marketId`). */
  fetchOracleDualProof(marketId: number): Promise<OracleDualProof>;
  /**
   * Optional live per-market history (`GET /api/v1/markets/:id/history?timeframe=...`).
   * Returns null cleanly when the endpoint is unavailable/unsupported.
   */
  fetchMarketHistory?(
    marketId: number,
    timeframe: string
  ): Promise<MarketHistoryPoint[] | null>;
  /**
   * Live Mode raw JSON from `GET /api/v1/kyt/screen/:address` (strictly parsed
   * and fail-closed wrapped by `kytClient.ts`). No vendor KYT API key is ever
   * held or sent by the browser.
   */
  fetchKytScreen?(address: string): Promise<unknown>;
  /** Demo Mode only: toggle the deterministic V1 Sunset -> V2 Active fixture. */
  setSimulateV1SunsetUpgrade?(enabled: boolean): void;
}

// ---------------------------------------------------------------------------
// Demo Mode fixtures
// ---------------------------------------------------------------------------

export const DEMO_ADDRESS = {
  raw: '0:0000000000000000000000000000000000000000000000000000000000000000',
  friendly: 'UQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJKZ',
  friendlyBounceable: 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c',
} as const;

export const DEMO_HEALTH: HealthResponse = {
  status: 'ok',
  uptimeSec: 420,
  pqTlsRecommended: 'X25519MLKEM768',
  marketsCount: 3,
  epochId: '1042',
  epochTs: 1_766_260_000 - 12,
  epochRootHex: 'cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51',
};

const DEMO_JETTON_WALLET_CODE_BASE64 = beginCell()
  .storeUint(0xa1b2c3d4, 32)
  .endCell()
  .toBoc()
  .toString('base64');

export const DEMO_MARKETS: MarketTelemetry[] = [
  {
    marketId: 0,
    name: 'GRAM / USDT',
    colSymbol: 'TON',
    loanSymbol: 'USDT',
    lltvPct: 77,
    sTotal: '2450000000000',
    sShares: '2450000000000000000',
    bTotal: '1820000000000',
    bShares: '1820000000000000000',
    rReserve: '18500000000',
    badDebtSocialized: '0',
    cTotal: '2450000000000',
    cShares: '2450000000000000000',
    utilizationPct: 74.29,
    ewmaOutflowWad: '120000000000000000',
    tvlRefEmaWad: '1000000000000000000',
    cbGammaPct: 15,
    cbUtilizationPct: 86.4,
    quarantinedCount: 1,
    quarantineAmountLoan: '1250000000',
    oracleAgeSec: 12,
    haltedInsolvent: false,
    paused: false,
    oraclePriceUsd: 5.0,
    pairPrice: 5.0,
    guardedTvlCapUsd: 3_000_000,
    maxSupplyCap: '10000000000',
    maxColCap: '2000000000000',
    sunsetMode: false,
    securityGuards: {
      maxPriceJumpBps: 1500,
      anchorColPriceWad: '5400000000000000000',
      anchorLoanPriceWad: '5000000000000000000',
      maxSingleBorrow: '5000000000',
      maxSingleWithdraw: '100000000000',
      badDebtAutoPauseBps: 500,
    },
    loanJettonMaster: demoRawAddress('a3'),
    loanJettonWalletCodeBocBase64: DEMO_JETTON_WALLET_CODE_BASE64,
    loanJettonLayout: 1,
    loanJettonHasSilentBounceFlag: false,
    colJettonMaster: demoRawAddress('a2'),
    colJettonWalletCodeBocBase64: DEMO_JETTON_WALLET_CODE_BASE64,
    colJettonLayout: 0,
    colJettonHasSilentBounceFlag: true,
  },
  {
    marketId: 1,
    name: 'tsTON / USDT',
    colSymbol: 'tsTON',
    loanSymbol: 'USDT',
    lltvPct: 75,
    sTotal: '980000000000',
    sShares: '980000000000000000',
    bTotal: '710000000000',
    bShares: '710000000000000000',
    rReserve: '7200000000',
    badDebtSocialized: '0',
    cTotal: '980000000000',
    cShares: '980000000000000000',
    utilizationPct: 72.45,
    ewmaOutflowWad: '40000000000000000',
    tvlRefEmaWad: '1000000000000000000',
    cbGammaPct: 15,
    cbUtilizationPct: 26.7,
    quarantinedCount: 0,
    quarantineAmountLoan: '0',
    oracleAgeSec: 12,
    haltedInsolvent: false,
    paused: false,
    oraclePriceUsd: 5.4,
    pairPrice: 5.4,
    guardedTvlCapUsd: 1_200_000,
    maxSupplyCap: '6000000000',
    maxColCap: '1500000000000',
    sunsetMode: false,
    securityGuards: {
      maxPriceJumpBps: 1500,
      anchorColPriceWad: '5400000000000000000',
      anchorLoanPriceWad: '5000000000000000000',
      maxSingleBorrow: '3000000000',
      maxSingleWithdraw: '50000000000',
      badDebtAutoPauseBps: 500,
    },
    loanJettonMaster: demoRawAddress('a3'),
    loanJettonWalletCodeBocBase64: DEMO_JETTON_WALLET_CODE_BASE64,
    loanJettonLayout: 1,
    loanJettonHasSilentBounceFlag: false,
    colJettonMaster: demoRawAddress('a4'),
    colJettonWalletCodeBocBase64: DEMO_JETTON_WALLET_CODE_BASE64,
    colJettonLayout: 0,
    colJettonHasSilentBounceFlag: false,
  },
  {
    marketId: 2,
    name: 'tsTON / GRAM',
    colSymbol: 'tsTON',
    loanSymbol: 'TON',
    lltvPct: 94,
    sTotal: '520000000000000',
    sShares: '520000000000000000000',
    bTotal: '465000000000000',
    bShares: '465000000000000000000',
    rReserve: '2400000000000',
    badDebtSocialized: '0',
    cTotal: '520000000000000',
    cShares: '520000000000000000000',
    utilizationPct: 89.42,
    ewmaOutflowWad: '60000000000000000',
    tvlRefEmaWad: '1000000000000000000',
    cbGammaPct: 20,
    cbUtilizationPct: 30.0,
    quarantinedCount: 0,
    quarantineAmountLoan: '0',
    oracleAgeSec: 12,
    haltedInsolvent: false,
    paused: false,
    oraclePriceUsd: 0.88,
    pairPrice: 1.19,
    guardedTvlCapUsd: 3_500_000,
    maxSupplyCap: '2000000000000',
    maxColCap: '1500000000000',
    sunsetMode: false,
    securityGuards: {
      maxPriceJumpBps: 1500,
      anchorColPriceWad: '5400000000000000000',
      anchorLoanPriceWad: '5000000000000000000',
      maxSingleBorrow: '500000000000',
      maxSingleWithdraw: '50000000000',
      badDebtAutoPauseBps: 500,
    },
    loanJettonMaster: demoRawAddress('a2'),
    loanJettonWalletCodeBocBase64: DEMO_JETTON_WALLET_CODE_BASE64,
    loanJettonLayout: 0,
    loanJettonHasSilentBounceFlag: true,
    colJettonMaster: demoRawAddress('a4'),
    colJettonWalletCodeBocBase64: DEMO_JETTON_WALLET_CODE_BASE64,
    colJettonLayout: 0,
    colJettonHasSilentBounceFlag: false,
  },
];

export const DEMO_MARKETS_RESPONSE: MarketsResponse = {
  epochId: DEMO_HEALTH.epochId,
  epochTs: DEMO_HEALTH.epochTs,
  epochRootHex: DEMO_HEALTH.epochRootHex,
  markets: DEMO_MARKETS,
};

export const DEMO_ACCOUNT: UserAccountRecord = {
  address: DEMO_ADDRESS.friendly,
  xmssHeight: 12,
  xmssRootHex: '996995601a9fdca32e4097bee79311f6a3d09093cb20041141ae4c86c7923d35',
  networkId: -239,
  tep911BackupHash: 'a3b9c8d7e6f50123456789abcdef0123456789abcdef0123456789abcdef0123',
  slots: [
    { slot: 0, nextLeaf: 14, capacity: 1024, remaining: 1010 },
    { slot: 1, nextLeaf: 3, capacity: 1024, remaining: 1021 },
    { slot: 2, nextLeaf: 0, capacity: 1024, remaining: 1024 },
    { slot: 3, nextLeaf: 0, capacity: 1024, remaining: 1024 },
  ],
  positions: [
    {
      marketId: 0,
      marketName: 'GRAM / USDT',
      colAmount: '1500.0',
      supAmount: '250.0',
      debtAmount: '4200.0',
      healthFactor: 1.5125,
      pendingWdCol: '150.0',
      pendingWdSup: '0',
      poolAddress: `0:${'b0'.repeat(32)}`,
      isSunset: false,
      refundL: '0',
      refundC: '0',
    },
    {
      marketId: 1,
      marketName: 'tsTON / USDT',
      colAmount: '500.0',
      supAmount: '100.0',
      debtAmount: '1500.0',
      healthFactor: 1.35,
      pendingWdCol: '0',
      pendingWdSup: '0',
      poolAddress: `0:${'b1'.repeat(32)}`,
      isSunset: false,
      refundL: '0',
      refundC: '0',
    },
    {
      marketId: 2,
      marketName: 'tsTON / GRAM',
      colAmount: '500.0',
      supAmount: '0',
      debtAmount: '420.0',
      healthFactor: 1.2086,
      pendingWdCol: '0',
      pendingWdSup: '0',
      poolAddress: `0:${'b2'.repeat(32)}`,
      isSunset: false,
      refundL: '0',
      refundC: '0',
    },
  ],
};

function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/** Deterministic migration deadline fixture (unix seconds, 2028-08-16). */
export const DEMO_MIGRATION_DEADLINE = 1_850_000_000;

function demoRawAddress(byteHex: string): string {
  return `0:${byteHex.repeat(32)}`;
}

function demoCodeHash(byteHex: string): string {
  return byteHex.repeat(32);
}

export const DEMO_REGISTRY: ProtocolRegistryResponse = {
  protocolVersion: 2,
  minClientVersion: 1,
  guardianAddr: demoRawAddress('a0'),
  oracleAddr: demoRawAddress('a1'),
  wtonMasterAddr: demoRawAddress('a2'),
  markets: [
    {
      marketId: 0,
      activeVersion: 2,
      activePoolAddr: demoRawAddress('b0'),
      activeCodeHash: demoCodeHash('d0'),
      sunsetVersion: 0,
      sunsetPoolAddr: '',
      migrationDeadline: 0,
    },
    {
      marketId: 1,
      activeVersion: 2,
      activePoolAddr: demoRawAddress('b1'),
      activeCodeHash: demoCodeHash('d1'),
      sunsetVersion: 0,
      sunsetPoolAddr: '',
      migrationDeadline: 0,
    },
    {
      marketId: 2,
      activeVersion: 2,
      activePoolAddr: demoRawAddress('b2'),
      activeCodeHash: demoCodeHash('d2'),
      sunsetVersion: 0,
      sunsetPoolAddr: '',
      migrationDeadline: 0,
    },
  ],
};

/** Deterministic V1 -> V2 migration fixture used by the Demo Mode toggle. */
export function createDemoV1SunsetUpgradeRegistry(): ProtocolRegistryResponse {
  return {
    ...cloneJson(DEMO_REGISTRY),
    markets: DEMO_REGISTRY.markets.map((market, index) => ({
      ...market,
      sunsetVersion: 1,
      sunsetPoolAddr: demoRawAddress(`c${index}`),
      migrationDeadline: DEMO_MIGRATION_DEADLINE,
    })),
  };
}

export const DEMO_REGISTRY_UPGRADE: ProtocolRegistryResponse =
  createDemoV1SunsetUpgradeRegistry();

// ---------------------------------------------------------------------------
// Strict schema parsing helpers
// ---------------------------------------------------------------------------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function schemaFail(label: string, detail: string): never {
  throw new IndexerApiError(`Invalid ${label}: ${detail}`, 'invalid_schema');
}

function requireStringField(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  minLen = 1,
  maxLen = 128
): string {
  const value = obj[key];
  if (typeof value !== 'string') schemaFail(label, `${key} must be a string`);
  if (value.length < minLen || value.length > maxLen) {
    schemaFail(label, `${key} length must be in [${minLen}, ${maxLen}]`);
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) schemaFail(label, `${key} contains control characters`);
  return value;
}

function requireNumberField(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  opts: { min?: number; max?: number; integer?: boolean; exclusiveMin?: boolean } = {}
): number {
  const value = obj[key];
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    schemaFail(label, `${key} must be a finite number`);
  }
  if (opts.integer && !Number.isInteger(value)) schemaFail(label, `${key} must be an integer`);
  if (opts.min !== undefined) {
    if (opts.exclusiveMin ? value <= opts.min : value < opts.min) {
      schemaFail(label, `${key} must be ${opts.exclusiveMin ? '>' : '>='} ${opts.min}`);
    }
  }
  if (opts.max !== undefined && value > opts.max) {
    schemaFail(label, `${key} must be <= ${opts.max}`);
  }
  return value;
}

function requireBooleanField(obj: Record<string, unknown>, key: string, label: string): boolean {
  const value = obj[key];
  if (typeof value !== 'boolean') schemaFail(label, `${key} must be a boolean`);
  return value;
}

function requireUintStringField(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  maxDigits = 80
): string {
  const value = obj[key];
  if (typeof value !== 'string' || value.length === 0 || value.length > maxDigits) {
    schemaFail(label, `${key} must be a decimal integer string`);
  }
  if (!/^[0-9]+$/.test(value)) schemaFail(label, `${key} must be a decimal integer string`);
  try {
    BigInt(value);
  } catch {
    schemaFail(label, `${key} is not a valid integer`);
  }
  return value;
}

function requireDecimalAmountString(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  maxLen = 64
): string {
  const value = obj[key];
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLen) {
    schemaFail(label, `${key} must be a decimal amount string`);
  }
  if (!/^[0-9]+(\.[0-9]+)?$/.test(value)) {
    schemaFail(label, `${key} must be a non-negative decimal amount string`);
  }
  return value;
}

function requireHex64Field(obj: Record<string, unknown>, key: string, label: string): string {
  const value = obj[key];
  if (typeof value !== 'string' || !/^[0-9a-fA-F]{64}$/.test(value)) {
    schemaFail(label, `${key} must be 32-byte hex`);
  }
  return value.toLowerCase();
}

/**
 * API-M-02: a cold-starting indexer (degraded health or epochId === '0') may
 * emit an empty `epochRootHex` alongside 64 zero hex or zeros; tolerate empty
 * only in that degraded state so the UI can display syncing instead of
 * surfacing a generic invalid_schema error. Healthy responses stay strict.
 */
function parseEpochRootHexField(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  allowDegradedEmpty: boolean
): string {
  const value = obj[key];
  if (allowDegradedEmpty && value === '') return '';
  return requireHex64Field(obj, key, label);
}

function optionalFiniteField(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  opts: { min?: number; max?: number; integer?: boolean; exclusiveMin?: boolean } = {}
): number | undefined {
  const value = obj[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    schemaFail(label, `${key} must be a finite number when present`);
  }
  if (opts.integer && !Number.isInteger(value)) schemaFail(label, `${key} must be an integer`);
  if (opts.min !== undefined) {
    if (opts.exclusiveMin ? value <= opts.min : value < opts.min) {
      schemaFail(label, `${key} out of range`);
    }
  }
  if (opts.max !== undefined && value > opts.max) schemaFail(label, `${key} out of range`);
  return value;
}

function optionalBooleanField(
  obj: Record<string, unknown>,
  key: string,
  label: string
): boolean | undefined {
  const value = obj[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'boolean') schemaFail(label, `${key} must be a boolean when present`);
  return value;
}

function optionalStringField(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  minLen = 1,
  maxLen = 128
): string | undefined {
  const value = obj[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') schemaFail(label, `${key} must be a string when present`);
  if (value.length < minLen || value.length > maxLen) {
    schemaFail(label, `${key} length must be in [${minLen}, ${maxLen}]`);
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) schemaFail(label, `${key} contains control characters`);
  return value;
}

function optionalDegradedReasonsField(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  maxItems = 16,
  maxLen = 64
): string[] | undefined {
  const value = obj[key];
  if (value === undefined || value === null) return undefined;
  if (!Array.isArray(value)) schemaFail(label, `${key} must be an array when present`);
  if (value.length > maxItems) {
    schemaFail(label, `${key} must contain at most ${maxItems} items`);
  }
  const reasons: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string' || item.length < 1 || item.length > maxLen) {
      schemaFail(
        label,
        `${key} entries must be non-empty strings with length <= ${maxLen}`
      );
    }
    reasons.push(item);
  }
  return reasons;
}

function optionalUintStringField(
  obj: Record<string, unknown>,
  key: string,
  label: string,
  maxDigits = 80
): string | undefined {
  const value = obj[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string' || value.length === 0 || value.length > maxDigits) {
    schemaFail(label, `${key} must be a decimal integer string when present`);
  }
  if (!/^[0-9]+$/.test(value)) {
    schemaFail(label, `${key} must be a decimal integer string when present`);
  }
  try {
    BigInt(value);
  } catch {
    schemaFail(label, `${key} is not a valid integer`);
  }
  return value;
}

function parseBpsGuardValue(
  raw: Record<string, unknown>,
  key: string,
  label: string
): number | undefined {
  const value = raw[key];
  if (value === undefined || value === null) return undefined;
  let numeric: number;
  if (typeof value === 'number') {
    numeric = value;
  } else if (typeof value === 'string' && /^[0-9]{1,8}$/.test(value)) {
    numeric = Number(value);
  } else {
    schemaFail(label, `${key} must be a non-negative integer (bps)`);
  }
  if (!Number.isInteger(numeric) || numeric < 0 || numeric > 10_000) {
    schemaFail(label, `${key} must be an integer in [0, 10000]`);
  }
  return numeric;
}

function parseGuardAmountValue(
  raw: Record<string, unknown>,
  key: string,
  label: string
): string | undefined {
  const value = raw[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value === 'string') {
    if (value.length === 0 || value.length > 80 || !/^[0-9]+$/.test(value)) {
      schemaFail(label, `${key} must be a decimal integer string`);
    }
    try {
      BigInt(value);
    } catch {
      schemaFail(label, `${key} is not a valid integer`);
    }
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value) || value < 0 || !Number.isSafeInteger(value)) {
      schemaFail(label, `${key} must be a non-negative safe integer or decimal string`);
    }
    return String(value);
  }
  schemaFail(label, `${key} must be a decimal integer string`);
}

export function parseSecurityGuardsTelemetry(
  raw: unknown,
  context = 'security guards'
): SecurityGuardsTelemetry | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!isPlainObject(raw)) schemaFail(context, 'expected an object');
  const parsed: SecurityGuardsTelemetry = {};
  let hasField = false;
  const maxPriceJumpBps = parseBpsGuardValue(raw, 'maxPriceJumpBps', context);
  if (maxPriceJumpBps !== undefined) {
    parsed.maxPriceJumpBps = maxPriceJumpBps;
    hasField = true;
  }
  const anchorColPriceWad = parseGuardAmountValue(raw, 'anchorColPriceWad', context);
  if (anchorColPriceWad !== undefined) {
    parsed.anchorColPriceWad = anchorColPriceWad;
    hasField = true;
  }
  const anchorLoanPriceWad = parseGuardAmountValue(raw, 'anchorLoanPriceWad', context);
  if (anchorLoanPriceWad !== undefined) {
    parsed.anchorLoanPriceWad = anchorLoanPriceWad;
    hasField = true;
  }
  const maxSingleBorrow = parseGuardAmountValue(raw, 'maxSingleBorrow', context);
  if (maxSingleBorrow !== undefined) {
    parsed.maxSingleBorrow = maxSingleBorrow;
    hasField = true;
  }
  const maxSingleWithdraw = parseGuardAmountValue(raw, 'maxSingleWithdraw', context);
  if (maxSingleWithdraw !== undefined) {
    parsed.maxSingleWithdraw = maxSingleWithdraw;
    hasField = true;
  }
  const badDebtAutoPauseBps = parseBpsGuardValue(raw, 'badDebtAutoPauseBps', context);
  if (badDebtAutoPauseBps !== undefined) {
    parsed.badDebtAutoPauseBps = badDebtAutoPauseBps;
    hasField = true;
  }
  return hasField ? parsed : undefined;
}

function parseBasechainAddressString(
  raw: Record<string, unknown>,
  key: string,
  label: string,
  opts: { required: boolean; allowEmpty: boolean }
): string {
  const value = raw[key];
  if (value === undefined || value === null) {
    if (opts.required) schemaFail(label, `${key} is required`);
    return '';
  }
  if (typeof value !== 'string') schemaFail(label, `${key} must be a string`);
  if (value.length > 128) schemaFail(label, `${key} length must be <= 128`);
  if (/[\u0000-\u001f\u007f]/.test(value)) schemaFail(label, `${key} contains control characters`);
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    if (!opts.allowEmpty) schemaFail(label, `${key} must not be empty`);
    return '';
  }
  try {
    const canonical = canonicalizeTonAddress(trimmed);
    if (canonical.workchain !== 0) {
      schemaFail(label, `${key} must be a Basechain (wc=0) address`);
    }
  } catch (err) {
    if (err instanceof IndexerApiError) throw err;
    schemaFail(label, `${key} must be a Basechain (wc=0) address`);
  }
  return trimmed;
}

export function parseHealthResponse(raw: unknown): HealthResponse {
  if (!isPlainObject(raw)) schemaFail('health response', 'expected an object');
  const label = 'health response';
  const status = requireStringField(raw, 'status', label, 1, 32);
  const epochId = requireStringField(raw, 'epochId', label, 1, 32);
  const ready = optionalBooleanField(raw, 'ready', label);
  const degradedFlag = optionalBooleanField(raw, 'degraded', label);
  const oracleFresh = optionalBooleanField(raw, 'oracleFresh', label);
  const kytReady = optionalBooleanField(raw, 'kytReady', label);
  const degraded =
    status !== 'ok' ||
    ready === false ||
    epochId === '0' ||
    degradedFlag === true ||
    oracleFresh === false ||
    kytReady === false;
  const parsed: HealthResponse = {
    status,
    uptimeSec: requireNumberField(raw, 'uptimeSec', label, { min: 0, integer: true }),
    pqTlsRecommended: requireStringField(raw, 'pqTlsRecommended', label, 1, 64),
    marketsCount: requireNumberField(raw, 'marketsCount', label, { min: 1, max: 100, integer: true }),
    epochId,
    epochTs: requireNumberField(raw, 'epochTs', label, { min: 0, integer: true }),
    epochRootHex: parseEpochRootHexField(raw, 'epochRootHex', label, degraded),
  };
  if (ready !== undefined) parsed.ready = ready;
  if (degradedFlag !== undefined) parsed.degraded = degradedFlag;
  const degradedReasons = optionalDegradedReasonsField(raw, 'degradedReasons', label);
  if (degradedReasons !== undefined) parsed.degradedReasons = degradedReasons;
  if (oracleFresh !== undefined) parsed.oracleFresh = oracleFresh;
  const oracleAgeSec = optionalFiniteField(raw, 'oracleAgeSec', label, {
    min: 0,
    max: 1_000_000_000,
    integer: true,
  });
  if (oracleAgeSec !== undefined) parsed.oracleAgeSec = oracleAgeSec;
  const ticksCompleted = optionalFiniteField(raw, 'ticksCompleted', label, {
    min: 0,
    integer: true,
  });
  if (ticksCompleted !== undefined) parsed.ticksCompleted = ticksCompleted;
  const kytEnabled = optionalBooleanField(raw, 'kytEnabled', label);
  if (kytEnabled !== undefined) parsed.kytEnabled = kytEnabled;
  const kytProvider = optionalStringField(raw, 'kytProvider', label, 1, 64);
  if (kytProvider !== undefined) parsed.kytProvider = kytProvider;
  const kytDenylistEntries = optionalFiniteField(raw, 'kytDenylistEntries', label, {
    min: 0,
    max: 1_000_000,
    integer: true,
  });
  if (kytDenylistEntries !== undefined) parsed.kytDenylistEntries = kytDenylistEntries;
  if (kytReady !== undefined) parsed.kytReady = kytReady;
  return parsed;
}

export function resolveHealthState(
  mode: string,
  health: HealthResponse
): 'demo' | 'ok' | 'degraded' | 'error' {
  if (mode === 'demo') return 'demo';
  if (health.status !== 'ok' && health.status !== 'degraded') return 'error';
  if (
    health.status === 'degraded' ||
    health.ready === false ||
    health.degraded === true ||
    health.oracleFresh === false ||
    health.kytReady === false
  ) {
    return 'degraded';
  }
  return 'ok';
}

export function formatHealthErrorSummary(health: HealthResponse): string | null {
  if (resolveHealthState('live', health) === 'ok') return null;
  const reasons = health.degradedReasons?.filter((reason) => reason.length > 0).join(', ');
  if (reasons) return `Indexer degraded: ${reasons}`;
  if (health.status !== 'ok' && health.status !== 'degraded') {
    return `Indexer status: ${health.status}${health.ready === false ? ' (syncing)' : ''}`;
  }
  if (health.ready === false) {
    return `Indexer status: ${health.status} (syncing)`;
  }
  if (health.status === 'degraded') return `Indexer status: ${health.status}`;
  if (health.degraded === true) return 'Indexer degraded';
  if (health.oracleFresh === false) return 'Indexer degraded: oracle stale';
  if (health.kytReady === false) return 'Indexer degraded: KYT not ready';
  return `Indexer status: ${health.status}`;
}

export function parseMarketTelemetry(raw: unknown, context = 'market telemetry'): MarketTelemetry {
  if (!isPlainObject(raw)) schemaFail(context, 'expected an object');
  const marketId = requireNumberField(raw, 'marketId', context, {
    min: 0,
    max: MAX_MARKET_ID,
    integer: true,
  });
  const parsed: MarketTelemetry = {
    marketId,
    name: requireStringField(raw, 'name', context, 1, 64),
    colSymbol: requireStringField(raw, 'colSymbol', context, 1, 16),
    loanSymbol: requireStringField(raw, 'loanSymbol', context, 1, 16),
    lltvPct: requireNumberField(raw, 'lltvPct', context, { min: 0, max: 100, exclusiveMin: true }),
    sTotal: requireUintStringField(raw, 'sTotal', context),
    bTotal: requireUintStringField(raw, 'bTotal', context),
    rReserve: requireUintStringField(raw, 'rReserve', context),
    badDebtSocialized: requireUintStringField(raw, 'badDebtSocialized', context),
    utilizationPct: requireNumberField(raw, 'utilizationPct', context, { min: 0, max: 1000 }),
    ewmaOutflowWad: requireUintStringField(raw, 'ewmaOutflowWad', context),
    tvlRefEmaWad: requireUintStringField(raw, 'tvlRefEmaWad', context),
    cbGammaPct: requireNumberField(raw, 'cbGammaPct', context, { min: 0, max: 1000 }),
    cbUtilizationPct: requireNumberField(raw, 'cbUtilizationPct', context, { min: 0, max: 10000 }),
    quarantinedCount: requireNumberField(raw, 'quarantinedCount', context, {
      min: 0,
      max: 1_000_000,
      integer: true,
    }),
    quarantineAmountLoan: requireUintStringField(raw, 'quarantineAmountLoan', context),
    oracleAgeSec: requireNumberField(raw, 'oracleAgeSec', context, { min: 0, integer: true }),
    haltedInsolvent: requireBooleanField(raw, 'haltedInsolvent', context),
    paused: requireBooleanField(raw, 'paused', context),
  };
  const oraclePriceUsd = optionalFiniteField(raw, 'oraclePriceUsd', context, {
    min: 0,
    exclusiveMin: true,
  });
  if (oraclePriceUsd !== undefined) parsed.oraclePriceUsd = oraclePriceUsd;
  const colDecimals = optionalFiniteField(raw, 'colDecimals', context, {
    min: 0,
    max: 18,
    integer: true,
  });
  if (colDecimals !== undefined) parsed.colDecimals = colDecimals;
  const loanDecimals = optionalFiniteField(raw, 'loanDecimals', context, {
    min: 0,
    max: 18,
    integer: true,
  });
  if (loanDecimals !== undefined) parsed.loanDecimals = loanDecimals;
  const pairPrice = optionalFiniteField(raw, 'pairPrice', context, {
    min: 0,
    exclusiveMin: true,
  });
  if (pairPrice !== undefined) parsed.pairPrice = pairPrice;
  const supplyAprPct = optionalFiniteField(raw, 'supplyAprPct', context, { min: 0, max: 10000 });
  if (supplyAprPct !== undefined) parsed.supplyAprPct = supplyAprPct;
  const borrowAprPct = optionalFiniteField(raw, 'borrowAprPct', context, { min: 0, max: 10000 });
  if (borrowAprPct !== undefined) parsed.borrowAprPct = borrowAprPct;
  const guardedTvlCapUsd = optionalFiniteField(raw, 'guardedTvlCapUsd', context, {
    min: 0,
    exclusiveMin: true,
  });
  if (guardedTvlCapUsd !== undefined) parsed.guardedTvlCapUsd = guardedTvlCapUsd;
  const sunset = optionalBooleanField(raw, 'sunset', context);
  if (sunset !== undefined) parsed.sunset = sunset;
  const maxSupplyCap = optionalUintStringField(raw, 'maxSupplyCap', context);
  if (maxSupplyCap !== undefined) parsed.maxSupplyCap = maxSupplyCap;
  const maxColCap = optionalUintStringField(raw, 'maxColCap', context);
  if (maxColCap !== undefined) parsed.maxColCap = maxColCap;
  const sunsetMode = optionalBooleanField(raw, 'sunsetMode', context);
  if (sunsetMode !== undefined) parsed.sunsetMode = sunsetMode;
  // Parse nested securityGuards and merge legacy top-level guard fields
  // (SIM-M2) so live Rust indexer telemetry exposes guards + anchor fields.
  const nestedGuards = isPlainObject(raw.securityGuards) ? raw.securityGuards : undefined;
  if (raw.securityGuards !== undefined && raw.securityGuards !== null && !nestedGuards) {
    schemaFail(context, 'securityGuards must be an object when present');
  }
  const mergedGuards: Record<string, unknown> = { ...(nestedGuards ?? {}) };
  for (const key of [
    'maxPriceJumpBps',
    'anchorColPriceWad',
    'anchorLoanPriceWad',
    'maxSingleBorrow',
    'maxSingleWithdraw',
    'badDebtAutoPauseBps',
  ]) {
    if (mergedGuards[key] === undefined && raw[key] !== undefined && raw[key] !== null) {
      mergedGuards[key] = raw[key];
    }
  }
  const securityGuards =
    Object.keys(mergedGuards).length > 0
      ? parseSecurityGuardsTelemetry(mergedGuards, `${context} securityGuards`)
      : undefined;
  if (securityGuards !== undefined) parsed.securityGuards = securityGuards;
  for (const [field, key] of [
    ['sShares', 'sShares'],
    ['bShares', 'bShares'],
    ['cTotal', 'cTotal'],
    ['cShares', 'cShares'],
  ] as const) {
    const value = optionalUintStringField(raw, key, context);
    if (value !== undefined) parsed[field] = value;
  }
  const networkId = optionalFiniteField(raw, 'networkId', context, {
    min: -2147483648,
    max: 2147483647,
    integer: true,
  });
  if (networkId !== undefined) parsed.networkId = networkId;
  const optAddress = (key: string): string | undefined => {
    const value = raw[key];
    if (value === undefined || value === null) return undefined;
    if (typeof value !== 'string') schemaFail(context, `${key} must be a string`);
    const trimmed = value.trim();
    if (trimmed.length === 0) return undefined;
    try {
      const canonical = canonicalizeTonAddress(trimmed);
      if (canonical.workchain !== 0) schemaFail(context, `${key} must be Basechain (wc=0)`);
    } catch (err) {
      if (err instanceof IndexerApiError) throw err;
      schemaFail(context, `${key} must be Basechain (wc=0)`);
    }
    return trimmed;
  };
  const optBoc = (key: string): string | undefined => {
    const value = raw[key];
    if (value === undefined || value === null) return undefined;
    if (typeof value !== 'string' || value.trim().length === 0 || value.length > 4096) {
      schemaFail(context, `${key} must be a bounded base64/hex BOC string`);
    }
    if (/[\u0000-\u0020\u007f]/.test(value.trim())) {
      schemaFail(context, `${key} contains control/whitespace characters`);
    }
    return value.trim();
  };
  const optLayout = (key: string): number | undefined =>
    optionalFiniteField(raw, key, context, { min: 0, max: 1, integer: true });
  const optBool = (key: string): boolean | undefined => optionalBooleanField(raw, key, context);
  const addressKeys = [
    'loanJettonMaster',
    'colJettonMaster',
    'jettonMasterAddr',
    'jettonMasterAddress',
    'jettonMaster',
  ] as const;
  for (const key of addressKeys) {
    const v = optAddress(key);
    if (v !== undefined) parsed[key] = v;
  }
  const codeKeys = [
    'loanJettonWalletCodeBocBase64',
    'colJettonWalletCodeBocBase64',
    'loanJettonWalletCode',
    'colJettonWalletCode',
    'jettonWalletCode',
    'jettonWalletCodeBase64',
    'jettonWalletCodeBocBase64',
  ] as const;
  for (const key of codeKeys) {
    const v = optBoc(key);
    if (v !== undefined) parsed[key] = v;
  }
  const layoutKeys = ['loanJettonLayout', 'colJettonLayout', 'jettonLayout'] as const;
  for (const key of layoutKeys) {
    const v = optLayout(key);
    if (v !== undefined) parsed[key] = v;
  }
  const boolKeys = [
    'loanJettonHasSilentBounceFlag',
    'colJettonHasSilentBounceFlag',
    'jettonHasSilentBounceFlag',
  ] as const;
  for (const key of boolKeys) {
    const v = optBool(key);
    if (v !== undefined) parsed[key] = v;
  }
  return parsed;
}

export function parseMarketsResponse(raw: unknown): MarketsResponse {
  if (!isPlainObject(raw)) schemaFail('markets response', 'expected an object');
  const label = 'markets response';
  const epochId = requireStringField(raw, 'epochId', label, 1, 32);
  const epochTs = requireNumberField(raw, 'epochTs', label, { min: 0, integer: true });
  const epochRootHex = parseEpochRootHexField(
    raw,
    'epochRootHex',
    label,
    epochId === '0'
  );
  if (!Array.isArray(raw.markets)) schemaFail(label, 'markets must be an array');
  if (raw.markets.length < 3) {
    schemaFail(
      label,
      `markets must contain at least 3 markets (exactly 3 markets for the V2 baseline; got ${raw.markets.length})`
    );
  }
  if (raw.markets.length > MAX_MARKETS) {
    schemaFail(label, `markets must contain at most ${MAX_MARKETS} markets (got ${raw.markets.length})`);
  }
  const markets = raw.markets.map((entry, index) =>
    parseMarketTelemetry(entry, `market[${index}]`)
  );
  const ids = new Set<number>();
  for (const market of markets) {
    if (ids.has(market.marketId)) {
      schemaFail(label, `duplicate marketId ${market.marketId}`);
    }
    ids.add(market.marketId);
  }
  for (const expected of [0, 1, 2]) {
    if (!ids.has(expected)) {
      schemaFail(label, `missing marketId ${expected}`);
    }
  }
  return { epochId, epochTs, epochRootHex, markets };
}

export function parseRegistryMarket(raw: unknown, context = 'registry market'): RegistryMarket {
  if (!isPlainObject(raw)) schemaFail(context, 'expected an object');
  const marketId = requireNumberField(raw, 'marketId', context, {
    min: 0,
    max: MAX_MARKET_ID,
    integer: true,
  });
  const activeVersion = requireNumberField(raw, 'activeVersion', context, {
    min: 0,
    max: 0xffff,
    integer: true,
  });
  const activePoolAddr = parseBasechainAddressString(raw, 'activePoolAddr', context, {
    required: true,
    allowEmpty: true,
  });
  const activeCodeHash = requireHex64Field(raw, 'activeCodeHash', context);
  const sunsetVersion = requireNumberField(raw, 'sunsetVersion', context, {
    min: 0,
    max: 0xffff,
    integer: true,
  });
  const sunsetPoolAddr = parseBasechainAddressString(raw, 'sunsetPoolAddr', context, {
    required: false,
    allowEmpty: true,
  });
  const migrationDeadline = requireNumberField(raw, 'migrationDeadline', context, {
    min: 0,
    max: 0xffff_ffff,
    integer: true,
  });
  if (sunsetVersion > 0 && sunsetPoolAddr === '') {
    schemaFail(context, 'sunsetPoolAddr is required when sunsetVersion > 0');
  }
  if (sunsetVersion === 0 && sunsetPoolAddr !== '') {
    schemaFail(context, 'sunsetVersion must be > 0 when sunsetPoolAddr is present');
  }
  return {
    marketId,
    activeVersion,
    activePoolAddr,
    activeCodeHash,
    sunsetVersion,
    sunsetPoolAddr,
    migrationDeadline,
  };
}

export function parseProtocolRegistryResponse(raw: unknown): ProtocolRegistryResponse | null {
  if (!isPlainObject(raw)) schemaFail('registry response', 'expected an object');
  const label = 'registry response';
  if (raw.configured !== undefined) {
    if (typeof raw.configured !== 'boolean') {
      schemaFail(label, 'configured must be a boolean when present');
    }
    if (raw.configured === false) {
      // Rust indexer returns { configured: false, protocolVersion: 0,
      // guardianAddr: null, ... } when no ProtocolRegistry is configured.
      return null;
    }
  }
  const protocolVersion = requireNumberField(raw, 'protocolVersion', label, {
    min: 0,
    max: 0xffff_ffff,
    integer: true,
  });
  const minClientVersion = requireNumberField(raw, 'minClientVersion', label, {
    min: 0,
    max: 0xffff_ffff,
    integer: true,
  });
  const guardianAddr = parseBasechainAddressString(raw, 'guardianAddr', label, {
    required: true,
    allowEmpty: true,
  });
  const oracleAddr = parseBasechainAddressString(raw, 'oracleAddr', label, {
    required: true,
    allowEmpty: true,
  });
  const wtonMasterAddr = parseBasechainAddressString(raw, 'wtonMasterAddr', label, {
    required: true,
    allowEmpty: true,
  });
  if (!Array.isArray(raw.markets)) schemaFail(label, 'markets must be an array');
  if (raw.markets.length > MAX_MARKETS) {
    schemaFail(
      label,
      `markets must contain at most ${MAX_MARKETS} markets (got ${raw.markets.length})`
    );
  }
  const markets = raw.markets.map((entry, index) =>
    parseRegistryMarket(entry, `registry market[${index}]`)
  );
  const seen = new Set<number>();
  for (const market of markets) {
    if (seen.has(market.marketId)) {
      schemaFail(label, `duplicate registry marketId ${market.marketId}`);
    }
    seen.add(market.marketId);
  }
  return {
    protocolVersion,
    minClientVersion,
    guardianAddr,
    oracleAddr,
    wtonMasterAddr,
    markets,
  };
}

export function parseDeviceSlotTelemetry(
  raw: unknown,
  expectedSlot?: number,
  context = 'device slot'
): DeviceSlotTelemetry {
  if (!isPlainObject(raw)) schemaFail(context, 'expected an object');
  const slot = requireNumberField(raw, 'slot', context, { min: 0, max: 3, integer: true });
  if (expectedSlot !== undefined && slot !== expectedSlot) {
    schemaFail(context, `slot must be ${expectedSlot} (got ${slot})`);
  }
  const capacity = requireNumberField(raw, 'capacity', context, {
    min: 1,
    max: 1 << 20,
    integer: true,
  });
  const nextLeaf = requireNumberField(raw, 'nextLeaf', context, {
    min: 0,
    max: capacity,
    integer: true,
  });
  const remaining = requireNumberField(raw, 'remaining', context, {
    min: 0,
    max: capacity,
    integer: true,
  });
  if (nextLeaf + remaining !== capacity) {
    schemaFail(context, 'nextLeaf + remaining must equal capacity');
  }
  return { slot, nextLeaf, capacity, remaining };
}

export function parseUserPositionRecord(raw: unknown, context = 'position'): UserPositionRecord {
  if (!isPlainObject(raw)) schemaFail(context, 'expected an object');
  const parsed: UserPositionRecord = {
    marketId: requireNumberField(raw, 'marketId', context, {
      min: 0,
      max: MAX_MARKET_ID,
      integer: true,
    }),
    marketName: requireStringField(raw, 'marketName', context, 1, 64),
    colAmount: requireDecimalAmountString(raw, 'colAmount', context),
    supAmount: requireDecimalAmountString(raw, 'supAmount', context),
    debtAmount: requireDecimalAmountString(raw, 'debtAmount', context),
    healthFactor: requireNumberField(raw, 'healthFactor', context, { min: 0 }),
    pendingWdCol: requireDecimalAmountString(raw, 'pendingWdCol', context),
    pendingWdSup: requireDecimalAmountString(raw, 'pendingWdSup', context),
  };
  const healthFactorWad = optionalUintStringField(raw, 'healthFactorWad', context, 80);
  if (healthFactorWad !== undefined) parsed.healthFactorWad = healthFactorWad;
  const effectiveColShares = optionalUintStringField(raw, 'effectiveColShares', context, 80);
  if (effectiveColShares !== undefined) parsed.effectiveColShares = effectiveColShares;
  const colShares = optionalUintStringField(raw, 'colShares', context, 80);
  if (colShares !== undefined) parsed.colShares = colShares;
  const supplyShares = optionalUintStringField(raw, 'supplyShares', context, 80);
  if (supplyShares !== undefined) parsed.supplyShares = supplyShares;
  const debtShares = optionalUintStringField(raw, 'debtShares', context, 80);
  if (debtShares !== undefined) parsed.debtShares = debtShares;
  const isLiquidatable = optionalBooleanField(raw, 'isLiquidatable', context);
  if (isLiquidatable !== undefined) parsed.isLiquidatable = isLiquidatable;
  if (raw.positionAddress !== undefined && raw.positionAddress !== null) {
    const positionRaw = requireStringField(raw, 'positionAddress', context, 0, 128);
    const trimmed = positionRaw.trim();
    if (trimmed.length === 0) {
      parsed.positionAddress = '';
    } else {
      try {
        const canonical = canonicalizeTonAddress(trimmed);
        if (canonical.workchain !== 0) {
          schemaFail(context, 'positionAddress must be a Basechain (wc=0) address');
        }
        parsed.positionAddress = canonical.raw;
      } catch (err) {
        if (err instanceof IndexerApiError) throw err;
        schemaFail(context, 'positionAddress must be a Basechain (wc=0) address');
      }
    }
  }
  if (raw.poolAddress !== undefined && raw.poolAddress !== null) {
    const poolRaw = requireStringField(raw, 'poolAddress', context, 0, 128);
    if (poolRaw.trim().length > 0) {
      try {
        const canonical = canonicalizeTonAddress(poolRaw.trim());
        if (canonical.workchain !== 0) {
          schemaFail(context, 'poolAddress must be a Basechain (wc=0) address');
        }
      } catch (err) {
        if (err instanceof IndexerApiError) throw err;
        schemaFail(context, 'poolAddress must be a Basechain (wc=0) address');
      }
    }
    parsed.poolAddress = poolRaw.trim();
  }
  const isSunset = optionalBooleanField(raw, 'isSunset', context);
  if (isSunset !== undefined) parsed.isSunset = isSunset;
  const pqInitialized = optionalBooleanField(raw, 'pqInitialized', context);
  if (pqInitialized !== undefined) parsed.pqInitialized = pqInitialized;
  const rawPqXmssRootHex = raw.pqXmssRootHex;
  if (rawPqXmssRootHex !== undefined) {
    if (rawPqXmssRootHex === null) {
      parsed.pqXmssRootHex = null;
    } else if (typeof rawPqXmssRootHex !== 'string') {
      schemaFail(context, 'pqXmssRootHex must be a 64-hex string or null');
    } else {
      const trimmed = rawPqXmssRootHex.trim();
      if (trimmed.length === 0) {
        parsed.pqXmssRootHex = null;
      } else {
        const withoutPrefix =
          trimmed.startsWith('0x') || trimmed.startsWith('0X')
            ? trimmed.slice(2)
            : trimmed;
        if (!/^[0-9a-fA-F]{64}$/.test(withoutPrefix)) {
          schemaFail(
            context,
            'pqXmssRootHex must be 64 hex characters (optional 0x prefix)'
          );
        }
        parsed.pqXmssRootHex = withoutPrefix.toLowerCase();
      }
    }
  }
  const refundL = optionalUintStringField(raw, 'refundL', context, 80);
  if (refundL !== undefined) parsed.refundL = refundL;
  const refundC = optionalUintStringField(raw, 'refundC', context, 80);
  if (refundC !== undefined) parsed.refundC = refundC;
  return parsed;
}

export function parseUserAccountResponse(raw: unknown): UserAccountRecord {
  if (!isPlainObject(raw)) schemaFail('positions response', 'expected an object');
  const label = 'positions response';
  const address = requireStringField(raw, 'address', label, 1, 128);
  const rawSlots = raw.slots;
  const telemetryOnly =
    raw.xmssHeight === 0 &&
    raw.xmssRootHex === '' &&
    Array.isArray(rawSlots) &&
    rawSlots.length === 0;
  let xmssHeight: number;
  let xmssRootHex: string;
  let tep911BackupHash: string | null = null;
  let slots: DeviceSlotTelemetry[];
  if (telemetryOnly) {
    // Discovered-owner account records without resolved PQ state are
    // telemetry-only (AUD2-H3). Any non-empty PQ field takes the strict path.
    if (
      raw.tep911BackupHash !== null &&
      raw.tep911BackupHash !== undefined &&
      raw.tep911BackupHash !== ''
    ) {
      schemaFail(label, 'telemetry-only account must not contain tep911BackupHash');
    }
    xmssHeight = 0;
    xmssRootHex = '';
    tep911BackupHash = null;
    slots = [];
  } else {
    xmssHeight = requireNumberField(raw, 'xmssHeight', label, {
      min: 2,
      max: 16,
      integer: true,
    });
    xmssRootHex = requireHex64Field(raw, 'xmssRootHex', label);
    if (raw.tep911BackupHash !== null && raw.tep911BackupHash !== undefined) {
      if (
        typeof raw.tep911BackupHash !== 'string' ||
        !/^[0-9a-fA-F]{64}$/.test(raw.tep911BackupHash)
      ) {
        schemaFail(label, 'tep911BackupHash must be 32-byte hex or null');
      }
      tep911BackupHash = raw.tep911BackupHash.toLowerCase();
    }
    if (!Array.isArray(rawSlots) || rawSlots.length !== 4) {
      schemaFail(label, 'slots must contain exactly 4 device slots');
    }
    const fourSlots = rawSlots;
    slots = [0, 1, 2, 3].map((i) =>
      parseDeviceSlotTelemetry(fourSlots[i] as unknown, i, `slot[${i}]`)
    );
  }
  if (!Array.isArray(raw.positions)) schemaFail(label, 'positions must be an array');
  const positions = raw.positions.map((entry, index) =>
    parseUserPositionRecord(entry, `position[${index}]`)
  );
  const seenPairs = new Set<string>();
  for (const position of positions) {
    const pairKey = `${position.marketId}:${position.poolAddress ?? ''}`;
    if (seenPairs.has(pairKey)) {
      schemaFail(
        label,
        `duplicate position for marketId ${position.marketId} pool ${position.poolAddress ?? '(unspecified)'}`
      );
    }
    seenPairs.add(pairKey);
  }
  const networkId = optionalFiniteField(raw, 'networkId', label, {
    min: -2147483648,
    max: 2147483647,
    integer: true,
  });
  return {
    address,
    xmssHeight,
    xmssRootHex,
    ...(networkId !== undefined ? { networkId } : {}),
    tep911BackupHash,
    slots,
    positions,
  };
}

function parseHistoryNumber(raw: unknown): number | null {
  if (typeof raw === 'number') return Number.isFinite(raw) ? raw : null;
  if (typeof raw === 'string' && raw.trim().length > 0) {
    const value = Number(raw.trim());
    return Number.isFinite(value) ? value : null;
  }
  return null;
}

/**
 * Strict-ish parser for `GET /api/v1/markets/:id/history?timeframe=...`.
 * Accepts a bare array or `{ points | history | data: [...] }`; returns null
 * when the payload has no usable history points (so callers fall back cleanly).
 */
export function parseMarketHistoryResponse(raw: unknown): MarketHistoryPoint[] | null {
  if (!Array.isArray(raw) && !isPlainObject(raw)) return null;
  let list: unknown[] | null = null;
  if (Array.isArray(raw)) {
    list = raw;
  } else if (isPlainObject(raw)) {
    for (const key of ['points', 'history', 'data']) {
      const candidate = raw[key];
      if (Array.isArray(candidate)) {
        list = candidate;
        break;
      }
    }
  }
  if (!list) return null;
  const out: MarketHistoryPoint[] = [];
  for (const entry of list) {
    if (!isPlainObject(entry)) continue;
    let timestampSec = parseHistoryNumber(
      entry.timestampSec ?? entry.timestamp ?? entry.ts ?? entry.time ?? entry.t
    );
    if (timestampSec === null || timestampSec <= 0) continue;
    // Consistent with tradeView.normalizeMarketHistoryPoints: current
    // Unix-seconds timestamps are ~1.7e9, millisecond ones ~1.7e12.
    if (timestampSec > 1e12) timestampSec = Math.floor(timestampSec / 1000);
    const tvlUsd = parseHistoryNumber(
      entry.tvlUsd ?? entry.tvlUSD ?? entry.tvl ?? entry.tvl_usd
    );
    const supplyAprPct = parseHistoryNumber(
      entry.supplyAprPct ??
        entry.supplyAPR ??
        entry.supplyApr ??
        entry.supply_apr_pct ??
        entry.supply_apr
    );
    const borrowAprPct = parseHistoryNumber(
      entry.borrowAprPct ??
        entry.borrowAPR ??
        entry.borrowApr ??
        entry.borrow_apr_pct ??
        entry.borrow_apr
    );
    const utilizationPct = parseHistoryNumber(
      entry.utilizationPct ??
        entry.utilization ??
        entry.utilisation ??
        entry.utilization_pct
    );
    if (
      tvlUsd === null ||
      tvlUsd < 0 ||
      supplyAprPct === null ||
      supplyAprPct < 0 ||
      borrowAprPct === null ||
      borrowAprPct < 0 ||
      utilizationPct === null ||
      utilizationPct < 0
    ) {
      continue;
    }
    out.push({
      timestampSec,
      tvlUsd,
      supplyAprPct,
      borrowAprPct,
      utilizationPct,
    });
  }
  if (out.length === 0) return null;
  out.sort((a, b) => a.timestampSec - b.timestampSec);
  return out;
}

function parseMarketPositionsPagination(
  raw: unknown
): Pick<MarketPositionsResponse, 'total' | 'limit' | 'offset' | 'hasMore' | 'nextOffset'> {
  if (!isPlainObject(raw)) return {};
  const label = 'market positions response';
  const out: Pick<
    MarketPositionsResponse,
    'total' | 'limit' | 'offset' | 'hasMore' | 'nextOffset'
  > = {};
  const total = optionalFiniteField(raw, 'total', label, {
    min: 0,
    max: 1_000_000,
    integer: true,
  });
  if (total !== undefined) out.total = total;
  const limit = optionalFiniteField(raw, 'limit', label, {
    min: 1,
    max: 200,
    integer: true,
  });
  if (limit !== undefined) out.limit = limit;
  const offset = optionalFiniteField(raw, 'offset', label, {
    min: 0,
    max: 1_000_000,
    integer: true,
  });
  if (offset !== undefined) out.offset = offset;
  const hasMore = optionalBooleanField(raw, 'hasMore', label);
  if (hasMore !== undefined) out.hasMore = hasMore;
  if (raw.nextOffset !== undefined) {
    const nextOffset = raw.nextOffset;
    if (nextOffset === null) {
      out.nextOffset = null;
    } else if (
      typeof nextOffset === 'number' &&
      Number.isInteger(nextOffset) &&
      nextOffset >= 0 &&
      nextOffset <= 1_000_000
    ) {
      out.nextOffset = nextOffset;
    } else {
      schemaFail(label, 'nextOffset must be a non-negative integer or null');
    }
  }
  return out;
}

export function parseMarketPositionsPayload(
  marketId: number,
  raw: unknown
): UserPositionRecord[] {
  if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) {
    throw new RangeError(`marketId must be an integer in 0..${MAX_MARKET_ID}`);
  }
  let list: unknown;
  if (Array.isArray(raw)) {
    list = raw;
  } else if (isPlainObject(raw) && Array.isArray(raw.positions)) {
    if (raw.marketId !== undefined && raw.marketId !== marketId) {
      schemaFail('market positions response', 'marketId does not match requested market');
    }
    list = raw.positions;
  } else {
    schemaFail('market positions response', 'expected an array or { positions: [...] }');
  }
  const positions = (list as unknown[]).map((entry, index) =>
    parseUserPositionRecord(entry, `market position[${index}]`)
  );
  for (const position of positions) {
    if (position.marketId !== marketId) {
      schemaFail('market positions response', `position marketId ${position.marketId} != ${marketId}`);
    }
  }
  return positions;
}

const DEMO_ORACLE_PRICES_WAD: Record<number, bigint> = {
  0: 5_000_000_000_000_000_000n,
  1: 1_000_000_000_000_000_000n,
  2: 5_400_000_000_000_000_000n,
};

const DEMO_MARKET_FEEDS: Record<number, { col: number; loan: number }> = {
  0: { col: 0, loan: 1 },
  1: { col: 2, loan: 1 },
  2: { col: 2, loan: 0 },
};

function buildDemoOracleProofCell(feedId: number, priceWad: bigint, sampleTs: number): Cell {
  return beginCell()
    .storeUint(feedId, 16)
    .storeUint(priceWad, 128)
    .storeUint(1_000_000_000_000_000n, 128)
    .storeUint(sampleTs, 32)
    .storeUint(0, 8)
    .endCell();
}

export function buildDemoOracleDualProof(marketId: number): OracleDualProof {
  if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) {
    throw new RangeError(`marketId must be an integer in 0..${MAX_MARKET_ID}`);
  }
  const feeds = DEMO_MARKET_FEEDS[marketId];
  if (!feeds) throw new RangeError(`Unknown demo marketId ${String(marketId)}`);
  const sampleTs = DEMO_HEALTH.epochTs;
  const colPriceWad = DEMO_ORACLE_PRICES_WAD[feeds.col]!;
  const loanPriceWad = DEMO_ORACLE_PRICES_WAD[feeds.loan]!;
  const colCell = buildDemoOracleProofCell(feeds.col, colPriceWad, sampleTs);
  const loanCell = buildDemoOracleProofCell(feeds.loan, loanPriceWad, sampleTs);
  const dualCell = beginCell().storeRef(colCell).storeRef(loanCell).endCell();
  return {
    marketId,
    epochId: DEMO_HEALTH.epochId,
    epochRootHex: DEMO_HEALTH.epochRootHex,
    colFeedId: feeds.col,
    loanFeedId: feeds.loan,
    colPriceWad: colPriceWad.toString(),
    loanPriceWad: loanPriceWad.toString(),
    sampleTs,
    dualProofBocBase64: dualCell.toBoc().toString('base64'),
    dualProofCell: dualCell,
  };
}

export interface OracleProofCellSummary {
  feedId: number;
  priceWad: bigint;
  sigmaWad: bigint;
  sampleTs: number;
  steps: number;
}

export interface OracleDualProofCellSummary {
  col: OracleProofCellSummary;
  loan: OracleProofCellSummary;
}

/**
 * Validates the exact packed dual oracle proof cell structure built by
 * `packDualOracleProofCell` / `packOracleProofCell`:
 *   root: ref(colProofCell) ref(loanProofCell)
 *   proof: feedId(16) price(128) sigma(128) sampleTs(32) steps(8) [ref path]
 *   path chunks: count(8) [isRight(1) sibling(256)]*count [ref next]
 */
export function inspectOracleDualProofCell(cell: unknown): OracleDualProofCellSummary {
  if (!(cell instanceof Cell)) {
    throw new Error('Oracle dual proof cell is missing or not a Cell');
  }
  if (cell.bits.length !== 0 || cell.refs.length !== 2) {
    throw new Error('Oracle dual proof cell must contain exactly two proof refs');
  }
  const readProof = (proofCell: Cell, label: 'col' | 'loan'): OracleProofCellSummary => {
    if (proofCell.bits.length !== 312) {
      throw new Error(`Oracle ${label} proof cell has invalid bit length ${proofCell.bits.length}`);
    }
    const slice = proofCell.beginParse();
    const feedId = slice.loadUint(16);
    const priceWad = slice.loadUintBig(128);
    const sigmaWad = slice.loadUintBig(128);
    const sampleTs = slice.loadUint(32);
    const steps = slice.loadUint(8);
    if (steps > 16) {
      throw new Error(`Oracle ${label} proof has too many Merkle steps (${steps})`);
    }
    if (slice.remainingBits !== 0) {
      throw new Error(`Oracle ${label} proof cell has trailing bits`);
    }
    const expectedRefs = steps > 0 ? 1 : 0;
    if (slice.remainingRefs !== expectedRefs) {
      throw new Error(
        `Oracle ${label} proof cell reference count mismatch (expected ${expectedRefs})`
      );
    }
    if (steps > 0) {
      let remaining = steps;
      let pathCell = slice.loadRef();
      while (remaining > 0) {
        const ps = pathCell.beginParse();
        const chunkCount = ps.loadUint(8);
        if (chunkCount < 1 || chunkCount > 3 || chunkCount > remaining) {
          throw new Error(`Oracle ${label} proof path chunk has invalid step count`);
        }
        for (let i = 0; i < chunkCount; i++) {
          ps.loadBit();
          ps.loadBuffer(32);
        }
        remaining -= chunkCount;
        if (ps.remainingBits !== 0) {
          throw new Error(`Oracle ${label} proof path cell has trailing bits`);
        }
        const expectedNext = remaining > 0 ? 1 : 0;
        if (ps.remainingRefs !== expectedNext) {
          throw new Error(`Oracle ${label} proof path cell reference count mismatch`);
        }
        if (remaining > 0) {
          pathCell = ps.loadRef();
        }
      }
    }
    if (priceWad <= 0n) {
      throw new Error(`Oracle ${label} proof price must be positive`);
    }
    return { feedId, priceWad, sigmaWad, sampleTs, steps };
  };
  return {
    col: readProof(cell.refs[0]!, 'col'),
    loan: readProof(cell.refs[1]!, 'loan'),
  };
}

export function parseOracleDualProofResponse(
  expectedMarketId: number,
  raw: unknown
): OracleDualProof {
  if (!Number.isInteger(expectedMarketId) || expectedMarketId < 0 || expectedMarketId > MAX_MARKET_ID) {
    throw new RangeError(`marketId must be an integer in 0..${MAX_MARKET_ID}`);
  }
  if (!isPlainObject(raw)) schemaFail('oracle proof response', 'expected an object');
  const label = 'oracle proof response';
  const marketId = requireNumberField(raw, 'marketId', label, {
    min: 0,
    max: MAX_MARKET_ID,
    integer: true,
  });
  if (marketId !== expectedMarketId) {
    schemaFail(label, `marketId ${marketId} != ${expectedMarketId}`);
  }
  const marketConfig = TX_MARKETS[marketId];
  if (!marketConfig) {
    schemaFail(label, `unsupported marketId ${marketId} (no TX_MARKETS entry)`);
  }
  const epochRaw = raw.epochId;
  const epochId =
    typeof epochRaw === 'string' && /^[0-9]{1,20}$/.test(epochRaw)
      ? epochRaw
      : typeof epochRaw === 'number' && Number.isInteger(epochRaw) && epochRaw >= 0
        ? String(epochRaw)
        : schemaFail(label, 'epochId must be a non-negative integer string');
  const epochRootHex = requireHex64Field(raw, 'epochRootHex', label);
  const colFeedId = requireNumberField(raw, 'colFeedId', label, {
    min: 0,
    max: 65535,
    integer: true,
  });
  const loanFeedId = requireNumberField(raw, 'loanFeedId', label, {
    min: 0,
    max: 65535,
    integer: true,
  });
  if (
    colFeedId !== marketConfig.colFeedId ||
    loanFeedId !== marketConfig.loanFeedId
  ) {
    schemaFail(
      label,
      `feedIds ${colFeedId}/${loanFeedId} do not match market ${marketId} (${marketConfig.colFeedId}/${marketConfig.loanFeedId})`
    );
  }
  const colPriceWadRaw = parseGuardAmountValue(raw, 'colPriceWad', label);
  const loanPriceWadRaw = parseGuardAmountValue(raw, 'loanPriceWad', label);
  if (colPriceWadRaw === undefined || loanPriceWadRaw === undefined) {
    schemaFail(label, 'colPriceWad and loanPriceWad are required');
  }
  const colPriceWad = BigInt(colPriceWadRaw);
  const loanPriceWad = BigInt(loanPriceWadRaw);
  if (colPriceWad <= 0n || loanPriceWad <= 0n) {
    schemaFail(label, 'colPriceWad and loanPriceWad must be positive');
  }
  const sampleTs = requireNumberField(raw, 'sampleTs', label, {
    min: 0,
    max: 0xffffffff,
    integer: true,
  });
  const b64 = raw.dualProofBocBase64;
  if (
    typeof b64 !== 'string' ||
    b64.length < 4 ||
    b64.length > 65_536 ||
    !/^[A-Za-z0-9+/=_-]+$/.test(b64)
  ) {
    schemaFail(label, 'dualProofBocBase64 must be a bounded base64 BOC string');
  }
  let dualProofCell: Cell;
  try {
    const cells = Cell.fromBoc(Buffer.from(b64, 'base64'));
    if (cells.length !== 1) schemaFail(label, 'dualProofBocBase64 must contain one cell');
    dualProofCell = cells[0]!;
  } catch (err) {
    if (err instanceof IndexerApiError) throw err;
    schemaFail(label, 'dualProofBocBase64 is not a valid BOC');
  }
  let summary: OracleDualProofCellSummary;
  try {
    summary = inspectOracleDualProofCell(dualProofCell);
  } catch (err) {
    schemaFail(
      label,
      `dualProofBocBase64 has invalid dual proof structure: ${
        err instanceof Error ? err.message : 'malformed proof cell'
      }`
    );
  }
  if (
    summary.col.feedId !== colFeedId ||
    summary.loan.feedId !== loanFeedId ||
    summary.col.priceWad !== colPriceWad ||
    summary.loan.priceWad !== loanPriceWad ||
    Math.max(summary.col.sampleTs, summary.loan.sampleTs) !== sampleTs
  ) {
    schemaFail(
      label,
      'dualProofBocBase64 contents do not match colFeedId/loanFeedId/colPriceWad/loanPriceWad/sampleTs'
    );
  }
  return {
    marketId,
    epochId,
    epochRootHex,
    colFeedId,
    loanFeedId,
    colPriceWad: colPriceWadRaw,
    loanPriceWad: loanPriceWadRaw,
    sampleTs,
    dualProofBocBase64: b64,
    dualProofCell,
  };
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

export interface FetchResponseLike {
  ok: boolean;
  status: number;
  text(): Promise<string>;
}

export type FetchLike = (
  url: string,
  init?: { method?: string; headers?: Record<string, string>; signal?: AbortSignal }
) => Promise<FetchResponseLike>;

const defaultFetch: FetchLike = (url, init) => {
  const fn = (globalThis as unknown as {
    fetch?: (input: string, options?: unknown) => Promise<unknown>;
  }).fetch;
  if (typeof fn !== 'function') {
    throw new IndexerApiError('fetch API is unavailable in this runtime', 'network_error');
  }
  return fn(url, init) as Promise<FetchResponseLike>;
};

export interface AegisIndexerClientOptions {
  baseUrl?: string;
  fetchFn?: FetchLike;
  timeoutMs?: number;
}

function validateOwnerQuery(owner: string): string {
  if (typeof owner !== 'string') {
    throw new IndexerApiError('owner address must be a string', 'invalid_request');
  }
  const trimmed = owner.trim();
  if (trimmed.length === 0 || trimmed.length > 128) {
    throw new IndexerApiError('owner address must be 1..128 characters', 'invalid_request');
  }
  if (!/^[A-Za-z0-9:_+/=-]+$/.test(trimmed)) {
    throw new IndexerApiError('owner address contains unsupported characters', 'invalid_request');
  }
  return trimmed;
}

function encodeOwnerPath(owner: string): string {
  return encodeURIComponent(owner).replace(/%3A/gi, ':');
}

export class AegisIndexerClient implements IndexerClient {
  readonly mode = 'live' as const;
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private readonly fetchFn: FetchLike;

  constructor(options: AegisIndexerClientOptions = {}) {
    this.baseUrl = validateApiBaseUrl(options.baseUrl ?? resolveDefaultApiBaseUrl());
    this.fetchFn = options.fetchFn ?? defaultFetch;
    const timeoutMs = options.timeoutMs ?? DEFAULT_API_TIMEOUT_MS;
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new RangeError('timeoutMs must be a positive finite number');
    }
    this.timeoutMs = timeoutMs;
  }

  private async requestJson(
    path: string,
    opts: { allowStatuses?: readonly number[] } = {}
  ): Promise<unknown> {
    const url = `${this.baseUrl}${path}`;
    const controller = new AbortController();
    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        try {
          controller.abort();
        } catch {
          // Ignore abort failures.
        }
        reject(
          new IndexerApiError(`Request timed out after ${this.timeoutMs}ms`, 'timeout')
        );
      }, this.timeoutMs);
    });

    try {
      let response: FetchResponseLike;
      try {
        response = await Promise.race([
          this.fetchFn(url, {
            method: 'GET',
            headers: { Accept: 'application/json' },
            signal: controller.signal,
          }),
          timeoutPromise,
        ]);
      } catch (err) {
        if (timedOut) {
          throw new IndexerApiError(
            `Request timed out after ${this.timeoutMs}ms`,
            'timeout'
          );
        }
        if (err instanceof IndexerApiError) throw err;
        const detail = err instanceof Error ? err.message : String(err);
        throw new IndexerApiError(`Network request failed: ${detail}`, 'network_error');
      }

      // M5: keep the timeout AbortController/timer active while reading the
      // response body; only clear the timer in the outer finally below.
      let text: string;
      try {
        text = await Promise.race([response.text(), timeoutPromise]);
      } catch (err) {
        if (err instanceof IndexerApiError && err.code === 'timeout') throw err;
        if (timedOut) {
          throw new IndexerApiError(
            `Request timed out after ${this.timeoutMs}ms`,
            'timeout'
          );
        }
        throw new IndexerApiError(`Failed to read response body from ${path}`, 'malformed_json');
      }
      if (timedOut) {
        throw new IndexerApiError(
          `Request timed out after ${this.timeoutMs}ms`,
          'timeout'
        );
      }
      if (typeof text !== 'string') {
        throw new IndexerApiError(`Malformed JSON response from ${path}`, 'malformed_json');
      }
      if (text.length > MAX_RESPONSE_TEXT_LENGTH) {
        throw new IndexerApiError(
          `Response from ${path} exceeds ${MAX_RESPONSE_TEXT_LENGTH} bytes`,
          'response_too_large'
        );
      }

      let parsed: unknown = null;
      let parsedOk = false;
      if (text.length > 0) {
        try {
          parsed = JSON.parse(text);
          parsedOk = true;
        } catch {
          parsedOk = false;
        }
      }

      const allowStatus = opts.allowStatuses?.includes(response.status) ?? false;
      if (!response.ok && !allowStatus) {
        let apiError: string | undefined;
        if (parsedOk && isPlainObject(parsed) && typeof parsed.error === 'string') {
          apiError = parsed.error.slice(0, 64);
        }
        if (response.status === 404) {
          throw new IndexerApiError(
            `HTTP 404${apiError ? ` (${apiError})` : ''} from ${path}`,
            'not_found',
            404,
            apiError
          );
        }
        throw new IndexerApiError(
          `HTTP ${response.status}${apiError ? ` (${apiError})` : ''} from ${path}`,
          'http_error',
          response.status,
          apiError
        );
      }
      if (!parsedOk) {
        throw new IndexerApiError(`Malformed JSON response from ${path}`, 'malformed_json');
      }
      return parsed;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  async getHealth(): Promise<HealthResponse> {
    // API-H-01: 503 carries the full degraded health JSON; parse it cleanly
    // so the UI can display degraded/syncing status instead of http_error.
    return parseHealthResponse(
      await this.requestJson('/health', { allowStatuses: [503] })
    );
  }

  async getMarkets(): Promise<MarketsResponse> {
    return parseMarketsResponse(await this.requestJson('/api/v1/markets'));
  }

  async getMarket(marketId: number): Promise<MarketTelemetry> {
    if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) {
      throw new RangeError(`marketId must be an integer in 0..${MAX_MARKET_ID}`);
    }
    return parseMarketTelemetry(
      await this.requestJson(`/api/v1/markets/${marketId}`),
      `market ${marketId}`
    );
  }

  async getPositions(owner: string): Promise<UserAccountRecord> {
    const query = validateOwnerQuery(owner);
    return parseUserAccountResponse(
      await this.requestJson(`/api/v1/positions/${encodeOwnerPath(query)}`)
    );
  }

  async getMarketPositions(marketId: number, _owner?: string): Promise<MarketPositionsResponse> {
    if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) {
      throw new RangeError(`marketId must be an integer in 0..${MAX_MARKET_ID}`);
    }
    try {
      const payload = await this.requestJson(`/api/v1/markets/${marketId}/positions`);
      const positions = parseMarketPositionsPayload(marketId, payload);
      const pagination = parseMarketPositionsPagination(payload);
      return {
        marketId,
        positions,
        supported: true,
        ...pagination,
      };
    } catch (err) {
      if (
        err instanceof IndexerApiError &&
        (err.status === 404 || err.status === 405 || err.status === 501)
      ) {
        // Endpoint is optional on older indexers: degrade gracefully.
        return { marketId, positions: [], supported: false };
      }
      throw err;
    }
  }

  async fetchRegistryStatus(): Promise<RegistryStatusResult> {
    try {
      const raw = await this.requestJson('/api/v1/registry');
      if (isPlainObject(raw) && raw.configured === false) {
        // Validate `configured` type strictly, then expose the preview state.
        parseProtocolRegistryResponse(raw);
        return { configured: false, registry: null };
      }
      const registry = parseProtocolRegistryResponse(raw);
      return { configured: registry ? true : null, registry };
    } catch (err) {
      if (err instanceof IndexerApiError && err.status === 404) {
        // Older indexers do not expose ProtocolRegistry state: degrade gracefully.
        return { configured: null, registry: null };
      }
      throw err;
    }
  }

  async fetchRegistry(): Promise<ProtocolRegistryResponse | null> {
    const status = await this.fetchRegistryStatus();
    // Unconfigured registries return `{configured:false}` -> null; TMA
    // gracefully disables migration instead of surfacing invalid_schema.
    return status.registry;
  }

  async fetchKytScreen(address: string): Promise<unknown> {
    if (typeof address !== 'string') {
      throw new IndexerApiError('KYT address must be a string', 'invalid_request');
    }
    let canonical: string;
    try {
      canonical = canonicalizeTonAddress(address).raw;
    } catch {
      throw new IndexerApiError(
        'KYT screening requires a valid Basechain (wc=0) TON address',
        'invalid_request'
      );
    }
    // encodeURIComponent encodes the canonical `0:<hex>` `:` as %3A; axum
    // decodes the path parameter before canonical validation.
    return this.requestJson(`/api/v1/kyt/screen/${encodeURIComponent(canonical)}`);
  }

  async fetchOracleDualProof(marketId: number): Promise<OracleDualProof> {
    if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) {
      throw new RangeError(`marketId must be an integer in 0..${MAX_MARKET_ID}`);
    }
    const raw = await this.requestJson(`/api/v1/oracle/proof/${marketId}`);
    return parseOracleDualProofResponse(marketId, raw);
  }

  async fetchMarketHistory(
    marketId: number,
    timeframe: string
  ): Promise<MarketHistoryPoint[] | null> {
    if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) {
      throw new RangeError(`marketId must be an integer in 0..${MAX_MARKET_ID}`);
    }
    if (
      typeof timeframe !== 'string' ||
      timeframe.trim().length === 0 ||
      timeframe.length > 32
    ) {
      return null;
    }
    if (unsupportedHistoryBaseUrls.has(this.baseUrl)) return null;
    try {
      const raw = await this.requestJson(
        `/api/v1/markets/${marketId}/history?timeframe=${encodeURIComponent(
          timeframe.trim()
        )}`
      );
      return parseMarketHistoryResponse(raw);
    } catch (err) {
      if (
        err instanceof IndexerApiError &&
        (err.status === 405 || err.status === 501)
      ) {
        unsupportedHistoryBaseUrls.add(this.baseUrl);
      }
      // 404 / older indexer / network / malformed payload: degrade cleanly.
      return null;
    }
  }
}

function normalizeDemoOwner(owner: string): string {
  if (typeof owner !== 'string') return '';
  const trimmed = owner.trim();
  if (
    trimmed === DEMO_ADDRESS.friendly ||
    trimmed === DEMO_ADDRESS.friendlyBounceable ||
    trimmed.toLowerCase() === DEMO_ADDRESS.raw ||
    trimmed.toLowerCase() === DEMO_ADDRESS.friendly.toLowerCase() ||
    trimmed.toLowerCase() === DEMO_ADDRESS.friendlyBounceable.toLowerCase()
  ) {
    return DEMO_ADDRESS.raw;
  }
  return trimmed;
}

export interface DemoIndexerClientOptions {
  simulateV1SunsetUpgrade?: boolean;
}

export class DemoIndexerClient implements IndexerClient {
  readonly mode = 'demo' as const;
  readonly baseUrl = null;
  private simulateUpgrade: boolean;

  constructor(options: DemoIndexerClientOptions = {}) {
    this.simulateUpgrade = Boolean(options.simulateV1SunsetUpgrade);
  }

  get simulateV1SunsetUpgrade(): boolean {
    return this.simulateUpgrade;
  }

  setSimulateV1SunsetUpgrade(enabled: boolean): void {
    this.simulateUpgrade = Boolean(enabled);
  }

  async getHealth(): Promise<HealthResponse> {
    return cloneJson(DEMO_HEALTH);
  }

  async fetchRegistryStatus(): Promise<RegistryStatusResult> {
    return {
      configured: true,
      registry: cloneJson(this.simulateUpgrade ? DEMO_REGISTRY_UPGRADE : DEMO_REGISTRY),
    };
  }

  async fetchRegistry(): Promise<ProtocolRegistryResponse | null> {
    return cloneJson(this.simulateUpgrade ? DEMO_REGISTRY_UPGRADE : DEMO_REGISTRY);
  }

  async fetchOracleDualProof(marketId: number): Promise<OracleDualProof> {
    const proof = buildDemoOracleDualProof(marketId);
    // Concatenate independent deterministic copies.
    return {
      ...proof,
      dualProofCell: Cell.fromBoc(Buffer.from(proof.dualProofBocBase64, 'base64'))[0]!,
    };
  }

  async fetchMarketHistory(
    _marketId: number,
    _timeframe: string
  ): Promise<MarketHistoryPoint[] | null> {
    return null;
  }

  async getMarkets(): Promise<MarketsResponse> {
    return cloneJson(DEMO_MARKETS_RESPONSE);
  }

  async getMarket(marketId: number): Promise<MarketTelemetry> {
    if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) {
      throw new RangeError(`marketId must be an integer in 0..${MAX_MARKET_ID}`);
    }
    const found = DEMO_MARKETS.find((m) => m.marketId === marketId);
    if (!found) {
      throw new IndexerApiError('HTTP 404 (market_not_found)', 'not_found', 404, 'market_not_found');
    }
    return cloneJson(found);
  }

  async getPositions(owner: string): Promise<UserAccountRecord> {
    const normalized = normalizeDemoOwner(owner);
    if (normalized !== DEMO_ADDRESS.raw) {
      throw new IndexerApiError(
        'HTTP 404 (position_not_found)',
        'not_found',
        404,
        'position_not_found'
      );
    }
    return cloneJson(DEMO_ACCOUNT);
  }

  async getMarketPositions(marketId: number, owner?: string): Promise<MarketPositionsResponse> {
    if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) {
      throw new RangeError(`marketId must be an integer in 0..${MAX_MARKET_ID}`);
    }
    if (owner !== undefined) {
      const account = await this.getPositions(owner);
      return {
        marketId,
        positions: account.positions.filter((p) => p.marketId === marketId),
        supported: true,
      };
    }
    return {
      marketId,
      positions: cloneJson(DEMO_ACCOUNT.positions.filter((p) => p.marketId === marketId)),
      supported: true,
    };
  }
}

export interface IndexerClientOptions {
  mode?: 'demo' | 'live';
  baseUrl?: string;
  fetchFn?: FetchLike;
  timeoutMs?: number;
  simulateV1SunsetUpgrade?: boolean;
}

export async function loadRegistryStatus(
  client: IndexerClient
): Promise<RegistryStatusResult> {
  if (typeof client.fetchRegistryStatus === 'function') {
    return client.fetchRegistryStatus();
  }
  const registry = await client.fetchRegistry();
  return { configured: registry ? true : null, registry };
}

export function createIndexerClient(options: IndexerClientOptions = {}): IndexerClient {
  const mode = options.mode ?? (options.baseUrl ? 'live' : 'demo');
  if (mode === 'demo') {
    return new DemoIndexerClient({
      simulateV1SunsetUpgrade: options.simulateV1SunsetUpgrade,
    });
  }
  return new AegisIndexerClient({
    baseUrl: options.baseUrl,
    fetchFn: options.fetchFn,
    timeoutMs: options.timeoutMs,
  });
}

export const createApiClient = createIndexerClient;

// ---------------------------------------------------------------------------
// Derived presentation metrics
// ---------------------------------------------------------------------------

export type MarketFreshness = 'fresh' | 'aging' | 'stale';
export type OracleFreshnessMode = 'mainnet' | 'testnet' | 'demo';

export interface MarketMetricsOptions {
  mode?: OracleFreshnessMode | string | null;
  network?: OracleFreshnessMode | string | null;
  networkId?: number | null;
  testnet?: boolean;
}

export interface OracleFreshnessThresholds {
  freshMaxSec: number;
  agingMaxSec: number;
}

// Mainnet keeps the strict contract thresholds. Testnet's free-tier indexer
// polls roughly every 90s and oracle epochs are pushed manually, so use calm
// cadence-aware thresholds instead of flagging a 2-minute-old epoch as stale.
export const MAINNET_ORACLE_FRESH_MAX_AGE_SEC = 60;
export const MAINNET_ORACLE_AGING_MAX_AGE_SEC = 120;
export const TESTNET_ORACLE_FRESH_MAX_AGE_SEC = 300;
export const TESTNET_ORACLE_AGING_MAX_AGE_SEC = 900;

function normalizeOracleModeValue(raw: unknown): OracleFreshnessMode | null {
  if (raw === 'mainnet' || raw === 'testnet' || raw === 'demo') return raw;
  return null;
}

export function resolveOracleFreshnessMode(
  market?: Pick<MarketTelemetry, 'networkId'> | null,
  options?: MarketMetricsOptions | OracleFreshnessMode | string | null
): 'mainnet' | 'testnet' {
  if (typeof options === 'string') {
    const direct = normalizeOracleModeValue(options);
    if (direct === 'testnet') return 'testnet';
    if (direct === 'mainnet' || direct === 'demo') return 'mainnet';
  } else if (options && typeof options === 'object') {
    const fromMode =
      normalizeOracleModeValue(options.mode) ?? normalizeOracleModeValue(options.network);
    if (fromMode === 'testnet') return 'testnet';
    if (fromMode === 'mainnet' || fromMode === 'demo') return 'mainnet';
    if (options.testnet === true) return 'testnet';
    if (typeof options.networkId === 'number' && options.networkId === -3) return 'testnet';
  }
  if (market && typeof market.networkId === 'number' && market.networkId === -3) {
    return 'testnet';
  }
  return 'mainnet';
}

export function oracleFreshnessThresholds(
  mode?: OracleFreshnessMode | string | null
): OracleFreshnessThresholds {
  if (normalizeOracleModeValue(mode) === 'testnet') {
    return {
      freshMaxSec: TESTNET_ORACLE_FRESH_MAX_AGE_SEC,
      agingMaxSec: TESTNET_ORACLE_AGING_MAX_AGE_SEC,
    };
  }
  return {
    freshMaxSec: MAINNET_ORACLE_FRESH_MAX_AGE_SEC,
    agingMaxSec: MAINNET_ORACLE_AGING_MAX_AGE_SEC,
  };
}

export function resolveOracleFreshness(
  oracleAgeSec: number,
  options?: MarketMetricsOptions | OracleFreshnessMode | string | null
): MarketFreshness {
  const mode = resolveOracleFreshnessMode(null, options);
  const thresholds = oracleFreshnessThresholds(mode);
  const age =
    typeof oracleAgeSec === 'number' && Number.isFinite(oracleAgeSec) && oracleAgeSec >= 0
      ? oracleAgeSec
      : Number.POSITIVE_INFINITY;
  if (age <= thresholds.freshMaxSec) return 'fresh';
  if (age <= thresholds.agingMaxSec) return 'aging';
  return 'stale';
}

export interface MarketMetrics {
  marketId: number;
  name: string;
  colSymbol: string;
  loanSymbol: string;
  lltvPct: number;
  tvlLoanUnits: bigint;
  borrowedLoanUnits: bigint;
  reserveLoanUnits: bigint;
  tvlTokens: number;
  tvlUsd: number;
  utilizationPct: number;
  supplyAprPct: number;
  borrowAprPct: number;
  oracleColPriceUsd: number;
  oracleLoanPriceUsd: number;
  oraclePairPrice: number;
  oracleAgeSec: number;
  freshness: MarketFreshness;
  guardedTvlCapUsd: number | null;
  guardedTvlCapProgressPct: number | null;
  cbUtilizationPct: number;
  cbWarning: boolean;
  cbTriggered: boolean;
  paused: boolean;
  sunset: boolean;
  sunsetMode: boolean;
  securityGuards: SecurityGuardsTelemetry | null;
  maxSupplyCap: string | null;
  maxColCap: string | null;
  quarantinedCount: number;
  badDebtSocialized: string;
}

const DEFAULT_ORACLE_PRICES: Record<number, { col: number; loan: number }> = {
  0: { col: 5.0, loan: 1.0 },
  1: { col: 5.4, loan: 1.0 },
  2: { col: 0.88, loan: 0.74 },
};

/** Calibrated per-market IRM `r*` APR (%) used for fallback rate metrics. */
export const DEFAULT_MARKET_RSTAR_APR_PCT: Readonly<Record<number, number>> = Object.freeze({
  0: 6.0,
  1: 5.5,
  2: 10.7,
});

/**
 * Normalize wire/display token aliases for price/decimals lookups. `GRAM` and
 * `WTON` are presentation aliases of the native TON leg.
 */
export function normalizeMarketTokenSymbol(raw: unknown): string {
  const upper = typeof raw === 'string' ? raw.trim().toUpperCase() : '';
  if (upper === 'GRAM' || upper === 'WTON') return 'TON';
  return upper;
}

/** Resolve token decimals from telemetry metadata (USDT/USDe -> 6, else 9). */
export function resolveTokenDecimals(symbol: unknown, metadata?: unknown): number {
  if (
    typeof metadata === 'number' &&
    Number.isInteger(metadata) &&
    metadata >= 0 &&
    metadata <= 18
  ) {
    return metadata;
  }
  const normalized = normalizeMarketTokenSymbol(symbol);
  if (normalized === 'USDT' || normalized === 'USDE') return 6;
  return 9;
}

export function resolveMarketColDecimals(
  market: { colSymbol?: unknown; colDecimals?: unknown } | null | undefined
): number {
  if (!market) return 9;
  return resolveTokenDecimals(market.colSymbol, market.colDecimals);
}

export function resolveMarketLoanDecimals(
  market: { loanSymbol?: unknown; loanDecimals?: unknown } | null | undefined
): number {
  if (!market) return 9;
  return resolveTokenDecimals(market.loanSymbol, market.loanDecimals);
}

function unitsToFiniteNumber(units: bigint, decimals: number): number {
  const scale = 10n ** BigInt(decimals);
  const whole = units / scale;
  const frac = units % scale;
  const value = Number(whole) + Number(frac) / 10 ** decimals;
  return Number.isFinite(value) ? value : 0;
}

export function computeMarketMetrics(
  market: MarketTelemetry,
  options?: MarketMetricsOptions | OracleFreshnessMode | string | null
): MarketMetrics {
  const loanSymbol =
    typeof market.loanSymbol === 'string' ? market.loanSymbol.trim().toUpperCase() : '';
  const loanDecimals = resolveMarketLoanDecimals(market);
  const knownPrices = DEFAULT_ORACLE_PRICES[market.marketId];
  // M4: unknown markets (marketId >= 3) must never silently inherit Market 0's
  // TON/USDT $5/$1 oracle defaults. Use explicit telemetry or neutral defaults.
  const loanPriceUsd = knownPrices
    ? knownPrices.loan
    : loanSymbol === 'USDT'
      ? 1
      : 0;
  const defaultColPriceUsd = knownPrices
    ? knownPrices.col
    : market.pairPrice !== undefined && loanPriceUsd > 0
      ? market.pairPrice * loanPriceUsd
      : 0;
  const colPriceUsd = market.oraclePriceUsd ?? defaultColPriceUsd;
  const pairPrice =
    market.pairPrice ?? (loanPriceUsd > 0 ? colPriceUsd / loanPriceUsd : 0);

  let tvlLoanUnits = 0n;
  let borrowedLoanUnits = 0n;
  let reserveLoanUnits = 0n;
  try {
    tvlLoanUnits = BigInt(market.sTotal);
    borrowedLoanUnits = BigInt(market.bTotal);
    reserveLoanUnits = BigInt(market.rReserve);
  } catch {
    tvlLoanUnits = 0n;
    borrowedLoanUnits = 0n;
    reserveLoanUnits = 0n;
  }
  const tvlTokens = unitsToFiniteNumber(tvlLoanUnits, loanDecimals);
  const tvlUsd = Number.isFinite(tvlTokens * loanPriceUsd) ? tvlTokens * loanPriceUsd : 0;

  const u = Math.max(0, Math.min(1, market.utilizationPct / 100));
  const irmParams = resolveMarketIrmParams(market.marketId);
  const kinkPct = resolveMarketKinkPct(
    market.marketId,
    market as unknown as IrmMarketMetadata
  );
  const rStarAprPct = DEFAULT_MARKET_RSTAR_APR_PCT[market.marketId] ?? 8.2;
  const fallbackRates = computeIrmRates(
    market.utilizationPct,
    kinkPct,
    irmParams.reserveFactorPct,
    rStarAprPct,
    irmParams.kD,
    irmParams.kU,
    irmParams.rMinAprPct,
    irmParams.rMaxAprPct
  );
  const borrowAprPct = market.borrowAprPct ?? fallbackRates.borrowAprPct;
  const supplyAprPct =
    market.supplyAprPct ??
    (market.borrowAprPct !== undefined
      ? borrowAprPct * u * (1 - irmParams.reserveFactorPct / 100)
      : fallbackRates.supplyAprPct);

  const oracleAgeSec = market.oracleAgeSec;
  const freshnessMode = resolveOracleFreshnessMode(market, options);
  const freshness: MarketFreshness = resolveOracleFreshness(oracleAgeSec, freshnessMode);
  const cap = market.guardedTvlCapUsd ?? null;
  const capProgress =
    cap !== null && cap > 0 ? Math.max(0, Math.min(100, (tvlUsd / cap) * 100)) : null;

  return {
    marketId: market.marketId,
    name: market.name,
    colSymbol: market.colSymbol,
    loanSymbol: market.loanSymbol,
    lltvPct: market.lltvPct,
    tvlLoanUnits,
    borrowedLoanUnits,
    reserveLoanUnits,
    tvlTokens,
    tvlUsd,
    utilizationPct: market.utilizationPct,
    supplyAprPct,
    borrowAprPct,
    oracleColPriceUsd: colPriceUsd,
    oracleLoanPriceUsd: loanPriceUsd,
    oraclePairPrice: pairPrice,
    oracleAgeSec,
    freshness,
    guardedTvlCapUsd: cap,
    guardedTvlCapProgressPct: capProgress,
    cbUtilizationPct: market.cbUtilizationPct,
    cbWarning: market.cbUtilizationPct >= 80 && market.cbUtilizationPct < 100,
    cbTriggered: market.cbUtilizationPct >= 100,
    paused: market.paused,
    sunset: Boolean(market.sunset) || Boolean(market.sunsetMode) || market.haltedInsolvent,
    sunsetMode: Boolean(market.sunsetMode),
    securityGuards: market.securityGuards ?? null,
    maxSupplyCap: market.maxSupplyCap ?? null,
    maxColCap: market.maxColCap ?? null,
    quarantinedCount: market.quarantinedCount,
    badDebtSocialized: market.badDebtSocialized,
  };
}
