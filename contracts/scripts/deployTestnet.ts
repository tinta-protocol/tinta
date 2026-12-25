import { createHash } from 'crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { dirname, join, resolve } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Address, Cell, Dictionary, OpenedContract, beginCell, toNano } from '@ton/core';
import { NetworkProvider } from '@ton/blueprint';
import {
  ALL_MARKETS,
  MARKET_TON_USDT,
  MARKET_TSTON_TON,
  MARKET_TSTON_USDT,
  MarketConfig,
} from '../wrappers/MarketConfigs';
import { DEFAULT_TIMELOCK_DELAY, GuardianTimelock } from '../wrappers/GuardianTimelock';
import { OracleEpoch, buildOracleRotateSetPoolBody } from '../wrappers/OracleEpoch';
import {
  IsolatedPool,
  SecurityGuardsConfig,
  deriveJettonWalletAddress,
  packJettonDerivation,
} from '../wrappers/IsolatedPool';
import { WtonMaster, buildWtonMasterContentCell } from '../wrappers/WtonMaster';
import {
  DEFAULT_MIN_CLIENT_VERSION,
  InitialRegistryMarket,
  PROTOCOL_VERSION,
  ProtocolRegistry,
} from '../wrappers/ProtocolRegistry';

// ============================================================
// Aegis TON-PQ v1.0 — Testnet Deployment Script (Blueprint)
//
// Live deployment requires:
//   ORACLE_MANIFEST_PATH    path to cli-rs oracle deployment manifest JSON
//   GUARDIAN_MANIFEST_PATH  path to cli-rs guardian deployment manifest JSON
//
// Optional:
//   AEGIS_NETWORK_ID            default: -3 (TON testnet)
//   AEGIS_TIMELOCK_DELAY_SEC    default: 86400 (range: 86400..172800)
//   AEGIS_DRY_RUN=1             offline validation only (no keys/network needed)
//   AEGIS_DEPLOYED_MARKETS_OUT  default: ./deployed-markets.json
//   AEGIS_MAX_SUPPLY_CAP        global loan-side pilot cap override (base units)
//   AEGIS_MAX_COL_CAP           global collateral-side pilot cap override (base units)
//   AEGIS_MARKET_<id>_MAX_SUPPLY_CAP / AEGIS_MARKET_<id>_MAX_COL_CAP
//   AEGIS_MARKET_<id>_SUNSET_MODE / AEGIS_SUNSET_MODE
//   USDT_JETTON_MASTER / USDT_JETTON_WALLET_CODE_BOC
//   TSTON_JETTON_MASTER / TSTON_JETTON_WALLET_CODE_BOC
//   TSTON_HAS_SILENT_BOUNCE_FLAG (default false)
// ============================================================

export const MANIFEST_FORMAT = 'aegis-pq-deployment-manifest';
export const MANIFEST_VERSION = 1;
export const MANIFEST_SCHEME = 'WOTS+C-256-Fast';
export const PILOT_CAP_USD = 10_000n;

// Calibrated per-market IRM r* APR in WAD (6.0% / 5.5% / 10.7%), matching
// DEFAULT_MARKET_RSTAR_APR_PCT used by the TMA fallback rate model.
export const DEFAULT_MARKET_RSTAR_WAD: Record<number, bigint> = {
  0: 60_000_000_000_000_000n, // 6.0% APR (GRAM/USDT)
  1: 55_000_000_000_000_000n, // 5.5% APR (tsTON/USDT)
  2: 107_000_000_000_000_000n, // 10.7% APR (tsTON/GRAM)
};

export interface ManifestSigner {
  signer_id: string;
  role: string;
  height: number;
  root_hex: string;
  pk_seed_hex: string;
  fingerprint_sha256: string;
}

export interface DeploymentManifest {
  format: string;
  version: number;
  scheme: string;
  role: string;
  threshold: number;
  total_signers: number;
  height: number;
  signers: ManifestSigner[];
  checksum_sha256: string;
}

export interface ContractSignerConfig {
  signerId: number;
  xmssRoot: bigint;
  pkSeed: bigint;
  height: number;
}

const HEX64_RE = /^[0-9a-f]{64}$/;
const SIGNER_ID_RE = /^[A-Za-z0-9_.@-]{1,128}$/;

function fail(msg: string): never {
  throw new Error(`Invalid deployment manifest: ${msg}`);
}

export function fingerprintForSigner(rootHex: string, pkSeedHex: string, height: number): string {
  if (!HEX64_RE.test(rootHex) || !HEX64_RE.test(pkSeedHex)) {
    fail('root_hex and pk_seed_hex must be 64 lowercase hex chars');
  }
  if (!Number.isInteger(height) || height < 2 || height > 16) {
    fail(`height must be an integer in 2..16, got ${height}`);
  }
  return createHash('sha256')
    .update(Buffer.from('AEGIS-PQ-FINGERPRINT-v1', 'ascii'))
    .update(Buffer.from(rootHex, 'hex'))
    .update(Buffer.from(pkSeedHex, 'hex'))
    .update(Buffer.from([height]))
    .digest('hex');
}

function canonicalBodyForChecksum(manifest: DeploymentManifest) {
  const signers = [...manifest.signers]
    .sort((a, b) => (a.signer_id < b.signer_id ? -1 : a.signer_id > b.signer_id ? 1 : 0))
    .map((s) => ({
      signer_id: s.signer_id,
      role: s.role,
      height: s.height,
      root_hex: s.root_hex,
      pk_seed_hex: s.pk_seed_hex,
      fingerprint_sha256: s.fingerprint_sha256,
    }));
  return {
    format: manifest.format,
    version: manifest.version,
    scheme: manifest.scheme,
    role: manifest.role,
    threshold: manifest.threshold,
    total_signers: manifest.total_signers,
    height: manifest.height,
    signers,
  };
}

export function computeManifestChecksum(manifest: DeploymentManifest): string {
  return createHash('sha256')
    .update(Buffer.from(JSON.stringify(canonicalBodyForChecksum(manifest)), 'utf8'))
    .digest('hex');
}

export const manifestChecksum = computeManifestChecksum;

export function assertCrossRoleManifestsDisjoint(
  guardianManifest: DeploymentManifest,
  oracleManifest: DeploymentManifest
): void {
  const guardianRoots = new Set(guardianManifest.signers.map((s) => s.root_hex));
  const guardianSeeds = new Set(guardianManifest.signers.map((s) => s.pk_seed_hex));
  const guardianFingerprints = new Set(guardianManifest.signers.map((s) => s.fingerprint_sha256));
  for (const s of oracleManifest.signers) {
    if (guardianRoots.has(s.root_hex)) {
      throw new Error(
        `Cross-role key reuse: oracle signer ${s.signer_id} reuses a guardian root_hex (${s.root_hex})`
      );
    }
    if (guardianSeeds.has(s.pk_seed_hex)) {
      throw new Error(
        `Cross-role key reuse: oracle signer ${s.signer_id} reuses a guardian pk_seed_hex (${s.pk_seed_hex})`
      );
    }
    if (guardianFingerprints.has(s.fingerprint_sha256)) {
      throw new Error(
        `Cross-role key reuse: oracle signer ${s.signer_id} reuses a guardian signer key fingerprint`
      );
    }
  }
}

export function assertBasechainAddress(addr: Address, label: string): void {
  if (addr.workChain !== 0) {
    throw new Error(`${label} must be Basechain (wc=0), got workchain ${addr.workChain}`);
  }
}

export function validateDeploymentManifest(raw: unknown, expectedRole?: string): DeploymentManifest {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    fail('top-level JSON must be an object');
  }
  const m = raw as Partial<DeploymentManifest> & Record<string, unknown>;
  if (m.format !== MANIFEST_FORMAT) fail(`format must be "${MANIFEST_FORMAT}"`);
  if (m.version !== MANIFEST_VERSION) fail(`version must be ${MANIFEST_VERSION}`);
  if (m.scheme !== MANIFEST_SCHEME) fail(`scheme must be "${MANIFEST_SCHEME}"`);
  if (m.role !== 'oracle' && m.role !== 'guardian') fail('role must be "oracle" or "guardian"');
  if (expectedRole !== undefined && m.role !== expectedRole) {
    fail(`role must be "${expectedRole}", got "${m.role}"`);
  }
  if (!Number.isInteger(m.total_signers) || (m.total_signers as number) < 1 || (m.total_signers as number) > 5) {
    fail('total_signers must be an integer in 1..5');
  }
  if (!Array.isArray(m.signers) || m.signers.length !== m.total_signers) {
    fail('signers array length must equal total_signers');
  }
  if (!Number.isInteger(m.height) || (m.height as number) < 2 || (m.height as number) > 16) {
    fail('height must be an integer in 2..16');
  }
  if (!Number.isInteger(m.threshold)) fail('threshold must be an integer');
  const k = m.threshold as number;
  const n = m.total_signers as number;
  if (k < 1 || k > n) fail(`threshold must satisfy 1 <= k <= n (got ${k}-of-${n})`);
  if (n >= 2 && k < 2) fail(`threshold must be >= 2 when signerCount >= 2 (got ${k}-of-${n})`);

  const seenIds = new Set<string>();
  const seenRoots = new Set<string>();
  const seenSeeds = new Set<string>();
  const checkedSigners: ManifestSigner[] = [];
  for (let i = 0; i < m.signers.length; i++) {
    const s = m.signers[i] as Partial<ManifestSigner>;
    if (!s || typeof s !== 'object') fail(`signers[${i}] must be an object`);
    if (typeof s.signer_id !== 'string' || !SIGNER_ID_RE.test(s.signer_id)) {
      fail(`signers[${i}].signer_id is invalid`);
    }
    if (s.role !== m.role) fail(`signers[${i}].role must match manifest role`);
    if (s.height !== m.height) fail(`signers[${i}].height must match manifest height`);
    if (typeof s.root_hex !== 'string' || !HEX64_RE.test(s.root_hex)) {
      fail(`signers[${i}].root_hex must be 64 lowercase hex chars`);
    }
    if (typeof s.pk_seed_hex !== 'string' || !HEX64_RE.test(s.pk_seed_hex)) {
      fail(`signers[${i}].pk_seed_hex must be 64 lowercase hex chars`);
    }
    if (typeof s.fingerprint_sha256 !== 'string' || !HEX64_RE.test(s.fingerprint_sha256)) {
      fail(`signers[${i}].fingerprint_sha256 must be 64 lowercase hex chars`);
    }
    if (s.root_hex === '0'.repeat(64) || s.pk_seed_hex === '0'.repeat(64)) {
      fail(`signers[${i}] contains placeholder zero root/pk_seed`);
    }
    const expectedFp = fingerprintForSigner(s.root_hex, s.pk_seed_hex, m.height as number);
    if (s.fingerprint_sha256 !== expectedFp) {
      fail(`signers[${i}].fingerprint_sha256 mismatch`);
    }
    if (seenIds.has(s.signer_id)) fail(`duplicate signer_id ${s.signer_id}`);
    if (seenRoots.has(s.root_hex)) fail(`duplicate root_hex for signer ${s.signer_id}`);
    if (seenSeeds.has(s.pk_seed_hex)) fail(`duplicate pk_seed_hex for signer ${s.signer_id}`);
    seenIds.add(s.signer_id);
    seenRoots.add(s.root_hex);
    seenSeeds.add(s.pk_seed_hex);
    checkedSigners.push(s as ManifestSigner);
  }

  if (typeof m.checksum_sha256 !== 'string' || !HEX64_RE.test(m.checksum_sha256)) {
    fail('checksum_sha256 must be 64 lowercase hex chars');
  }
  const manifest: DeploymentManifest = {
    format: m.format,
    version: m.version,
    scheme: m.scheme,
    role: m.role,
    threshold: k,
    total_signers: n,
    height: m.height as number,
    signers: checkedSigners,
    checksum_sha256: m.checksum_sha256,
  };
  const expectedChecksum = computeManifestChecksum(manifest);
  if (manifest.checksum_sha256 !== expectedChecksum) {
    fail(`checksum_sha256 mismatch (expected ${expectedChecksum})`);
  }
  return manifest;
}

export function loadDeploymentManifest(path: string, expectedRole?: string): DeploymentManifest {
  if (!existsSync(path)) fail(`manifest file not found: ${path}`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    fail(`unable to parse JSON at ${path}: ${(e as Error).message}`);
  }
  return validateDeploymentManifest(parsed, expectedRole);
}

export const validateDeploymentManifestFile = loadDeploymentManifest;
export const loadManifestFile = loadDeploymentManifest;
export const validateManifest = validateDeploymentManifest;
export const loadManifest = loadDeploymentManifest;
export const parseDeploymentManifest = validateDeploymentManifest;
export const computeFingerprint = fingerprintForSigner;

export function manifestToContractSigners(manifest: DeploymentManifest): ContractSignerConfig[] {
  const used = new Set<number>();
  return manifest.signers.map((s, idx) => {
    let signerId: number;
    if (/^\d+$/.test(s.signer_id)) {
      signerId = Number(s.signer_id);
      if (!Number.isInteger(signerId) || signerId < 0 || signerId > 255) {
        signerId = idx;
      }
    } else {
      signerId = idx;
    }
    while (used.has(signerId)) signerId += 1;
    if (signerId > 255) throw new Error('Unable to map manifest signer_id to uint8');
    used.add(signerId);
    return {
      signerId,
      xmssRoot: BigInt('0x' + s.root_hex),
      pkSeed: BigInt('0x' + s.pk_seed_hex),
      height: s.height,
    };
  });
}

export interface MarketCapsConfig {
  maxSupplyCap: bigint;
  maxColCap: bigint;
  sunsetMode: boolean;
}

// Safe $10k pilot caps (USD notional at reference prices: TON $5, tsTON $5.4, USDT $1)
export const DEFAULT_MARKET_CAPS: Record<number, MarketCapsConfig> = {
  0: {
    maxSupplyCap: 10_000n * 10n ** 6n, // 10,000 USDT
    maxColCap: 2_000n * 10n ** 9n, // 10,000 USD / $5 per TON = 2,000 TON
    sunsetMode: false,
  },
  1: {
    maxSupplyCap: 10_000n * 10n ** 6n, // 10,000 USDT
    maxColCap: 1_851_851_851_852n, // 10,000 USD / $5.4 per tsTON (9 decimals)
    sunsetMode: false,
  },
  2: {
    maxSupplyCap: 2_000n * 10n ** 9n, // 10,000 USD / $5 per TON = 2,000 TON
    maxColCap: 1_851_851_851_852n, // 10,000 USD / $5.4 per tsTON (9 decimals)
    sunsetMode: false,
  },
};

function parseBigIntEnv(value: string | undefined, fallback: bigint, name: string): bigint {
  if (value === undefined || value === '') return fallback;
  if (!/^\d+$/.test(value)) throw new Error(`${name} must be a non-negative decimal integer`);
  return BigInt(value);
}

function parseBoolEnv(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === '') return fallback;
  if (value === '1' || value.toLowerCase() === 'true') return true;
  if (value === '0' || value.toLowerCase() === 'false') return false;
  throw new Error(`Invalid boolean env value "${value}"`);
}

export const DEFAULT_INITIAL_MAX_PRICE_JUMP_BPS = 2000;
export const DEFAULT_INITIAL_BAD_DEBT_AUTO_PAUSE_BPS = 500;

// M-1: deployment must never leave a pool with all-zero (disabled) guards.
// maxSingleBorrow is calibrated to half of each market's pilot supply cap in
// native loan-asset units (USDT 6-dec: 5,000 USDT; TON 9-dec: 1,000 TON ~= $5k).
// maxSingleWithdraw stays 0 (disabled) for mixed-decimal safety; anchors start
// at 0 and are seeded from the first verified oracle read.
export function resolveInitialSecurityGuards(caps: MarketCapsConfig): SecurityGuardsConfig {
  return {
    maxPriceJumpBps: DEFAULT_INITIAL_MAX_PRICE_JUMP_BPS,
    anchorColPriceWad: 0n,
    anchorLoanPriceWad: 0n,
    maxSingleBorrow: caps.maxSupplyCap / 2n,
    maxSingleWithdraw: 0n,
    badDebtAutoPauseBps: DEFAULT_INITIAL_BAD_DEBT_AUTO_PAUSE_BPS,
  };
}

export function resolveMarketCaps(
  market: MarketConfig,
  env: NodeJS.ProcessEnv = process.env
): MarketCapsConfig {
  const defaults = DEFAULT_MARKET_CAPS[market.marketId];
  if (!defaults) throw new Error(`No default caps for market ${market.marketId}`);
  const supplyRaw =
    env[`AEGIS_MARKET_${market.marketId}_MAX_SUPPLY_CAP`] ?? env.AEGIS_MAX_SUPPLY_CAP;
  const colRaw =
    env[`AEGIS_MARKET_${market.marketId}_MAX_COL_CAP`] ?? env.AEGIS_MAX_COL_CAP;
  const sunsetRaw =
    env[`AEGIS_MARKET_${market.marketId}_SUNSET_MODE`] ?? env.AEGIS_SUNSET_MODE;
  return {
    maxSupplyCap: parseBigIntEnv(
      supplyRaw,
      defaults.maxSupplyCap,
      `AEGIS_MARKET_${market.marketId}_MAX_SUPPLY_CAP`
    ),
    maxColCap: parseBigIntEnv(
      colRaw,
      defaults.maxColCap,
      `AEGIS_MARKET_${market.marketId}_MAX_COL_CAP`
    ),
    sunsetMode: parseBoolEnv(sunsetRaw, defaults.sunsetMode),
  };
}

async function compileTolk(entry: string): Promise<Cell> {
  const res = await runTolkCompiler({
    entrypointFileName: entry,
    fsReadCallback: (p) => readFileSync(join(__dirname, '..', p), 'utf8'),
  });
  if (res.status === 'error') {
    throw new Error(`Tolk compile error (${entry}): ${res.message}`);
  }
  return Cell.fromBoc(Buffer.from(res.codeBoc64, 'base64'))[0];
}

function parseCellFromEnv(envName: string, env: NodeJS.ProcessEnv): Cell {
  const raw = env[envName];
  if (!raw) throw new Error(`Missing required env var ${envName}`);
  if (/^[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0) {
    return Cell.fromBoc(Buffer.from(raw, 'hex'))[0];
  }
  try {
    return Cell.fromBoc(Buffer.from(raw, 'base64'))[0];
  } catch {
    throw new Error(`${envName} must be a base64 or hex BOC`);
  }
}

function parseAddressFromEnv(envName: string, env: NodeJS.ProcessEnv): Address {
  const raw = env[envName];
  if (!raw) throw new Error(`Missing required env var ${envName}`);
  try {
    return Address.parse(raw);
  } catch {
    throw new Error(`${envName} is not a valid TON address`);
  }
}

export function parseBasechainAddressFromEnv(envName: string, env: NodeJS.ProcessEnv): Address {
  const addr = parseAddressFromEnv(envName, env);
  assertBasechainAddress(addr, envName);
  return addr;
}

export interface JettonContentMetadata {
  format: 'onchain' | 'offchain' | 'unknown';
  name: string | null;
  symbol: string | null;
  decimals: string | null;
  uri: string | null;
  error?: string;
}

const JETTON_METADATA_KEY_NAMES = new Map<
  string,
  'name' | 'symbol' | 'decimals' | 'uri'
>(
  (['name', 'symbol', 'decimals', 'uri'] as const).map((key) => [
    createHash('sha256').update(key).digest('hex'),
    key,
  ])
);

function decodeJettonTextCell(cell: Cell): string {
  const text = cell.beginParse().loadStringTail();
  return text.startsWith('\x00') ? text.slice(1) : text;
}

export function parseJettonContentMetadata(content: Cell): JettonContentMetadata {
  const metadata: JettonContentMetadata = {
    format: 'unknown',
    name: null,
    symbol: null,
    decimals: null,
    uri: null,
  };
  try {
    const slice = content.beginParse();
    if (slice.remainingBits < 8) {
      metadata.error = 'content has fewer than 8 bits';
      return metadata;
    }
    const prefix = slice.loadUint(8);
    if (prefix === 0) {
      metadata.format = 'onchain';
      const dict = slice.loadDict(Dictionary.Keys.Buffer(32), Dictionary.Values.Cell());
      for (const [keyBuf, valueCell] of dict) {
        const keyName = JETTON_METADATA_KEY_NAMES.get(Buffer.from(keyBuf).toString('hex'));
        if (!keyName) continue;
        const text = decodeJettonTextCell(valueCell);
        metadata[keyName] = text;
      }
    } else if (prefix === 1) {
      metadata.format = 'offchain';
      const text = slice.loadStringTail();
      metadata.uri = text.startsWith('\x00') ? text.slice(1) : text;
    } else {
      metadata.error = `unknown content prefix 0x${prefix.toString(16)}`;
    }
  } catch (e) {
    metadata.error = (e as Error).message;
  }
  return metadata;
}

export async function verifyExternalJettonMasterPoolWiring(params: {
  provider: NetworkProvider;
  masterAddr: Address;
  masterLabel: string;
  poolAddr: Address;
  walletCode: Cell;
  derivedPoolWallet: Address;
  expectedDecimals?: number;
  expectedSymbol?: string;
}): Promise<void> {
  const cp = params.provider.provider(params.masterAddr);
  const jd = await cp.get('get_jetton_data', []);
  const stack = jd.stack;
  stack.readBigNumber(); // totalSupply
  stack.readNumber(); // mintable
  stack.readAddressOpt(); // admin
  const content = stack.readCell();
  const onChainWalletCode = stack.readCell();
  const metadata = parseJettonContentMetadata(content);
  if (params.expectedDecimals !== undefined) {
    const decimalsValid =
      metadata.decimals !== null &&
      /^\d+$/.test(metadata.decimals) &&
      Number.isSafeInteger(Number(metadata.decimals));
    if (!decimalsValid || Number(metadata.decimals) !== params.expectedDecimals) {
      throw new Error(
        `${params.masterLabel}: on-chain get_jetton_data() metadata decimals mismatch: ` +
          `symbol=${JSON.stringify(metadata.symbol)} decimals=${JSON.stringify(metadata.decimals)} ` +
          `format=${metadata.format} uri=${JSON.stringify(metadata.uri)}, expected decimals=${params.expectedDecimals} ` +
          `symbol=${JSON.stringify(params.expectedSymbol)}`
      );
    }
  }
  if (
    params.expectedSymbol !== undefined &&
    metadata.symbol !== null &&
    metadata.symbol !== params.expectedSymbol
  ) {
    throw new Error(
      `${params.masterLabel}: on-chain get_jetton_data() metadata symbol mismatch: ` +
        `symbol=${JSON.stringify(metadata.symbol)} decimals=${JSON.stringify(metadata.decimals)}, ` +
        `expected symbol=${JSON.stringify(params.expectedSymbol)} decimals=${params.expectedDecimals}`
    );
  }
  if (!onChainWalletCode.equals(params.walletCode)) {
    throw new Error(
      `${params.masterLabel} on-chain get_jetton_data().walletCode does not match *_JETTON_WALLET_CODE_BOC`
    );
  }
  const wa = await cp.get('get_wallet_address', [
    { type: 'slice', cell: beginCell().storeAddress(params.poolAddr).endCell() },
  ]);
  const onChainPoolWallet = wa.stack.readAddress();
  if (!onChainPoolWallet.equals(params.derivedPoolWallet)) {
    throw new Error(
      `${params.masterLabel} on-chain get_wallet_address(${params.poolAddr.toString()}) mismatch: ` +
        `${onChainPoolWallet.toString()} != derived ${params.derivedPoolWallet.toString()}`
    );
  }
}

export interface DryRunPlan {
  networkId: number;
  delaySec: number;
  guardian: {
    manifestPath: string;
    role: string;
    threshold: number;
    totalSigners: number;
    signers: ContractSignerConfig[];
    checksumSha256: string;
  };
  oracle: {
    manifestPath: string;
    role: string;
    threshold: number;
    totalSigners: number;
    signers: ContractSignerConfig[];
    checksumSha256: string;
  };
  markets: Array<{
    marketId: number;
    name: string;
    maxSupplyCap: string;
    maxColCap: string;
    sunsetMode: boolean;
    loanLayout: number;
    colLayout: number;
  }>;
  usdtMaster?: string;
  tsTonMaster?: string;
  wtonMasterDeploy: true;
  protocolRegistry: {
    deploy: true;
    protocolVersion: number;
    minClientVersion: number;
    registerV1Markets: number[];
  };
  protocolRegistryDeploy: true;
}

export function buildDeploymentPlan(env: NodeJS.ProcessEnv = process.env): DryRunPlan {
  const guardianPath = env.GUARDIAN_MANIFEST_PATH;
  const oraclePath = env.ORACLE_MANIFEST_PATH;
  if (!guardianPath) throw new Error('Missing required env var GUARDIAN_MANIFEST_PATH');
  if (!oraclePath) throw new Error('Missing required env var ORACLE_MANIFEST_PATH');

  const guardianManifest = loadDeploymentManifest(guardianPath, 'guardian');
  const oracleManifest = loadDeploymentManifest(oraclePath, 'oracle');
  assertCrossRoleManifestsDisjoint(guardianManifest, oracleManifest);

  // Validate configured token masters are Basechain (wc=0) whenever provided.
  for (const envName of ['USDT_JETTON_MASTER', 'TSTON_JETTON_MASTER'] as const) {
    const raw = env[envName];
    if (raw && raw.length > 0) {
      let addr: Address;
      try {
        addr = Address.parse(raw);
      } catch {
        throw new Error(`${envName} is not a valid TON address`);
      }
      assertBasechainAddress(addr, envName);
    }
  }
  const networkId = Number(env.AEGIS_NETWORK_ID ?? '-3');
  const delaySec = Number(env.AEGIS_TIMELOCK_DELAY_SEC ?? String(DEFAULT_TIMELOCK_DELAY));
  if (!Number.isInteger(delaySec) || delaySec < 86400 || delaySec > 172800) {
    throw new Error(`AEGIS_TIMELOCK_DELAY_SEC must be in 86400..172800, got ${delaySec}`);
  }

  const marketLayouts: Record<number, { loanLayout: number; colLayout: number }> = {
    0: { loanLayout: 1, colLayout: 0 }, // TON/USDT: Jetton v2 USDT loan, Standard wTON collateral
    1: { loanLayout: 1, colLayout: 0 }, // tsTON/USDT: Jetton v2 USDT loan, Standard tsTON collateral
    2: { loanLayout: 0, colLayout: 0 }, // tsTON/TON: Standard wTON loan, Standard tsTON collateral
  };

  return {
    networkId,
    delaySec,
    guardian: {
      manifestPath: guardianPath,
      role: guardianManifest.role,
      threshold: guardianManifest.threshold,
      totalSigners: guardianManifest.total_signers,
      signers: manifestToContractSigners(guardianManifest),
      checksumSha256: guardianManifest.checksum_sha256,
    },
    oracle: {
      manifestPath: oraclePath,
      role: oracleManifest.role,
      threshold: oracleManifest.threshold,
      totalSigners: oracleManifest.total_signers,
      signers: manifestToContractSigners(oracleManifest),
      checksumSha256: oracleManifest.checksum_sha256,
    },
    markets: ALL_MARKETS.map((m) => {
      const caps = resolveMarketCaps(m, env);
      const layout = marketLayouts[m.marketId];
      return {
        marketId: m.marketId,
        name: m.name,
        maxSupplyCap: caps.maxSupplyCap.toString(),
        maxColCap: caps.maxColCap.toString(),
        sunsetMode: caps.sunsetMode,
        loanLayout: layout.loanLayout,
        colLayout: layout.colLayout,
      };
    }),
    usdtMaster: env.USDT_JETTON_MASTER,
    tsTonMaster: env.TSTON_JETTON_MASTER,
    wtonMasterDeploy: true,
    protocolRegistry: {
      deploy: true,
      protocolVersion: PROTOCOL_VERSION,
      minClientVersion: DEFAULT_MIN_CLIENT_VERSION,
      registerV1Markets: ALL_MARKETS.map((m) => m.marketId),
    },
    protocolRegistryDeploy: true,
  };
}

export async function runDryRun(env: NodeJS.ProcessEnv = process.env): Promise<DryRunPlan> {
  const plan = buildDeploymentPlan(env);
  console.log('[AEGIS DRY-RUN] Deployment plan validated (no network broadcasts):');
  console.log(JSON.stringify(plan, null, 2));
  return plan;
}

const POOL_LOCK_READBACK_MAX_ATTEMPTS = 30;
const POOL_LOCK_READBACK_DELAY_MS = 2_000;

// deployTestnet configures safe non-zero initialSecurityGuards per market;
// post-deploy readback must match resolveInitialSecurityGuards(caps) exactly.

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatSecurityGuards(g: {
  maxPriceJumpBps: number;
  anchorColPriceWad: bigint;
  anchorLoanPriceWad: bigint;
  maxSingleBorrow: bigint;
  maxSingleWithdraw: bigint;
  badDebtAutoPauseBps: number;
}): string {
  return (
    `(maxPriceJumpBps=${g.maxPriceJumpBps},anchorColPriceWad=${g.anchorColPriceWad},` +
    `anchorLoanPriceWad=${g.anchorLoanPriceWad},maxSingleBorrow=${g.maxSingleBorrow},` +
    `maxSingleWithdraw=${g.maxSingleWithdraw},badDebtAutoPauseBps=${g.badDebtAutoPauseBps})`
  );
}

export async function run(provider: NetworkProvider) {
  const env = process.env;
  if (env.AEGIS_DRY_RUN === '1') {
    await runDryRun(env);
    return;
  }

  const sender = provider.sender();
  const deployerAddr = sender.address;
  if (!deployerAddr) {
    throw new Error('Blueprint NetworkProvider sender address is required');
  }

  const plan = buildDeploymentPlan(env);
  const guardianManifest = loadDeploymentManifest(plan.guardian.manifestPath, 'guardian');
  const oracleManifest = loadDeploymentManifest(plan.oracle.manifestPath, 'oracle');
  const guardianSigners = manifestToContractSigners(guardianManifest);
  const oracleSigners = manifestToContractSigners(oracleManifest);

  const usdtMasterAddr = parseBasechainAddressFromEnv('USDT_JETTON_MASTER', env);
  const usdtWalletCode = parseCellFromEnv('USDT_JETTON_WALLET_CODE_BOC', env);
  const tsTonMasterAddr = parseBasechainAddressFromEnv('TSTON_JETTON_MASTER', env);
  const tsTonWalletCode = parseCellFromEnv('TSTON_JETTON_WALLET_CODE_BOC', env);
  const tsTonSilentFlag = parseBoolEnv(env.TSTON_HAS_SILENT_BOUNCE_FLAG, false);

  const [
    guardianCode,
    oracleCode,
    poolCode,
    userPosCode,
    wtonMasterCode,
    wtonWalletCode,
    protocolRegistryCode,
  ] = await Promise.all([
    compileTolk('contracts/guardian_timelock.tolk'),
    compileTolk('contracts/oracle_epoch.tolk'),
    compileTolk('contracts/isolated_pool.tolk'),
    compileTolk('contracts/user_position.tolk'),
    compileTolk('contracts/wton_master.tolk'),
    compileTolk('contracts/wton_wallet.tolk'),
    compileTolk('contracts/protocol_registry.tolk'),
  ]);
  const poolCodeHash = BigInt('0x' + poolCode.hash().toString('hex'));

  // 1. Deploy GuardianTimelock
  const guardian = provider.open(
    GuardianTimelock.createFromConfig(
      {
        networkId: plan.networkId,
        threshold: guardianManifest.threshold,
        delaySec: plan.delaySec,
        signers: guardianSigners.map((s) => ({
          signerId: s.signerId,
          xmssRoot: s.xmssRoot,
          pkSeed: s.pkSeed,
          height: s.height,
        })),
      },
      guardianCode
    )
  );
  await guardian.sendDeploy(sender, toNano('0.25'));
  await provider.waitForDeploy(guardian.address);
  console.log(`GuardianTimelock deployed: ${guardian.address.toString()}`);

  // 2. Deploy OracleEpochVerifier
  const oracle = provider.open(
    OracleEpoch.createFromConfig(
      {
        guardianAddr: guardian.address,
        networkId: plan.networkId,
        threshold: oracleManifest.threshold,
        signers: oracleSigners.map((s) => ({
          signerId: s.signerId,
          xmssRoot: s.xmssRoot,
          pkSeed: s.pkSeed,
          height: s.height,
        })),
      },
      oracleCode
    )
  );
  await oracle.sendDeploy(sender, toNano('0.25'));
  await provider.waitForDeploy(oracle.address);
  console.log(`OracleEpochVerifier deployed: ${oracle.address.toString()}`);

  // 3. Deploy wTON 1:1 TEP-74 Wrapper master with standard TEP-64 on-chain metadata
  const wton = provider.open(
    WtonMaster.createFromConfig(
      { content: buildWtonMasterContentCell(), walletCode: wtonWalletCode },
      wtonMasterCode
    )
  );
  await wton.sendDeploy(sender, toNano('0.25'));
  await provider.waitForDeploy(wton.address);
  console.log(`WtonMaster deployed: ${wton.address.toString()}`);

  // 4. Deploy all 3 IsolatedPool markets with initial Guarded Launch caps
  const nowSec = Math.floor(Date.now() / 1000);
  const deployedMarkets: Array<Record<string, unknown>> = [];
  const tokenByMarket: Record<
    number,
    {
      loanMaster: Address;
      loanCode: Cell;
      loanLayout: number;
      loanSilent: boolean;
      colMaster: Address;
      colCode: Cell;
      colLayout: number;
      colSilent: boolean;
    }
  > = {
    0: {
      loanMaster: usdtMasterAddr,
      loanCode: usdtWalletCode,
      loanLayout: 1,
      loanSilent: false, // layout 1 ignores this flag
      colMaster: wton.address,
      colCode: wtonWalletCode,
      colLayout: 0,
      colSilent: true, // wton_wallet layout 0 includes optional silentBounceMode flag
    },
    1: {
      loanMaster: usdtMasterAddr,
      loanCode: usdtWalletCode,
      loanLayout: 1,
      loanSilent: false,
      colMaster: tsTonMasterAddr,
      colCode: tsTonWalletCode,
      colLayout: 0,
      colSilent: tsTonSilentFlag,
    },
    2: {
      loanMaster: wton.address,
      loanCode: wtonWalletCode,
      loanLayout: 0,
      loanSilent: true, // wton_wallet layout 0 includes optional silentBounceMode flag
      colMaster: tsTonMasterAddr,
      colCode: tsTonWalletCode,
      colLayout: 0,
      colSilent: tsTonSilentFlag,
    },
  };

  const registryInitialMarkets: InitialRegistryMarket[] = [];
  const poolDeployments: Array<{
    market: MarketConfig;
    caps: ReturnType<typeof resolveMarketCaps>;
    pool: OpenedContract<IsolatedPool>;
    t: (typeof tokenByMarket)[number];
    loanJettonWallet: Address;
    colJettonWallet: Address;
  }> = [];
  for (const market of ALL_MARKETS) {
    const caps = resolveMarketCaps(market, env);
    const pool = provider.open(
      IsolatedPool.createFromConfig(
        {
          market,
          guardianAddr: guardian.address,
          oracleAddr: oracle.address,
          deployerAddr,
          userPosCode,
          initialLastAccrualTs: nowSec,
          initialRStarWad: DEFAULT_MARKET_RSTAR_WAD[market.marketId] ?? 50_000_000_000_000_000n,
          initialMaxSupplyCap: caps.maxSupplyCap,
          initialMaxColCap: caps.maxColCap,
          initialSunsetMode: caps.sunsetMode,
          initialSecurityGuards: resolveInitialSecurityGuards(caps),
        },
        poolCode
      )
    );
    await pool.sendDeploy(sender, toNano('0.25'));
    await provider.waitForDeploy(pool.address);

    const t = tokenByMarket[market.marketId];
    const loanJettonWallet = deriveJettonWalletAddress({
      owner: pool.address,
      master: t.loanMaster,
      walletCode: t.loanCode,
      hasSilentBounceFlag: t.loanLayout === 0 ? t.loanSilent : false,
      layout: t.loanLayout,
    });
    const colJettonWallet = deriveJettonWalletAddress({
      owner: pool.address,
      master: t.colMaster,
      walletCode: t.colCode,
      hasSilentBounceFlag: t.colLayout === 0 ? t.colSilent : false,
      layout: t.colLayout,
    });
    poolDeployments.push({ market, caps, pool, t, loanJettonWallet, colJettonWallet });

    registryInitialMarkets.push({
      marketId: market.marketId,
      version: 1,
      poolAddr: pool.address,
      codeHash: poolCodeHash,
      deployedAt: nowSec,
      migrationDeadline: 0,
    });
    deployedMarkets.push({
      marketId: market.marketId,
      name: market.name,
      colSymbol: market.colSymbol,
      loanSymbol: market.loanSymbol,
      poolAddress: pool.address.toString(),
      loanJettonMaster: t.loanMaster.toString(),
      loanJettonWallet: loanJettonWallet.toString(),
      loanLayout: t.loanLayout,
      colJettonMaster: t.colMaster.toString(),
      colJettonWallet: colJettonWallet.toString(),
      colLayout: t.colLayout,
      maxSupplyCap: caps.maxSupplyCap.toString(),
      maxColCap: caps.maxColCap.toString(),
      sunsetMode: caps.sunsetMode,
    });
  }

  // 4b. Preflight on-chain Jetton master code + get_wallet_address(pool)
  //     equality for both external masters BEFORE any irreversible
  //     OP_POOL_SET_JETTON_WALLETS lock.
  const verifiedJettonDataKeys = new Set<string>();
  for (const dep of poolDeployments) {
    const externalChecks: Array<{
      master: Address;
      label: string;
      walletCode: Cell;
      derivedPoolWallet: Address;
      expectedDecimals: number;
      expectedSymbol: string;
    }> = [
      {
        master: dep.t.loanMaster,
        label: `market ${dep.market.marketId} loan`,
        walletCode: dep.t.loanCode,
        derivedPoolWallet: dep.loanJettonWallet,
        expectedDecimals: dep.market.loanDecimals,
        expectedSymbol: dep.market.loanSymbol,
      },
      {
        master: dep.t.colMaster,
        label: `market ${dep.market.marketId} col`,
        walletCode: dep.t.colCode,
        derivedPoolWallet: dep.colJettonWallet,
        expectedDecimals: dep.market.colDecimals,
        expectedSymbol: dep.market.colSymbol,
      },
    ];
    for (const chk of externalChecks) {
      if (!chk.master.equals(usdtMasterAddr) && !chk.master.equals(tsTonMasterAddr)) {
        continue; // locally deployed wTON master
      }
      const cacheKey = `${chk.master.toString()}:${dep.pool.address.toString()}`;
      if (verifiedJettonDataKeys.has(cacheKey)) continue;
      await verifyExternalJettonMasterPoolWiring({
        provider,
        masterAddr: chk.master,
        masterLabel: chk.label,
        poolAddr: dep.pool.address,
        walletCode: chk.walletCode,
        derivedPoolWallet: chk.derivedPoolWallet,
        expectedDecimals: chk.expectedDecimals,
        expectedSymbol: chk.expectedSymbol,
      });
      verifiedJettonDataKeys.add(cacheKey);
    }
  }

  // 4c. Lock deterministic jetton wallets now that all on-chain checks passed.
  for (const dep of poolDeployments) {
    const { market, caps, pool, t, loanJettonWallet, colJettonWallet } = dep;
    await pool.sendSetJettonWallets(sender, toNano('0.08'), {
      opId: BigInt(100 + market.marketId),
      loanJettonWallet,
      colJettonWallet,
      derivation: packJettonDerivation({
        loanJettonMaster: t.loanMaster,
        colJettonMaster: t.colMaster,
        loanWalletCode: t.loanCode,
        colWalletCode: t.colCode,
        hasSilentBounceFlag: false,
        loanLayout: t.loanLayout,
        colLayout: t.colLayout,
        loanSilentBounceFlag: t.loanSilent,
        colSilentBounceFlag: t.colSilent,
      }),
    });
    console.log(
      `IsolatedPool [${market.marketId}: ${market.name}] deployed: ${pool.address.toString()} ` +
        `caps(supply=${caps.maxSupplyCap}, col=${caps.maxColCap}, sunset=${caps.sunsetMode})`
    );
  }

  // 4d. Bounded on-chain readback of the one-time wallet lock, layouts,
  //     guarded caps, and disabled security-guard defaults for every pool
  //     before deploying dependents or writing the manifest.
  for (const dep of poolDeployments) {
    const { market, caps, pool, t, loanJettonWallet, colJettonWallet } = dep;
    const expectedGuards = resolveInitialSecurityGuards(caps);
    let verified = false;
    let lastError = 'no readback attempt executed';
    for (let attempt = 1; attempt <= POOL_LOCK_READBACK_MAX_ATTEMPTS && !verified; attempt++) {
      try {
        const [wallets, layouts, capState, guards] = await Promise.all([
          pool.getJettonWallets(),
          pool.getJettonLayouts(),
          pool.getCapState(),
          pool.getSecurityGuards(),
        ]);
        if (!wallets.walletsLocked) {
          throw new Error(`walletsLocked=${wallets.walletsLocked}, expected true`);
        }
        if (!wallets.loanJettonWallet.equals(loanJettonWallet)) {
          throw new Error(
            `loanJettonWallet=${wallets.loanJettonWallet.toString()} ` +
              `expected=${loanJettonWallet.toString()} (loanJettonMaster=${t.loanMaster.toString()})`
          );
        }
        if (!wallets.colJettonWallet.equals(colJettonWallet)) {
          throw new Error(
            `colJettonWallet=${wallets.colJettonWallet.toString()} ` +
              `expected=${colJettonWallet.toString()} (colJettonMaster=${t.colMaster.toString()})`
          );
        }
        if (layouts.loanLayout !== t.loanLayout || layouts.colLayout !== t.colLayout) {
          throw new Error(
            `layouts=(loan=${layouts.loanLayout},col=${layouts.colLayout}) ` +
              `expected=(loan=${t.loanLayout},col=${t.colLayout})`
          );
        }
        if (
          capState.maxSupplyCap !== caps.maxSupplyCap ||
          capState.maxColCap !== caps.maxColCap ||
          capState.sunsetMode !== caps.sunsetMode
        ) {
          throw new Error(
            `capState=(maxSupplyCap=${capState.maxSupplyCap},maxColCap=${capState.maxColCap},` +
              `sunsetMode=${capState.sunsetMode}) expected=(maxSupplyCap=${caps.maxSupplyCap},` +
              `maxColCap=${caps.maxColCap},sunsetMode=${caps.sunsetMode})`
          );
        }
        if (
          guards.maxPriceJumpBps !== expectedGuards.maxPriceJumpBps ||
          guards.anchorColPriceWad !== expectedGuards.anchorColPriceWad ||
          guards.anchorLoanPriceWad !== expectedGuards.anchorLoanPriceWad ||
          guards.maxSingleBorrow !== expectedGuards.maxSingleBorrow ||
          guards.maxSingleWithdraw !== expectedGuards.maxSingleWithdraw ||
          guards.badDebtAutoPauseBps !== expectedGuards.badDebtAutoPauseBps
        ) {
          throw new Error(
            `securityGuards=${formatSecurityGuards(guards)} ` +
              `expected=${formatSecurityGuards(expectedGuards)}`
          );
        }
        verified = true;
        console.log(
          `IsolatedPool [${market.marketId}: ${market.name}] lock readback verified: ` +
            `walletsLocked=true loanWallet=${wallets.loanJettonWallet.toString()} ` +
            `colWallet=${wallets.colJettonWallet.toString()} ` +
            `layouts=(${layouts.loanLayout},${layouts.colLayout}) ` +
            `caps=(supply=${capState.maxSupplyCap},col=${capState.maxColCap},sunset=${capState.sunsetMode})`
        );
      } catch (e) {
        lastError = (e as Error).message;
        if (attempt < POOL_LOCK_READBACK_MAX_ATTEMPTS) {
          await sleepMs(POOL_LOCK_READBACK_DELAY_MS);
        }
      }
    }
    if (!verified) {
      throw new Error(
        `IsolatedPool [${market.marketId}: ${market.name}] ${pool.address.toString()} ` +
          `post-lock on-chain readback failed after ${POOL_LOCK_READBACK_MAX_ATTEMPTS} attempts ` +
          `(${POOL_LOCK_READBACK_DELAY_MS}ms interval): ${lastError}`
      );
    }
  }

  // 5. Deploy immutable ProtocolRegistry (Basechain-only) and register V1 markets 0, 1, 2
  //    in its initial storage using the actual compiled IsolatedPool code hash.
  //    Post-deploy mutations (V1->V2 upgrade, status changes, core addresses) are
  //    strictly GuardianTimelock-only (OP_REG_*).
  const protocolRegistry = provider.open(
    ProtocolRegistry.createFromConfig(
      {
        guardianAddr: guardian.address,
        oracleAddr: oracle.address,
        wtonMasterAddr: wton.address,
        minClientVersion: DEFAULT_MIN_CLIENT_VERSION,
        initialMarkets: registryInitialMarkets,
      },
      protocolRegistryCode
    )
  );
  await protocolRegistry.sendDeploy(sender, toNano('0.25'));
  await provider.waitForDeploy(protocolRegistry.address);
  const registryInfo = await protocolRegistry.getRegistryInfo();
  if (
    registryInfo.entryCount !== registryInitialMarkets.length ||
    !registryInfo.guardianAddr.equals(guardian.address) ||
    !registryInfo.oracleAddr.equals(oracle.address) ||
    !registryInfo.wtonMasterAddr.equals(wton.address)
  ) {
    throw new Error(
      `ProtocolRegistry post-deploy verification failed: entryCount=${registryInfo.entryCount} ` +
        `guardian=${registryInfo.guardianAddr.toString()} oracle=${registryInfo.oracleAddr.toString()} ` +
        `wton=${registryInfo.wtonMasterAddr.toString()}`
    );
  }
  for (const m of registryInitialMarkets) {
    const mv = await protocolRegistry.getMarketVersion(m.marketId, m.version);
    if (!mv.found || !mv.poolAddr.equals(m.poolAddr)) {
      throw new Error(
        `ProtocolRegistry post-deploy verification failed for market ${m.marketId} v${m.version}`
      );
    }
  }
  console.log(
    `ProtocolRegistry deployed: ${protocolRegistry.address.toString()} ` +
      `(V1 markets registered: ${registryInitialMarkets.map((m) => m.marketId).join(',')}, ` +
      `poolCodeHash=0x${poolCodeHash.toString(16).padStart(64, '0')})`
  );

  // L3: IsolatedPool init data embeds oracleAddr while OracleEpoch init data
  // would embed pool addresses, so seeding pools at construction is circular.
  // Emit explicit inline-pool env plus ready-to-queue ORACLE_ADMIN_SET_POOL
  // registration bodies for the post-deploy timelocked flow.
  const oracleInlinePools = deployedMarkets.map((m) => m.poolAddress as string);
  const oracleAdminSetPoolPayloads = deployedMarkets.map((m) => {
    const marketId = m.marketId as number;
    const poolAddress = m.poolAddress as string;
    const opId = BigInt(500 + marketId);
    const body = buildOracleRotateSetPoolBody(opId, marketId, Address.parse(poolAddress));
    return {
      marketId,
      poolAddress,
      opId: opId.toString(),
      bodyBocBase64: body.toBoc().toString('base64'),
    };
  });

  const deployed = {
    format: 'aegis-ton-pq-deployed-markets',
    version: 1,
    deployedAt: new Date().toISOString(),
    networkId: plan.networkId,
    deployer: deployerAddr.toString(),
    protocolRegistry: protocolRegistry.address.toString(),
    contracts: {
      guardianTimelock: guardian.address.toString(),
      oracleEpochVerifier: oracle.address.toString(),
      wtonMaster: wton.address.toString(),
      protocolRegistry: protocolRegistry.address.toString(),
      usdtJettonMaster: usdtMasterAddr.toString(),
      tsTonJettonMaster: tsTonMasterAddr.toString(),
    },
    manifests: {
      guardian: guardianManifest,
      oracle: oracleManifest,
    },
    ORACLE_INLINE_POOLS: oracleInlinePools.join(','),
    oracleInlinePools,
    oracleInlinePoolsCsv: oracleInlinePools.join(','),
    oracleAdminSetPoolPayloads,
    markets: deployedMarkets,
  };

  const outPath = resolve(env.AEGIS_DEPLOYED_MARKETS_OUT ?? 'deployed-markets.json');
  const outDir = dirname(outPath);
  if (!existsSync(outDir)) mkdirSync(outDir, { recursive: true });
  writeFileSync(outPath, JSON.stringify(deployed, null, 2) + '\n', 'utf8');
  console.log(`Deployment manifest written: ${outPath}`);
  return deployed;
}
