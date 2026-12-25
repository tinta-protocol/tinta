import { existsSync, readFileSync } from 'fs';
import { resolve } from 'path';
import { Address, toNano } from '@ton/core';
import { NetworkProvider } from '@ton/blueprint';
import { IsolatedPool } from '../wrappers/IsolatedPool';
import { ALL_MARKETS } from '../wrappers/MarketConfigs';
import { WtonMaster } from '../wrappers/WtonMaster';
import { GuardianTimelock } from '../wrappers/GuardianTimelock';
import { OracleEpoch } from '../wrappers/OracleEpoch';
import { UserPosition, addrHashBigInt } from '../wrappers/UserPosition';
import { MarketStatus, ProtocolRegistry } from '../wrappers/ProtocolRegistry';
import {
  DeploymentManifest,
  assertCrossRoleManifestsDisjoint,
  loadDeploymentManifest,
  manifestToContractSigners,
  parseJettonContentMetadata,
  validateDeploymentManifest,
} from './deployTestnet';

export const DEPLOYED_MARKETS_FORMAT = 'aegis-ton-pq-deployed-markets';
export const MIN_STORAGE_RESERVE = 50_000_000n;

export interface DeployedMarketEntry {
  marketId: number;
  name: string;
  colSymbol?: string;
  loanSymbol?: string;
  poolAddress: string;
  loanJettonMaster: string;
  loanJettonWallet: string;
  loanLayout: number;
  colJettonMaster: string;
  colJettonWallet: string;
  colLayout: number;
  maxSupplyCap: string;
  maxColCap: string;
  sunsetMode: boolean;
}

export interface DeployedMarketsFile {
  format: string;
  version: number;
  deployedAt?: string;
  networkId: number;
  deployer?: string;
  smokeOwner?: string;
  contracts: {
    guardianTimelock: string;
    oracleEpochVerifier: string;
    wtonMaster: string;
    protocolRegistry?: string;
    usdtJettonMaster?: string;
    tsTonJettonMaster?: string;
  };
  protocolRegistry?: string;
  manifests?: Record<string, unknown>;
  ORACLE_INLINE_POOLS?: string;
  oracleInlinePools?: string[];
  oracleInlinePoolsCsv?: string;
  oracleAdminSetPoolPayloads?: Array<{
    marketId: number;
    poolAddress: string;
    opId?: string;
    bodyBocBase64?: string;
  }>;
  markets: DeployedMarketEntry[];
}

function assertAddress(value: unknown, label: string): Address {
  if (typeof value !== 'string') throw new Error(`Invalid deployed-markets manifest: ${label} must be a string address`);
  try {
    return Address.parse(value);
  } catch {
    throw new Error(`Invalid deployed-markets manifest: ${label} is not a valid TON address`);
  }
}

export function loadDeployedMarkets(path: string): DeployedMarketsFile {
  if (!existsSync(path)) throw new Error(`deployed-markets manifest not found: ${path}`);
  let raw: any;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new Error(`Unable to parse deployed-markets manifest: ${(e as Error).message}`);
  }
  if (!raw || typeof raw !== 'object') throw new Error('Invalid deployed-markets manifest: not an object');
  if (raw.format !== DEPLOYED_MARKETS_FORMAT) {
    throw new Error(`Invalid deployed-markets manifest: format must be "${DEPLOYED_MARKETS_FORMAT}"`);
  }
  if (raw.version !== 1) throw new Error('Invalid deployed-markets manifest: version must be 1');
  if (!Number.isInteger(raw.networkId)) throw new Error('Invalid deployed-markets manifest: networkId required');
  if (!raw.contracts || typeof raw.contracts !== 'object') {
    throw new Error('Invalid deployed-markets manifest: contracts object required');
  }
  assertAddress(raw.contracts.guardianTimelock, 'contracts.guardianTimelock');
  assertAddress(raw.contracts.oracleEpochVerifier, 'contracts.oracleEpochVerifier');
  assertAddress(raw.contracts.wtonMaster, 'contracts.wtonMaster');
  if (typeof raw.contracts.protocolRegistry !== 'string') {
    throw new Error('Invalid deployed-markets manifest: contracts.protocolRegistry required');
  }
  assertAddress(raw.contracts.protocolRegistry, 'contracts.protocolRegistry');
  if (typeof raw.protocolRegistry !== 'string') {
    throw new Error('Invalid deployed-markets manifest: top-level protocolRegistry required');
  }
  assertAddress(raw.protocolRegistry, 'protocolRegistry');
  if (raw.protocolRegistry !== raw.contracts.protocolRegistry) {
    throw new Error(
      `Invalid deployed-markets manifest: top-level protocolRegistry (${raw.protocolRegistry}) != contracts.protocolRegistry (${raw.contracts.protocolRegistry})`
    );
  }
  if (raw.ORACLE_INLINE_POOLS !== undefined) {
    if (typeof raw.ORACLE_INLINE_POOLS !== 'string') {
      throw new Error('Invalid deployed-markets manifest: ORACLE_INLINE_POOLS must be a comma-separated string');
    }
    const parts = (raw.ORACLE_INLINE_POOLS as string)
      .split(',')
      .map((s: string) => s.trim())
      .filter((s: string) => s.length > 0);
    for (let i = 0; i < parts.length; i++) {
      const a = assertAddress(parts[i], `ORACLE_INLINE_POOLS[${i}]`);
      if (a.workChain !== 0) {
        throw new Error(`Invalid deployed-markets manifest: ORACLE_INLINE_POOLS[${i}] must be Basechain`);
      }
    }
  }
  if (raw.oracleInlinePools !== undefined) {
    if (!Array.isArray(raw.oracleInlinePools)) {
      throw new Error('Invalid deployed-markets manifest: oracleInlinePools must be an array');
    }
    for (let i = 0; i < raw.oracleInlinePools.length; i++) {
      const a = assertAddress(raw.oracleInlinePools[i], `oracleInlinePools[${i}]`);
      if (a.workChain !== 0) {
        throw new Error(`Invalid deployed-markets manifest: oracleInlinePools[${i}] must be Basechain`);
      }
    }
  }
  if (raw.oracleAdminSetPoolPayloads !== undefined) {
    if (!Array.isArray(raw.oracleAdminSetPoolPayloads)) {
      throw new Error('Invalid deployed-markets manifest: oracleAdminSetPoolPayloads must be an array');
    }
    for (let i = 0; i < raw.oracleAdminSetPoolPayloads.length; i++) {
      const p = raw.oracleAdminSetPoolPayloads[i];
      if (!p || typeof p !== 'object') {
        throw new Error(`Invalid deployed-markets manifest: oracleAdminSetPoolPayloads[${i}] invalid`);
      }
      if (!Number.isInteger(p.marketId)) {
        throw new Error(`Invalid deployed-markets manifest: oracleAdminSetPoolPayloads[${i}].marketId invalid`);
      }
      const a = assertAddress(p.poolAddress, `oracleAdminSetPoolPayloads[${i}].poolAddress`);
      if (a.workChain !== 0) {
        throw new Error(`Invalid deployed-markets manifest: oracleAdminSetPoolPayloads[${i}].poolAddress must be Basechain`);
      }
      if (typeof p.bodyBocBase64 !== 'string' || p.bodyBocBase64.length === 0) {
        throw new Error(`Invalid deployed-markets manifest: oracleAdminSetPoolPayloads[${i}].bodyBocBase64 invalid`);
      }
    }
  }
  if (!Array.isArray(raw.markets) || raw.markets.length !== 3) {
    throw new Error('Invalid deployed-markets manifest: exactly 3 markets required');
  }
  const seenIds = new Set<number>();
  for (const m of raw.markets) {
    if (!m || typeof m !== 'object') throw new Error('Invalid deployed-markets manifest: market entry invalid');
    if (!Number.isInteger(m.marketId) || m.marketId < 0 || m.marketId > 2) {
      throw new Error('Invalid deployed-markets manifest: marketId must be 0..2');
    }
    if (seenIds.has(m.marketId)) throw new Error('Invalid deployed-markets manifest: duplicate marketId');
    seenIds.add(m.marketId);
    assertAddress(m.poolAddress, `markets[${m.marketId}].poolAddress`);
    assertAddress(m.loanJettonMaster, `markets[${m.marketId}].loanJettonMaster`);
    assertAddress(m.colJettonMaster, `markets[${m.marketId}].colJettonMaster`);
    assertAddress(m.loanJettonWallet, `markets[${m.marketId}].loanJettonWallet`);
    assertAddress(m.colJettonWallet, `markets[${m.marketId}].colJettonWallet`);
    if (m.loanLayout !== 0 && m.loanLayout !== 1) {
      throw new Error(`Invalid deployed-markets manifest: market ${m.marketId} loanLayout invalid`);
    }
    if (m.colLayout !== 0 && m.colLayout !== 1) {
      throw new Error(`Invalid deployed-markets manifest: market ${m.marketId} colLayout invalid`);
    }
    if (typeof m.maxSupplyCap !== 'string' || !/^\d+$/.test(m.maxSupplyCap)) {
      throw new Error(`Invalid deployed-markets manifest: market ${m.marketId} maxSupplyCap invalid`);
    }
    if (typeof m.maxColCap !== 'string' || !/^\d+$/.test(m.maxColCap)) {
      throw new Error(`Invalid deployed-markets manifest: market ${m.marketId} maxColCap invalid`);
    }
    if (typeof m.sunsetMode !== 'boolean') {
      throw new Error(`Invalid deployed-markets manifest: market ${m.marketId} sunsetMode invalid`);
    }
  }
  return raw as DeployedMarketsFile;
}

export function validateDeployedMarketsManifest(path: string): DeployedMarketsFile {
  return loadDeployedMarkets(path);
}

export const validateDeployedMarkets = loadDeployedMarkets;

function resolveDeployedManifest(
  manifest: DeployedMarketsFile,
  role: 'guardian' | 'oracle'
): DeploymentManifest {
  const raw = manifest.manifests?.[role];
  if (raw && typeof raw === 'object' && (raw as Record<string, unknown>).format === 'aegis-pq-deployment-manifest') {
    return validateDeploymentManifest(raw, role);
  }
  const envPath = process.env[role === 'guardian' ? 'GUARDIAN_MANIFEST_PATH' : 'ORACLE_MANIFEST_PATH'];
  if (envPath) {
    return loadDeploymentManifest(envPath, role);
  }
  throw new Error(
    `deployed-markets manifest missing full ${role} deployment manifest for checksum/signer verification`
  );
}

export async function run(provider: NetworkProvider) {
  const manifestPath = resolve(process.env.AEGIS_DEPLOYED_MARKETS_PATH ?? 'deployed-markets.json');
  const manifest = loadDeployedMarkets(manifestPath);
  const nowSec = Math.floor(Date.now() / 1000);
  const maxOracleAgeSec = Number(process.env.AEGIS_SMOKE_MAX_ORACLE_AGE_SEC ?? '86400');

  if (process.env.AEGIS_SMOKE_DRY_RUN === '1') {
    console.log('[SMOKE DRY-RUN] deployed-markets.json validation OK');
    console.log(JSON.stringify(manifest, null, 2));
    return { ok: true, dryRun: true, checks: [] as string[] };
  }

  const checks: string[] = [];
  const warnings: string[] = [];
  if (manifest.protocolRegistry !== manifest.contracts.protocolRegistry) {
    throw new Error('deployed-markets manifest top-level protocolRegistry != contracts.protocolRegistry');
  }
  const guardianManifest = resolveDeployedManifest(manifest, 'guardian');
  const oracleManifest = resolveDeployedManifest(manifest, 'oracle');
  assertCrossRoleManifestsDisjoint(guardianManifest, oracleManifest);
  checks.push(
    `manifests: guardian checksum=${guardianManifest.checksum_sha256} threshold=${guardianManifest.threshold}/${guardianManifest.total_signers}; oracle checksum=${oracleManifest.checksum_sha256} threshold=${oracleManifest.threshold}/${oracleManifest.total_signers}`
  );

  const guardianAddr = Address.parse(manifest.contracts.guardianTimelock);
  const oracleAddr = Address.parse(manifest.contracts.oracleEpochVerifier);
  const wtonAddr = Address.parse(manifest.contracts.wtonMaster);

  // Read-only external jetton metadata diagnostics (warn only; does not fail smoke).
  // Compares on-chain get_jetton_data() symbol/decimals against MarketConfigs.
  try {
    const metadataCache = new Map<string, ReturnType<typeof parseJettonContentMetadata>>();
    for (const cfg of ALL_MARKETS) {
      const entry = manifest.markets.find((m) => m.marketId === cfg.marketId);
      if (!entry) continue;
      const expectations = [
        {
          label: `market ${entry.marketId} loan`,
          masterStr: entry.loanJettonMaster,
          symbol: cfg.loanSymbol,
          decimals: cfg.loanDecimals,
        },
        {
          label: `market ${entry.marketId} col`,
          masterStr: entry.colJettonMaster,
          symbol: cfg.colSymbol,
          decimals: cfg.colDecimals,
        },
      ];
      for (const exp of expectations) {
        const masterAddr = Address.parse(exp.masterStr);
        if (masterAddr.equals(wtonAddr)) continue;
        const key = masterAddr.toString();
        let meta = metadataCache.get(key);
        if (!meta) {
          try {
            const cp = provider.provider(masterAddr);
            const jd = await cp.get('get_jetton_data', []);
            const stack = jd.stack;
            stack.readBigNumber();
            stack.readNumber();
            stack.readAddressOpt();
            const content = stack.readCell();
            meta = parseJettonContentMetadata(content);
          } catch (e) {
            meta = {
              format: 'unknown',
              name: null,
              symbol: null,
              decimals: null,
              uri: null,
              error: (e as Error).message,
            };
          }
          metadataCache.set(key, meta);
        }
        if (meta.error) {
          const msg = `${exp.label} jetton ${key} metadata check skipped: ${meta.error}`;
          console.warn(`[SMOKE TESTNET][WARN] ${msg}`);
          warnings.push(msg);
          continue;
        }
        const decimalsValid =
          meta.decimals !== null &&
          /^\d+$/.test(meta.decimals) &&
          Number.isSafeInteger(Number(meta.decimals));
        const decimalsMatches = decimalsValid && Number(meta.decimals) === exp.decimals;
        const symbolMatches = meta.symbol === null ? null : meta.symbol === exp.symbol;
        if (!decimalsMatches || symbolMatches === false) {
          const msg =
            `${exp.label} jetton ${key} metadata mismatch: ` +
            `on-chain symbol=${JSON.stringify(meta.symbol)} decimals=${JSON.stringify(meta.decimals)} uri=${JSON.stringify(meta.uri)}, ` +
            `expected symbol=${JSON.stringify(exp.symbol)} decimals=${exp.decimals} (MarketConfigs)`;
          console.warn(`[SMOKE TESTNET][WARN] ${msg}`);
          warnings.push(msg);
        }
      }
    }
  } catch (e) {
    const msg = `external jetton metadata diagnostic failed: ${(e as Error).message}`;
    console.warn(`[SMOKE TESTNET][WARN] ${msg}`);
    warnings.push(msg);
  }

  // Guardian getGovState (existing getter signature preserved)
  const guardian = provider.open(GuardianTimelock.createFromAddress(guardianAddr));
  const gov = await guardian.getGovState();
  if (gov.signerCount >= 2 && gov.threshold < 2) {
    throw new Error(`Guardian threshold ${gov.threshold} too low for ${gov.signerCount} signers`);
  }
  if (gov.delaySec < 86400 || gov.delaySec > 172800) {
    throw new Error(`Guardian timelock delay out of bounds: ${gov.delaySec}`);
  }
  if (gov.threshold !== guardianManifest.threshold) {
    throw new Error(
      `Guardian on-chain threshold ${gov.threshold} != manifest threshold ${guardianManifest.threshold}`
    );
  }
  if (gov.signerCount !== guardianManifest.total_signers) {
    throw new Error(
      `Guardian on-chain signerCount ${gov.signerCount} != manifest total_signers ${guardianManifest.total_signers}`
    );
  }
  const guardianContractSigners = manifestToContractSigners(guardianManifest);
  for (let i = 0; i < guardianManifest.signers.length; i++) {
    const ms = guardianManifest.signers[i];
    const cs = guardianContractSigners[i];
    const info = await guardian.getSignerInfo(cs.signerId);
    if (!info.found) {
      throw new Error(`Guardian on-chain signer ${cs.signerId} (${ms.signer_id}) not found`);
    }
    if (info.xmssRoot !== cs.xmssRoot || info.pkSeed !== cs.pkSeed || info.height !== cs.height) {
      throw new Error(
        `Guardian on-chain signer ${cs.signerId} (${ms.signer_id}) root/pkSeed/height mismatch with manifest`
      );
    }
  }
  checks.push(
    `getGovState: threshold=${gov.threshold} signerCount=${gov.signerCount} delaySec=${gov.delaySec} nextTxId=${gov.nextTxId} signerInfos=verified(${guardianManifest.signers.length})`
  );

  // Oracle getEpochState (existing getter signature preserved) + freshness
  const oracle = provider.open(OracleEpoch.createFromAddress(oracleAddr));
  const epoch = await oracle.getEpochState();
  if (epoch.signerCount >= 2 && epoch.threshold < 2) {
    throw new Error(`Oracle threshold ${epoch.threshold} too low for ${epoch.signerCount} signers`);
  }
  if (epoch.threshold !== oracleManifest.threshold) {
    throw new Error(
      `Oracle on-chain threshold ${epoch.threshold} != manifest threshold ${oracleManifest.threshold}`
    );
  }
  if (epoch.signerCount !== oracleManifest.total_signers) {
    throw new Error(
      `Oracle on-chain signerCount ${epoch.signerCount} != manifest total_signers ${oracleManifest.total_signers}`
    );
  }
  const oracleContractSigners = manifestToContractSigners(oracleManifest);
  for (let i = 0; i < oracleManifest.signers.length; i++) {
    const ms = oracleManifest.signers[i];
    const cs = oracleContractSigners[i];
    const info = await oracle.getSignerInfo(cs.signerId);
    if (!info.found) {
      throw new Error(`Oracle on-chain signer ${cs.signerId} (${ms.signer_id}) not found`);
    }
    if (info.xmssRoot !== cs.xmssRoot || info.pkSeed !== cs.pkSeed || info.height !== cs.height) {
      throw new Error(
        `Oracle on-chain signer ${cs.signerId} (${ms.signer_id}) root/pkSeed/height mismatch with manifest`
      );
    }
  }
  if (epoch.epochTs > nowSec + 300) {
    throw new Error(`Oracle epochTs ${epoch.epochTs} is in the future relative to ${nowSec}`);
  }
  const epochAge = epoch.epochTs > 0 ? Math.max(0, nowSec - epoch.epochTs) : Number.POSITIVE_INFINITY;
  if (epoch.epochId === 0n || epoch.epochPriceRoot === 0n) {
    throw new Error('Oracle epoch 0 / empty root: push an initial WOTS+C-256 epoch');
  }
  if (epochAge > maxOracleAgeSec) {
    throw new Error(`Oracle epoch stale: age ${epochAge}s > max ${maxOracleAgeSec}s`);
  }
  checks.push(
    `getEpochState: epochId=${epoch.epochId} epochTs=${epoch.epochTs} age=${epochAge}s threshold=${epoch.threshold} signerCount=${epoch.signerCount} signerInfos=verified(${oracleManifest.signers.length})`
  );

  // WtonMaster get_jetton_data + strict 1:1 TON backing
  const wton = provider.open(WtonMaster.createFromAddress(wtonAddr));
  const jettonData = await wton.getJettonData();
  const wtonState = await provider.getContractState(wtonAddr);
  if (wtonState.balance < jettonData.totalSupply + MIN_STORAGE_RESERVE) {
    throw new Error(
      `wTON backing invariant violated: balance=${wtonState.balance} < totalSupply=${jettonData.totalSupply} + reserve=${MIN_STORAGE_RESERVE}`
    );
  }
  checks.push(
    `wTON get_jetton_data: totalSupply=${jettonData.totalSupply} balance=${wtonState.balance} backingOk=true`
  );

  // ProtocolRegistry getRegistryInfo + getLatestMarketVersion(0..2)
  if (!manifest.contracts.protocolRegistry) {
    throw new Error('Invalid deployed-markets manifest: contracts.protocolRegistry required for smoke checks');
  }
  const registryAddr = Address.parse(manifest.contracts.protocolRegistry);
  const registry = provider.open(ProtocolRegistry.createFromAddress(registryAddr));
  const registryInfo = await registry.getRegistryInfo();
  if (registryInfo.protocolVersion !== 2) {
    throw new Error(`ProtocolRegistry protocolVersion ${registryInfo.protocolVersion} != 2`);
  }
  if (registryInfo.minClientVersion < 1) {
    throw new Error(`ProtocolRegistry minClientVersion ${registryInfo.minClientVersion} < 1`);
  }
  if (!registryInfo.guardianAddr.equals(guardianAddr)) {
    throw new Error(
      `ProtocolRegistry guardianAddr ${registryInfo.guardianAddr.toString()} != manifest guardian ${guardianAddr.toString()}`
    );
  }
  if (!registryInfo.oracleAddr.equals(oracleAddr)) {
    throw new Error(
      `ProtocolRegistry oracleAddr ${registryInfo.oracleAddr.toString()} != manifest oracle ${oracleAddr.toString()}`
    );
  }
  if (!registryInfo.wtonMasterAddr.equals(wtonAddr)) {
    throw new Error(
      `ProtocolRegistry wtonMasterAddr ${registryInfo.wtonMasterAddr.toString()} != manifest wton ${wtonAddr.toString()}`
    );
  }
  if (registryInfo.entryCount < manifest.markets.length) {
    throw new Error(
      `ProtocolRegistry entryCount ${registryInfo.entryCount} < ${manifest.markets.length}`
    );
  }
  checks.push(
    `getRegistryInfo: protocolVersion=${registryInfo.protocolVersion} minClientVersion=${registryInfo.minClientVersion} entryCount=${registryInfo.entryCount} guardian=${registryInfo.guardianAddr.toString()}`
  );

  // Per-market checks: 5 existing pool getters + getCapState + getJettonLayouts + getSecurityGuards + extra safety views
  for (const entry of manifest.markets) {
    const poolAddr = Address.parse(entry.poolAddress);
    const pool = provider.open(IsolatedPool.createFromAddress(poolAddr));

    const latest = await registry.getLatestMarketVersion(entry.marketId);
    if (!latest.found) {
      throw new Error(`ProtocolRegistry missing latest version for market ${entry.marketId}`);
    }
    if (latest.activeVersion < 1) {
      throw new Error(`ProtocolRegistry market ${entry.marketId} activeVersion invalid: ${latest.activeVersion}`);
    }
    if (!latest.activePoolAddr.equals(poolAddr)) {
      throw new Error(
        `ProtocolRegistry market ${entry.marketId} activePoolAddr ${latest.activePoolAddr.toString()} != pool ${poolAddr.toString()}`
      );
    }
    const activeVersion = await registry.getMarketVersion(entry.marketId, latest.activeVersion);
    if (!activeVersion.found || activeVersion.status !== MarketStatus.ACTIVE) {
      throw new Error(
        `ProtocolRegistry market ${entry.marketId} active version ${latest.activeVersion} not ACTIVE (found=${activeVersion.found} status=${activeVersion.status})`
      );
    }
    if (!activeVersion.poolAddr.equals(poolAddr)) {
      throw new Error(
        `ProtocolRegistry market ${entry.marketId} version ${latest.activeVersion} poolAddr mismatch`
      );
    }
    if (activeVersion.codeHash === 0n) {
      throw new Error(`ProtocolRegistry market ${entry.marketId} version ${latest.activeVersion} zero codeHash`);
    }

    const poolState = await pool.getPoolState();
    const oracleState = await pool.getOracleState();
    const irmState = await pool.getIrmState();
    const cbState = await pool.getCircuitBreakerState();
    const escrowCounts = await pool.getEscrowCounts();
    const capState = await pool.getCapState();
    const layouts = await pool.getJettonLayouts();
    const wallets = await pool.getJettonWallets();
    const risk = await pool.getRiskParams();
    const guards = await pool.getSecurityGuards();
    if (guards.maxPriceJumpBps > 5000 || guards.badDebtAutoPauseBps > 10000) {
      throw new Error(
        `Pool ${entry.marketId} getSecurityGuards out of bounds: priceJumpBps=${guards.maxPriceJumpBps} badDebtAutoPauseBps=${guards.badDebtAutoPauseBps}`
      );
    }

    if (poolState.marketId !== entry.marketId) {
      throw new Error(`Pool ${entry.marketId} marketId mismatch: on-chain ${poolState.marketId}`);
    }
    if (poolState.sTotal < poolState.bTotal) {
      throw new Error(`Pool ${entry.marketId} insolvent accounting: sTotal < bTotal`);
    }
    if (
      capState.maxSupplyCap !== BigInt(entry.maxSupplyCap) ||
      capState.maxColCap !== BigInt(entry.maxColCap) ||
      capState.sunsetMode !== entry.sunsetMode
    ) {
      throw new Error(
        `Pool ${entry.marketId} cap state mismatch: on-chain supply=${capState.maxSupplyCap} col=${capState.maxColCap} sunset=${capState.sunsetMode}`
      );
    }
    if (layouts.loanLayout !== entry.loanLayout || layouts.colLayout !== entry.colLayout) {
      throw new Error(
        `Pool ${entry.marketId} jetton layout mismatch: on-chain (${layouts.loanLayout},${layouts.colLayout})`
      );
    }
    if (!wallets.walletsLocked) {
      throw new Error(`Pool ${entry.marketId} jetton wallets are not locked`);
    }
    if (
      !wallets.loanJettonWallet.equals(Address.parse(entry.loanJettonWallet)) ||
      !wallets.colJettonWallet.equals(Address.parse(entry.colJettonWallet))
    ) {
      throw new Error(`Pool ${entry.marketId} locked jetton wallets mismatch`);
    }
    if (oracleState.epochId !== epoch.epochId || oracleState.epochPriceRoot !== epoch.epochPriceRoot) {
      throw new Error(
        `Pool ${entry.marketId} oracle state lags verifier epoch ${epoch.epochId} (pool has ${oracleState.epochId})`
      );
    }

    // L3: OracleEpoch init cannot embed pool addresses without circular StateInit
    // hashing; enforce that each pool is registered via ORACLE_ADMIN_SET_POOL or
    // explicitly delivered through the emitted ORACLE_INLINE_POOLS list.
    const registeredPool = await oracle.getRegisteredPool(entry.marketId);
    if (registeredPool !== null && !registeredPool.equals(poolAddr)) {
      throw new Error(
        `Oracle registered pool for market ${entry.marketId} is ${registeredPool.toString()} != ${poolAddr.toString()}`
      );
    }
    const registered = registeredPool !== null && registeredPool.equals(poolAddr);
    const manifestInlinePools = (manifest.oracleInlinePools ?? []).map((a) => Address.parse(a));
    let inlineConfigured = manifestInlinePools.some((a) => a.equals(poolAddr));
    if (manifest.ORACLE_INLINE_POOLS) {
      const csvPools = manifest.ORACLE_INLINE_POOLS.split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0)
        .map((s) => Address.parse(s));
      inlineConfigured = inlineConfigured || csvPools.some((a) => a.equals(poolAddr));
    }
    const envInlineRaw = process.env.ORACLE_INLINE_POOLS;
    if (envInlineRaw !== undefined && envInlineRaw.trim() !== '') {
      const envPools = envInlineRaw
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0)
        .map((s) => Address.parse(s));
      inlineConfigured = inlineConfigured && envPools.some((a) => a.equals(poolAddr));
    }
    if (!registered && !inlineConfigured) {
      throw new Error(
        `Oracle pool registration missing for market ${entry.marketId}: neither getRegisteredPool(marketId) nor ORACLE_INLINE_POOLS/oracleInlinePools includes ${poolAddr.toString()}`
      );
    }
    checks.push(
      `market ${entry.marketId} getPoolState/ getOracleState/ getIrmState/ getCircuitBreakerState/ getEscrowCounts/ getCapState/ getJettonLayouts OK ` +
        `(sTotal=${poolState.sTotal} bTotal=${poolState.bTotal} caps=${capState.maxSupplyCap}/${capState.maxColCap} sunset=${capState.sunsetMode} layouts=${layouts.loanLayout}/${layouts.colLayout} lltv=${risk.lltvWad})`
    );
    const jsonSafe = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x));
    checks.push(
      `market ${entry.marketId} extras: escrowCounts=${jsonSafe(escrowCounts)} irm=${jsonSafe(irmState)} cb=${jsonSafe(cbState)}`
    );
    checks.push(
      `market ${entry.marketId} getLatestMarketVersion/getMarketVersion OK (activeVersion=${latest.activeVersion} sunsetVersion=${latest.sunsetVersion} migrationDeadline=${latest.migrationDeadline})`
    );
    checks.push(
      `market ${entry.marketId} getSecurityGuards OK (maxPriceJumpBps=${guards.maxPriceJumpBps} anchorCol=${guards.anchorColPriceWad} anchorLoan=${guards.anchorLoanPriceWad} maxSingleBorrow=${guards.maxSingleBorrow} maxSingleWithdraw=${guards.maxSingleWithdraw} badDebtAutoPauseBps=${guards.badDebtAutoPauseBps})`
    );

    // UserPosition getPositionState + getPqState for a configured smoke owner (non-destructive, if deployed)
    const ownerStr = manifest.smokeOwner ?? manifest.deployer ?? process.env.AEGIS_SMOKE_OWNER;
    if (ownerStr) {
      try {
        const owner = Address.parse(ownerStr);
        const posAddr = await pool.getUserPositionAddress(addrHashBigInt(owner));
        if (await provider.isContractDeployed(posAddr)) {
          const pos = provider.open(UserPosition.createFromAddress(posAddr));
          const ps = await pos.getPositionState();
          const pq = await pos.getPqState();
          checks.push(
            `market ${entry.marketId} UserPosition(${posAddr.toString()}) getPositionState/getPqState OK (initialized=${ps.initialized} sup=${ps.supShares} col=${ps.colShares} debt=${ps.debtShares} pqHeight=${pq.xmssHeight})`
          );
        }
      } catch (e) {
        checks.push(`market ${entry.marketId} UserPosition getter check skipped: ${(e as Error).message}`);
      }
    }
  }

  console.log('[SMOKE TESTNET] All non-destructive checks passed:');
  for (const c of checks) console.log('  ✓ ' + c);
  for (const w of warnings) console.log('  WARNING: ' + w);
  return { ok: true, checks, warnings };
}
