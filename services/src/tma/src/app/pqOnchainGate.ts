/**
 * On-chain getPqState reconciliation gates shared by Trade, Migration and the
 * landing/app shell:
 *   - pre-sign: fetch the target UserPosition getPqState and fast-forward the
 *     local encrypted keystore to max(local, onchain) under the Web Lock;
 *     unavailable/incomplete/risky state fails closed (no WOTS leaf burned);
 *   - unlock: reconcile across deployed positions owned by the wallet;
 *   - restore: validate a restored keystore against deployed positions and
 *     fail closed on incompatible/risky on-chain slot state.
 */

import { isPlaceholderAddress } from '../txBuilder';
import {
  reconcileAegisPqKeystoreWithOnchainStateFromVault,
  reconcileAegisPqPublicWithOnchain,
  PqOnchainReconciliationError,
  type AegisPqKeystoreV1,
  type AegisPqKeystoreVault,
  type PqPassphraseInput,
} from '../pqKeystore';
import {
  fetchOnchainPqState,
  type OnchainNetwork,
  type OnchainPqStateResult,
} from './onchainHistory';

export { PqOnchainReconciliationError };

export interface DeployedPositionRef {
  positionAddress?: string | null;
  isSunset?: boolean;
  pqInitialized?: boolean;
}

function normalizeRootHex(root: string | null | undefined): string {
  if (typeof root !== 'string') return '';
  return root.trim().replace(/^0x/i, '').toLowerCase();
}

function normalizePositionAddress(raw: unknown): string {
  return typeof raw === 'string' ? raw.trim() : '';
}

export function isUsableLivePositionAddress(raw: unknown): boolean {
  const addr = normalizePositionAddress(raw);
  if (!addr) return false;
  try {
    return !isPlaceholderAddress(addr);
  } catch {
    return false;
  }
}

export interface ReconcileKeystoreForPositionParams {
  vault: AegisPqKeystoreVault;
  expectedKeystore: AegisPqKeystoreV1;
  passphrase: PqPassphraseInput;
  mode: string;
  network?: OnchainNetwork;
  positionAddress: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export interface ReconcileKeystoreForPositionResult {
  keystore: AegisPqKeystoreV1;
  updated: boolean;
  onchain: OnchainPqStateResult;
}

/**
 * Live pre-sign gate: fetch getPqState(position) and reconcile local slot
 * counters under the cross-tab Web Lock. Demo mode is offline and skips the
 * chain fetch; live mode NEVER silently proceeds when getPqState is missing.
 */
export async function reconcileKeystoreForOnchainPosition(
  params: ReconcileKeystoreForPositionParams
): Promise<ReconcileKeystoreForPositionResult> {
  if (params.mode === 'demo') {
    return {
      keystore: params.expectedKeystore,
      updated: false,
      onchain: {
        initialized: false,
        xmssRootHex: null,
        xmssHeight: 0,
        networkId: null,
      },
    };
  }
  const address = normalizePositionAddress(params.positionAddress);
  if (!address) {
    throw new PqOnchainReconciliationError(
      'UserPosition address is missing; cannot fetch on-chain PQ slot state before signing'
    );
  }
  const network: OnchainNetwork =
    params.network ?? (params.mode === 'testnet' ? 'testnet' : 'mainnet');
  const onchain = await fetchOnchainPqState({
    network,
    positionAddress: address,
    ...(params.fetchImpl ? { fetchImpl: params.fetchImpl } : {}),
    ...(params.timeoutMs !== undefined ? { timeoutMs: params.timeoutMs } : {}),
  });
  if (!onchain) {
    throw new PqOnchainReconciliationError(
      'On-chain getPqState is unavailable; refusing to sign without PQ slot reconciliation'
    );
  }
  const reconciled = await reconcileAegisPqKeystoreWithOnchainStateFromVault({
    vault: params.vault,
    expectedKeystore: params.expectedKeystore,
    passphrase: params.passphrase,
    onchainState: onchain,
  });
  return {
    keystore: reconciled.keystore,
    updated: reconciled.updated,
    onchain,
  };
}

export interface ReconcileAcrossPositionsParams {
  vault: AegisPqKeystoreVault;
  expectedKeystore: AegisPqKeystoreV1;
  passphrase: PqPassphraseInput;
  mode: string;
  network?: OnchainNetwork;
  positions: ReadonlyArray<DeployedPositionRef>;
  fetchImpl?: typeof fetch;
  /**
   * When true, a getPqState fetch failure for any deployed position fails the
   * whole operation (fail closed, e.g. after restoring a deployed key).
   */
  requireComplete?: boolean;
}

export interface ReconcileAcrossPositionsResult {
  keystore: AegisPqKeystoreV1;
  updated: boolean;
  checked: number;
  fastForwarded: number;
  skippedMismatchedRoot: number;
}

/**
 * Reconciles a keystore against every usable deployed position address.
 * Positions whose on-chain root differs from the local key are skipped (they
 * belong to another rotated key); matching-root positions must reconcile
 * completely or the operation fails closed.
 */
export async function reconcileKeystoreAcrossOnchainPositions(
  params: ReconcileAcrossPositionsParams
): Promise<ReconcileAcrossPositionsResult> {
  let keystore = params.expectedKeystore;
  let updated = false;
  let checked = 0;
  let fastForwarded = 0;
  let skippedMismatchedRoot = 0;
  if (params.mode === 'demo') {
    return { keystore, updated, checked, fastForwarded, skippedMismatchedRoot };
  }
  const network: OnchainNetwork =
    params.network ?? (params.mode === 'testnet' ? 'testnet' : 'mainnet');
  const seen = new Set<string>();
  const addresses: string[] = [];
  for (const pos of params.positions ?? []) {
    if (!pos || pos.isSunset === true) continue;
    const addr = normalizePositionAddress(pos.positionAddress);
    if (!isUsableLivePositionAddress(addr)) continue;
    const key = addr.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    addresses.push(addr);
  }
  for (const address of addresses) {
    const onchain = await fetchOnchainPqState({
      network,
      positionAddress: address,
      ...(params.fetchImpl ? { fetchImpl: params.fetchImpl } : {}),
    });
    if (!onchain) {
      if (params.requireComplete) {
        throw new PqOnchainReconciliationError(
          'On-chain getPqState is unavailable for a deployed position; refusing to continue without slot reconciliation'
        );
      }
      continue;
    }
    checked += 1;
    if (!onchain.initialized) continue;
    const chainRoot = normalizeRootHex(onchain.xmssRootHex);
    if (chainRoot !== keystore.public.root_hex) {
      skippedMismatchedRoot += 1;
      continue;
    }
    // Validates root/height/complete slots and advances slot counters.
    const reconciled = await reconcileAegisPqKeystoreWithOnchainStateFromVault({
      vault: params.vault,
      expectedKeystore: keystore,
      passphrase: params.passphrase,
      onchainState: onchain,
    });
    if (reconciled.updated) {
      updated = true;
      fastForwarded += 1;
    }
    keystore = reconciled.keystore;
  }
  return { keystore, updated, checked, fastForwarded, skippedMismatchedRoot };
}

export interface PrecheckRestoredKeystoreParams {
  keystore: AegisPqKeystoreV1;
  mode: string;
  network?: OnchainNetwork;
  positions: ReadonlyArray<DeployedPositionRef>;
  fetchImpl?: typeof fetch;
}

export interface PrecheckRestoredKeystoreResult {
  trailsOnchain: boolean;
  checked: number;
  matchingPositions: number;
}

/**
 * Validate a restored keystore BEFORE trusting it in storage. Fails closed if
 * a deployed matching-root position's getPqState cannot be fetched or shows
 * malformed/incomplete slot state. A trailing local backup is reported via
 * `trailsOnchain` (unlock/pre-sign will fast-forward it under the lock).
 */
export async function precheckRestoredKeystoreAgainstOnchain(
  params: PrecheckRestoredKeystoreParams
): Promise<PrecheckRestoredKeystoreResult> {
  const addresses: string[] = [];
  const seen = new Set<string>();
  for (const pos of params.positions ?? []) {
    if (!pos || pos.isSunset === true) continue;
    const addr = normalizePositionAddress(pos.positionAddress);
    if (!isUsableLivePositionAddress(addr)) continue;
    const key = addr.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    addresses.push(addr);
  }
  if (params.mode === 'demo' || addresses.length === 0) {
    return { trailsOnchain: false, checked: 0, matchingPositions: 0 };
  }
  const network: OnchainNetwork =
    params.network ?? (params.mode === 'testnet' ? 'testnet' : 'mainnet');
  let trailsOnchain = false;
  let checked = 0;
  let matchingPositions = 0;
  for (const address of addresses) {
    const onchain = await fetchOnchainPqState({
      network,
      positionAddress: address,
      ...(params.fetchImpl ? { fetchImpl: params.fetchImpl } : {}),
    });
    if (!onchain) {
      throw new PqOnchainReconciliationError(
        'On-chain getPqState is unavailable for a deployed position; refusing to trust the restored keystore without reconciliation'
      );
    }
    checked += 1;
    if (!onchain.initialized) continue;
    const chainRoot = normalizeRootHex(onchain.xmssRootHex);
    if (chainRoot !== params.keystore.public.root_hex) continue;
    matchingPositions += 1;
    const reconciled = reconcileAegisPqPublicWithOnchain(params.keystore.public, onchain);
    if (JSON.stringify(reconciled.slots) !== JSON.stringify(params.keystore.public.slots)) {
      trailsOnchain = true;
    }
  }
  return { trailsOnchain, checked, matchingPositions };
}
