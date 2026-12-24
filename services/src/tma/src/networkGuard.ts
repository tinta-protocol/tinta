/**
 * Pure TON network/chain guard helpers shared by the standalone app shell
 * and the trade/swap views. Node-safe: no DOM or window access at import.
 */

export type NetworkMode = 'mainnet' | 'testnet' | 'demo';

export const MAINNET_CHAIN_ID = '-239';
export const TESTNET_CHAIN_ID = '-3';

/** Expected TON Connect chain id for the active app network mode. */
export function expectedChainForMode(mode: NetworkMode): string {
  return mode === 'testnet' ? TESTNET_CHAIN_ID : MAINNET_CHAIN_ID;
}

/** True when a live (non-demo) wallet chain does not match the app network. */
export function isWalletChainMismatch(
  mode: NetworkMode,
  connectedChain: string | null
): boolean {
  if (mode === 'demo') return false;
  return connectedChain !== expectedChainForMode(mode);
}

/**
 * Target app network for a 1-click mismatch switch action. When the wallet
 * reports a known chain we switch the app to that chain; for `null`/unknown
 * chains we toggle to the other live network so the user can recover.
 */
export function networkMismatchTargetMode(
  mode: NetworkMode,
  connectedChain: string | null
): 'mainnet' | 'testnet' {
  if (connectedChain === TESTNET_CHAIN_ID) return 'testnet';
  if (connectedChain === MAINNET_CHAIN_ID) return 'mainnet';
  return mode === 'testnet' ? 'mainnet' : 'testnet';
}

export type SwapNetworkBlockReason =
  | 'none'
  | 'testnet_unsupported'
  | 'wallet_chain_mismatch';

/**
 * STON.fi Router transactions are Mainnet-only. Testnet is always blocked,
 * and live Mainnet swaps require a connected wallet on chain `-239`
 * (including blocking a `null`/unknown chain).
 */
export function swapNetworkBlockReason(
  mode: NetworkMode,
  connectedChain: string | null
): SwapNetworkBlockReason {
  if (mode === 'demo') return 'none';
  if (mode === 'testnet') return 'testnet_unsupported';
  if (connectedChain !== MAINNET_CHAIN_ID) return 'wallet_chain_mismatch';
  return 'none';
}

/** True only when swapping is permitted for the given app mode/wallet chain. */
export function isSwapNetworkAllowed(
  mode: NetworkMode,
  connectedChain: string | null
): boolean {
  return swapNetworkBlockReason(mode, connectedChain) === 'none';
}
