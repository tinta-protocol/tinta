/**
 * Honest registry / pre-audit preview presentation helpers.
 *
 * Pure, DOM-free helpers shared by the landing page and the standalone app so
 * both surfaces agree on the canonical explorer URLs, contract link labels,
 * preview badges and offline-indexer detection.
 */

import type { ProtocolRegistryResponse } from './apiClient';

export const PREVIEW_BADGE_LABEL = 'Preview · Pre-Audit';
export const PREVIEW_CAPTION =
  'Simulated pool liquidity · Contracts pending Testnet deployment';
export const MARKETS_OFFLINE_LABEL = 'Indexer API unavailable';
export const MARKETS_RETRY_LABEL = 'Retry';

export type ExplorerNetwork = 'mainnet' | 'testnet';

export interface ContractExplorerLink {
  label: string;
  address: string;
  url: string;
}

export function explorerNetworkForMode(mode: string | null | undefined): ExplorerNetwork {
  return mode === 'testnet' ? 'testnet' : 'mainnet';
}

export function tonExplorerBaseUrl(network: ExplorerNetwork): string {
  return network === 'testnet' ? 'https://testnet.tonviewer.com' : 'https://tonviewer.com';
}

export function tonExplorerAddressUrl(
  address: string | null | undefined,
  network: ExplorerNetwork
): string | null {
  const clean = typeof address === 'string' ? address.trim() : '';
  if (!clean) return null;
  return `${tonExplorerBaseUrl(network)}/${clean}`;
}

export function isPreviewRegistry(configured: boolean | null | undefined): boolean {
  return configured === false;
}

export function shouldShowRegistryExplorer(
  configured: boolean | null | undefined,
  mode: string | null | undefined,
  registry: ProtocolRegistryResponse | null | undefined
): boolean {
  return configured === true && mode !== 'demo' && Boolean(registry);
}

export function buildRegistryExplorerLinks(
  registry: ProtocolRegistryResponse | null | undefined,
  network: ExplorerNetwork
): ContractExplorerLink[] {
  if (!registry) return [];
  const links: ContractExplorerLink[] = [];
  const seen = new Set<string>();
  const add = (label: string, address: string | null | undefined): void => {
    if (typeof address !== 'string') return;
    const trimmed = address.trim();
    if (!trimmed || seen.has(trimmed)) return;
    const url = tonExplorerAddressUrl(trimmed, network);
    if (!url) return;
    seen.add(trimmed);
    links.push({ label, address: trimmed, url });
  };
  add('ProtocolRegistry guardian', registry.guardianAddr);
  add('Oracle relay', registry.oracleAddr);
  add('wTON master', registry.wtonMasterAddr);
  for (const market of registry.markets) {
    add(`Market #${market.marketId} pool`, market.activePoolAddr);
  }
  return links;
}

export function isIndexerUnavailable(input: {
  dataError?: string | null;
  healthState?: string | null;
}): boolean {
  if (input.dataError) return true;
  return input.healthState === 'error';
}
