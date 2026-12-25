/**
 * DOM builders for the honest pre-audit preview notice and real contract
 * explorer links. Built exclusively from createElement/textContent via app/dom.
 */

import type { ProtocolRegistryResponse } from '../apiClient';
import {
  PREVIEW_BADGE_LABEL,
  PREVIEW_CAPTION,
  buildRegistryExplorerLinks,
  explorerNetworkForMode,
  isPreviewRegistry,
  shouldShowRegistryExplorer,
} from '../registryStatus';
import { el, buildArrowSvg } from './dom';

export interface RegistryNoticeState {
  registryConfigured?: boolean | null;
  registry?: ProtocolRegistryResponse | null;
  mode?: string | null;
}

export function buildRegistryPreviewNotice(state: RegistryNoticeState): HTMLElement | null {
  if (!isPreviewRegistry(state.registryConfigured)) return null;
  const notice = el('div', 'registry-preview-notice');
  notice.id = 'registry-preview-notice';
  notice.setAttribute('role', 'status');
  notice.append(
    el('span', 'badge neutral registry-preview-badge', PREVIEW_BADGE_LABEL),
    el('span', 'small muted registry-preview-caption', PREVIEW_CAPTION)
  );
  return notice;
}

export function buildRegistryExplorerLinksRow(
  state: RegistryNoticeState
): HTMLElement | null {
  if (
    !shouldShowRegistryExplorer(state.registryConfigured, state.mode, state.registry)
  ) {
    return null;
  }
  const network = explorerNetworkForMode(state.mode);
  const links = buildRegistryExplorerLinks(state.registry, network);
  if (links.length === 0) return null;
  const row = el('div', 'registry-explorer-links');
  row.id = 'registry-explorer-links';
  row.append(el('span', 'micro-label registry-explorer-title', 'VERIFIED CONTRACTS'));
  for (const link of links) {
    const anchor = el('a', 'registry-explorer-link', link.label);
    anchor.append(buildArrowSvg('up-right'));
    anchor.href = link.url;
    anchor.target = '_blank';
    anchor.rel = 'noopener noreferrer';
    anchor.title = link.address;
    row.append(anchor);
  }
  return row;
}
