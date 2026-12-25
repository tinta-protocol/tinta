/**
 * Self-hosted token icon helpers for strict-CSP builds (`img-src 'self'`).
 *
 * All artwork lives under `public/tokens/` and is referenced with relative
 * same-origin paths only — no external URLs, inline styles, or HTML strings.
 */

export const TOKEN_ICON_PATHS: Readonly<Record<string, string>> = Object.freeze({
  TON: './tokens/ton.png',
  USDT: './tokens/usdt.png',
  tsTON: './tokens/tston.png',
  STON: './tokens/ston.png',
});

export const BRAND_LOGO_ASSET = './brand-logo.png';

/**
 * Build the bundled brand mark `<img>` (white circle + black ink `$` ring).
 * References a same-origin static asset only — no inline styles or HTML.
 */
export function buildBrandLogoImg(className = 'brand-logo-img'): HTMLImageElement {
  const img = document.createElement('img');
  img.className = className;
  img.src = BRAND_LOGO_ASSET;
  img.alt = 'Tinta';
  img.decoding = 'async';
  img.loading = 'eager';
  img.setAttribute('aria-hidden', 'true');
  return img;
}

const NORMALIZED_ICON_PATHS: Readonly<Record<string, string>> = Object.freeze({
  ton: './tokens/ton.png',
  usdt: './tokens/usdt.png',
  tston: './tokens/tston.png',
  ston: './tokens/ston.png',
});

function lookupOwn(table: Readonly<Record<string, string>>, key: string): string | null {
  if (!Object.prototype.hasOwnProperty.call(table, key)) return null;
  const value = table[key];
  return typeof value === 'string' && value.length > 0 ? value : null;
}

/**
 * Resolve a token symbol to its bundled local icon path, or `null` when the
 * symbol has no local asset. Accepts exact keys (`tsTON`) and case-insensitive
 * variants (`tston`); never returns an external URL.
 */
export function resolveTokenIconPath(symbol: string): string | null {
  if (typeof symbol !== 'string') return null;
  const trimmed = symbol.trim();
  if (trimmed.length === 0) return null;
  const exact = lookupOwn(TOKEN_ICON_PATHS, trimmed);
  if (exact !== null) return exact;
  return lookupOwn(NORMALIZED_ICON_PATHS, trimmed.toLowerCase());
}

function monogramFor(symbol: string): string {
  const cleaned = typeof symbol === 'string' ? symbol.replace(/[^A-Za-z0-9]/g, '') : '';
  if (cleaned.length === 0) return '?';
  return cleaned.slice(0, 2).toUpperCase();
}

/**
 * Build an `<img>` for a known token symbol. Unknown symbols fall back to the
 * bundled TON artwork so no broken or remote image request is ever emitted.
 */
export function buildTokenIcon(
  symbol: string,
  className = 'token-img',
  decorative = false
): HTMLImageElement {
  const img = document.createElement('img');
  const label = typeof symbol === 'string' ? symbol.trim() : '';
  const path = resolveTokenIconPath(symbol) ?? lookupOwn(TOKEN_ICON_PATHS, 'TON') ?? './tokens/ton.png';
  img.src = path;
  if (decorative) {
    img.alt = '';
    img.setAttribute('aria-hidden', 'true');
  } else {
    img.alt = label;
  }
  img.className = className;
  img.decoding = 'async';
  img.loading = 'lazy';
  return img;
}

/**
 * Build a `<span class="token-icon-pair">` holding a primary (collateral) icon
 * and a secondary (loan) icon. Known symbols render as local `<img>` elements;
 * unknown symbols render as a clean text monogram `<span>` instead.
 */
export function buildTokenPairIcon(colSymbol: string, loanSymbol: string): HTMLSpanElement {
  const pair = document.createElement('span');
  pair.className = 'token-icon-pair';
  pair.setAttribute('aria-hidden', 'true');
  const entries: ReadonlyArray<readonly [string, 'primary' | 'secondary']> = [
    [colSymbol, 'primary'],
    [loanSymbol, 'secondary'],
  ];
  for (const [symbol, role] of entries) {
    if (resolveTokenIconPath(symbol) !== null) {
      pair.appendChild(buildTokenIcon(symbol, `token-img ${role}`, true));
      continue;
    }
    const monogram = document.createElement('span');
    monogram.className = `token-mono token-mono-${role}`;
    monogram.textContent = monogramFor(symbol);
    pair.appendChild(monogram);
  }
  return pair;
}
