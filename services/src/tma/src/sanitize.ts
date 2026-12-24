export interface SafeMarketPatch {
  marketId: number;
  name: string;
  colSymbol: string;
  loanSymbol: string;
  lltvPct: number;
  utilizationPct: number;
  cbUtilizationPct: number;
  quarantinedCount: number;
  oracleAgeSec: number;
}

export function escapeHtml(value: unknown): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeAmountInput(raw: string): string {
  const cleaned = String(raw).replace(/[^0-9.]/g, '');
  let result = '';
  let seenDot = false;
  for (const ch of cleaned) {
    if (ch === '.') {
      if (seenDot) continue;
      seenDot = true;
    }
    result += ch;
  }
  if (result.startsWith('.')) result = `0${result}`;
  return result.slice(0, 32);
}

export function parseMarketPatch(entry: unknown): SafeMarketPatch | null {
  if (!entry || typeof entry !== 'object') return null;
  const o = entry as Record<string, unknown>;
  const numFields = [
    o.marketId,
    o.lltvPct,
    o.utilizationPct,
    o.cbUtilizationPct,
    o.quarantinedCount,
    o.oracleAgeSec,
  ];
  if (!numFields.every((v) => typeof v === 'number' && Number.isFinite(v))) {
    return null;
  }
  if (
    typeof o.name !== 'string' ||
    typeof o.colSymbol !== 'string' ||
    typeof o.loanSymbol !== 'string'
  ) {
    return null;
  }
  return {
    marketId: o.marketId as number,
    name: o.name.slice(0, 64),
    colSymbol: o.colSymbol.slice(0, 16),
    loanSymbol: o.loanSymbol.slice(0, 16),
    lltvPct: o.lltvPct as number,
    utilizationPct: o.utilizationPct as number,
    cbUtilizationPct: o.cbUtilizationPct as number,
    quarantinedCount: o.quarantinedCount as number,
    oracleAgeSec: o.oracleAgeSec as number,
  };
}
