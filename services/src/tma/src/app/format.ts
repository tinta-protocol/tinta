/**
 * Node-safe numeric, address and time formatting helpers for the Aegis
 * Exchange App. Pure functions only: no DOM access, no browser-global
 * dependency, and deterministic output across Node and the TMA bundle.
 */

const DASH = '—';

type AgeLang = 'ru' | 'en';

/**
 * Display-only token symbol rename: the native asset is presented as GRAM
 * while the network and all wire/API/icon keys remain TON.
 */
export function displayTokenSymbol(sym: string): string {
  if (typeof sym !== 'string') return '';
  const trimmed = sym.trim();
  if (!trimmed) return '';
  return trimmed.toUpperCase() === 'TON' ? 'GRAM' : trimmed;
}

/** User-facing market pair label, e.g. GRAM/USDT, tsTON/USDT, tsTON/GRAM. */
export function displayPairLabel(col: string, loan: string): string {
  return `${displayTokenSymbol(col)}/${displayTokenSymbol(loan)}`;
}

/** User-facing pair subtitle, e.g. Gram · Tether USD, Tonstakers · Gram. */
export function displayTokenSubtitle(col: string, loan: string): string {
  const pair = `${(typeof col === 'string' ? col.trim() : '')}/${(
    typeof loan === 'string' ? loan.trim() : ''
  )}`;
  if (pair === 'TON/USDT') return 'Gram · Tether USD';
  if (pair === 'tsTON/USDT') return 'Tonstakers · Tether USD';
  if (pair === 'tsTON/TON') return 'Tonstakers · Gram';
  return `${displayTokenSymbol(col)} · ${displayTokenSymbol(loan)}`;
}

function normalizeDecimals(decimals: number | undefined, fallback: number, max = 12): number {
  if (decimals === undefined || !Number.isFinite(decimals)) return fallback;
  return Math.min(max, Math.max(0, Math.trunc(decimals)));
}

function clampTokenDecimals(decimals: number): number {
  if (!Number.isFinite(decimals)) return 0;
  return Math.min(255, Math.max(0, Math.trunc(decimals)));
}

function groupDigits(plain: string): string {
  const match = /^(-?)(\d+)(.*)$/.exec(plain);
  if (!match) return plain;
  const sign = match[1] ?? '';
  const whole = match[2] ?? '';
  const rest = match[3] ?? '';
  return `${sign}${whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',')}${rest}`;
}

function absoluteFixed(value: number, decimals: number): { body: string; zero: boolean } {
  const body = Math.abs(value).toFixed(decimals);
  return { body, zero: Number(body) === 0 };
}

function trimFixed(value: number, decimals: number): string {
  const fixed = value.toFixed(decimals);
  if (!fixed.includes('.')) return fixed;
  return fixed.replace(/0+$/, '').replace(/\.$/, '');
}

/** `$1,240.50` — grouped USD with fixed (default 2) decimals; `—` when non-finite. */
export function fmtUsd(value: number, decimals = 2): string {
  if (!Number.isFinite(value)) return DASH;
  const digits = normalizeDecimals(decimals, 2);
  const { body, zero } = absoluteFixed(value, digits);
  const sign = value < 0 && !zero ? '-' : '';
  return `${sign}$${groupDigits(body)}`;
}

/** Compact USD: `$2.45M`, `$48.2K`, `$812`. Non-finite values render as `—`. */
export function fmtCompactUsd(value: number): string {
  if (!Number.isFinite(value)) return DASH;
  const sign = value < 0 ? '-' : '';
  const abs = Math.abs(value);
  if (abs >= 1e12) return `${sign}$${trimFixed(abs / 1e12, 2)}T`;
  if (abs >= 1e9) return `${sign}$${trimFixed(abs / 1e9, 2)}B`;
  if (abs >= 1e6) return `${sign}$${trimFixed(abs / 1e6, 2)}M`;
  if (abs >= 1e3) return `${sign}$${trimFixed(abs / 1e3, 1)}K`;
  if (abs >= 1) return `${sign}$${groupDigits(String(Math.round(abs)))}`;
  const small = trimFixed(abs, 2);
  if (small === '0') return '$0';
  return `${sign}$${small}`;
}

/**
 * Token price in USD: 4 decimals under $10 (`$0.7374`), 2 decimals under
 * $1,000 (`$12.40`), grouped 2 decimals at or above $1,000 (`$1,240.00`).
 */
export function fmtPriceUsd(value: number): string {
  if (!Number.isFinite(value)) return DASH;
  const abs = Math.abs(value);
  const digits = abs < 10 ? 4 : 2;
  const { body, zero } = absoluteFixed(value, digits);
  const sign = value < 0 && !zero ? '-' : '';
  const grouped = Number(body) >= 1000 ? groupDigits(body) : body;
  return `${sign}$${grouped}`;
}

/** Unsigned percentage with fixed decimals, e.g. `4.82%`. */
export function fmtPct(value: number, decimals = 2): string {
  if (!Number.isFinite(value)) return DASH;
  const digits = normalizeDecimals(decimals, 2);
  const { body, zero } = absoluteFixed(value, digits);
  const sign = value < 0 && !zero ? '-' : '';
  return `${sign}${body}%`;
}

/** Signed percentage: `+4.82%`, `-1.15%`, `0.00%` (no sign on zero). */
export function fmtSignedPct(value: number, decimals = 2): string {
  if (!Number.isFinite(value)) return DASH;
  const digits = normalizeDecimals(decimals, 2);
  const { body, zero } = absoluteFixed(value, digits);
  if (zero) return `${body}%`;
  return `${value > 0 ? '+' : '-'}${body}%`;
}

/** Signed USD amount: `+$12.40`, `-$1,240.00`, `$0.00` (no sign on zero). */
export function fmtSignedUsd(value: number): string {
  if (!Number.isFinite(value)) return DASH;
  const { body, zero } = absoluteFixed(value, 2);
  if (zero) return `$${body}`;
  return `${value > 0 ? '+' : '-'}$${groupDigits(body)}`;
}

/** Token amount: grouped with up to 4 (configurable) decimals, trailing zeros trimmed. */
export function fmtTokens(value: number, decimals = 4): string {
  if (!Number.isFinite(value)) return DASH;
  const digits = normalizeDecimals(decimals, 4);
  const fixed = trimFixed(Math.abs(value), digits);
  const zero = Number(fixed) === 0;
  const sign = value < 0 && !zero ? '-' : '';
  return `${sign}${groupDigits(fixed)}`;
}

/**
 * Shorten a raw or friendly TON address with a single ellipsis. Strings that
 * already fit within head + tail + 1 characters are returned unchanged.
 */
export function shortAddr(rawOrFriendly: string, head = 6, tail = 4): string {
  const raw = (rawOrFriendly ?? '').trim();
  if (!raw) return '';
  const safeHead = Number.isFinite(head) ? Math.max(0, Math.trunc(head)) : 6;
  const safeTail = Number.isFinite(tail) ? Math.max(0, Math.trunc(tail)) : 4;
  if (safeHead === 0 && safeTail === 0) return '…';
  if (raw.length <= safeHead + safeTail + 1) return raw;
  const prefix = safeHead > 0 ? raw.slice(0, safeHead) : '';
  const suffix = safeTail > 0 ? raw.slice(-safeTail) : '';
  return `${prefix}…${suffix}`;
}

function expandExponential(raw: string): string {
  const lower = raw.toLowerCase();
  const eIndex = lower.indexOf('e');
  if (eIndex === -1) return lower;
  const mantissa = lower.slice(0, eIndex);
  const exp = Number.parseInt(lower.slice(eIndex + 1), 10);
  if (!Number.isFinite(exp)) return lower;
  const negative = mantissa.startsWith('-');
  const unsigned = negative ? mantissa.slice(1) : mantissa;
  const parts = unsigned.split('.');
  const intPart = parts[0] ?? '0';
  const fracPart = parts[1] ?? '';
  const digits = `${intPart}${fracPart}`;
  const pointPos = intPart.length + exp;
  let plain: string;
  if (pointPos <= 0) {
    plain = `0.${'0'.repeat(-pointPos)}${digits}`;
  } else if (pointPos >= digits.length) {
    plain = `${digits}${'0'.repeat(pointPos - digits.length)}`;
  } else {
    plain = `${digits.slice(0, pointPos)}.${digits.slice(pointPos)}`;
  }
  return negative ? `-${plain}` : plain;
}

function parseDecimalUnits(candidate: string, decimals: number): bigint | null {
  if (!/^(?:\d+(?:\.\d*)?|\.\d+)$/.test(candidate)) return null;
  const dot = candidate.indexOf('.');
  let whole = dot === -1 ? candidate : candidate.slice(0, dot);
  const frac = dot === -1 ? '' : candidate.slice(dot + 1);
  if (whole === '') whole = '0';
  whole = whole.replace(/^0+(?=\d)/, '');
  if (whole.length > 256 || frac.length > 256) return null;
  if (decimals === 0) return BigInt(whole);
  const padded = (frac + '0'.repeat(decimals)).slice(0, decimals);
  return BigInt(`${whole}${padded}`);
}

/**
 * Parse an indexed or human amount into base units.
 *
 * Indexed payloads come in two shapes: whole-number strings/numbers are
 * already base units (`"1500000"` stays `1500000n`), while fractional values
 * are human amounts scaled by `decimals` (`"1.5"` with 6 decimals becomes
 * `1500000n`). Bigint inputs are always treated as base units. Negative,
 * empty, non-finite and malformed inputs safely collapse to `0n`.
 */
export function parseIndexedUnits(
  raw: string | number | bigint | null | undefined,
  decimals: number
): bigint {
  const d = clampTokenDecimals(decimals);
  let text: string;
  if (typeof raw === 'bigint') {
    return raw > 0n ? raw : 0n;
  }
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw <= 0) return 0n;
    text = expandExponential(raw.toString());
  } else if (typeof raw === 'string') {
    text = raw.trim();
    if (text.startsWith('+')) text = text.slice(1);
    if (!text || text.startsWith('-')) return 0n;
  } else {
    return 0n;
  }
  if (/^\d+$/.test(text)) {
    const normalized = text.replace(/^0+(?=\d)/, '');
    if (normalized.length > 1024) return 0n;
    try {
      return BigInt(normalized);
    } catch {
      return 0n;
    }
  }
  const parsed = parseDecimalUnits(text, d);
  return parsed ?? 0n;
}

/** Convert base units to a human-readable JS number; never returns NaN. */
export function unitsToNumber(units: bigint, decimals: number): number {
  if (typeof units !== 'bigint' || units === 0n) return 0;
  const d = clampTokenDecimals(decimals);
  const negative = units < 0n;
  const abs = negative ? -units : units;
  const scale = 10n ** BigInt(d);
  const whole = Number(abs / scale);
  const frac = Number(abs % scale) / 10 ** d;
  const value = whole + frac;
  if (!Number.isFinite(value)) return negative ? -Infinity : Infinity;
  if (value === 0) return 0;
  return negative ? -value : value;
}

/** Compact age from seconds: `12s` / `3m` / `2h` / `4d` (English default; RU via explicit `lang`). */
export function formatAgeSec(ageSec: number, lang: AgeLang = 'en'): string {
  if (!Number.isFinite(ageSec)) return DASH;
  const total = Math.max(0, Math.floor(ageSec));
  const ru = lang === 'ru';
  if (total < 60) return ru ? `${total} с` : `${total}s`;
  if (total < 3600) {
    const minutes = Math.floor(total / 60);
    return ru ? `${minutes} мин` : `${minutes}m`;
  }
  if (total < 86400) {
    const hours = Math.floor(total / 3600);
    return ru ? `${hours} ч` : `${hours}h`;
  }
  const days = Math.floor(total / 86400);
  return ru ? `${days} дн` : `${days}d`;
}

const MONTHS_RU = [
  'янв',
  'фев',
  'мар',
  'апр',
  'мая',
  'июн',
  'июл',
  'авг',
  'сен',
  'окт',
  'ноя',
  'дек',
];

const MONTHS_EN = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/**
 * Short timestamp from unix seconds: `HH:MM` for today, otherwise `Dec 24`
 * (English default; RU via explicit `lang`) in the local timezone. Invalid
 * values render as `—`.
 */
export function formatTimeShort(timestampSec: number, lang: AgeLang = 'en'): string {
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) return DASH;
  const date = new Date(timestampSec * 1000);
  if (!Number.isFinite(date.getTime())) return DASH;
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) {
    const hh = String(date.getHours()).padStart(2, '0');
    const mm = String(date.getMinutes()).padStart(2, '0');
    return `${hh}:${mm}`;
  }
  const ru = lang === 'ru';
  const month = (ru ? MONTHS_RU : MONTHS_EN)[date.getMonth()] ?? '';
  return ru ? `${date.getDate()} ${month}` : `${month} ${date.getDate()}`;
}
