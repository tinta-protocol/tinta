/**
 * KYT (Know-Your-Transaction) screening client for the Aegis TON-PQ TMA.
 *
 * Matches the Uniswap / Aave / Morpho frontend screening gate:
 *   - strict Basechain (wc=0) address canonicalization (masterchain rejected),
 *   - Live Mode: `GET /api/v1/kyt/screen/${encodeURIComponent(address)}` via the
 *     Aegis indexer gateway (ZERO vendor API keys in the browser),
 *   - deterministic Demo Mode fixtures (including the synthetic sanctioned
 *     demo address 0:deadbeef...),
 *   - fail-closed on network / 5xx / timeout / invalid-schema responses,
 *   - strict schema parsing with bounded lengths and control-character checks,
 *   - safe DOM-free module (rendered via createElement + textContent in main.ts
 *     and migrationPanel.ts; strict CSP preserved).
 */

import type { IndexerClient } from './apiClient';
import { IndexerApiError } from './apiClient';
import { canonicalizeTonAddress } from './walletAdapter';

export const KYT_SCREEN_ENDPOINT_PREFIX = '/api/v1/kyt/screen/';
export const MAX_KYT_RESPONSE_TEXT_LENGTH = 2_000_000;
export const KYT_DEFAULT_TIMEOUT_MS = 8_000;

/** Synthetic demo-only sanctioned/exploit address (never a real entity). */
export const DEMO_SANCTIONED_ADDRESS =
  '0:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef';
/** Fixed timestamp so Demo Mode fixtures stay deterministic offline. */
export const DEMO_SCREENED_AT = 1_766_260_000;

export const KYT_STATUS_LABELS = {
  clear: 'KYT: Clear',
  blocked: 'KYT: Blocked',
  unavailable: 'KYT: Unavailable (Fail-Closed)',
  pending: 'KYT: Not Screened',
} as const;

export const KYT_DISCLAIMER =
  'Non-custodial KYT gateway: addresses are screened for OFAC / sanctions / stolen-funds / exploit exposure before signing or migration. No vendor API keys are stored in the browser and no funds are custodied.';

const KYT_DISCLAIMER_RU =
  'Некастодиальный KYT-шлюз: адреса проверяются на санкции OFAC, украденные средства и эксплойты перед подписью или миграцией. API-ключи вендоров не хранятся в браузере, средства не удерживаются.';

/** Localized non-custodial KYT gateway disclaimer (`en` returns KYT_DISCLAIMER verbatim). */
export function getKytDisclaimer(lang: 'ru' | 'en' = 'en'): string {
  return lang === 'ru' ? KYT_DISCLAIMER_RU : KYT_DISCLAIMER;
}

const KYT_STATUS_LABELS_RU = {
  clear: 'KYT: Чисто',
  blocked: 'KYT: Заблокировано',
  unavailable: 'KYT: Недоступен (заблокировано)',
  pending: 'KYT: Не проверено',
} as const;

const KYT_RISK_LABELS_RU: Readonly<Record<KytRiskLevel, string>> = Object.freeze({
  low: 'низкий',
  medium: 'средний',
  high: 'высокий',
  severe: 'критический',
  unavailable: 'недоступен',
});

export type KytRiskLevel = 'low' | 'medium' | 'high' | 'severe' | 'unavailable';

export interface KytScreenResult {
  address: string;
  allowed: boolean;
  riskLevel: KytRiskLevel;
  categories: string[];
  provider: string;
  screenedAt: number;
  cached: boolean;
  reason: string;
}

export interface KytActorScreening {
  allowed: boolean;
  results: KytScreenResult[];
  blockedAddress: string | null;
  reason: string;
}

export type KytDisplayCode = 'clear' | 'blocked' | 'unavailable' | 'pending';
export type KytDisplayKind = 'ok' | 'warn' | 'danger' | 'neutral';

export interface KytDisplayStatus {
  code: KytDisplayCode;
  label: string;
  kind: KytDisplayKind;
  detail: string;
}

export type KytClientErrorCode =
  | 'invalid_schema'
  | 'invalid_address'
  | 'network_error'
  | 'http_error'
  | 'unavailable';

export class KytClientError extends Error {
  constructor(
    message: string,
    readonly code: KytClientErrorCode = 'unavailable'
  ) {
    super(message);
    this.name = 'KytClientError';
  }
}

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const RISK_LEVELS: readonly KytRiskLevel[] = [
  'low',
  'medium',
  'high',
  'severe',
  'unavailable',
];
const SAFE_IDENTIFIER = /^[A-Za-z0-9_.:-]+$/;
const BLOCKING_CATEGORY_KEYWORDS = [
  'sanction',
  'ofac',
  'sdn',
  'stolen',
  'exploit',
  'hack',
  'terror',
  'darknet',
  'ransom',
  'mixer',
];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function schemaFail(detail: string): never {
  throw new KytClientError(`Invalid KYT screen response: ${detail}`, 'invalid_schema');
}

function sanitizeReason(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const cleaned = raw
    .split('')
    .map((ch) => (ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f ? ' ' : ch))
    .join('')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length <= 300) return cleaned;
  return `${cleaned.slice(0, 299)}…`;
}

function safeActorLabel(value: unknown): string {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  const cleaned = trimmed
    .split('')
    .filter((ch) => {
      const code = ch.charCodeAt(0);
      return code >= 0x20 && code !== 0x7f;
    })
    .join('');
  return cleaned.slice(0, 128);
}

function isBlockingCategoryLocal(category: string): boolean {
  const normalized = category.toLowerCase();
  return BLOCKING_CATEGORY_KEYWORDS.some((needle) => normalized.includes(needle));
}

function canonicalBasechainOrFail(raw: unknown, field: string): string {
  if (typeof raw !== 'string') schemaFail(`${field} must be a string`);
  if (raw.length === 0 || raw.length > 128) {
    schemaFail(`${field} length must be in [1, 128]`);
  }
  if (CONTROL_CHARS.test(raw)) schemaFail(`${field} contains control characters`);
  try {
    return canonicalizeTonAddress(raw).raw;
  } catch {
    schemaFail(`${field} must be a valid Basechain (wc=0) TON address`);
  }
}

function requireStringField(
  obj: Record<string, unknown>,
  key: string,
  minLen: number,
  maxLen: number
): string {
  const value = obj[key];
  if (typeof value !== 'string') schemaFail(`${key} must be a string`);
  if (value.length < minLen || value.length > maxLen) {
    schemaFail(`${key} length must be in [${minLen}, ${maxLen}]`);
  }
  if (CONTROL_CHARS.test(value)) schemaFail(`${key} contains control characters`);
  return value;
}

function requireBooleanField(obj: Record<string, unknown>, key: string): boolean {
  const value = obj[key];
  if (typeof value !== 'boolean') schemaFail(`${key} must be a boolean`);
  return value;
}

function requireRiskLevelField(obj: Record<string, unknown>): KytRiskLevel {
  const value = obj.riskLevel;
  if (typeof value !== 'string' || !RISK_LEVELS.includes(value as KytRiskLevel)) {
    schemaFail(`riskLevel must be one of ${RISK_LEVELS.join(', ')}`);
  }
  return value as KytRiskLevel;
}

function requireCategoriesField(obj: Record<string, unknown>): string[] {
  const value = obj.categories;
  if (!Array.isArray(value)) schemaFail('categories must be an array');
  if (value.length > 32) schemaFail('categories must contain at most 32 entries');
  const out: string[] = [];
  for (const entry of value) {
    if (typeof entry !== 'string') schemaFail('categories entries must be strings');
    const trimmed = entry.trim();
    if (trimmed.length === 0 || trimmed.length > 64) {
      schemaFail('categories entries must be 1..64 chars');
    }
    if (CONTROL_CHARS.test(trimmed) || !SAFE_IDENTIFIER.test(trimmed)) {
      schemaFail('categories entries contain unsupported characters');
    }
    const normalized = trimmed.toLowerCase();
    if (!out.includes(normalized)) out.push(normalized);
  }
  return out;
}

/**
 * Strict schema parser for the Rust `KytScreenResult` camelCase payload:
 * `{ address, allowed, riskLevel, categories, provider, screenedAt, cached, reason }`.
 */
export function parseKytScreenResponse(raw: unknown): KytScreenResult {
  if (!isPlainObject(raw)) schemaFail('expected an object');
  const address = canonicalBasechainOrFail(raw.address, 'address');
  const allowed = requireBooleanField(raw, 'allowed');
  const riskLevel = requireRiskLevelField(raw);
  const categories = requireCategoriesField(raw);
  const provider = requireStringField(raw, 'provider', 1, 64);
  if (!SAFE_IDENTIFIER.test(provider)) {
    schemaFail('provider contains unsupported characters');
  }
  const screenedAt = raw.screenedAt;
  if (
    typeof screenedAt !== 'number' ||
    !Number.isFinite(screenedAt) ||
    !Number.isInteger(screenedAt) ||
    screenedAt < 0 ||
    screenedAt > 4_102_444_800
  ) {
    schemaFail('screenedAt must be a non-negative integer unix timestamp');
  }
  const cached = requireBooleanField(raw, 'cached');
  if (typeof raw.reason !== 'string') schemaFail('reason must be a string');
  if (raw.reason.length > 1024) schemaFail('reason length must be <= 1024');
  if (CONTROL_CHARS.test(raw.reason)) schemaFail('reason contains control characters');

  // Fail closed on contradictory upstream payloads (e.g. allowed=true with a
  // severe / sanctions / exploit risk rating, or an unavailable/disabled
  // provider claiming the address is allowed).
  if (
    allowed &&
    (riskLevel === 'severe' ||
      riskLevel === 'unavailable' ||
      provider.toLowerCase() === 'disabled' ||
      categories.includes('provider_unavailable') ||
      categories.some((category) => isBlockingCategoryLocal(category)))
  ) {
    schemaFail('allowed=true contradicts severe/sanctioned/unavailable risk');
  }

  return {
    address,
    allowed,
    riskLevel,
    categories,
    provider,
    screenedAt,
    cached,
    reason: raw.reason,
  };
}

export function kytUnavailableResult(address: string, reason: string): KytScreenResult {
  return {
    address: safeActorLabel(address),
    allowed: false,
    riskLevel: 'unavailable',
    categories: ['provider_unavailable'],
    provider: 'gateway',
    screenedAt: Math.floor(Date.now() / 1000),
    cached: false,
    reason:
      sanitizeReason(reason) ||
      'KYT screening unavailable; failed closed (no transaction permitted)',
  };
}

/** Deterministic offline Demo Mode screening fixture. */
export function demoKytScreenResult(address: string): KytScreenResult {
  let canonical: string;
  try {
    canonical = canonicalizeTonAddress(address).raw;
  } catch {
    return kytUnavailableResult(
      safeActorLabel(address),
      'Invalid Basechain (wc=0) TON address; KYT failed closed'
    );
  }
  if (canonical === DEMO_SANCTIONED_ADDRESS) {
    return {
      address: canonical,
      allowed: false,
      riskLevel: 'severe',
      categories: ['sanctions', 'exploit'],
      provider: 'demo',
      screenedAt: DEMO_SCREENED_AT,
      cached: false,
      reason: 'Synthetic demo sanctioned address (Demo Mode fixture; not a real entity)',
    };
  }
  return {
    address: canonical,
    allowed: true,
    riskLevel: 'low',
    categories: [],
    provider: 'demo',
    screenedAt: DEMO_SCREENED_AT,
    cached: false,
    reason: 'Demo Mode: no synthetic denylist match',
  };
}

interface FallbackFetchResponse {
  ok: boolean;
  status: number;
  text(): Promise<string>;
}

async function fetchLiveKytRaw(
  client: IndexerClient,
  canonicalAddress: string
): Promise<unknown> {
  if (typeof client.fetchKytScreen === 'function') {
    return await client.fetchKytScreen(canonicalAddress);
  }
  const baseUrl = client.baseUrl;
  if (!baseUrl) {
    throw new KytClientError(
      'Live KYT screening requires a live indexer base URL',
      'unavailable'
    );
  }
  const fetchFn = (globalThis as unknown as {
    fetch?: (
      input: string,
      init?: { method?: string; headers?: Record<string, string>; signal?: AbortSignal }
    ) => Promise<FallbackFetchResponse>;
  }).fetch;
  if (typeof fetchFn !== 'function') {
    throw new KytClientError('fetch API is unavailable in this runtime', 'network_error');
  }
  const url = `${baseUrl}${KYT_SCREEN_ENDPOINT_PREFIX}${encodeURIComponent(canonicalAddress)}`;
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    try {
      controller.abort();
    } catch {
      // Ignore abort failures.
    }
  }, KYT_DEFAULT_TIMEOUT_MS);
  try {
    const response = await fetchFn(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    let text: string;
    try {
      text = await response.text();
    } catch {
      throw new KytClientError('Failed to read KYT response body', 'network_error');
    }
    if (typeof text !== 'string') {
      throw new KytClientError('Malformed KYT response body', 'invalid_schema');
    }
    if (text.length > MAX_KYT_RESPONSE_TEXT_LENGTH) {
      throw new KytClientError('KYT response exceeds size cap', 'http_error');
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
    if (!response.ok) {
      throw new KytClientError(
        `KYT gateway returned HTTP ${response.status}`,
        'http_error'
      );
    }
    if (!parsedOk) {
      throw new KytClientError('Malformed KYT JSON response', 'invalid_schema');
    }
    return parsed;
  } catch (err) {
    if (err instanceof KytClientError) throw err;
    if (timedOut) {
      throw new KytClientError(
        `KYT request timed out after ${KYT_DEFAULT_TIMEOUT_MS}ms`,
        'network_error'
      );
    }
    const detail = err instanceof Error ? err.message : 'network error';
    throw new KytClientError(`KYT network error: ${sanitizeReason(detail)}`, 'network_error');
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Screens a single address. Always fails closed (allowed=false,
 * riskLevel="unavailable") on invalid address, network error, 5xx, timeout or
 * invalid response schema. Demo Mode returns deterministic offline fixtures.
 */
export async function screenAddress(
  client: IndexerClient | null | undefined,
  address: string,
  demoMode?: boolean
): Promise<KytScreenResult> {
  const rawLabel = safeActorLabel(address);
  let canonical: string;
  try {
    canonical = canonicalizeTonAddress(address).raw;
  } catch {
    return kytUnavailableResult(
      rawLabel,
      'Invalid Basechain (wc=0) TON address; KYT failed closed'
    );
  }
  const isDemo =
    demoMode === true || (demoMode === undefined && client?.mode === 'demo');
  if (isDemo) {
    return demoKytScreenResult(canonical);
  }
  if (!client) {
    return kytUnavailableResult(
      canonical,
      'No live indexer client configured for KYT screening; failed closed'
    );
  }
  if (client.mode === 'demo') {
    return demoKytScreenResult(canonical);
  }

  let rawPayload: unknown;
  try {
    rawPayload = await fetchLiveKytRaw(client, canonical);
  } catch (err) {
    const detail =
      err instanceof IndexerApiError || err instanceof Error
        ? err.message
        : 'KYT request failed';
    return kytUnavailableResult(
      canonical,
      `KYT screening unavailable (fail-closed): ${sanitizeReason(detail)}`
    );
  }

  let parsed: KytScreenResult;
  try {
    parsed = parseKytScreenResponse(rawPayload);
  } catch (err) {
    return kytUnavailableResult(
      canonical,
      `KYT screening failed closed: ${sanitizeReason(
        err instanceof Error ? err.message : 'invalid schema'
      )}`
    );
  }
  if (parsed.address !== canonical) {
    return kytUnavailableResult(
      canonical,
      'KYT response address mismatch; failed closed'
    );
  }
  if (
    parsed.allowed &&
    (parsed.riskLevel === 'unavailable' ||
      parsed.provider.toLowerCase() === 'disabled' ||
      parsed.categories.includes('provider_unavailable'))
  ) {
    return kytUnavailableResult(
      canonical,
      'KYT provider unavailable/disabled; failed closed'
    );
  }
  return parsed;
}

/**
 * Deduplicates and screens the connected/watched wallet plus any distinct
 * `onBehalf` / `recipient` addresses. Any blocked or unavailable actor makes
 * the whole transaction ineligible.
 */
export async function screenTransactionActors(
  client: IndexerClient | null | undefined,
  addresses: Array<string | null | undefined>,
  demoMode?: boolean
): Promise<KytActorScreening> {
  const seen = new Set<string>();
  const ordered: string[] = [];
  for (const candidate of addresses ?? []) {
    if (typeof candidate !== 'string') continue;
    const trimmed = candidate.trim();
    if (trimmed.length === 0) continue;
    let dedupeKey = safeActorLabel(trimmed);
    try {
      dedupeKey = canonicalizeTonAddress(trimmed).raw;
    } catch {
      // Keep the raw label as the dedupe key; screenAddress will fail closed.
    }
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    ordered.push(trimmed);
  }
  if (ordered.length === 0) {
    return {
      allowed: false,
      results: [],
      blockedAddress: null,
      reason: 'No transaction actor addresses supplied for KYT screening (fail-closed)',
    };
  }
  const results: KytScreenResult[] = [];
  for (const actor of ordered) {
    results.push(await screenAddress(client, actor, demoMode));
  }
  const blocked =
    results.find((result) => !result.allowed && result.riskLevel !== 'unavailable') ??
    results.find((result) => !result.allowed);
  if (blocked) {
    const unavailable = blocked.riskLevel === 'unavailable';
    return {
      allowed: false,
      results,
      blockedAddress: blocked.address,
      reason: unavailable
        ? `KYT unavailable (fail-closed) for ${safeActorLabel(blocked.address)}: ${blocked.reason}`
        : `KYT blocked address ${safeActorLabel(blocked.address)} (${blocked.riskLevel}): ${blocked.reason}`,
    };
  }
  return {
    allowed: true,
    results,
    blockedAddress: null,
    reason: '',
  };
}

export type KytGatedActionResult<T> =
  | { allowed: false; screening: KytActorScreening; result?: undefined }
  | { allowed: true; screening: KytActorScreening; result: T };

/**
 * Runs screening first and only executes `action` (tx build, WOTS+C signing,
 * TON Connect send or V1->V2 migration) when every actor is clear. A blocked
 * or unavailable screen never reaches the action, so no WOTS+C one-time leaf
 * can be consumed for a rejected address.
 */
export async function runKytGatedAction<T>(
  screening: () => Promise<KytActorScreening>,
  action: () => Promise<T> | T
): Promise<KytGatedActionResult<T>> {
  let outcome: KytActorScreening;
  try {
    outcome = await screening();
  } catch (err) {
    outcome = {
      allowed: false,
      results: [],
      blockedAddress: null,
      reason: `KYT screening failed closed: ${sanitizeReason(
        err instanceof Error ? err.message : 'unknown error'
      )}`,
    };
  }
  if (!outcome.allowed) {
    return { allowed: false, screening: outcome };
  }
  const result = await action();
  return { allowed: true, screening: outcome, result };
}

export function getKytDisplayStatus(
  screening: KytActorScreening | null | undefined,
  lang: 'ru' | 'en' = 'en'
): KytDisplayStatus {
  const ru = lang === 'ru';
  if (!screening || screening.results.length === 0) {
    return {
      code: 'pending',
      label: ru ? KYT_STATUS_LABELS_RU.pending : KYT_STATUS_LABELS.pending,
      kind: 'neutral',
      detail:
        screening?.reason ||
        (ru
          ? 'Подключите или укажите Basechain-адрес для проверки KYT.'
          : 'Connect or watch a Basechain address to run KYT screening.'),
    };
  }
  const unavailable = screening.results.find(
    (result) => !result.allowed && result.riskLevel === 'unavailable'
  );
  if (unavailable) {
    return {
      code: 'unavailable',
      label: ru ? KYT_STATUS_LABELS_RU.unavailable : KYT_STATUS_LABELS.unavailable,
      kind: 'danger',
      detail: ru
        ? `Отказ (fail-closed): ${safeActorLabel(unavailable.address)} — ${unavailable.reason}`
        : `Fail-closed: ${safeActorLabel(unavailable.address)} — ${unavailable.reason}`,
    };
  }
  const blocked = screening.results.find((result) => !result.allowed);
  if (blocked) {
    const categories =
      blocked.categories.length > 0
        ? blocked.categories.join(', ')
        : ru
          ? 'заблокировано'
          : 'blocked';
    const riskLabel = ru
      ? (KYT_RISK_LABELS_RU[blocked.riskLevel] ?? blocked.riskLevel).toUpperCase()
      : blocked.riskLevel.toUpperCase();
    return {
      code: 'blocked',
      label: ru ? KYT_STATUS_LABELS_RU.blocked : KYT_STATUS_LABELS.blocked,
      kind: 'danger',
      detail: `${riskLabel} · ${categories} · ${blocked.provider}`,
    };
  }
  if (!screening.allowed) {
    return {
      code: 'blocked',
      label: ru ? KYT_STATUS_LABELS_RU.blocked : KYT_STATUS_LABELS.blocked,
      kind: 'danger',
      detail:
        screening.reason || (ru ? 'Заблокировано политикой KYT' : 'Blocked by KYT policy'),
    };
  }
  const providers = Array.from(new Set(screening.results.map((r) => r.provider))).join(', ');
  const count = screening.results.length;
  return {
    code: 'clear',
    label: ru ? KYT_STATUS_LABELS_RU.clear : KYT_STATUS_LABELS.clear,
    kind: 'ok',
    detail: ru
      ? `Проверено адресов: ${count} · ${providers}`
      : `${count} address${count === 1 ? '' : 'es'} cleared · ${providers}`,
  };
}
