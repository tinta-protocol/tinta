/**
 * Aegis TON-PQ — Alert dispatcher (Telegram Bot / Webhook) with per-key
 * cooldown deduplication, plus operational alert derivation for:
 *   - circuit breaker trips
 *   - quarantine > 0
 *   - stale oracle epochs
 *   - bad debt socialization events
 *   - paused / insolvent markets
 *   - low TON gas reserve
 *
 * All outbound calls use injectable `fetchFn` + AbortController timeouts and
 * never include secrets/tokens in error messages or logs.
 */

export type AlertSeverity = 'info' | 'warning' | 'critical';

export type AlertKind =
  | 'CIRCUIT_BREAKER_TRIPPED'
  | 'QUARANTINE_ACTIVE'
  | 'ORACLE_EPOCH_STALE'
  | 'BAD_DEBT_SOCIALIZED'
  | 'MARKET_PAUSED'
  | 'MARKET_HALTED_INSOLVENT'
  | 'LOW_TON_GAS_RESERVE';

export interface AlertEvent {
  /** Stable deduplication key, e.g. `cb-trip:0`, `gas:indexer`. */
  key: string;
  kind: AlertKind;
  severity: AlertSeverity;
  message: string;
  timestamp: number;
  marketId?: number;
  details?: Record<string, string | number | boolean | null>;
}

export interface AlertSender {
  send(alert: AlertEvent): Promise<void>;
}

// ============================================================
// Formatting
// ============================================================

export function formatAlertText(alert: AlertEvent): string {
  const lines = [
    `[AEGIS ${alert.severity.toUpperCase()}] ${alert.kind}`,
    alert.message,
    `key=${alert.key}`,
    `ts=${alert.timestamp}`,
  ];
  if (alert.marketId !== undefined) lines.push(`marketId=${alert.marketId}`);
  if (alert.details) {
    for (const [k, v] of Object.entries(alert.details)) {
      lines.push(`${k}=${v === null ? 'null' : String(v)}`);
    }
  }
  return lines.join('\n');
}

function formatNanoTon(nano: bigint): string {
  const neg = nano < 0n;
  const abs = neg ? -nano : nano;
  const whole = abs / 1_000_000_000n;
  const frac = (abs % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole}${frac ? '.' + frac : ''} TON`;
}

// ============================================================
// Dispatcher with per-key cooldown deduplication
// ============================================================

export interface AlertDispatcherOptions {
  sender: AlertSender;
  cooldownSec?: number;
  /** Injectable clock in unix seconds. */
  nowFn?: () => number;
  initialCooldowns?: Record<string, number>;
}

export interface DispatchResult {
  key: string;
  status: 'sent' | 'suppressed' | 'failed';
  retryAfterSec?: number;
  error?: string;
}

export interface DispatchBatchResult {
  sent: number;
  suppressed: number;
  failed: number;
  results: DispatchResult[];
}

export class AlertDispatcher {
  private readonly sender: AlertSender;
  private readonly cooldownSec: number;
  private readonly nowFn: () => number;
  private readonly lastSentByKey = new Map<string, number>();

  constructor(opts: AlertDispatcherOptions) {
    if (!opts || !opts.sender || typeof opts.sender.send !== 'function') {
      throw new Error('AlertDispatcher requires a sender with send()');
    }
    const cooldown = opts.cooldownSec ?? 300;
    if (!Number.isFinite(cooldown) || cooldown < 0) {
      throw new Error('AlertDispatcher cooldownSec must be a non-negative finite number');
    }
    this.sender = opts.sender;
    this.cooldownSec = cooldown;
    this.nowFn = opts.nowFn ?? (() => Math.floor(Date.now() / 1000));
    if (opts.initialCooldowns) {
      this.restoreCooldowns(opts.initialCooldowns);
    }
  }

  private currentTs(override?: number): number {
    const ts = override ?? this.nowFn();
    if (!Number.isFinite(ts) || ts < 0) throw new Error('Invalid dispatch timestamp');
    return ts;
  }

  async dispatch(alert: AlertEvent, nowTs?: number): Promise<DispatchResult> {
    if (!alert || typeof alert.key !== 'string' || alert.key.trim().length === 0) {
      throw new Error('Alert event requires a non-empty key');
    }
    const now = this.currentTs(nowTs);
    const last = this.lastSentByKey.get(alert.key);
    if (last !== undefined && now - last < this.cooldownSec) {
      return {
        key: alert.key,
        status: 'suppressed',
        retryAfterSec: Math.ceil(this.cooldownSec - (now - last)),
      };
    }
    try {
      await this.sender.send({ ...alert, timestamp: alert.timestamp ?? now });
      this.lastSentByKey.set(alert.key, now);
      return { key: alert.key, status: 'sent' };
    } catch (err) {
      // Do NOT advance cooldown on failure so the next tick can retry.
      return {
        key: alert.key,
        status: 'failed',
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async dispatchMany(alerts: AlertEvent[], nowTs?: number): Promise<DispatchBatchResult> {
    const results: DispatchResult[] = [];
    for (const alert of alerts) {
      results.push(await this.dispatch(alert, nowTs));
    }
    return {
      sent: results.filter((r) => r.status === 'sent').length,
      suppressed: results.filter((r) => r.status === 'suppressed').length,
      failed: results.filter((r) => r.status === 'failed').length,
      results,
    };
  }

  exportCooldowns(): Record<string, number> {
    return Object.fromEntries(this.lastSentByKey.entries());
  }

  restoreCooldowns(state: Record<string, number>): void {
    for (const [k, v] of Object.entries(state)) {
      if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
        this.lastSentByKey.set(k, v);
      }
    }
  }
}

// ============================================================
// HTTP helpers (injectable fetch + AbortController timeout)
// ============================================================

export interface AlertFetchInit {
  method?: string;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  body?: string;
}

export interface AlertFetchResponse {
  ok: boolean;
  status: number;
  text(): Promise<string>;
}

export type AlertFetchFn = (
  url: string,
  init?: AlertFetchInit
) => Promise<AlertFetchResponse>;

function resolveFetch(fetchFn?: AlertFetchFn): AlertFetchFn {
  const fn = fetchFn ?? (globalThis.fetch as unknown as AlertFetchFn | undefined);
  if (typeof fn !== 'function') throw new Error('No fetch implementation available');
  return fn;
}

function validateTimeout(timeoutMs: number): void {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 120_000) {
    throw new Error('timeoutMs must be in (0, 120000]');
  }
}

function assertSafeHttpsUrl(rawUrl: string, field: string): URL {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error(`${field}: invalid URL`);
  }
  if (url.username || url.password) {
    throw new Error(`${field}: credentials in URL are not allowed`);
  }
  const isLoopback =
    url.hostname === 'localhost' ||
    url.hostname === '127.0.0.1' ||
    url.hostname === '[::1]' ||
    url.hostname === '::1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback)) {
    throw new Error(`${field}: HTTPS is required (HTTP only allowed for loopback)`);
  }
  return url;
}

function redact(text: string, secret?: string): string {
  if (!secret) return text;
  let out = text.split(secret).join('[REDACTED]');
  const encoded = encodeURIComponent(secret);
  if (encoded !== secret) out = out.split(encoded).join('[REDACTED]');
  return out;
}

async function postJsonWithTimeout(params: {
  url: string;
  body: unknown;
  headers: Record<string, string>;
  fetchFn?: AlertFetchFn;
  timeoutMs?: number;
  redactSecret?: string;
  label: string;
}): Promise<void> {
  const timeoutMs = params.timeoutMs ?? 5_000;
  validateTimeout(timeoutMs);
  const fetchFn = resolveFetch(params.fetchFn);
  const payload = JSON.stringify(params.body);
  const controller = new AbortController();
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
      reject(new Error(`${params.label} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  const doPost = (async () => {
    const res = await fetchFn(params.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...params.headers },
      body: payload,
      signal: controller.signal,
    });
    if (!res || typeof res !== 'object') {
      throw new Error(`${params.label}: invalid response`);
    }
    // Drain body to free socket; ignore body contents on errors.
    try {
      await res.text();
    } catch {
      // ignore body read errors
    }
    if (!res.ok) {
      throw new Error(`${params.label}: HTTP status ${res.status}`);
    }
  })();

  try {
    await Promise.race([doPost, timeoutPromise]);
  } catch (err) {
    const raw = err instanceof Error ? err.message : String(err);
    const safe = redact(raw, params.redactSecret);
    if (timedOut || controller.signal.aborted) {
      throw new Error(`${params.label} timed out after ${timeoutMs}ms`);
    }
    throw new Error(redact(`${params.label} failed: ${safe}`, params.redactSecret));
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

// ============================================================
// Telegram Bot sender
// ============================================================

export interface TelegramBotSenderOptions {
  botToken: string;
  chatId: string;
  fetchFn?: AlertFetchFn;
  timeoutMs?: number;
  apiBaseUrl?: string;
}

export class TelegramBotSender implements AlertSender {
  private readonly botToken: string;
  private readonly chatId: string;
  private readonly fetchFn?: AlertFetchFn;
  private readonly timeoutMs: number;
  private readonly apiBaseUrl: string;

  constructor(opts: TelegramBotSenderOptions) {
    const token = opts?.botToken?.trim();
    if (!token || !/^\d+:[A-Za-z0-9_-]{8,}$/.test(token)) {
      throw new Error('TelegramBotSender: invalid botToken format');
    }
    const chatId = opts.chatId?.trim();
    if (!chatId || chatId.length > 128 || /[\s\u0000-\u001f]/.test(chatId)) {
      throw new Error('TelegramBotSender: invalid chatId');
    }
    const base = (opts.apiBaseUrl ?? 'https://api.telegram.org').replace(/\/+$/, '');
    assertSafeHttpsUrl(base, 'telegram apiBaseUrl');
    const timeoutMs = opts.timeoutMs ?? 5_000;
    validateTimeout(timeoutMs);
    this.botToken = token;
    this.chatId = chatId;
    this.fetchFn = opts.fetchFn;
    this.timeoutMs = timeoutMs;
    this.apiBaseUrl = base;
  }

  async send(alert: AlertEvent): Promise<void> {
    const url = `${this.apiBaseUrl}/bot${this.botToken}/sendMessage`;
    await postJsonWithTimeout({
      url,
      body: {
        chat_id: this.chatId,
        text: formatAlertText(alert),
        disable_web_page_preview: true,
      },
      headers: {},
      fetchFn: this.fetchFn,
      timeoutMs: this.timeoutMs,
      redactSecret: this.botToken,
      label: 'Telegram alert',
    });
  }
}

// ============================================================
// Generic Webhook sender
// ============================================================

export interface WebhookSenderOptions {
  webhookUrl: string;
  bearerToken?: string;
  fetchFn?: AlertFetchFn;
  timeoutMs?: number;
}

export class WebhookSender implements AlertSender {
  private readonly webhookUrl: string;
  private readonly bearerToken?: string;
  private readonly fetchFn?: AlertFetchFn;
  private readonly timeoutMs: number;

  constructor(opts: WebhookSenderOptions) {
    assertSafeHttpsUrl(opts.webhookUrl, 'webhookUrl');
    if (opts.bearerToken !== undefined && /[\r\n]/.test(opts.bearerToken)) {
      throw new Error('WebhookSender: invalid bearerToken');
    }
    const timeoutMs = opts.timeoutMs ?? 5_000;
    validateTimeout(timeoutMs);
    this.webhookUrl = opts.webhookUrl;
    this.bearerToken = opts.bearerToken;
    this.fetchFn = opts.fetchFn;
    this.timeoutMs = timeoutMs;
  }

  async send(alert: AlertEvent): Promise<void> {
    const headers: Record<string, string> = {};
    if (this.bearerToken) headers.authorization = `Bearer ${this.bearerToken}`;
    await postJsonWithTimeout({
      url: this.webhookUrl,
      body: alert,
      headers,
      fetchFn: this.fetchFn,
      timeoutMs: this.timeoutMs,
      redactSecret: this.bearerToken,
      label: 'Webhook alert',
    });
  }
}

// ============================================================
// Operational alert derivation
// ============================================================

export interface MarketAlertSnapshot {
  marketId: number;
  name: string;
  paused: boolean;
  haltedInsolvent: boolean;
  badDebtSocialized: bigint;
  cbTriggered: boolean;
  cbUtilizationPct?: number;
  quarantinedCount: number;
  quarantineAmountLoan: bigint;
  oracleAgeSec: number;
  maxOracleAgeSec: number;
}

export interface GasAlertSnapshot {
  account: string;
  gasReserveNano: bigint;
  minGasReserveNano: bigint;
}

export interface OperationalSnapshot {
  nowTs: number;
  markets: MarketAlertSnapshot[];
  gas?: GasAlertSnapshot[];
}

export function deriveOperationalAlerts(snapshot: OperationalSnapshot): AlertEvent[] {
  if (!Number.isFinite(snapshot.nowTs) || snapshot.nowTs < 0) {
    throw new Error('OperationalSnapshot.nowTs must be a finite timestamp');
  }
  const nowTs = Math.floor(snapshot.nowTs);
  const alerts: AlertEvent[] = [];

  for (const m of snapshot.markets) {
    if (m.cbTriggered) {
      const pct = Number.isFinite(m.cbUtilizationPct)
        ? ` (${(m.cbUtilizationPct as number).toFixed(1)}% of threshold)`
        : '';
      alerts.push({
        key: `cb-trip:${m.marketId}`,
        kind: 'CIRCUIT_BREAKER_TRIPPED',
        severity: 'critical',
        marketId: m.marketId,
        timestamp: nowTs,
        message: `${m.name} EWMA circuit breaker triggered${pct}. Borrows & large withdrawals blocked.`,
        details: { cbUtilizationPct: m.cbUtilizationPct ?? null },
      });
    }

    if (Number.isFinite(m.quarantinedCount) && m.quarantinedCount > 0) {
      alerts.push({
        key: `quarantine:${m.marketId}`,
        kind: 'QUARANTINE_ACTIVE',
        severity: 'warning',
        marketId: m.marketId,
        timestamp: nowTs,
        message:
          `${m.name} has ${m.quarantinedCount} quarantined 2PC op(s) ` +
          `(${m.quarantineAmountLoan.toString()} loan units). Guardian reconciliation required.`,
        details: {
          quarantinedCount: m.quarantinedCount,
          quarantineAmountLoan: m.quarantineAmountLoan.toString(),
        },
      });
    }

    const oracleAgeInvalid =
      !Number.isFinite(m.oracleAgeSec) || m.oracleAgeSec < 0 || !Number.isFinite(m.maxOracleAgeSec);
    if (oracleAgeInvalid || m.oracleAgeSec > m.maxOracleAgeSec) {
      const ageText = Number.isFinite(m.oracleAgeSec) ? `${m.oracleAgeSec}s` : 'invalid';
      alerts.push({
        key: `oracle-stale:${m.marketId}`,
        kind: 'ORACLE_EPOCH_STALE',
        severity:
          oracleAgeInvalid || m.oracleAgeSec > 2 * m.maxOracleAgeSec ? 'critical' : 'warning',
        marketId: m.marketId,
        timestamp: nowTs,
        message: `${m.name} oracle epoch is stale (age ${ageText}, max ${m.maxOracleAgeSec}s).`,
        details: { oracleAgeSec: m.oracleAgeSec, maxOracleAgeSec: m.maxOracleAgeSec },
      });
    }

    if (m.badDebtSocialized > 0n) {
      alerts.push({
        key: `bad-debt:${m.marketId}`,
        kind: 'BAD_DEBT_SOCIALIZED',
        severity: 'critical',
        marketId: m.marketId,
        timestamp: nowTs,
        message:
          `${m.name} bad debt socialized: ${m.badDebtSocialized.toString()} loan units ` +
          `(Tier 1 R_reserve / Tier 2 S_total).`,
        details: { badDebtSocialized: m.badDebtSocialized.toString() },
      });
    }

    if (m.paused) {
      alerts.push({
        key: `paused:${m.marketId}`,
        kind: 'MARKET_PAUSED',
        severity: 'warning',
        marketId: m.marketId,
        timestamp: nowTs,
        message: `${m.name} is paused. Supply/Borrow/Withdraw blocked; Repay/Liquidate remain open.`,
      });
    }

    if (m.haltedInsolvent) {
      alerts.push({
        key: `insolvent:${m.marketId}`,
        kind: 'MARKET_HALTED_INSOLVENT',
        severity: 'critical',
        marketId: m.marketId,
        timestamp: nowTs,
        message: `${m.name} is halted insolvent (S_total exhausted by bad debt socialization).`,
      });
    }
  }

  for (const g of snapshot.gas ?? []) {
    if (g.minGasReserveNano < 0n || g.gasReserveNano < 0n) {
      throw new Error(`Gas snapshot for ${g.account} must be non-negative`);
    }
    if (g.gasReserveNano < g.minGasReserveNano) {
      alerts.push({
        key: `gas:${g.account}`,
        kind: 'LOW_TON_GAS_RESERVE',
        severity: g.gasReserveNano === 0n ? 'critical' : 'warning',
        timestamp: nowTs,
        message:
          `${g.account} TON gas reserve is ${formatNanoTon(g.gasReserveNano)} ` +
          `(below minimum ${formatNanoTon(g.minGasReserveNano)}).`,
        details: {
          gasReserveNano: g.gasReserveNano.toString(),
          minGasReserveNano: g.minGasReserveNano.toString(),
        },
      });
    }
  }

  return alerts;
}
