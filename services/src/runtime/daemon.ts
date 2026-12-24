/**
 * Shared daemon lifecycle: polling loop, heartbeat file, graceful
 * SIGINT/SIGTERM shutdown and alert dispatcher construction from env.
 */
import * as fs from 'fs/promises';
import * as path from 'path';
import {
  AlertDispatcher,
  AlertFetchFn,
  AlertSender,
  TelegramBotSender,
  WebhookSender,
} from '../alerts/notifier';
import { EnvMap, optionalEnv, parseIntegerEnv } from './env';

export interface DaemonLogger {
  info(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

export const consoleLogger: DaemonLogger = {
  info: (m) => console.log(m),
  warn: (m) => console.warn(m),
  error: (m) => console.error(m),
};

export interface SignalSource {
  on(event: 'SIGINT' | 'SIGTERM', listener: () => void): unknown;
  off?(event: 'SIGINT' | 'SIGTERM', listener: () => void): unknown;
  removeListener?(event: 'SIGINT' | 'SIGTERM', listener: () => void): unknown;
}

export interface DaemonRunOptions {
  name: string;
  pollIntervalMs: number;
  tick: (ctx: { tick: number; signal: AbortSignal }) => Promise<void>;
  onStartup?: (ctx: { signal: AbortSignal }) => Promise<void>;
  onShutdown?: (ctx: { reason: string; tick: number; error?: unknown }) => Promise<void>;
  healthcheckPath?: string;
  signalSource?: SignalSource;
  logger?: DaemonLogger;
  maxConsecutiveErrors?: number;
}

export interface DaemonHandle {
  stop(reason?: string): Promise<void>;
  readonly done: Promise<void>;
  isRunning(): boolean;
}

function errorText(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return raw.length > 300 ? raw.slice(0, 300) + '…' : raw;
}

export function startDaemon(options: DaemonRunOptions): DaemonHandle {
  if (!options || typeof options.tick !== 'function') {
    throw new Error('startDaemon requires a tick function');
  }
  if (
    !Number.isFinite(options.pollIntervalMs) ||
    options.pollIntervalMs <= 0 ||
    options.pollIntervalMs > 86_400_000
  ) {
    throw new Error('pollIntervalMs must be in (0, 86400000]');
  }
  const logger = options.logger ?? consoleLogger;
  const signalSource: SignalSource = options.signalSource ?? process;
  const maxErrors = options.maxConsecutiveErrors ?? 10;
  if (!Number.isInteger(maxErrors) || maxErrors < 1) {
    throw new Error('maxConsecutiveErrors must be a positive integer');
  }

  const abortController = new AbortController();
  let stopping = false;
  let stopReason: string | null = null;
  let tickCount = 0;
  let consecutiveErrors = 0;
  let sleepTimer: ReturnType<typeof setTimeout> | null = null;
  let wakeSleep: (() => void) | null = null;
  let resolveDone!: () => void;
  const done = new Promise<void>((resolve) => {
    resolveDone = resolve;
  });

  const heartbeat = async (): Promise<void> => {
    if (!options.healthcheckPath) return;
    try {
      await fs.mkdir(path.dirname(options.healthcheckPath), { recursive: true });
      await fs.writeFile(options.healthcheckPath, `${new Date().toISOString()}\n`, 'utf8');
    } catch (err) {
      logger.warn(`[${options.name}] heartbeat write failed: ${errorText(err)}`);
    }
  };

  const sleep = (ms: number): Promise<void> =>
    new Promise<void>((resolve) => {
      wakeSleep = resolve;
      sleepTimer = setTimeout(() => {
        sleepTimer = null;
        wakeSleep = null;
        resolve();
      }, ms);
    });

  const stop = (reason = 'manual'): Promise<void> => {
    if (stopReason === null) stopReason = reason;
    if (!stopping) {
      stopping = true;
      abortController.abort();
      if (sleepTimer !== null) {
        clearTimeout(sleepTimer);
        sleepTimer = null;
      }
      const wake = wakeSleep;
      wakeSleep = null;
      if (wake) wake();
    }
    return done;
  };

  const onSigint = (): void => {
    void stop('SIGINT');
  };
  const onSigterm = (): void => {
    void stop('SIGTERM');
  };
  signalSource.on('SIGINT', onSigint);
  signalSource.on('SIGTERM', onSigterm);

  const detachSignals = (): void => {
    if (typeof signalSource.off === 'function') {
      signalSource.off('SIGINT', onSigint);
      signalSource.off('SIGTERM', onSigterm);
    } else if (typeof signalSource.removeListener === 'function') {
      signalSource.removeListener('SIGINT', onSigint);
      signalSource.removeListener('SIGTERM', onSigterm);
    }
  };

  void (async () => {
    let fatal: unknown;
    try {
      logger.info(`[${options.name}] starting (pollIntervalMs=${options.pollIntervalMs})`);
      await heartbeat();
      if (options.onStartup) {
        await options.onStartup({ signal: abortController.signal });
      }
      while (!stopping) {
        tickCount += 1;
        try {
          await options.tick({ tick: tickCount, signal: abortController.signal });
          consecutiveErrors = 0;
        } catch (err) {
          if (stopping) break;
          consecutiveErrors += 1;
          logger.error(
            `[${options.name}] tick ${tickCount} failed (${consecutiveErrors}/${maxErrors}): ${errorText(err)}`
          );
          if (consecutiveErrors >= maxErrors) {
            stopReason = 'max-consecutive-errors';
            stopping = true;
            abortController.abort();
            break;
          }
        }
        await heartbeat();
        if (stopping) break;
        await sleep(options.pollIntervalMs);
      }
    } catch (err) {
      fatal = err;
      if (stopReason === null) stopReason = 'fatal-error';
      logger.error(`[${options.name}] fatal error: ${errorText(err)}`);
    } finally {
      try {
        if (options.onShutdown) {
          await options.onShutdown({
            reason: stopReason ?? 'completed',
            tick: tickCount,
            error: fatal,
          });
        }
      } catch (err) {
        logger.error(`[${options.name}] shutdown callback failed: ${errorText(err)}`);
      }
      detachSignals();
      logger.info(`[${options.name}] stopped (reason=${stopReason ?? 'completed'})`);
      resolveDone();
    }
  })();

  return {
    stop,
    done,
    isRunning: () => !stopping,
  };
}

// ============================================================
// Alert dispatcher from environment
// ============================================================

class MultiSender implements AlertSender {
  constructor(private readonly senders: AlertSender[]) {}
  async send(alert: Parameters<AlertSender['send']>[0]): Promise<void> {
    // Fan out; succeed if at least one channel accepts, throw if all fail.
    const settled = await Promise.allSettled(this.senders.map((s) => s.send(alert)));
    const ok = settled.some((r) => r.status === 'fulfilled');
    if (!ok) {
      const firstErr = settled.find((r) => r.status === 'rejected') as
        | PromiseRejectedResult
        | undefined;
      throw new Error(
        firstErr ? errorText(firstErr.reason) : 'All alert senders failed'
      );
    }
  }
}

export function validateAlertEnv(env: EnvMap): void {
  parseIntegerEnv(env, 'ALERT_COOLDOWN_SEC', 300, { min: 0, max: 86_400 });
  parseIntegerEnv(env, 'ALERT_TIMEOUT_MS', 5_000, { min: 100, max: 120_000 });
  const botToken = env.TELEGRAM_BOT_TOKEN?.trim();
  const chatId = env.TELEGRAM_CHAT_ID?.trim();
  if (botToken || chatId) {
    if (!botToken || !chatId) {
      throw new Error(
        'TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must both be set (or both unset)'
      );
    }
    // Constructor validates token/chat format and API base URL (no network).
    new TelegramBotSender({
      botToken,
      chatId,
      apiBaseUrl: optionalEnv(env, 'TELEGRAM_API_BASE_URL', 'https://api.telegram.org'),
    });
  }
  const webhookUrl = env.ALERT_WEBHOOK_URL?.trim();
  if (webhookUrl) {
    new WebhookSender({
      webhookUrl,
      bearerToken: env.ALERT_WEBHOOK_BEARER_TOKEN?.trim() || undefined,
    });
  }
}

export function createAlertDispatcherFromEnv(
  env: EnvMap,
  opts: { nowFn?: () => number; fetchFn?: AlertFetchFn } = {}
): AlertDispatcher | null {
  const cooldownSec = parseIntegerEnv(env, 'ALERT_COOLDOWN_SEC', 300, {
    min: 0,
    max: 86_400,
  });
  const timeoutMs = parseIntegerEnv(env, 'ALERT_TIMEOUT_MS', 5_000, {
    min: 100,
    max: 120_000,
  });
  const senders: AlertSender[] = [];

  const botToken = env.TELEGRAM_BOT_TOKEN?.trim();
  const chatId = env.TELEGRAM_CHAT_ID?.trim();
  if (botToken || chatId) {
    if (!botToken || !chatId) {
      throw new Error(
        'TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must both be set (or both unset)'
      );
    }
    senders.push(
      new TelegramBotSender({
        botToken,
        chatId,
        timeoutMs,
        fetchFn: opts.fetchFn,
        apiBaseUrl: optionalEnv(env, 'TELEGRAM_API_BASE_URL', 'https://api.telegram.org'),
      })
    );
  }

  const webhookUrl = env.ALERT_WEBHOOK_URL?.trim();
  if (webhookUrl) {
    senders.push(
      new WebhookSender({
        webhookUrl,
        bearerToken: env.ALERT_WEBHOOK_BEARER_TOKEN?.trim() || undefined,
        timeoutMs,
        fetchFn: opts.fetchFn,
      })
    );
  }

  if (senders.length === 0) return null;
  const sender: AlertSender = senders.length === 1 ? senders[0] : new MultiSender(senders);
  return new AlertDispatcher({ sender, cooldownSec, nowFn: opts.nowFn });
}
