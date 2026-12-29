/**
 * Strict environment config parsing for runtime daemons.
 * Error messages never echo secret values.
 */
import { Address } from '@ton/core';
import { parseDecimalToWad, parsePositiveDecimalToWad } from '../oracle-relayer/priceSources';

export type EnvMap = Record<string, string | undefined>;

/**
 * Strict Basechain TON address validator: uses `@ton/core` Address.parse for
 * raw/friendly CRC16, tag and workchain validation, rejects control chars or
 * whitespace anywhere, and requires Basechain (`workChain === 0`).
 */
export function isValidTonAddressFormat(value: string): boolean {
  if (typeof value !== 'string' || value.length === 0 || value.length > 128) {
    return false;
  }
  if (/[\s\u0000-\u001f\u007f]/.test(value)) return false;
  let addr: Address;
  try {
    addr = Address.parse(value);
  } catch {
    return false;
  }
  return addr.workChain === 0;
}

export function requireEnv(env: EnvMap, name: string, maxLength = 512): string {
  const raw = env[name];
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  const value = raw.trim();
  if (value.length > maxLength) {
    throw new Error(`Environment variable ${name} exceeds max length ${maxLength}`);
  }
  if (/[\r\n\u0000]/.test(value)) {
    throw new Error(`Environment variable ${name} contains forbidden control characters`);
  }
  return value;
}

export function optionalEnv(env: EnvMap, name: string, fallback: string): string {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const value = raw.trim();
  if (/[\r\n\u0000]/.test(value)) {
    throw new Error(`Environment variable ${name} contains forbidden control characters`);
  }
  return value;
}

export function parseBooleanEnv(env: EnvMap, name: string, fallback: boolean): boolean {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const norm = raw.trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(norm)) return true;
  if (['0', 'false', 'no', 'off'].includes(norm)) return false;
  throw new Error(`Environment variable ${name} must be a boolean (true/false/1/0)`);
}

export function parseIntegerEnv(
  env: EnvMap,
  name: string,
  fallback: number,
  opts: { min: number; max: number }
): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') {
    if (!Number.isInteger(fallback) || fallback < opts.min || fallback > opts.max) {
      throw new Error(`Invalid default for ${name}`);
    }
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new Error(`Environment variable ${name} must be an integer`);
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < opts.min || value > opts.max) {
    throw new Error(
      `Environment variable ${name} must be an integer in [${opts.min}, ${opts.max}]`
    );
  }
  return value;
}

export function parseNonNegativeBigIntEnv(
  env: EnvMap,
  name: string,
  fallback: bigint
): bigint {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') {
    if (fallback < 0n) throw new Error(`Invalid default for ${name}`);
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Environment variable ${name} must be a non-negative integer`);
  }
  return BigInt(trimmed);
}

export function parseUrlEnv(
  env: EnvMap,
  name: string,
  fallback?: string,
  opts: { allowHttp?: boolean } = {}
): string {
  const raw = env[name];
  let value: string;
  if (raw === undefined || raw.trim() === '') {
    if (fallback === undefined) throw new Error(`Missing required environment variable: ${name}`);
    value = fallback;
  } else {
    value = raw.trim();
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`Environment variable ${name} must be a valid URL`);
  }
  if (url.username || url.password) {
    throw new Error(`Environment variable ${name} must not contain embedded credentials`);
  }
  const loopback =
    url.hostname === 'localhost' ||
    url.hostname === '127.0.0.1' ||
    url.hostname === '::1' ||
    url.hostname === '[::1]';
  const allowHttp = opts.allowHttp ?? true;
  if (url.protocol !== 'https:' && !(allowHttp && url.protocol === 'http:' && loopback)) {
    throw new Error(`Environment variable ${name} must be an HTTPS URL`);
  }
  return url.toString().replace(/\/$/, '');
}

export function parseWadDecimalEnv(
  env: EnvMap,
  name: string,
  fallback: string,
  opts: { allowZero?: boolean } = {}
): bigint {
  const raw = optionalEnv(env, name, fallback);
  if (opts.allowZero) return parseDecimalToWad(raw, name);
  return parsePositiveDecimalToWad(raw, name);
}

export function parseTonToNanoEnv(env: EnvMap, name: string, fallback: string): bigint {
  const raw = optionalEnv(env, name, fallback);
  const wad = parseDecimalToWad(raw, name);
  // 1 TON = 10^9 nanoTON; WAD has 18 decimals => divide by 10^9.
  if (wad % 1_000_000_000n !== 0n) {
    throw new Error(`Environment variable ${name} has more than 9 decimal places`);
  }
  return wad / 1_000_000_000n;
}

export function parseHostEnv(env: EnvMap, defaultHost = '127.0.0.1'): string {
  const host = optionalEnv(env, 'HOST', defaultHost);
  if (!/^[A-Za-z0-9.:_-]{1,255}$/.test(host)) {
    throw new Error('Environment variable HOST is invalid');
  }
  return host;
}

export function parsePortEnv(env: EnvMap, defaultPort = 8080): number {
  return parseIntegerEnv(env, 'PORT', defaultPort, { min: 1, max: 65535 });
}
