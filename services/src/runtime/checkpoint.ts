/**
 * Crash-safe JSON checkpoint persistence with BigInt roundtrip support.
 *
 * Write path: temp file in same directory -> fsync file -> atomic rename ->
 * best-effort directory fsync. If anything fails, the previous checkpoint is
 * preserved and the temporary file is cleaned up.
 */
import { randomBytes } from 'crypto';
import * as fs from 'fs/promises';
import * as path from 'path';

export const BIGINT_TAG = '__aegis_bigint_v1__';

export function stringifyJsonBigInt(value: unknown, pretty = true): string {
  return JSON.stringify(
    value,
    (_key, v: unknown) => {
      if (typeof v === 'bigint') {
        return { [BIGINT_TAG]: v.toString() };
      }
      if (typeof v === 'number' && !Number.isFinite(v)) {
        throw new Error('Cannot serialize non-finite number to checkpoint JSON');
      }
      return v;
    },
    pretty ? 2 : undefined
  );
}

export function parseJsonBigInt(text: string): unknown {
  return JSON.parse(text, (_key, v: unknown) => {
    if (
      v !== null &&
      typeof v === 'object' &&
      !Array.isArray(v) &&
      Object.keys(v as Record<string, unknown>).length === 1 &&
      typeof (v as Record<string, unknown>)[BIGINT_TAG] === 'string'
    ) {
      const raw = (v as Record<string, unknown>)[BIGINT_TAG] as string;
      if (!/^-?\d+$/.test(raw)) {
        throw new Error('Invalid tagged bigint in checkpoint JSON');
      }
      return BigInt(raw);
    }
    return v;
  });
}

export interface AtomicWriteOptions {
  pretty?: boolean;
  mode?: number;
}

export async function writeJsonAtomic(
  filePath: string,
  value: unknown,
  opts: AtomicWriteOptions = {}
): Promise<void> {
  if (!filePath || typeof filePath !== 'string') {
    throw new Error('writeJsonAtomic requires a file path');
  }
  // Serialize before touching the filesystem so serialization errors (e.g.
  // circular structures) leave the existing checkpoint untouched.
  const json = stringifyJsonBigInt(value, opts.pretty ?? true) + '\n';
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true });

  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${Date.now()}.${randomBytes(6).toString('hex')}.tmp`
  );
  const mode = opts.mode ?? 0o600;
  let handle: fs.FileHandle | null = null;
  try {
    handle = await fs.open(tmpPath, 'wx', mode);
    await handle.writeFile(json, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;
    await fs.rename(tmpPath, filePath);
  } catch (err) {
    if (handle) {
      try {
        await handle.close();
      } catch {
        // ignore close error while preserving original error
      }
    }
    try {
      await fs.unlink(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }

  // Best-effort directory fsync so the rename is durable across power loss.
  try {
    const dirHandle = await fs.open(dir, 'r');
    try {
      await dirHandle.sync();
    } finally {
      await dirHandle.close();
    }
  } catch {
    // Directory fsync is not supported on every platform/filesystem.
  }
}

export async function readJsonFile<T>(filePath: string): Promise<T | null> {
  let text: string;
  try {
    text = await fs.readFile(filePath, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
  try {
    return parseJsonBigInt(text) as T;
  } catch (err) {
    throw new Error(
      `Malformed checkpoint JSON at ${filePath}: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

export class CheckpointStore<T> {
  constructor(readonly filePath: string) {}

  async load(): Promise<T | null> {
    return readJsonFile<T>(this.filePath);
  }

  async save(value: T): Promise<void> {
    await writeJsonAtomic(this.filePath, value, { pretty: true, mode: 0o600 });
  }

  async loadOrDefault(factory: () => T): Promise<T> {
    const loaded = await this.load();
    return loaded === null ? factory() : loaded;
  }
}
