/**
 * Minimal browser Buffer shim for `@ton/core` in strict-CSP pages.
 *
 * `@ton/core` expects a global `Buffer` with a handful of static helpers and
 * instance methods. Vite does not polyfill Node globals, so this module
 * installs a compact, dependency-free Uint8Array subclass only when no global
 * Buffer already exists (Node, or a browser with a polyfill, is untouched).
 */

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function decodeBase64(input: string): Uint8Array {
  const normalized = input
    .replace(/[\r\n\t ]+/g, '')
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .replace(/=+$/g, '');
  // Node `Buffer.from(str, 'base64')` ignores characters outside the alphabet.
  let cleaned = '';
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i];
    if (B64.indexOf(ch) >= 0) cleaned += ch;
  }
  if (cleaned.length === 0) return new Uint8Array(0);
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < cleaned.length; i++) {
    const idx = B64.indexOf(cleaned[i]);
    acc = ((acc << 6) | idx) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

function encodeBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    out += B64[b0 >> 2];
    out += B64[((b0 & 0x03) << 4) | (b1 >> 4)];
    out += has1 ? B64[((b1 & 0x0f) << 2) | (b2 >> 6)] : '=';
    out += has2 ? B64[b2 & 0x3f] : '=';
  }
  return out;
}

function hexValue(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

function decodeHex(input: string): Uint8Array {
  const len = input.length >> 1;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    const hi = hexValue(input.charCodeAt(i * 2));
    const lo = hexValue(input.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) return out.subarray(0, i);
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function encodeUtf8(input: string): Uint8Array {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(input);
  }
  const out: number[] = [];
  for (let i = 0; i < input.length; i++) {
    let c = input.charCodeAt(i);
    if (c < 0x80) {
      out.push(c);
    } else if (c < 0x800) {
      out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < input.length) {
      const next = input.charCodeAt(++i);
      c = 0x10000 + ((c & 0x3ff) << 10) + (next & 0x3ff);
      out.push(
        0xf0 | (c >> 18),
        0x80 | ((c >> 12) & 0x3f),
        0x80 | ((c >> 6) & 0x3f),
        0x80 | (c & 0x3f)
      );
    } else {
      out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return Uint8Array.from(out);
}

function decodeUtf8(bytes: Uint8Array): string {
  if (typeof TextDecoder !== 'undefined') {
    return new TextDecoder('utf-8').decode(bytes);
  }
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

function utf8String(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

function asUint8(value: unknown, label: string): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    const view = value as ArrayBufferView;
    return new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
  }
  throw new TypeError(`${label} must be a Uint8Array or ArrayBuffer`);
}

function normalizeSliceIndex(
  value: number | undefined,
  length: number,
  fallback: number
): number {
  if (value === undefined) return fallback;
  let n = Math.trunc(Number(value));
  if (!Number.isFinite(n)) n = 0;
  if (n < 0) return Math.max(length + n, 0);
  return Math.min(n, length);
}

function assertUintValue(value: number, max: number, name: string): void {
  if (
    typeof value !== 'number' ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < 0 ||
    value > max
  ) {
    throw new RangeError(
      `The value of "${name}" is out of range. It must be >= 0 and <= ${max}. Received ${String(value)}`
    );
  }
}

function assertIntValue(value: number, min: number, max: number, name: string): void {
  if (
    typeof value !== 'number' ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new RangeError(
      `The value of "${name}" is out of range. It must be >= ${min} and <= ${max}. Received ${String(value)}`
    );
  }
}

export type BrowserBuffer = Uint8Array & {
  toString(encoding?: string, start?: number, end?: number): string;
  equals(other: Uint8Array): boolean;
  compare(other: Uint8Array): number;
  copy(target: Uint8Array, targetStart?: number, start?: number, end?: number): number;
  readUInt8(offset?: number): number;
  readInt8(offset?: number): number;
  readUInt16BE(offset?: number): number;
  readUInt16LE(offset?: number): number;
  readUInt32BE(offset?: number): number;
  readInt32BE(offset?: number): number;
  readUInt32LE(offset?: number): number;
  readUIntBE(offset: number, byteLength: number): number;
  readUIntLE(offset: number, byteLength: number): number;
  readBigUInt64BE(offset?: number): bigint;
  readBigUInt64LE(offset?: number): bigint;
  writeUInt8(value: number, offset?: number): number;
  writeInt8(value: number, offset?: number): number;
  writeUInt16BE(value: number, offset?: number): number;
  writeUInt16LE(value: number, offset?: number): number;
  writeUInt32BE(value: number, offset?: number): number;
  writeInt32BE(value: number, offset?: number): number;
  writeUInt32LE(value: number, offset?: number): number;
  writeInt32LE(value: number, offset?: number): number;
  writeBigUInt64BE(value: bigint | number, offset?: number): number;
  writeBigUInt64LE(value: bigint | number, offset?: number): number;
  writeUIntBE(value: number, offset: number, byteLength: number): number;
  writeUIntLE(value: number, offset: number, byteLength: number): number;
};

export interface BrowserBufferConstructor {
  new (length: number): BrowserBuffer;
  new (array: ArrayLike<number>): BrowserBuffer;
  new (buffer: ArrayBufferLike, byteOffset?: number, length?: number): BrowserBuffer;
  alloc(size: number, fill?: number | string | Uint8Array, encoding?: string): BrowserBuffer;
  allocUnsafe(size: number): BrowserBuffer;
  byteLength(value: unknown, encoding?: string): number;
  from(value: unknown, encodingOrOffset?: string | number, length?: number): BrowserBuffer;
  concat(list: readonly Uint8Array[], totalLength?: number): BrowserBuffer;
  isBuffer(value: unknown): value is BrowserBuffer;
}

class BrowserBufferImpl extends Uint8Array {
  constructor(length: number);
  constructor(array: ArrayLike<number>);
  constructor(buffer: ArrayBufferLike, byteOffset?: number, length?: number);
  constructor(
    value: number | ArrayLike<number> | ArrayBufferLike,
    byteOffset?: number,
    length?: number
  ) {
    if (typeof value === 'number') {
      super(value);
    } else if (value instanceof ArrayBuffer) {
      super(value, byteOffset ?? 0, length);
    } else {
      super(value as ArrayLike<number>);
    }
  }

  toString(encoding = 'utf8', start = 0, end = this.length): string {
    const s = Math.max(0, Math.min(this.length, Math.trunc(start) || 0));
    const e = Math.max(s, Math.min(this.length, end === undefined ? this.length : Math.trunc(end) || 0));
    const view = this.subarray(s, e);
    const enc = String(encoding).toLowerCase();
    if (enc === 'hex') {
      let out = '';
      for (let i = 0; i < view.length; i++) out += view[i].toString(16).padStart(2, '0');
      return out;
    }
    if (enc === 'base64') return encodeBase64(view);
    if (enc === 'base64url') {
      return encodeBase64(view).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }
    if (enc === 'utf8' || enc === 'utf-8') return decodeUtf8(view);
    if (enc === 'ascii' || enc === 'latin1' || enc === 'binary') return utf8String(view);
    throw new TypeError(`Unknown encoding: ${encoding}`);
  }

  equals(other: Uint8Array): boolean {
    if (!(other instanceof Uint8Array)) return false;
    if (this.length !== other.length) return false;
    for (let i = 0; i < this.length; i++) {
      if (this[i] !== other[i]) return false;
    }
    return true;
  }

  compare(other: Uint8Array): number {
    const len = Math.min(this.length, other.length);
    for (let i = 0; i < len; i++) {
      if (this[i] !== other[i]) return this[i] < other[i] ? -1 : 1;
    }
    if (this.length === other.length) return 0;
    return this.length < other.length ? -1 : 1;
  }

  copy(target: Uint8Array, targetStart = 0, start = 0, end: number = this.length): number {
    if (
      typeof targetStart !== 'number' ||
      !Number.isInteger(targetStart) ||
      targetStart < 0 ||
      targetStart > target.length
    ) {
      throw new RangeError('targetStart out of range');
    }
    if (
      typeof start !== 'number' ||
      !Number.isInteger(start) ||
      start < 0 ||
      start > this.length
    ) {
      throw new RangeError('sourceStart out of range');
    }
    if (
      typeof end !== 'number' ||
      !Number.isInteger(end) ||
      end < 0
    ) {
      throw new RangeError('sourceEnd out of range');
    }
    const e = Math.min(end, this.length);
    const count = Math.max(0, Math.min(e - start, target.length - targetStart));
    for (let i = 0; i < count; i++) target[targetStart + i] = this[start + i];
    return count;
  }

  subarray(start?: number, end?: number): BrowserBufferImpl {
    const s = normalizeSliceIndex(start, this.length, 0);
    const e = normalizeSliceIndex(end, this.length, this.length);
    const count = Math.max(0, e - s);
    return new BrowserBufferImpl(this.buffer, this.byteOffset + s, count);
  }

  slice(start?: number, end?: number): BrowserBufferImpl {
    return this.subarray(start, end);
  }

  private assertRange(offset: number, size: number): void {
    if (!Number.isInteger(offset) || offset < 0 || offset + size > this.length) {
      throw new RangeError('Index out of range');
    }
  }

  readUInt8(offset = 0): number {
    this.assertRange(offset, 1);
    return this[offset];
  }

  readInt8(offset = 0): number {
    const v = this.readUInt8(offset);
    return v & 0x80 ? v - 0x100 : v;
  }

  readUInt16BE(offset = 0): number {
    this.assertRange(offset, 2);
    return (this[offset] << 8) | this[offset + 1];
  }

  readUInt16LE(offset = 0): number {
    this.assertRange(offset, 2);
    return this[offset] | (this[offset + 1] << 8);
  }

  readUInt32BE(offset = 0): number {
    this.assertRange(offset, 4);
    return (
      ((this[offset] << 24) | (this[offset + 1] << 16) | (this[offset + 2] << 8) | this[offset + 3]) >>>
      0
    );
  }

  readInt32BE(offset = 0): number {
    return this.readUInt32BE(offset) | 0;
  }

  readUInt32LE(offset = 0): number {
    this.assertRange(offset, 4);
    return (
      (this[offset] | (this[offset + 1] << 8) | (this[offset + 2] << 16) | (this[offset + 3] << 24)) >>>
      0
    );
  }

  readUIntBE(offset: number, byteLength: number): number {
    if (!Number.isInteger(byteLength) || byteLength < 1 || byteLength > 6) {
      throw new RangeError('byteLength must be in [1, 6]');
    }
    this.assertRange(offset, byteLength);
    let out = 0;
    for (let i = 0; i < byteLength; i++) out = out * 256 + this[offset + i];
    return out;
  }

  readUIntLE(offset: number, byteLength: number): number {
    if (!Number.isInteger(byteLength) || byteLength < 1 || byteLength > 6) {
      throw new RangeError('byteLength must be in [1, 6]');
    }
    this.assertRange(offset, byteLength);
    let out = 0;
    for (let i = byteLength - 1; i >= 0; i--) out = out * 256 + this[offset + i];
    return out;
  }

  readBigUInt64BE(offset = 0): bigint {
    this.assertRange(offset, 8);
    let out = 0n;
    for (let i = 0; i < 8; i++) out = (out << 8n) | BigInt(this[offset + i]);
    return out;
  }

  readBigUInt64LE(offset = 0): bigint {
    this.assertRange(offset, 8);
    let out = 0n;
    for (let i = 7; i >= 0; i--) out = (out << 8n) | BigInt(this[offset + i]);
    return out;
  }

  writeUInt8(value: number, offset = 0): number {
    assertUintValue(value, 0xff, 'value');
    this.assertRange(offset, 1);
    this[offset] = value & 0xff;
    return offset + 1;
  }

  writeInt8(value: number, offset = 0): number {
    assertIntValue(value, -0x80, 0x7f, 'value');
    this.assertRange(offset, 1);
    this[offset] = value & 0xff;
    return offset + 1;
  }

  writeUInt16BE(value: number, offset = 0): number {
    assertUintValue(value, 0xffff, 'value');
    this.assertRange(offset, 2);
    this[offset] = (value >>> 8) & 0xff;
    this[offset + 1] = value & 0xff;
    return offset + 2;
  }

  writeUInt16LE(value: number, offset = 0): number {
    assertUintValue(value, 0xffff, 'value');
    this.assertRange(offset, 2);
    this[offset] = value & 0xff;
    this[offset + 1] = (value >>> 8) & 0xff;
    return offset + 2;
  }

  writeUInt32BE(value: number, offset = 0): number {
    assertUintValue(value, 0xffffffff, 'value');
    this.assertRange(offset, 4);
    this[offset] = (value >>> 24) & 0xff;
    this[offset + 1] = (value >>> 16) & 0xff;
    this[offset + 2] = (value >>> 8) & 0xff;
    this[offset + 3] = value & 0xff;
    return offset + 4;
  }

  writeInt32BE(value: number, offset = 0): number {
    assertIntValue(value, -0x80000000, 0x7fffffff, 'value');
    this.assertRange(offset, 4);
    this[offset] = (value >>> 24) & 0xff;
    this[offset + 1] = (value >>> 16) & 0xff;
    this[offset + 2] = (value >>> 8) & 0xff;
    this[offset + 3] = value & 0xff;
    return offset + 4;
  }

  writeUInt32LE(value: number, offset = 0): number {
    assertUintValue(value, 0xffffffff, 'value');
    this.assertRange(offset, 4);
    this[offset] = value & 0xff;
    this[offset + 1] = (value >>> 8) & 0xff;
    this[offset + 2] = (value >>> 16) & 0xff;
    this[offset + 3] = (value >>> 24) & 0xff;
    return offset + 4;
  }

  writeInt32LE(value: number, offset = 0): number {
    assertIntValue(value, -0x80000000, 0x7fffffff, 'value');
    this.assertRange(offset, 4);
    this[offset] = value & 0xff;
    this[offset + 1] = (value >>> 8) & 0xff;
    this[offset + 2] = (value >>> 16) & 0xff;
    this[offset + 3] = (value >>> 24) & 0xff;
    return offset + 4;
  }

  writeBigUInt64BE(value: bigint | number, offset = 0): number {
    this.assertRange(offset, 8);
    let v = typeof value === 'bigint' ? value : BigInt(Math.trunc(value));
    if (v < 0n || v > 0xffffffffffffffffn) throw new RangeError('Value out of range for uint64');
    for (let i = 7; i >= 0; i--) {
      this[offset + i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return offset + 8;
  }

  writeBigUInt64LE(value: bigint | number, offset = 0): number {
    this.assertRange(offset, 8);
    let v = typeof value === 'bigint' ? value : BigInt(Math.trunc(value));
    if (v < 0n || v > 0xffffffffffffffffn) throw new RangeError('Value out of range for uint64');
    for (let i = 0; i < 8; i++) {
      this[offset + i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return offset + 8;
  }

  writeUIntBE(value: number, offset: number, byteLength: number): number {
    if (!Number.isInteger(byteLength) || byteLength < 1 || byteLength > 6) {
      throw new RangeError('byteLength must be in [1, 6]');
    }
    this.assertRange(offset, byteLength);
    const max = Math.pow(256, byteLength) - 1;
    assertUintValue(value, max, 'value');
    let v = value;
    for (let i = byteLength - 1; i >= 0; i--) {
      this[offset + i] = v % 256;
      v = Math.floor(v / 256);
    }
    return offset + byteLength;
  }

  writeUIntLE(value: number, offset: number, byteLength: number): number {
    if (!Number.isInteger(byteLength) || byteLength < 1 || byteLength > 6) {
      throw new RangeError('byteLength must be in [1, 6]');
    }
    this.assertRange(offset, byteLength);
    const max = Math.pow(256, byteLength) - 1;
    assertUintValue(value, max, 'value');
    let v = value;
    for (let i = 0; i < byteLength; i++) {
      this[offset + i] = v % 256;
      v = Math.floor(v / 256);
    }
    return offset + byteLength;
  }
}

type BrowserBufferStatics = BrowserBufferConstructor;

const BufferCtor = BrowserBufferImpl as unknown as BrowserBufferStatics;

function bufferFrom(
  value: unknown,
  encodingOrOffset?: string | number,
  length?: number
): BrowserBuffer {
  if (typeof value === 'string') {
    const enc = typeof encodingOrOffset === 'string' ? encodingOrOffset.toLowerCase() : 'utf8';
    if (enc === 'hex') return new BrowserBufferImpl(decodeHex(value)) as BrowserBuffer;
    if (enc === 'base64' || enc === 'base64url') {
      return new BrowserBufferImpl(decodeBase64(value)) as BrowserBuffer;
    }
    if (enc === 'ascii' || enc === 'latin1' || enc === 'binary') {
      const out = new BrowserBufferImpl(value.length);
      for (let i = 0; i < value.length; i++) out[i] = value.charCodeAt(i) & 0xff;
      return out as BrowserBuffer;
    }
    if (enc === 'utf8' || enc === 'utf-8') {
      return new BrowserBufferImpl(encodeUtf8(value)) as BrowserBuffer;
    }
    throw new TypeError(`Unknown encoding: ${String(encodingOrOffset)}`);
  }
  if (value instanceof ArrayBuffer) {
    return new BrowserBufferImpl(
      value,
      typeof encodingOrOffset === 'number' ? encodingOrOffset : 0,
      length
    ) as BrowserBuffer;
  }
  if (value instanceof Uint8Array) {
    return new BrowserBufferImpl(value) as BrowserBuffer;
  }
  if (ArrayBuffer.isView(value)) {
    const view = value as ArrayBufferView;
    return new BrowserBufferImpl(
      new Uint8Array(view.buffer, view.byteOffset, view.byteLength)
    ) as BrowserBuffer;
  }
  if (Array.isArray(value)) {
    return new BrowserBufferImpl(value) as BrowserBuffer;
  }
  throw new TypeError('Unsupported Buffer.from input');
}

BufferCtor.isBuffer = (value: unknown): value is BrowserBuffer => value instanceof BrowserBufferImpl;

BufferCtor.alloc = (
  size: number,
  fill?: number | string | Uint8Array,
  encoding?: string
): BrowserBuffer => {
  if (typeof size !== 'number' || !Number.isFinite(size) || size < 0) {
    throw new RangeError('Invalid buffer size');
  }
  const n = Math.trunc(size);
  const out = new BrowserBufferImpl(n);
  if (fill === undefined) return out as BrowserBuffer;
  if (typeof fill === 'number') {
    out.fill(fill & 0xff);
    return out as BrowserBuffer;
  }
  const fillBytes =
    typeof fill === 'string' ? bufferFrom(fill, encoding ?? 'utf8') : asUint8(fill, 'fill');
  if (fillBytes.length === 0) return out as BrowserBuffer;
  for (let i = 0; i < n; i++) out[i] = fillBytes[i % fillBytes.length];
  return out as BrowserBuffer;
};

BufferCtor.from = bufferFrom;

BufferCtor.byteLength = (value: unknown, encoding?: string): number => {
  if (typeof value === 'string') {
    const enc = (encoding ?? 'utf8').toLowerCase();
    if (enc === 'hex') {
      const match = value.match(/^[0-9a-fA-F]*/);
      return Math.floor((match ? match[0].length : 0) / 2);
    }
    if (enc === 'base64' || enc === 'base64url') return decodeBase64(value).length;
    if (enc === 'ascii' || enc === 'latin1' || enc === 'binary') return value.length;
    return encodeUtf8(value).length;
  }
  if (value instanceof Uint8Array) return value.byteLength;
  if (value instanceof ArrayBuffer) return value.byteLength;
  if (ArrayBuffer.isView(value)) return (value as ArrayBufferView).byteLength;
  throw new TypeError('Buffer.byteLength expects a string, Uint8Array or ArrayBuffer');
};

BufferCtor.allocUnsafe = (size: number): BrowserBuffer => BufferCtor.alloc(size);

BufferCtor.concat = (list: readonly Uint8Array[], totalLength?: number): BrowserBuffer => {
  let total = 0;
  for (const item of list) total += item.length;
  const out = new BrowserBufferImpl(totalLength ?? total);
  let offset = 0;
  for (const item of list) {
    if (offset >= out.length) break;
    const take = Math.min(item.length, out.length - offset);
    for (let i = 0; i < take; i++) out[offset + i] = item[i];
    offset += take;
  }
  return out as BrowserBuffer;
};

// Static helpers are already inherited at runtime (e.g. `of`, `from`) but the
// explicit assignment above guarantees browser parity for the ones @ton/core
// uses (`alloc`, `from`, `concat`, `isBuffer`).
export const BrowserBuffer: BrowserBufferConstructor = BufferCtor;

export function installBufferShim(): void {
  const g = globalThis as unknown as { Buffer?: unknown };
  if (typeof g.Buffer === 'undefined') {
    g.Buffer = BrowserBuffer;
  }
}

installBufferShim();
