/**
 * Aegis TON-PQ — TMA encrypted post-quantum keystore + one-time leaf guard.
 *
 * Security properties:
 *   - WebCrypto AES-256-GCM with PBKDF2-SHA256 (310,000 iterations)
 *   - Fresh random 16-byte salt and 12-byte IV on every encryption
 *   - Fixed AAD domain-separates the keystore envelope version
 *   - Strict versioned schema validation on import/export
 *   - Only ciphertext envelopes are ever acceptable to storage helpers;
 *     plaintext master seed / pkSeed are never written to localStorage,
 *     sessionStorage or IndexedDB
 *   - Four-device WOTS+C leaf tracker enforces strict per-slot monotonic
 *     offsets matching on-chain `consumeFourSlotLeaf` slot splitting
 *     (slot = leafIdx >> (height - 2), global leafIdx = slot * 2^(height-2) + offset)
 *     and persists consumed offsets before returning them, refusing all reuse.
 */

export const KEYSTORE_VERSION = 1 as const;
export const KEYSTORE_KDF_ITERATIONS = 310_000;
export const KEYSTORE_AAD = 'aegis-ton-pq:pq-keystore:v1';
export const KEYSTORE_STORAGE_KEY = 'aegis.pq.keystore.v1';
export const LEAF_TRACKER_STORAGE_KEY = 'aegis.pq.leaf-tracker.v1';
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const ED25519_LIKE_MAX_PASSWORD_LEN = 1024;

export interface PqMasterSecretV1 {
  version: 1;
  xmssHeight: number; // 2..16
  networkId: number; // int32
  masterSeedHex: string; // 32-byte hex
  pkSeedHex: string; // 32-byte hex
  xmssRootHex: string; // 32-byte hex public root
  tep911BackupHashHex: string | null; // 32-byte hex or null
}

export interface EncryptedKeystoreV1 {
  version: 1;
  kdf: {
    name: 'PBKDF2';
    hash: 'SHA-256';
    iterations: 310000;
    saltB64: string;
  };
  cipher: {
    name: 'AES-256-GCM';
    ivB64: string;
    ciphertextB64: string;
  };
}

export type EncryptedKeystore = EncryptedKeystoreV1;

// ============================================================
// Strict schema validation
// ============================================================

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function assertExactKeys(obj: Record<string, unknown>, allowed: string[], label: string): void {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) throw new Error(`${label}: unexpected field ${k}`);
  }
  for (const k of allowed) {
    if (!(k in obj)) throw new Error(`${label}: missing field ${k}`);
  }
}

function validateHex32(value: unknown, field: string): string {
  if (typeof value !== 'string' || !/^[0-9a-fA-F]{64}$/.test(value)) {
    throw new Error(`${field} must be a 32-byte hex string`);
  }
  return value;
}

export function validatePqMasterSecret(value: unknown): PqMasterSecretV1 {
  if (!isPlainObject(value)) throw new Error('Keystore payload must be an object');
  assertExactKeys(
    value,
    [
      'version',
      'xmssHeight',
      'networkId',
      'masterSeedHex',
      'pkSeedHex',
      'xmssRootHex',
      'tep911BackupHashHex',
    ],
    'Keystore payload'
  );
  if (value.version !== KEYSTORE_VERSION) {
    throw new Error(`Unsupported keystore payload version: ${String(value.version)}`);
  }
  if (
    typeof value.xmssHeight !== 'number' ||
    !Number.isInteger(value.xmssHeight) ||
    value.xmssHeight < 2 ||
    value.xmssHeight > 16
  ) {
    throw new Error('xmssHeight must be an integer in [2, 16]');
  }
  if (
    typeof value.networkId !== 'number' ||
    !Number.isInteger(value.networkId) ||
    value.networkId < -2147483648 ||
    value.networkId > 2147483647
  ) {
    throw new Error('networkId must be an int32');
  }
  const masterSeedHex = validateHex32(value.masterSeedHex, 'masterSeedHex');
  const pkSeedHex = validateHex32(value.pkSeedHex, 'pkSeedHex');
  const xmssRootHex = validateHex32(value.xmssRootHex, 'xmssRootHex');
  let tep911BackupHashHex: string | null;
  if (value.tep911BackupHashHex === null) {
    tep911BackupHashHex = null;
  } else {
    tep911BackupHashHex = validateHex32(
      value.tep911BackupHashHex,
      'tep911BackupHashHex'
    );
  }
  return {
    version: 1,
    xmssHeight: value.xmssHeight,
    networkId: value.networkId,
    masterSeedHex,
    pkSeedHex,
    xmssRootHex,
    tep911BackupHashHex,
  };
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(value: unknown, field: string): Uint8Array {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`${field} must be a non-empty base64 string`);
  }
  if (value.length > 16_384 || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
    throw new Error(`${field} is not valid base64`);
  }
  let bin: string;
  try {
    bin = atob(value);
  } catch {
    throw new Error(`${field} is not valid base64`);
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (bytesToBase64(out) !== value) {
    throw new Error(`${field} is not canonical base64`);
  }
  return out;
}

export function validateEncryptedKeystore(value: unknown): EncryptedKeystoreV1 {
  if (!isPlainObject(value)) throw new Error('Encrypted keystore must be an object');
  assertExactKeys(value, ['version', 'kdf', 'cipher'], 'Encrypted keystore');
  if (value.version !== KEYSTORE_VERSION) {
    throw new Error(`Unsupported keystore version: ${String(value.version)}`);
  }
  if (!isPlainObject(value.kdf)) throw new Error('Encrypted keystore missing kdf');
  assertExactKeys(value.kdf, ['name', 'hash', 'iterations', 'saltB64'], 'Keystore kdf');
  if (value.kdf.name !== 'PBKDF2' || value.kdf.hash !== 'SHA-256') {
    throw new Error('Keystore kdf must be PBKDF2-SHA256');
  }
  if (value.kdf.iterations !== KEYSTORE_KDF_ITERATIONS) {
    throw new Error(`Keystore kdf iterations must be exactly ${KEYSTORE_KDF_ITERATIONS}`);
  }
  const salt = base64ToBytes(value.kdf.saltB64, 'kdf.saltB64');
  if (salt.length !== SALT_BYTES) {
    throw new Error(`Keystore salt must be ${SALT_BYTES} bytes`);
  }
  if (!isPlainObject(value.cipher)) throw new Error('Encrypted keystore missing cipher');
  assertExactKeys(
    value.cipher,
    ['name', 'ivB64', 'ciphertextB64'],
    'Keystore cipher'
  );
  if (value.cipher.name !== 'AES-256-GCM') {
    throw new Error('Keystore cipher must be AES-256-GCM');
  }
  const iv = base64ToBytes(value.cipher.ivB64, 'cipher.ivB64');
  if (iv.length !== IV_BYTES) throw new Error(`Keystore IV must be ${IV_BYTES} bytes`);
  const ct = base64ToBytes(value.cipher.ciphertextB64, 'cipher.ciphertextB64');
  if (ct.length < 16 || ct.length > 8192) {
    throw new Error('Keystore ciphertext length is invalid');
  }
  return value as unknown as EncryptedKeystoreV1;
}

// ============================================================
// WebCrypto PBKDF2 + AES-256-GCM
// ============================================================

function getSubtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error('WebCrypto subtle API is unavailable in this environment');
  }
  return c.subtle;
}

function getRandomBytes(length: number): Uint8Array {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== 'function') {
    throw new Error('WebCrypto getRandomValues is unavailable in this environment');
  }
  const out = new Uint8Array(length);
  c.getRandomValues(out);
  return out;
}

function validatePassword(password: unknown): string {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Keystore password must be a non-empty string');
  }
  if (password.length > ED25519_LIKE_MAX_PASSWORD_LEN) {
    throw new Error('Keystore password is too long');
  }
  return password;
}

export type PqPassphraseInput = string | CryptoKey;

export function isPqPassphraseKey(value: unknown): value is CryptoKey {
  if (typeof value !== 'object' || value === null) return false;
  try {
    let isCryptoKeyBrand = false;
    if (typeof CryptoKey === 'function') {
      isCryptoKeyBrand = value instanceof CryptoKey;
    } else if (!Object.prototype.hasOwnProperty.call(value, Symbol.toStringTag)) {
      isCryptoKeyBrand = Object.prototype.toString.call(value) === '[object CryptoKey]';
    }
    if (!isCryptoKeyBrand) return false;
    const candidate = value as {
      type?: unknown;
      extractable?: unknown;
      algorithm?: { name?: unknown } | null;
      usages?: unknown;
    };
    return (
      candidate.type === 'secret' &&
      candidate.extractable === false &&
      candidate.algorithm?.name === 'PBKDF2' &&
      Array.isArray(candidate.usages) &&
      candidate.usages.includes('deriveKey')
    );
  } catch {
    return false;
  }
}

function validatePassphraseInput(passphrase: unknown): PqPassphraseInput {
  if (typeof passphrase === 'string') return validatePassword(passphrase);
  if (isPqPassphraseKey(passphrase)) return passphrase;
  throw new TypeError(
    'Keystore passphrase must be a non-empty string or a non-extractable PBKDF2 CryptoKey'
  );
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function importAegisPqPassphraseKey(password: string): Promise<CryptoKey> {
  const pw = validatePassword(password);
  const subtle = getSubtle();
  const passwordBytes = new TextEncoder().encode(pw);
  const passwordBuffer = toArrayBuffer(passwordBytes);
  try {
    return await subtle.importKey(
      'raw',
      passwordBuffer,
      'PBKDF2',
      false,
      ['deriveKey']
    );
  } finally {
    // Never leave the UTF-8 passphrase copy in the heap after PBKDF2 import.
    passwordBytes.fill(0);
    new Uint8Array(passwordBuffer).fill(0);
  }
}

async function deriveAesKey(
  password: PqPassphraseInput,
  salt: Uint8Array,
  usage: KeyUsage
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const validated = validatePassphraseInput(password);
  const baseKey =
    typeof validated === 'string'
      ? await importAegisPqPassphraseKey(validated)
      : validated;
  const saltBuffer = toArrayBuffer(salt);
  try {
    return await subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBuffer,
        iterations: KEYSTORE_KDF_ITERATIONS,
        hash: 'SHA-256',
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      [usage]
    );
  } finally {
    new Uint8Array(saltBuffer).fill(0);
  }
}

export async function encryptKeystore(
  secret: PqMasterSecretV1,
  password: string
): Promise<EncryptedKeystoreV1> {
  const validated = validatePqMasterSecret(secret);
  const pw = validatePassword(password);
  const subtle = getSubtle();
  const salt = getRandomBytes(SALT_BYTES);
  const iv = getRandomBytes(IV_BYTES);
  const key = await deriveAesKey(pw, salt, 'encrypt');
  const plaintext = new TextEncoder().encode(JSON.stringify(validated));
  const aadBytes = new TextEncoder().encode(KEYSTORE_AAD);
  const aad = toArrayBuffer(aadBytes);
  const plainBuf = toArrayBuffer(plaintext);
  try {
    const ct = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: aad,
        tagLength: 128,
      },
      key,
      plainBuf
    );
    return {
      version: 1,
      kdf: {
        name: 'PBKDF2',
        hash: 'SHA-256',
        iterations: 310000,
        saltB64: bytesToBase64(salt),
      },
      cipher: {
        name: 'AES-256-GCM',
        ivB64: bytesToBase64(iv),
        ciphertextB64: bytesToBase64(new Uint8Array(ct)),
      },
    };
  } finally {
    plaintext.fill(0);
    new Uint8Array(plainBuf).fill(0);
    aadBytes.fill(0);
    new Uint8Array(aad).fill(0);
  }
}

export async function decryptKeystore(
  envelope: EncryptedKeystoreV1,
  password: string
): Promise<PqMasterSecretV1> {
  const env = validateEncryptedKeystore(envelope);
  const pw = validatePassword(password);
  const subtle = getSubtle();
  const salt = base64ToBytes(env.kdf.saltB64, 'kdf.saltB64');
  const iv = base64ToBytes(env.cipher.ivB64, 'cipher.ivB64');
  const ct = base64ToBytes(env.cipher.ciphertextB64, 'cipher.ciphertextB64');
  const key = await deriveAesKey(pw, salt, 'decrypt');
  const aadBytes = new TextEncoder().encode(KEYSTORE_AAD);
  const aad = toArrayBuffer(aadBytes);
  let plaintext: ArrayBuffer;
  try {
    try {
      plaintext = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(iv),
          additionalData: aad,
          tagLength: 128,
        },
        key,
        toArrayBuffer(ct)
      );
    } catch {
      throw new Error('Invalid password or corrupted keystore');
    }
    let parsed: unknown;
    const plaintextBytes = new Uint8Array(plaintext);
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(plaintextBytes);
      parsed = JSON.parse(text);
    } catch {
      throw new Error('Decrypted keystore payload is malformed');
    } finally {
      plaintextBytes.fill(0);
    }
    return validatePqMasterSecret(parsed);
  } finally {
    aadBytes.fill(0);
    new Uint8Array(aad).fill(0);
  }
}

export async function exportKeystoreJson(
  secret: PqMasterSecretV1,
  password: string
): Promise<string> {
  const envelope = await encryptKeystore(secret, password);
  return JSON.stringify(envelope, null, 2);
}

export async function importKeystoreJson(
  json: string,
  password: string
): Promise<PqMasterSecretV1> {
  if (typeof json !== 'string' || json.length === 0 || json.length > 32_768) {
    throw new Error('Keystore JSON must be a non-empty string under 32 KiB');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error('Malformed keystore JSON');
  }
  const envelope = validateEncryptedKeystore(parsed);
  return decryptKeystore(envelope, password);
}

// ============================================================
// Ciphertext-only storage vault
// ============================================================

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

const FORBIDDEN_PLAINTEXT_FIELDS = ['masterSeedHex', 'pkSeedHex'];

export class EncryptedKeystoreVault {
  constructor(
    private readonly storage: StorageLike,
    private readonly storageKey: string = KEYSTORE_STORAGE_KEY
  ) {}

  /** Persists ciphertext only; throws if any plaintext seed field is present. */
  saveEncrypted(envelope: EncryptedKeystoreV1): void {
    const validated = validateEncryptedKeystore(envelope);
    const serialized = JSON.stringify(validated);
    for (const field of FORBIDDEN_PLAINTEXT_FIELDS) {
      if (serialized.includes(field)) {
        throw new Error('Refusing to persist plaintext seed material');
      }
    }
    this.storage.setItem(this.storageKey, serialized);
  }

  loadEncrypted(): EncryptedKeystoreV1 | null {
    const raw = this.storage.getItem(this.storageKey);
    if (raw === null) return null;
    if (raw.length > 32_768) throw new Error('Stored keystore exceeds size cap');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new Error('Stored keystore JSON is corrupted');
    }
    return validateEncryptedKeystore(parsed);
  }

  clear(): void {
    this.storage.removeItem(this.storageKey);
    try {
      this.storage.removeItem(AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY);
    } catch {
      // Best-effort cleanup of the companion confirmation flag.
    }
  }

  async saveSecret(secret: PqMasterSecretV1, password: string): Promise<EncryptedKeystoreV1> {
    const envelope = await encryptKeystore(secret, password);
    this.saveEncrypted(envelope);
    return envelope;
  }

  async unlock(password: string): Promise<PqMasterSecretV1 | null> {
    const envelope = this.loadEncrypted();
    if (!envelope) return null;
    return decryptKeystore(envelope, password);
  }
}

// ============================================================
// Strict monotonic four-device WOTS+C leaf tracker
// ============================================================

export const FOUR_SLOT_TRACKER_VERSION = 1 as const;

export interface SlotLeafState {
  nextOffset: number;
  usedOffsets: number[];
}

export interface FourSlotLeafStateV1 {
  version: 1;
  height: number;
  slots: [SlotLeafState, SlotLeafState, SlotLeafState, SlotLeafState];
}

export class LeafReuseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LeafReuseError';
  }
}

export class LeafExhaustedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LeafExhaustedError';
  }
}

export class LeafStateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LeafStateError';
  }
}

function validateHeight(height: unknown): number {
  if (typeof height !== 'number' || !Number.isInteger(height) || height < 2 || height > 16) {
    throw new LeafStateError('XMSS height must be an integer in [2, 16]');
  }
  return height;
}

export function slotCapacityForHeight(height: number): number {
  return 1 << (validateHeight(height) - 2);
}

export function makeFourSlotLeafState(
  height: number,
  nextOffsets?: [number, number, number, number]
): FourSlotLeafStateV1 {
  const h = validateHeight(height);
  const capacity = 1 << (h - 2);
  const offsets = nextOffsets ?? [0, 0, 0, 0];
  if (!Array.isArray(offsets) || offsets.length !== 4) {
    throw new LeafStateError('nextOffsets must have 4 entries');
  }
  const slots = offsets.map((off, idx) => {
    if (!Number.isInteger(off) || off < 0 || off > capacity) {
      throw new LeafStateError(`Slot ${idx} nextOffset out of range`);
    }
    const usedOffsets = new Array<number>(off);
    for (let i = 0; i < off; i++) usedOffsets[i] = i;
    return { nextOffset: off, usedOffsets };
  }) as [SlotLeafState, SlotLeafState, SlotLeafState, SlotLeafState];
  return { version: 1, height: h, slots };
}

export function validateFourSlotLeafState(value: unknown): FourSlotLeafStateV1 {
  if (!isPlainObject(value)) throw new LeafStateError('Leaf tracker state must be an object');
  assertExactKeys(value, ['version', 'height', 'slots'], 'Leaf tracker state');
  if (value.version !== FOUR_SLOT_TRACKER_VERSION) {
    throw new LeafStateError(`Unsupported leaf tracker version: ${String(value.version)}`);
  }
  const height = validateHeight(value.height);
  const capacity = 1 << (height - 2);
  if (!Array.isArray(value.slots) || value.slots.length !== 4) {
    throw new LeafStateError('Leaf tracker requires exactly 4 slots');
  }
  const slots: SlotLeafState[] = [];
  for (let s = 0; s < 4; s++) {
    const raw = value.slots[s];
    if (!isPlainObject(raw)) throw new LeafStateError(`Slot ${s} state is invalid`);
    assertExactKeys(raw, ['nextOffset', 'usedOffsets'], `Slot ${s}`);
    const nextOffset = raw.nextOffset;
    if (
      typeof nextOffset !== 'number' ||
      !Number.isInteger(nextOffset) ||
      nextOffset < 0 ||
      nextOffset > capacity
    ) {
      throw new LeafStateError(`Slot ${s} nextOffset out of range`);
    }
    if (!Array.isArray(raw.usedOffsets) || raw.usedOffsets.length !== nextOffset) {
      throw new LeafStateError(`Slot ${s} usedOffsets is inconsistent with nextOffset`);
    }
    const used: number[] = [];
    for (let i = 0; i < nextOffset; i++) {
      if (raw.usedOffsets[i] !== i) {
        throw new LeafStateError(
          `Slot ${s} usedOffsets must be strictly monotonic (0..${nextOffset - 1})`
        );
      }
      used.push(i);
    }
    slots.push({ nextOffset, usedOffsets: used });
  }
  return {
    version: 1,
    height,
    slots: slots as [SlotLeafState, SlotLeafState, SlotLeafState, SlotLeafState],
  };
}

export interface FourSlotLeafTrackerOptions {
  height: number;
  storage?: StorageLike;
  storageKey?: string;
  initialState?: FourSlotLeafStateV1;
}

export interface ReservedLeaf {
  slot: number;
  offset: number;
  leafIdx: number;
}

/**
 * Client-side anti-reuse guard matching `consumeFourSlotLeaf`:
 *   slotBits = height - 2
 *   slot = leafIdx >> slotBits
 *   offset = leafIdx & (2^slotBits - 1)
 * Each device slot has a strictly monotonic offset counter; persisted before
 * returning so a crash or reload can never reuse a WOTS+C one-time leaf.
 */
export class FourSlotLeafTracker {
  readonly height: number;
  readonly slotCapacity: number;
  private readonly storage?: StorageLike;
  private readonly storageKey: string;
  private state: FourSlotLeafStateV1;

  constructor(opts: FourSlotLeafTrackerOptions) {
    this.height = validateHeight(opts.height);
    this.slotCapacity = 1 << (this.height - 2);
    this.storage = opts.storage;
    this.storageKey = opts.storageKey ?? LEAF_TRACKER_STORAGE_KEY;

    let initial: FourSlotLeafStateV1;
    if (opts.initialState) {
      initial = validateFourSlotLeafState(opts.initialState);
      if (initial.height !== this.height) {
        throw new LeafStateError(
          `Initial state height ${initial.height} does not match tracker height ${this.height}`
        );
      }
    } else if (this.storage) {
      const raw = this.storage.getItem(this.storageKey);
      if (raw !== null) {
        if (raw.length > 1_000_000) throw new LeafStateError('Leaf tracker state too large');
        let parsed: unknown;
        try {
          parsed = JSON.parse(raw);
        } catch {
          throw new LeafStateError('Leaf tracker state JSON is corrupted');
        }
        initial = validateFourSlotLeafState(parsed);
        if (initial.height !== this.height) {
          throw new LeafStateError('Stored leaf tracker height mismatch');
        }
      } else {
        initial = makeFourSlotLeafState(this.height);
      }
    } else {
      initial = makeFourSlotLeafState(this.height);
    }
    this.state = validateFourSlotLeafState(initial);
  }

  private cloneState(): FourSlotLeafStateV1 {
    return {
      version: 1,
      height: this.state.height,
      slots: this.state.slots.map((s) => ({
        nextOffset: s.nextOffset,
        usedOffsets: [...s.usedOffsets],
      })) as [SlotLeafState, SlotLeafState, SlotLeafState, SlotLeafState],
    };
  }

  private persist(next: FourSlotLeafStateV1): void {
    if (!this.storage) return;
    const serialized = JSON.stringify(validateFourSlotLeafState(next));
    this.storage.setItem(this.storageKey, serialized);
  }

  private applyAndPersist(next: FourSlotLeafStateV1): void {
    // Persist first; if storage fails, in-memory state stays unchanged.
    this.persist(next);
    this.state = next;
  }

  private validateSlot(slot: number): void {
    if (!Number.isInteger(slot) || slot < 0 || slot > 3) {
      throw new LeafStateError('Slot must be an integer in [0, 3]');
    }
  }

  private globalLeafIdx(slot: number, offset: number): number {
    return slot * this.slotCapacity + offset;
  }

  getSnapshot(): FourSlotLeafStateV1 {
    return this.cloneState();
  }

  getUsedOffsets(slot: number): number[] {
    this.validateSlot(slot);
    return [...this.state.slots[slot].usedOffsets];
  }

  getNextOffset(slot: number): number {
    this.validateSlot(slot);
    return this.state.slots[slot].nextOffset;
  }

  getNextLeafIndex(slot: number): number {
    this.validateSlot(slot);
    return this.globalLeafIdx(slot, this.state.slots[slot].nextOffset);
  }

  remaining(slot: number): number {
    this.validateSlot(slot);
    return this.slotCapacity - this.state.slots[slot].nextOffset;
  }

  /** Reserves the next leaf for a device slot and persists before returning. */
  reserveNextLeaf(slot: number): ReservedLeaf {
    this.validateSlot(slot);
    const cur = this.state.slots[slot];
    if (cur.nextOffset >= this.slotCapacity) {
      throw new LeafExhaustedError(
        `Device slot ${slot} exhausted all ${this.slotCapacity} leaves`
      );
    }
    const offset = cur.nextOffset;
    const next = this.cloneState();
    next.slots[slot].nextOffset = offset + 1;
    next.slots[slot].usedOffsets.push(offset);
    this.applyAndPersist(next);
    return { slot, offset, leafIdx: this.globalLeafIdx(slot, offset) };
  }

  /**
   * Consumes an explicit global leaf index. Must be exactly the next unused
   * offset in its device slot; any lower/used or skipped index is rejected.
   */
  consumeLeaf(leafIdx: number): ReservedLeaf {
    if (!Number.isInteger(leafIdx) || leafIdx < 0 || leafIdx >= 1 << this.height) {
      throw new LeafStateError(
        `leafIdx must be an integer in [0, ${(1 << this.height) - 1}]`
      );
    }
    const slot = Math.floor(leafIdx / this.slotCapacity);
    const offset = leafIdx % this.slotCapacity;
    return this.consumeOffset(slot, offset);
  }

  consumeOffset(slot: number, offset: number): ReservedLeaf {
    this.validateSlot(slot);
    if (!Number.isInteger(offset) || offset < 0 || offset >= this.slotCapacity) {
      throw new LeafStateError(
        `offset must be an integer in [0, ${this.slotCapacity - 1}]`
      );
    }
    const cur = this.state.slots[slot];
    if (offset < cur.nextOffset || cur.usedOffsets.includes(offset)) {
      throw new LeafReuseError(
        `Device slot ${slot} leaf offset ${offset} was already consumed`
      );
    }
    if (offset > cur.nextOffset) {
      throw new LeafStateError(
        `Device slot ${slot} non-monotonic offset ${offset} (expected ${cur.nextOffset})`
      );
    }
    const next = this.cloneState();
    next.slots[slot].nextOffset = offset + 1;
    next.slots[slot].usedOffsets.push(offset);
    this.applyAndPersist(next);
    return { slot, offset, leafIdx: this.globalLeafIdx(slot, offset) };
  }

  exportStateJson(): string {
    return JSON.stringify(this.getSnapshot());
  }

  reloadFromStorage(): void {
    if (!this.storage) throw new LeafStateError('No storage configured');
    const raw = this.storage.getItem(this.storageKey);
    if (raw === null) throw new LeafStateError('No persisted leaf tracker state');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new LeafStateError('Leaf tracker state JSON is corrupted');
    }
    const state = validateFourSlotLeafState(parsed);
    if (state.height !== this.height) {
      throw new LeafStateError('Stored leaf tracker height mismatch');
    }
    this.state = state;
  }
}

// ============================================================
// `aegis-pq-keystore` v1 — exact cli-rs JSON + AAD interoperability
// ============================================================
//
// Wire format (see cli-rs/README.md):
//   - KDF: PBKDF2-HMAC-SHA256, 310,000 iterations, fresh random 16-byte salt
//   - Cipher: AES-256-GCM, fresh random 12-byte IV, 128-bit tag appended
//   - Plaintext: exactly the 32-byte `master_seed`
//   - AAD: canonical UTF-8 string binding `public` metadata (slots included)
//   - Fingerprint: SHA256("AEGIS-PQ-FINGERPRINT-v1" || root || pk_seed || height)
//
// Public metadata is stored beside `crypto`, so inspection never decrypts the
// seed. Every save/commit re-encrypts with a fresh salt/IV and the updated AAD.

export const AEGIS_SELECTED_SLOT_STORAGE_KEY = 'aegis.pq.selected-slot.v1';

export function loadSelectedPqSlot(
  storage: StorageLike | null | undefined,
  slotCount: number = AEGIS_KEYSTORE_SLOT_COUNT
): number {
  const count = Number.isInteger(slotCount) && slotCount > 0 ? slotCount : AEGIS_KEYSTORE_SLOT_COUNT;
  if (!storage) return 0;
  try {
    const raw = storage.getItem(AEGIS_SELECTED_SLOT_STORAGE_KEY);
    if (typeof raw !== 'string') return 0;
    const trimmed = raw.trim();
    if (!/^[0-9]+$/.test(trimmed)) return 0;
    const parsed = Number.parseInt(trimmed, 10);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed >= count) return 0;
    return parsed;
  } catch {
    return 0;
  }
}

export function saveSelectedPqSlot(
  storage: StorageLike | null | undefined,
  slot: number,
  slotCount: number = AEGIS_KEYSTORE_SLOT_COUNT
): number {
  const count = Number.isInteger(slotCount) && slotCount > 0 ? slotCount : AEGIS_KEYSTORE_SLOT_COUNT;
  const normalized =
    Number.isInteger(slot) && slot >= 0 && slot < count
      ? slot
      : Math.max(0, Math.min(count - 1, Math.trunc(Number.isFinite(slot) ? slot : 0)));
  if (storage) {
    try {
      storage.setItem(AEGIS_SELECTED_SLOT_STORAGE_KEY, String(normalized));
    } catch {
      // Best-effort persistence when browser storage is full or restricted.
    }
  }
  return normalized;
}

export interface AegisPqSignatureSlotMeter {
  slot: number;
  remaining: number;
  capacity: number;
  nextLeaf: number;
}

export interface AegisPqSignatureMeters {
  remaining: number;
  total: number;
  slotRemaining: number;
  slotCapacity: number;
  slotIndex: number;
  slotCount: number;
  slots: AegisPqSignatureSlotMeter[];
}

function emptyAegisPqSignatureMeters(): AegisPqSignatureMeters {
  return {
    remaining: 0,
    total: 0,
    slotRemaining: 0,
    slotCapacity: 0,
    slotIndex: 0,
    slotCount: 0,
    slots: [],
  };
}

function isSelectableSigningSlot(entry: AegisPqSignatureSlotMeter): boolean {
  return (
    Number.isInteger(entry.capacity) &&
    entry.capacity > 0 &&
    Number.isInteger(entry.nextLeaf) &&
    entry.nextLeaf >= 0 &&
    entry.nextLeaf < entry.capacity &&
    Number.isInteger(entry.remaining) &&
    entry.remaining > 0
  );
}

interface ParsedSignatureSlotEntry {
  slot: number;
  capacity: number;
  nextLeaf: number;
  candidate: boolean;
  slotIndexValid: boolean;
}

export function resolveAegisPqSignatureMeters(
  ks: AegisPqKeystoreV1 | null | undefined,
  selectedSlot = 0
): AegisPqSignatureMeters {
  if (ks == null) return emptyAegisPqSignatureMeters();
  let pub: unknown;
  try {
    pub = (ks as { public?: unknown }).public;
  } catch {
    return emptyAegisPqSignatureMeters();
  }
  if (!isPlainObject(pub)) return emptyAegisPqSignatureMeters();
  let rawSlots: unknown;
  try {
    rawSlots = pub.slots;
  } catch {
    return emptyAegisPqSignatureMeters();
  }
  if (!Array.isArray(rawSlots)) return emptyAegisPqSignatureMeters();
  const parsed: ParsedSignatureSlotEntry[] = [];
  const slotIdCounts = new Map<number, number>();
  for (let i = 0; i < rawSlots.length; i += 1) {
    let slotInfo: unknown;
    try {
      slotInfo = rawSlots[i];
    } catch {
      parsed.push({
        slot: i,
        capacity: 0,
        nextLeaf: 0,
        candidate: false,
        slotIndexValid: false,
      });
      continue;
    }
    if (!isPlainObject(slotInfo)) {
      parsed.push({
        slot: i,
        capacity: 0,
        nextLeaf: 0,
        candidate: false,
        slotIndexValid: false,
      });
      continue;
    }
    try {
      const rawSlot = slotInfo.slot;
      const slotIdx =
        rawSlot === undefined
          ? i
          : typeof rawSlot === 'number' && Number.isInteger(rawSlot)
            ? rawSlot
            : -1;
      const slotIndexValid =
        Number.isInteger(slotIdx) && slotIdx >= 0 && slotIdx <= 3;
      if (slotIndexValid) {
        slotIdCounts.set(slotIdx, (slotIdCounts.get(slotIdx) ?? 0) + 1);
      }
      const rawCapacity = slotInfo.capacity;
      const capacity =
        typeof rawCapacity === 'number' &&
        Number.isInteger(rawCapacity) &&
        rawCapacity > 0
          ? rawCapacity
          : 0;
      const rawNextLeaf = slotInfo.next_leaf;
      const nextLeafValid =
        typeof rawNextLeaf === 'number' &&
        Number.isInteger(rawNextLeaf) &&
        rawNextLeaf >= 0;
      const nextLeaf = nextLeafValid ? rawNextLeaf : 0;
      parsed.push({
        slot: slotIndexValid ? slotIdx : i,
        capacity,
        nextLeaf,
        candidate: slotIndexValid && capacity > 0 && nextLeafValid,
        slotIndexValid,
      });
    } catch {
      parsed.push({
        slot: i,
        capacity: 0,
        nextLeaf: 0,
        candidate: false,
        slotIndexValid: false,
      });
    }
  }
  let remaining = 0;
  let total = 0;
  const slots: AegisPqSignatureSlotMeter[] = [];
  for (const entry of parsed) {
    const duplicate =
      entry.slotIndexValid && (slotIdCounts.get(entry.slot) ?? 0) !== 1;
    if (!entry.candidate || duplicate) {
      slots.push({
        slot: entry.slot,
        remaining: 0,
        capacity: 0,
        nextLeaf: entry.capacity > 0 ? entry.nextLeaf : 0,
      });
      continue;
    }
    const slotRemaining =
      entry.nextLeaf < entry.capacity ? entry.capacity - entry.nextLeaf : 0;
    total += entry.capacity;
    remaining += slotRemaining;
    slots.push({
      slot: entry.slot,
      remaining: slotRemaining,
      capacity: entry.capacity,
      nextLeaf: entry.nextLeaf,
    });
  }
  const activeEntry =
    slots.find((entry) => entry.slot === selectedSlot) ?? slots[0] ?? null;
  return {
    remaining,
    total,
    slotRemaining: activeEntry ? activeEntry.remaining : 0,
    slotCapacity: activeEntry ? activeEntry.capacity : 0,
    slotIndex: activeEntry ? activeEntry.slot : 0,
    slotCount: slots.length,
    slots,
  };
}

/** Hard safety reserve kept before automatic key renewal is triggered. */
export const PQ_ROTATION_RESERVE_LEAVES = 8;

/** Signature count at or below which the consumer UI treats the key as low. */
export const PQ_LOW_SIGNATURES_THRESHOLD = 400;

/**
 * True when the keystore has usable signatures left but is at or below the
 * rotation safety reserve. An exhausted key (remaining === 0) returns false:
 * it cannot sign the on-chain rotation transaction and must be replaced.
 */
export function needsPqKeyAutoRenewal(
  ks: AegisPqKeystoreV1 | null | undefined,
  reserve: number = PQ_ROTATION_RESERVE_LEAVES
): boolean {
  if (!ks) return false;
  const meters = resolveAegisPqSignatureMeters(ks);
  return meters.remaining > 0 && meters.remaining <= reserve;
}

/**
 * True when the keystore has usable signatures left but is at or below the
 * low-signatures UX threshold (remaining === 0 is "used up", not "low").
 */
export function isPqKeyLowSignatures(
  ks: AegisPqKeystoreV1 | null | undefined,
  threshold: number = PQ_LOW_SIGNATURES_THRESHOLD
): boolean {
  if (!ks) return false;
  const meters = resolveAegisPqSignatureMeters(ks);
  return meters.remaining > 0 && meters.remaining <= threshold;
}

/** Maximum number of position rotations allowed in one atomic wallet batch. */
export const PQ_RENEWAL_MAX_ATOMIC_BATCH = 4;

/** True when a usable key has consumed every signature across its slots. */
export function isPqKeyExhausted(ks: AegisPqKeystoreV1 | null | undefined): boolean {
  if (!ks) return false;
  const meters = resolveAegisPqSignatureMeters(ks);
  return meters.total > 0 && meters.remaining <= 0;
}

export interface PqRenewalPositionCandidate {
  positionAddress: string;
  canonicalKey?: string;
  pqInitialized?: boolean;
  onchainRootHex?: string | null;
  isSunset?: boolean;
}

export interface PqRenewalPlanInput {
  mode: 'demo' | 'live';
  accountLoaded: boolean;
  accountError?: string | null;
  walletConnected: boolean;
  chainMismatch: boolean;
  walletAddressMatches: boolean;
  backupConfirmed: boolean;
  accountInitialized: boolean;
  localRootHex?: string | null;
  positions: readonly PqRenewalPositionCandidate[];
  remainingSignatures: number;
}

export type PqRenewalPlanReason =
  | 'account-unavailable'
  | 'wallet-disconnected'
  | 'chain-mismatch'
  | 'wallet-mismatch'
  | 'backup-required'
  | 'unresolved-position'
  | 'root-mismatch'
  | 'too-many-positions'
  | 'insufficient-signatures';

export type PqRenewalPlanResult =
  | { ok: true; kind: 'local-only' }
  | { ok: true; kind: 'live-rotate'; targets: PqRenewalPositionCandidate[] }
  | { ok: false; reason: PqRenewalPlanReason };

function normalizePqRenewalRootHex(value: string | null | undefined): string {
  if (typeof value !== 'string') return '';
  const cleaned = value.trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleaned) || /^0+$/.test(cleaned)) return '';
  return cleaned;
}

function normalizePqRenewalCandidateKey(pos: PqRenewalPositionCandidate, address: string): string {
  const raw =
    typeof pos.canonicalKey === 'string' && pos.canonicalKey.trim().length > 0
      ? pos.canonicalKey
      : address;
  return raw.trim().toLowerCase();
}

/**
 * Pure preflight planner for Quantum Key renewal.
 *
 * Live mode runs every safety check unconditionally before deciding whether
 * any on-chain positions need rotating, fails closed on ambiguous positions,
 * and caps the rotation set at one atomic wallet batch.
 */
export function planPqKeyRenewal(input: PqRenewalPlanInput): PqRenewalPlanResult {
  if (input.mode === 'demo') return { ok: true, kind: 'local-only' };
  if (!input.accountLoaded || input.accountError) {
    return { ok: false, reason: 'account-unavailable' };
  }
  if (!input.walletConnected) return { ok: false, reason: 'wallet-disconnected' };
  if (input.chainMismatch) return { ok: false, reason: 'chain-mismatch' };
  if (!input.walletAddressMatches) return { ok: false, reason: 'wallet-mismatch' };
  if (!input.backupConfirmed) return { ok: false, reason: 'backup-required' };
  // An initialized live account with an empty position list means positions
  // failed to load or were omitted; never allow local-only overwrite without
  // rotating any on-chain positions that may still reference the old root.
  if (input.accountInitialized === true && input.positions.length === 0) {
    return { ok: false, reason: 'unresolved-position' };
  }

  const localRoot = normalizePqRenewalRootHex(input.localRootHex);
  const targets: PqRenewalPositionCandidate[] = [];
  const seenKeys = new Set<string>();
  for (const pos of input.positions) {
    if (!pos || pos.isSunset === true) continue;
    const address = typeof pos.positionAddress === 'string' ? pos.positionAddress.trim() : '';
    if (!address) continue;
    const canonical = normalizePqRenewalCandidateKey(pos, address);
    if (!canonical) continue;
    const rawOnchainRoot =
      typeof pos.onchainRootHex === 'string' ? pos.onchainRootHex.trim() : '';
    // Only skip a position when the indexer explicitly says it was never
    // PQ-initialized. Missing/undefined metadata must fail closed below so an
    // active position can never be silently stranded without rotation.
    if (pos.pqInitialized === false) continue;
    const onchainRoot = normalizePqRenewalRootHex(rawOnchainRoot);
    if (!onchainRoot) return { ok: false, reason: 'unresolved-position' };
    if (!localRoot || onchainRoot !== localRoot) {
      return { ok: false, reason: 'root-mismatch' };
    }
    if (seenKeys.has(canonical)) continue;
    seenKeys.add(canonical);
    targets.push({
      ...pos,
      positionAddress: address,
      canonicalKey: canonical,
      onchainRootHex: onchainRoot,
    });
  }
  if (targets.length === 0) return { ok: true, kind: 'local-only' };
  if (targets.length > PQ_RENEWAL_MAX_ATOMIC_BATCH) {
    return { ok: false, reason: 'too-many-positions' };
  }
  if (input.remainingSignatures < targets.length) {
    return { ok: false, reason: 'insufficient-signatures' };
  }
  return { ok: true, kind: 'live-rotate', targets };
}

export interface PqRenewalBatchMessage {
  address: string;
  amount: string;
  payload: string;
}

export type PqRenewalWorkflowPlan = Extract<PqRenewalPlanResult, { ok: true }>;

export interface PqRenewalSignResult {
  keystore: AegisPqKeystoreV1;
  message: PqRenewalBatchMessage;
}

export interface PqRenewalWorkflowDeps {
  plan: PqRenewalWorkflowPlan;
  oldKs: AegisPqKeystoreV1;
  generateFreshKeystore: () => Promise<AegisPqKeystoreV1>;
  exportJson?: (keystore: AegisPqKeystoreV1) => string;
  signRotation: (args: {
    target: PqRenewalPositionCandidate;
    index: number;
    freshKs: AegisPqKeystoreV1;
    workingOldKs: AegisPqKeystoreV1;
  }) => Promise<PqRenewalSignResult>;
  sendBatch: (messages: PqRenewalBatchMessage[]) => Promise<void>;
  /**
   * Optional on-chain confirmation gate invoked after the rotation batch is
   * broadcast and before the fresh keystore replaces the old one in the vault.
   * Omitted defaults to `'confirmed'` for callers/tests without a chain poll.
   */
  confirmRotations?: () => Promise<'confirmed' | 'timeout' | 'mismatch'>;
  saveNewKeystore: (
    freshKs: AegisPqKeystoreV1,
    expectedOldKs: AegisPqKeystoreV1
  ) => Promise<void>;
  onCommittedKeystore?: (keystore: AegisPqKeystoreV1) => void;
}

export type PqRenewalWorkflowResult =
  | {
      ok: true;
      kind: 'live-rotate';
      freshKs: AegisPqKeystoreV1;
      freshJson: string;
      vaultSaved: true;
    }
  | {
      ok: true;
      kind: 'local-only';
      freshKs: AegisPqKeystoreV1;
      freshJson: string;
      vaultSaved: true;
    }
  | { ok: false; phase: 'generate'; workingOldKs: AegisPqKeystoreV1; error: unknown }
  | { ok: false; phase: 'sign'; workingOldKs: AegisPqKeystoreV1; error: unknown }
  | {
      ok: false;
      phase: 'send';
      cancelled: true;
      workingOldKs: AegisPqKeystoreV1;
      error: unknown;
    }
  | {
      ok: false;
      phase: 'confirm';
      freshKs: AegisPqKeystoreV1;
      freshJson: string;
      workingOldKs: AegisPqKeystoreV1;
      confirmation: 'timeout' | 'mismatch';
      error: unknown;
    }
  | {
      ok: false;
      phase: 'post-broadcast-save';
      freshKs: AegisPqKeystoreV1;
      freshJson: string;
      error: unknown;
    }
  | { ok: false; phase: 'save'; workingOldKs: AegisPqKeystoreV1; error: unknown };

export async function executePqKeyRenewalWorkflow(
  deps: PqRenewalWorkflowDeps
): Promise<PqRenewalWorkflowResult> {
  const { plan, oldKs } = deps;
  const exportJson = deps.exportJson ?? exportAegisPqKeystoreJson;
  let freshKs: AegisPqKeystoreV1;
  let freshJson: string;
  try {
    freshKs = await deps.generateFreshKeystore();
    const oldRoot = normalizePqRenewalRootHex(oldKs.public.root_hex);
    const freshRoot = normalizePqRenewalRootHex(freshKs.public.root_hex);
    if (!freshRoot || freshRoot === oldRoot) {
      throw new Error('Generated key unexpectedly matches the current key');
    }
    freshJson = exportJson(freshKs);
  } catch (error) {
    return { ok: false, phase: 'generate', workingOldKs: oldKs, error };
  }

  if (plan.kind === 'local-only') {
    try {
      await deps.saveNewKeystore(freshKs, oldKs);
    } catch (error) {
      return { ok: false, phase: 'save', workingOldKs: oldKs, error };
    }
    return { ok: true, kind: 'local-only', freshKs, freshJson, vaultSaved: true };
  }

  let workingOldKs = oldKs;
  const messages: PqRenewalBatchMessage[] = [];
  try {
    for (let index = 0; index < plan.targets.length; index += 1) {
      const target = plan.targets[index];
      const signed = await deps.signRotation({
        target,
        index,
        freshKs,
        workingOldKs,
      });
      workingOldKs = signed.keystore;
      deps.onCommittedKeystore?.(workingOldKs);
      messages.push(signed.message);
    }
  } catch (error) {
    const committed = extractCommittedKeystoreFromError(error);
    if (committed) {
      workingOldKs = committed;
      deps.onCommittedKeystore?.(workingOldKs);
    }
    return { ok: false, phase: 'sign', workingOldKs, error };
  }

  try {
    await deps.sendBatch(messages);
  } catch (error) {
    return { ok: false, phase: 'send', cancelled: true, workingOldKs, error };
  }

  let confirmation: 'confirmed' | 'timeout' | 'mismatch' = 'confirmed';
  if (deps.confirmRotations) {
    try {
      confirmation = await deps.confirmRotations();
    } catch (error) {
      return {
        ok: false,
        phase: 'confirm',
        freshKs,
        freshJson,
        workingOldKs,
        confirmation: 'timeout',
        error,
      };
    }
  }
  if (confirmation !== 'confirmed') {
    return {
      ok: false,
      phase: 'confirm',
      freshKs,
      freshJson,
      workingOldKs,
      confirmation,
      error: new Error(
        confirmation === 'mismatch'
          ? 'On-chain PQ root confirmation mismatched after rotation broadcast; fresh key was not saved to the vault'
          : 'Timed out waiting for on-chain PQ root confirmation after rotation broadcast; fresh key was not saved to the vault'
      ),
    };
  }

  try {
    await deps.saveNewKeystore(freshKs, workingOldKs);
  } catch (error) {
    return { ok: false, phase: 'post-broadcast-save', freshKs, freshJson, error };
  }
  return { ok: true, kind: 'live-rotate', freshKs, freshJson, vaultSaved: true };
}

export function resolveAvailableSigningSlot(
  ks: AegisPqKeystoreV1 | null | undefined,
  preferredSlot: number
): { slot: number; rolledOver: boolean } | null {
  const meters = resolveAegisPqSignatureMeters(ks, preferredSlot);
  if (meters.slots.length === 0) return null;
  const preferred = meters.slots.find((entry) => entry.slot === preferredSlot);
  if (preferred && isSelectableSigningSlot(preferred)) {
    return { slot: preferred.slot, rolledOver: false };
  }
  const fallback = meters.slots.find((entry) => isSelectableSigningSlot(entry));
  if (!fallback) return null;
  return { slot: fallback.slot, rolledOver: fallback.slot !== preferredSlot };
}

export const AEGIS_KEYSTORE_FORMAT = 'aegis-pq-keystore' as const;
export const AEGIS_KEYSTORE_VERSION = 1 as const;
export const AEGIS_KEYSTORE_SCHEME = 'WOTS+C-256-Fast' as const;
export const AEGIS_KEYSTORE_KDF = 'PBKDF2-HMAC-SHA256' as const;
export const AEGIS_KEYSTORE_KDF_ITERATIONS = 310_000 as const;
export const AEGIS_KEYSTORE_CIPHER = 'AES-256-GCM' as const;
export const AEGIS_KEYSTORE_SLOT_COUNT = 4 as const;
export const AEGIS_KEYSTORE_STORAGE_KEY = 'aegis.pq.keystore.aegis-pq-v1';
export const AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY = 'aegis.pq.keystore.backup-confirmed.v1';
export const AEGIS_KEYSTORE_BACKUP_CONFIRMED_VERSION = 1 as const;
export const AEGIS_FINGERPRINT_DOMAIN = 'AEGIS-PQ-FINGERPRINT-v1';
export const AEGIS_SEED_BYTES = 32;
export const AEGIS_TAG_BYTES = 16;
export const AEGIS_CIPHERTEXT_BYTES = AEGIS_SEED_BYTES + AEGIS_TAG_BYTES;
export const AEGIS_MAX_KEYSTORE_JSON_BYTES = 32_768;

export interface AegisPqSlotInfo {
  slot: number;
  capacity: number;
  next_leaf: number;
  bitmap: string; // canonical "0x" + 16 lowercase hex digits
}

export interface AegisPqPublicMetadata {
  scheme: typeof AEGIS_KEYSTORE_SCHEME;
  root_hex: string;
  pk_seed_hex: string;
  height: number;
  leaf_count: number;
  slot_capacity: number;
  slots: AegisPqSlotInfo[];
  fingerprint_sha256: string;
}

export interface AegisPqCryptoSection {
  salt_hex: string;
  iv_hex: string;
  ciphertext_hex: string;
  aad_sha256_hex: string;
}

export interface AegisPqKeystoreV1 {
  format: typeof AEGIS_KEYSTORE_FORMAT;
  version: typeof AEGIS_KEYSTORE_VERSION;
  kdf: typeof AEGIS_KEYSTORE_KDF;
  kdf_iterations: typeof AEGIS_KEYSTORE_KDF_ITERATIONS;
  cipher: typeof AEGIS_KEYSTORE_CIPHER;
  public: AegisPqPublicMetadata;
  crypto: AegisPqCryptoSection;
}

// ------------------------------------------------------------
// Pure synchronous SHA-256 (browser + Node, no platform deps)
// ------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
  0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
  0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
  0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
  0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
  0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
  0xc67178f2,
]);

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Bytes(input: Uint8Array): Uint8Array {
  if (!(input instanceof Uint8Array)) {
    throw new TypeError('sha256Bytes expects a Uint8Array');
  }
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
    0x5be0cd19,
  ]);
  const bitLen = input.length * 8;
  const paddedLen = ((input.length + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(input);
  padded[input.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = (rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h[0];
    let b = h[1];
    let c = h[2];
    let d = h[3];
    let e = h[4];
    let f = h[5];
    let g = h[6];
    let hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, h[i], false);
  return out;
}

export function sha256Hex(input: Uint8Array | string): string {
  const bytes =
    typeof input === 'string' ? new TextEncoder().encode(input) : input;
  return bytesToHexLower(sha256Bytes(bytes));
}

export function bytesToHexLower(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('bytesToHexLower expects a Uint8Array');
  }
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytesStrict(
  hex: string,
  field: string,
  expectedLength?: number
): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error(`${field} must be an even-length hex string`);
  }
  if (expectedLength !== undefined && hex.length !== expectedLength * 2) {
    throw new Error(`${field} must be exactly ${expectedLength} bytes`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function requireLowerHex(value: unknown, field: string, byteLength: number): string {
  const re = new RegExp(`^[0-9a-f]{${byteLength * 2}}$`);
  if (typeof value !== 'string' || !re.test(value)) {
    throw new Error(`${field} must be ${byteLength} bytes of lowercase hex`);
  }
  return value;
}

function validateKeystoreHeight(height: unknown): number {
  if (
    typeof height !== 'number' ||
    !Number.isInteger(height) ||
    height < 2 ||
    height > 16
  ) {
    throw new Error('Keystore height must be an integer in [2, 16]');
  }
  return height;
}

function requireUint32Int(value: unknown, field: string, max = 0xffffffff): number {
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < 0 ||
    value > max
  ) {
    throw new Error(`${field} must be an integer in [0, ${max}]`);
  }
  return value;
}

export function formatAegisSlotBitmap(bitmap: bigint): string {
  if (typeof bitmap !== 'bigint' || bitmap < 0n || bitmap > 0xffffffffffffffffn) {
    throw new Error('Slot bitmap must be an unsigned 64-bit integer');
  }
  return `0x${bitmap.toString(16).padStart(16, '0')}`;
}

function parseCanonicalSlotBitmap(value: unknown, field: string): bigint {
  if (typeof value !== 'string' || !/^0x[0-9a-f]{16}$/.test(value)) {
    throw new Error(`${field} must be canonical 0x + 16 lowercase hex digits`);
  }
  return BigInt(value);
}

// ------------------------------------------------------------
// Fingerprint, AAD, and public metadata validation
// ------------------------------------------------------------

/**
 * `fingerprint_sha256 = hex(SHA256("AEGIS-PQ-FINGERPRINT-v1" || root[32] || pk_seed[32] || height[u8]))`
 */
export function computeAegisKeystoreFingerprint(
  rootHex: string,
  pkSeedHex: string,
  height: number
): string {
  const h = validateKeystoreHeight(height);
  const root = hexToBytesStrict(rootHex, 'root_hex', 32);
  const pkSeed = hexToBytesStrict(pkSeedHex, 'pk_seed_hex', 32);
  const prefix = new TextEncoder().encode(AEGIS_FINGERPRINT_DOMAIN);
  const buf = new Uint8Array(prefix.length + 32 + 32 + 1);
  buf.set(prefix, 0);
  buf.set(root, prefix.length);
  buf.set(pkSeed, prefix.length + 32);
  buf[prefix.length + 64] = h;
  return bytesToHexLower(sha256Bytes(buf));
}

export function validateAegisPqPublicMetadata(value: unknown): AegisPqPublicMetadata {
  if (!isPlainObject(value)) {
    throw new Error('Keystore public metadata must be an object');
  }
  assertExactKeys(
    value,
    [
      'scheme',
      'root_hex',
      'pk_seed_hex',
      'height',
      'leaf_count',
      'slot_capacity',
      'slots',
      'fingerprint_sha256',
    ],
    'Keystore public metadata'
  );
  if (value.scheme !== AEGIS_KEYSTORE_SCHEME) {
    throw new Error(`Unsupported keystore scheme: ${String(value.scheme)}`);
  }
  const height = validateKeystoreHeight(value.height);
  const root = requireLowerHex(value.root_hex, 'public.root_hex', 32);
  const pkSeed = requireLowerHex(value.pk_seed_hex, 'public.pk_seed_hex', 32);
  const expectedLeafCount = 1 << height;
  const expectedSlotCapacity = 1 << (height - 2);
  const leafCount = requireUint32Int(value.leaf_count, 'public.leaf_count');
  const slotCapacity = requireUint32Int(value.slot_capacity, 'public.slot_capacity');
  if (leafCount !== expectedLeafCount) {
    throw new Error(
      `public.leaf_count ${leafCount} does not match height ${height} (expected ${expectedLeafCount})`
    );
  }
  if (slotCapacity !== expectedSlotCapacity) {
    throw new Error(
      `public.slot_capacity ${slotCapacity} does not match height ${height} (expected ${expectedSlotCapacity})`
    );
  }
  if (!Array.isArray(value.slots) || value.slots.length !== AEGIS_KEYSTORE_SLOT_COUNT) {
    throw new Error(`Keystore public metadata requires exactly ${AEGIS_KEYSTORE_SLOT_COUNT} slots`);
  }
  const slots: AegisPqSlotInfo[] = [];
  for (let i = 0; i < AEGIS_KEYSTORE_SLOT_COUNT; i++) {
    const raw = value.slots[i];
    if (!isPlainObject(raw)) throw new Error(`Slot record ${i} is invalid`);
    assertExactKeys(raw, ['slot', 'capacity', 'next_leaf', 'bitmap'], `Slot record ${i}`);
    if (raw.slot !== i) {
      throw new Error(`Slot record ${i} has unexpected slot id ${String(raw.slot)}`);
    }
    if (raw.capacity !== expectedSlotCapacity) {
      throw new Error(
        `Slot ${i} capacity ${String(raw.capacity)} does not match expected ${expectedSlotCapacity}`
      );
    }
    const nextLeaf = requireUint32Int(raw.next_leaf, `slot[${i}].next_leaf`, expectedSlotCapacity);
    parseCanonicalSlotBitmap(raw.bitmap, `public.slots[${i}].bitmap`);
    slots.push({
      slot: i,
      capacity: expectedSlotCapacity,
      next_leaf: nextLeaf,
      bitmap: raw.bitmap as string,
    });
  }
  const fingerprint = requireLowerHex(
    value.fingerprint_sha256,
    'public.fingerprint_sha256',
    32
  );
  const expectedFingerprint = computeAegisKeystoreFingerprint(root, pkSeed, height);
  if (fingerprint !== expectedFingerprint) {
    throw new Error('public.fingerprint_sha256 does not match root/pk_seed/height');
  }
  return {
    scheme: AEGIS_KEYSTORE_SCHEME,
    root_hex: root,
    pk_seed_hex: pkSeed,
    height,
    leaf_count: leafCount,
    slot_capacity: slotCapacity,
    slots,
    fingerprint_sha256: fingerprint,
  };
}

export function makeAegisPqPublicMetadata(
  rootHex: string,
  pkSeedHex: string,
  height: number,
  slots?: AegisPqSlotInfo[]
): AegisPqPublicMetadata {
  const h = validateKeystoreHeight(height);
  const root = bytesToHexLower(hexToBytesStrict(rootHex, 'root_hex', 32));
  const pkSeed = bytesToHexLower(hexToBytesStrict(pkSeedHex, 'pk_seed_hex', 32));
  const slotCapacity = 1 << (h - 2);
  const builtSlots: AegisPqSlotInfo[] = Array.from({ length: AEGIS_KEYSTORE_SLOT_COUNT }, (_, i) => {
    if (slots && slots[i]) {
      const s = slots[i];
      if (!isPlainObject(s)) throw new Error(`Slot record ${i} is invalid`);
      return {
        slot: requireUint32Int(s.slot, `slot[${i}].slot`, 3),
        capacity: requireUint32Int(s.capacity, `slot[${i}].capacity`),
        next_leaf: requireUint32Int(s.next_leaf, `slot[${i}].next_leaf`),
        bitmap: typeof s.bitmap === 'string' ? s.bitmap : String(s.bitmap),
      };
    }
    return {
      slot: i,
      capacity: slotCapacity,
      next_leaf: 0,
      bitmap: formatAegisSlotBitmap(0n),
    };
  });
  return validateAegisPqPublicMetadata({
    scheme: AEGIS_KEYSTORE_SCHEME,
    root_hex: root,
    pk_seed_hex: pkSeed,
    height: h,
    leaf_count: 1 << h,
    slot_capacity: slotCapacity,
    slots: builtSlots,
    fingerprint_sha256: computeAegisKeystoreFingerprint(root, pkSeed, h),
  });
}

/**
 * Canonical AES-GCM AAD (UTF-8):
 * `aegis-pq-keystore:v1:<scheme>:<root_hex>:<pk_seed_hex>:<height>:<slot>:<next_leaf>:<bitmap>|...`
 */
export function buildAegisPqKeystoreAad(publicMetadata: AegisPqPublicMetadata): string {
  const meta = validateAegisPqPublicMetadata(publicMetadata);
  const slotParts = meta.slots.map(
    (s) => `${s.slot}:${s.next_leaf}:${formatAegisSlotBitmap(parseCanonicalSlotBitmap(s.bitmap, 'bitmap'))}`
  );
  return `aegis-pq-keystore:v${AEGIS_KEYSTORE_VERSION}:${meta.scheme}:${meta.root_hex}:${meta.pk_seed_hex}:${meta.height}:${slotParts.join('|')}`;
}

function validateAegisPqCryptoSection(value: unknown): AegisPqCryptoSection {
  if (!isPlainObject(value)) {
    throw new Error('Keystore crypto section must be an object');
  }
  assertExactKeys(
    value,
    ['salt_hex', 'iv_hex', 'ciphertext_hex', 'aad_sha256_hex'],
    'Keystore crypto'
  );
  const salt = requireLowerHex(value.salt_hex, 'crypto.salt_hex', SALT_BYTES);
  const iv = requireLowerHex(value.iv_hex, 'crypto.iv_hex', IV_BYTES);
  const ciphertext = requireLowerHex(
    value.ciphertext_hex,
    'crypto.ciphertext_hex',
    AEGIS_CIPHERTEXT_BYTES
  );
  const aadHash = requireLowerHex(value.aad_sha256_hex, 'crypto.aad_sha256_hex', 32);
  return {
    salt_hex: salt,
    iv_hex: iv,
    ciphertext_hex: ciphertext,
    aad_sha256_hex: aadHash,
  };
}

export function validateAegisPqKeystore(value: unknown): AegisPqKeystoreV1 {
  if (!isPlainObject(value)) throw new Error('Keystore must be an object');
  assertExactKeys(
    value,
    ['format', 'version', 'kdf', 'kdf_iterations', 'cipher', 'public', 'crypto'],
    'Keystore'
  );
  if (value.format !== AEGIS_KEYSTORE_FORMAT) {
    throw new Error(`Unsupported keystore format: ${String(value.format)}`);
  }
  if (value.version !== AEGIS_KEYSTORE_VERSION) {
    throw new Error(`Unsupported keystore version: ${String(value.version)}`);
  }
  if (value.kdf !== AEGIS_KEYSTORE_KDF) {
    throw new Error(`Unsupported keystore KDF: ${String(value.kdf)}`);
  }
  if (value.kdf_iterations !== AEGIS_KEYSTORE_KDF_ITERATIONS) {
    throw new Error(`Keystore kdf_iterations must be exactly ${AEGIS_KEYSTORE_KDF_ITERATIONS}`);
  }
  if (value.cipher !== AEGIS_KEYSTORE_CIPHER) {
    throw new Error(`Unsupported keystore cipher: ${String(value.cipher)}`);
  }
  const publicMetadata = validateAegisPqPublicMetadata(value.public);
  const crypto = validateAegisPqCryptoSection(value.crypto);
  const aad = buildAegisPqKeystoreAad(publicMetadata);
  const expectedAadHash = sha256Hex(new TextEncoder().encode(aad));
  if (crypto.aad_sha256_hex !== expectedAadHash) {
    throw new Error('Keystore AAD hash mismatch (public metadata was modified)');
  }
  return {
    format: AEGIS_KEYSTORE_FORMAT,
    version: AEGIS_KEYSTORE_VERSION,
    kdf: AEGIS_KEYSTORE_KDF,
    kdf_iterations: AEGIS_KEYSTORE_KDF_ITERATIONS,
    cipher: AEGIS_KEYSTORE_CIPHER,
    public: publicMetadata,
    crypto,
  };
}

// ------------------------------------------------------------
// Real WASM binding (injectable `loadAegisWasm`)
// ------------------------------------------------------------

export interface AegisWasmSignResult {
  leafIdx: number;
  validUntil: number;
  counter: number;
  msgHash: Uint8Array;
  chains: Uint8Array[];
  authPath: Uint8Array[];
  signature: Uint8Array;
}

export interface AegisWasmLike {
  computeXmssRoot(params: {
    masterSeed: Uint8Array;
    pkSeed: Uint8Array;
    height: number;
    activeLeaves?: number[];
  }): Uint8Array;
  signWots(params: {
    masterSeed: Uint8Array;
    pkSeed: Uint8Array;
    height: number;
    leafIdx: number;
    validUntil?: number;
    msgHash: Uint8Array;
    activeLeaves?: number[];
    maxAttempts?: number;
  }): AegisWasmSignResult;
  verifyWots(params: {
    msgHash: Uint8Array;
    pkSeed: Uint8Array;
    root: Uint8Array;
    height: number;
    leafIdx: number;
    signature: Uint8Array | AegisWasmSignResult;
  }): boolean;
  msgHash?(params: {
    workchain?: number;
    contractAddr: Uint8Array;
    networkId?: number;
    leafIdx: number;
    validUntil: number;
    payloadHash: Uint8Array;
  }): Uint8Array;
}

export type AegisWasmLoader = () => Promise<AegisWasmLike>;

export interface AegisWasmOption {
  wasm?: AegisWasmLike;
  loadWasm?: AegisWasmLoader;
  loadAegisWasm?: AegisWasmLoader;
}

let defaultAegisWasmLoader: AegisWasmLoader | null = null;

/**
 * Registers the application's WASM loader (e.g. `() => loadAegisWasm(url)` from
 * the synced zero-dependency `aegisWasm.mjs`). Tests may leave this unset and
 * pass `wasm` / `loadWasm` directly to each call instead.
 */
export function setDefaultAegisWasmLoader(loader: AegisWasmLoader | null): void {
  defaultAegisWasmLoader = loader;
}

export function getDefaultAegisWasmLoader(): AegisWasmLoader | null {
  return defaultAegisWasmLoader;
}

async function resolveAegisWasm(opts: AegisWasmOption = {}): Promise<AegisWasmLike> {
  if (opts.wasm) return opts.wasm;
  const loader = opts.loadAegisWasm ?? opts.loadWasm ?? defaultAegisWasmLoader;
  if (!loader) {
    throw new Error(
      'Aegis PQ WASM loader is not configured (call setDefaultAegisWasmLoader or pass loadWasm/loadAegisWasm)'
    );
  }
  const wasm = await loader();
  if (
    !wasm ||
    typeof wasm.computeXmssRoot !== 'function' ||
    typeof wasm.signWots !== 'function' ||
    typeof wasm.verifyWots !== 'function'
  ) {
    throw new Error('Invalid Aegis PQ WASM instance (missing required exports)');
  }
  return wasm;
}

function assertBytes(value: unknown, field: string, expectedLength?: number): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${field} must be a Uint8Array`);
  }
  if (expectedLength !== undefined && value.length !== expectedLength) {
    throw new RangeError(`${field} must be exactly ${expectedLength} bytes`);
  }
  return value;
}

export async function computeAegisPqXmssRoot(
  params: {
    masterSeed: Uint8Array;
    pkSeed: Uint8Array;
    height: number;
    activeLeaves?: number[];
  } & AegisWasmOption
): Promise<Uint8Array> {
  const wasm = await resolveAegisWasm(params);
  const masterSeed = assertBytes(params.masterSeed, 'masterSeed', 32);
  const pkSeed = assertBytes(params.pkSeed, 'pkSeed', 32);
  const height = validateKeystoreHeight(params.height);
  return wasm.computeXmssRoot({
    masterSeed,
    pkSeed,
    height,
    ...(params.activeLeaves !== undefined ? { activeLeaves: params.activeLeaves } : {}),
  });
}

export async function signAegisPqWots(
  params: {
    masterSeed: Uint8Array;
    pkSeed: Uint8Array;
    height: number;
    leafIdx: number;
    msgHash: Uint8Array;
    validUntil?: number;
    activeLeaves?: number[];
    maxAttempts?: number;
  } & AegisWasmOption
): Promise<AegisWasmSignResult> {
  const wasm = await resolveAegisWasm(params);
  const masterSeed = assertBytes(params.masterSeed, 'masterSeed', 32);
  const pkSeed = assertBytes(params.pkSeed, 'pkSeed', 32);
  const msgHash = assertBytes(params.msgHash, 'msgHash', 32);
  const height = validateKeystoreHeight(params.height);
  return wasm.signWots({
    masterSeed,
    pkSeed,
    height,
    leafIdx: requireUint32Int(params.leafIdx, 'leafIdx'),
    validUntil: requireUint32Int(params.validUntil ?? 0, 'validUntil'),
    msgHash,
    ...(params.activeLeaves !== undefined ? { activeLeaves: params.activeLeaves } : {}),
    ...(params.maxAttempts !== undefined ? { maxAttempts: params.maxAttempts } : {}),
  });
}

export async function verifyAegisPqWots(
  params: {
    msgHash: Uint8Array;
    pkSeed?: Uint8Array;
    pkSeedHex?: string;
    root?: Uint8Array;
    rootHex?: string;
    height: number;
    leafIdx: number;
    signature: Uint8Array | AegisWasmSignResult;
  } & AegisWasmOption
): Promise<boolean> {
  const wasm = await resolveAegisWasm(params);
  const msgHash = assertBytes(params.msgHash, 'msgHash', 32);
  const pkSeed = params.pkSeed
    ? assertBytes(params.pkSeed, 'pkSeed', 32)
    : hexToBytesStrict(params.pkSeedHex ?? '', 'pkSeedHex', 32);
  const root = params.root
    ? assertBytes(params.root, 'root', 32)
    : hexToBytesStrict(params.rootHex ?? '', 'rootHex', 32);
  const height = validateKeystoreHeight(params.height);
  return wasm.verifyWots({
    msgHash,
    pkSeed,
    root,
    height,
    leafIdx: requireUint32Int(params.leafIdx, 'leafIdx'),
    signature: params.signature,
  });
}

// ------------------------------------------------------------
// Encrypt / decrypt / export / import (AAD-bound AES-256-GCM)
// ------------------------------------------------------------

async function encryptAegisPqCryptoSection(
  publicMetadata: AegisPqPublicMetadata,
  masterSeed: Uint8Array,
  passphrase: PqPassphraseInput
): Promise<AegisPqCryptoSection> {
  const meta = validateAegisPqPublicMetadata(publicMetadata);
  assertBytes(masterSeed, 'masterSeed', AEGIS_SEED_BYTES);
  const pw = validatePassphraseInput(passphrase);
  const subtle = getSubtle();
  const aadText = buildAegisPqKeystoreAad(meta);
  const aadBytes = new TextEncoder().encode(aadText);
  const salt = getRandomBytes(SALT_BYTES);
  const iv = getRandomBytes(IV_BYTES);
  const key = await deriveAesKey(pw, salt, 'encrypt');
  let ct: Uint8Array;
  const aadHash = sha256Bytes(aadBytes);
  const aadCopy = toArrayBuffer(aadBytes);
  const masterCopy = toArrayBuffer(masterSeed);
  try {
    const encrypted = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: aadCopy,
        tagLength: 128,
      },
      key,
      masterCopy
    );
    ct = new Uint8Array(encrypted);
  } finally {
    // Wipe every temporary plaintext/AAD buffer copy, even on encrypt failure.
    aadBytes.fill(0);
    new Uint8Array(aadCopy).fill(0);
    new Uint8Array(masterCopy).fill(0);
  }
  if (ct.length !== AEGIS_CIPHERTEXT_BYTES) {
    throw new Error('AES-256-GCM produced an unexpected ciphertext length');
  }
  return {
    salt_hex: bytesToHexLower(salt),
    iv_hex: bytesToHexLower(iv),
    ciphertext_hex: bytesToHexLower(ct),
    aad_sha256_hex: bytesToHexLower(aadHash),
  };
}

async function encryptKeystoreWithPublic(
  publicMetadata: AegisPqPublicMetadata,
  masterSeed: Uint8Array,
  passphrase: PqPassphraseInput
): Promise<AegisPqKeystoreV1> {
  const meta = validateAegisPqPublicMetadata(publicMetadata);
  const crypto = await encryptAegisPqCryptoSection(meta, masterSeed, passphrase);
  return validateAegisPqKeystore({
    format: AEGIS_KEYSTORE_FORMAT,
    version: AEGIS_KEYSTORE_VERSION,
    kdf: AEGIS_KEYSTORE_KDF,
    kdf_iterations: AEGIS_KEYSTORE_KDF_ITERATIONS,
    cipher: AEGIS_KEYSTORE_CIPHER,
    public: meta,
    crypto,
  });
}

export interface CreateAegisPqKeystoreParams extends AegisWasmOption {
  masterSeed: Uint8Array;
  pkSeed: Uint8Array;
  height?: number;
  passphrase: PqPassphraseInput;
  slots?: AegisPqSlotInfo[];
  activeLeaves?: number[];
}

/**
 * Builds an `aegis-pq-keystore` v1 from explicit 32-byte seeds. The XMSS root
 * is derived inside the real WASM module via `computeXmssRoot`.
 */
export async function createAegisPqKeystore(
  params: CreateAegisPqKeystoreParams
): Promise<AegisPqKeystoreV1> {
  const masterSeed = assertBytes(params.masterSeed, 'masterSeed', AEGIS_SEED_BYTES);
  const pkSeed = assertBytes(params.pkSeed, 'pkSeed', AEGIS_SEED_BYTES);
  const height = validateKeystoreHeight(params.height ?? 12);
  validatePassphraseInput(params.passphrase);
  const wasm = await resolveAegisWasm(params);
  const root = wasm.computeXmssRoot({
    masterSeed,
    pkSeed,
    height,
    ...(params.activeLeaves !== undefined ? { activeLeaves: params.activeLeaves } : {}),
  });
  const rootHex = bytesToHexLower(assertBytes(root, 'computeXmssRoot result', 32));
  const publicMetadata = makeAegisPqPublicMetadata(
    rootHex,
    bytesToHexLower(pkSeed),
    height,
    params.slots
  );
  return encryptKeystoreWithPublic(publicMetadata, masterSeed, params.passphrase);
}

export interface GenerateAegisPqKeystoreParams extends AegisWasmOption {
  height?: number;
  passphrase: PqPassphraseInput;
  slots?: AegisPqSlotInfo[];
  activeLeaves?: number[];
}

export async function generateAegisPqKeystore(
  params: GenerateAegisPqKeystoreParams
): Promise<AegisPqKeystoreV1> {
  const height = validateKeystoreHeight(params.height ?? 12);
  validatePassphraseInput(params.passphrase);
  const masterSeed = getRandomBytes(AEGIS_SEED_BYTES);
  const pkSeed = getRandomBytes(AEGIS_SEED_BYTES);
  try {
    return await createAegisPqKeystore({
      masterSeed,
      pkSeed,
      height,
      passphrase: params.passphrase,
      ...(params.slots ? { slots: params.slots } : {}),
      ...(params.activeLeaves !== undefined ? { activeLeaves: params.activeLeaves } : {}),
      ...(params.wasm ? { wasm: params.wasm } : {}),
      ...(params.loadWasm ? { loadWasm: params.loadWasm } : {}),
      ...(params.loadAegisWasm ? { loadAegisWasm: params.loadAegisWasm } : {}),
    });
  } finally {
    masterSeed.fill(0);
  }
}

export interface DecryptedAegisPqKeystore {
  keystore: AegisPqKeystoreV1;
  masterSeed: Uint8Array;
  masterSeedHex: string;
  rootHex: string;
  pkSeedHex: string;
  height: number;
  public: AegisPqPublicMetadata;
}

export async function decryptAegisPqKeystore(
  keystore: unknown,
  passphrase: PqPassphraseInput
): Promise<DecryptedAegisPqKeystore> {
  const ks = validateAegisPqKeystore(keystore);
  const pw = validatePassphraseInput(passphrase);
  const subtle = getSubtle();
  const salt = hexToBytesStrict(ks.crypto.salt_hex, 'crypto.salt_hex', SALT_BYTES);
  const iv = hexToBytesStrict(ks.crypto.iv_hex, 'crypto.iv_hex', IV_BYTES);
  const ct = hexToBytesStrict(
    ks.crypto.ciphertext_hex,
    'crypto.ciphertext_hex',
    AEGIS_CIPHERTEXT_BYTES
  );
  const aadBytes = new TextEncoder().encode(buildAegisPqKeystoreAad(ks.public));
  const aadCopy = toArrayBuffer(aadBytes);
  const key = await deriveAesKey(pw, salt, 'decrypt');
  let plaintextBuf: ArrayBuffer;
  try {
    try {
      plaintextBuf = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(iv),
          additionalData: aadCopy,
          tagLength: 128,
        },
        key,
        toArrayBuffer(ct)
      );
    } catch {
      throw new Error('Invalid password or corrupted keystore');
    }
    const plaintext = new Uint8Array(plaintextBuf);
    if (plaintext.length !== AEGIS_SEED_BYTES) {
      plaintext.fill(0);
      throw new Error('Decrypted master_seed has unexpected length');
    }
    const masterSeed = plaintext.slice();
    plaintext.fill(0);
    return {
      keystore: ks,
      masterSeed,
      get masterSeedHex(): string {
        return bytesToHexLower(masterSeed);
      },
      rootHex: ks.public.root_hex,
      pkSeedHex: ks.public.pk_seed_hex,
      height: ks.public.height,
      public: ks.public,
    };
  } finally {
    aadBytes.fill(0);
    new Uint8Array(aadCopy).fill(0);
  }
}

/**
 * Re-encrypts an existing keystore with a fresh random 16-byte salt and
 * 12-byte IV while preserving the public metadata (and therefore its AAD).
 */
export async function reencryptAegisPqKeystore(
  keystore: unknown,
  passphrase: PqPassphraseInput
): Promise<AegisPqKeystoreV1> {
  const decrypted = await decryptAegisPqKeystore(keystore, passphrase);
  try {
    return await encryptKeystoreWithPublic(
      decrypted.public,
      decrypted.masterSeed,
      passphrase
    );
  } finally {
    decrypted.masterSeed.fill(0);
  }
}

export function exportAegisPqKeystoreJson(keystore: unknown): string {
  const validated = validateAegisPqKeystore(keystore);
  return `${JSON.stringify(validated, null, 2)}\n`;
}

export async function importAegisPqKeystoreJson(
  json: string,
  passphrase: string
): Promise<DecryptedAegisPqKeystore> {
  if (
    typeof json !== 'string' ||
    json.length === 0 ||
    json.length > AEGIS_MAX_KEYSTORE_JSON_BYTES
  ) {
    throw new Error('Keystore JSON must be a non-empty string under 32 KiB');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error('Malformed keystore JSON');
  }
  return decryptAegisPqKeystore(parsed, passphrase);
}

// ------------------------------------------------------------
// Ciphertext-only storage vault for `aegis-pq-keystore` v1
// ------------------------------------------------------------

export class AegisPqKeystoreVault {
  constructor(
    private readonly storage: StorageLike,
    private readonly storageKey: string = AEGIS_KEYSTORE_STORAGE_KEY
  ) {}

  saveKeystore(keystore: unknown): AegisPqKeystoreV1 {
    const validated = validateAegisPqKeystore(keystore);
    // Defense-in-depth monotonic slot protection even for direct callers that
    // bypass the locked helpers below: an existing same-key keystore can never
    // be regressed to an earlier leaf counter / consumed bitmap.
    let existing: AegisPqKeystoreV1 | null = null;
    try {
      existing = this.loadKeystore();
    } catch {
      existing = null;
    }
    if (existing && sameAegisPqKeyIdentity(existing.public, validated.public)) {
      assertAegisPqPublicStateMonotonic(existing.public, validated.public);
    }
    const serialized = JSON.stringify(validated);
    for (const field of ['masterSeedHex', 'master_seed', 'masterSeed']) {
      if (serialized.includes(field)) {
        throw new Error('Refusing to persist plaintext seed material');
      }
    }
    if (serialized.length > AEGIS_MAX_KEYSTORE_JSON_BYTES) {
      throw new Error('Keystore exceeds storage size cap');
    }
    this.storage.setItem(this.storageKey, serialized);
    return validated;
  }

  loadKeystore(): AegisPqKeystoreV1 | null {
    const raw = this.storage.getItem(this.storageKey);
    if (raw === null) return null;
    if (raw.length > AEGIS_MAX_KEYSTORE_JSON_BYTES) {
      throw new Error('Stored keystore exceeds size cap');
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new Error('Stored keystore JSON is corrupted');
    }
    return validateAegisPqKeystore(parsed);
  }

  clear(): void {
    this.storage.removeItem(this.storageKey);
    try {
      this.storage.removeItem(AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY);
    } catch {
      // Best-effort cleanup of the companion confirmation flag.
    }
  }

  /** Persists whether the user explicitly confirmed a recovery-kit backup for this key. */
  setBackupConfirmed(keystore: unknown, confirmed: boolean): void {
    const ks = validateAegisPqKeystore(keystore);
    this.storage.setItem(
      AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY,
      JSON.stringify({
        version: AEGIS_KEYSTORE_BACKUP_CONFIRMED_VERSION,
        fingerprint_sha256: ks.public.fingerprint_sha256,
        confirmed: confirmed === true,
      })
    );
  }

  /**
   * Returns false when the stored explicit flag is corrupt/unreadable, does not
   * belong to this exact key, or says the mandatory backup has not been
   * confirmed yet. Legacy vaults created before the confirmation flag existed
   * have no record at all and stay treated as confirmed so existing users are
   * not locked out; every record written by this version carries an explicit
   * version marker so malformed records fail closed.
   */
  isBackupConfirmed(keystore: unknown): boolean {
    const ks = validateAegisPqKeystore(keystore);
    let raw: string | null = null;
    try {
      raw = this.storage.getItem(AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY);
    } catch {
      return false;
    }
    if (raw === null) return true;
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!isPlainObject(parsed)) return false;
      assertExactKeys(
        parsed,
        ['version', 'fingerprint_sha256', 'confirmed'],
        'Backup confirmation record'
      );
      if (parsed.version !== AEGIS_KEYSTORE_BACKUP_CONFIRMED_VERSION) return false;
      if (parsed.fingerprint_sha256 !== ks.public.fingerprint_sha256) return false;
      if (parsed.confirmed !== true && parsed.confirmed !== false) return false;
      return parsed.confirmed;
    } catch {
      return false;
    }
  }

  /**
   * Captures the raw keystore + companion confirmation record so a locked
   * multi-entry write can restore the previous state if persisting the second
   * entry fails.
   */
  snapshotRawState(): { keystoreRaw: string | null; backupConfirmedRaw: string | null } {
    return {
      keystoreRaw: this.storage.getItem(this.storageKey),
      backupConfirmedRaw: this.storage.getItem(AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY),
    };
  }

  restoreRawState(snapshot: {
    keystoreRaw: string | null;
    backupConfirmedRaw: string | null;
  }): void {
    if (snapshot.keystoreRaw === null) this.storage.removeItem(this.storageKey);
    else this.storage.setItem(this.storageKey, snapshot.keystoreRaw);
    if (snapshot.backupConfirmedRaw === null) {
      this.storage.removeItem(AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY);
    } else {
      this.storage.setItem(
        AEGIS_KEYSTORE_BACKUP_CONFIRMED_KEY,
        snapshot.backupConfirmedRaw
      );
    }
  }

  /** Backing ciphertext storage. */
  backingStorage(): StorageLike {
    return this.storage;
  }
}

// ------------------------------------------------------------
// Monotonic slot-state merge + on-chain getPqState reconciliation
// ------------------------------------------------------------

const UINT64_MASK = 0xffffffffffffffffn;

export interface AegisOnchainPqSlotState {
  slot: number;
  nextLeaf: number;
  bitmap: string | bigint | number;
}

export interface AegisOnchainPqStateLike {
  initialized: boolean;
  xmssRootHex: string | null;
  xmssHeight: number;
  networkId?: number | null;
  slots?: AegisOnchainPqSlotState[] | null;
}

function normalizeSlotBitmapInput(value: unknown, field: string): bigint {
  let bm: bigint;
  if (typeof value === 'bigint') bm = value;
  else if (typeof value === 'number' && Number.isFinite(value) && Number.isInteger(value)) {
    bm = BigInt(value);
  } else if (typeof value === 'string') {
    const trimmed = value.trim();
    if (/^0x[0-9a-fA-F]{1,16}$/.test(trimmed)) bm = BigInt(trimmed);
    else if (/^[0-9]+$/.test(trimmed) && trimmed.length <= 20) bm = BigInt(trimmed);
    else throw new PqOnchainReconciliationError(`${field} is not a valid uint64 bitmap`);
  } else {
    throw new PqOnchainReconciliationError(`${field} is not a valid uint64 bitmap`);
  }
  if (bm < 0n || bm > UINT64_MASK) {
    throw new PqOnchainReconciliationError(`${field} is out of uint64 range`);
  }
  return bm;
}

/**
 * Merge two sliding-window slot counters. Incoming state is monotonically
 * unioned into local so a local counter can never trail a consumed offset.
 */
export function mergeAegisSlotCounters(
  localNext: number,
  localBitmap: bigint,
  incomingNext: number,
  incomingBitmap: bigint
): { nextLeaf: number; bitmap: bigint } {
  if (
    !Number.isInteger(localNext) ||
    localNext < 0 ||
    !Number.isInteger(incomingNext) ||
    incomingNext < 0
  ) {
    throw new PqOnchainReconciliationError('Slot nextLeaf must be a non-negative integer');
  }
  if (
    localBitmap < 0n ||
    localBitmap > UINT64_MASK ||
    incomingBitmap < 0n ||
    incomingBitmap > UINT64_MASK
  ) {
    throw new PqOnchainReconciliationError('Slot bitmap must be an unsigned 64-bit integer');
  }
  if (incomingNext === 0 && incomingBitmap !== 0n) {
    throw new PqOnchainReconciliationError(
      'Slot bitmap is non-zero while nextLeaf is 0 (inconsistent consumed state)'
    );
  }
  if (incomingNext >= localNext) {
    const delta = incomingNext - localNext;
    const shiftedLocal =
      delta >= 64 ? 0n : (localBitmap << BigInt(delta)) & UINT64_MASK;
    return {
      nextLeaf: incomingNext,
      bitmap: (incomingBitmap | shiftedLocal) & UINT64_MASK,
    };
  }
  const delta = localNext - incomingNext;
  const shiftedIncoming =
    delta >= 64 ? 0n : (incomingBitmap << BigInt(delta)) & UINT64_MASK;
  return {
    nextLeaf: localNext,
    bitmap: (localBitmap | shiftedIncoming) & UINT64_MASK,
  };
}

export function mergeAegisPqSlotWithOnchain(
  localSlot: AegisPqSlotInfo,
  onchainSlot: AegisOnchainPqSlotState,
  height: number
): AegisPqSlotInfo {
  const h = validateKeystoreHeight(height);
  const capacity = 1 << (h - 2);
  if (!onchainSlot || typeof onchainSlot !== 'object') {
    throw new PqOnchainReconciliationError('On-chain PQ slot state is malformed');
  }
  if (onchainSlot.slot !== localSlot.slot) {
    throw new PqOnchainReconciliationError(
      `On-chain PQ slot ${String(onchainSlot.slot)} does not match local slot ${localSlot.slot}`
    );
  }
  if (
    typeof onchainSlot.nextLeaf !== 'number' ||
    !Number.isInteger(onchainSlot.nextLeaf) ||
    onchainSlot.nextLeaf < 0 ||
    onchainSlot.nextLeaf > capacity
  ) {
    throw new PqOnchainReconciliationError(
      `On-chain PQ slot ${localSlot.slot} nextLeaf ${String(onchainSlot.nextLeaf)} is outside [0, ${capacity}]`
    );
  }
  const incomingBitmap = normalizeSlotBitmapInput(
    onchainSlot.bitmap,
    `onchain.slots[${localSlot.slot}].bitmap`
  );
  if (
    onchainSlot.nextLeaf < 64 &&
    (incomingBitmap >> BigInt(onchainSlot.nextLeaf)) !== 0n
  ) {
    throw new PqOnchainReconciliationError(
      `On-chain PQ slot ${localSlot.slot} bitmap has bits outside its consumed window`
    );
  }
  const localBitmap = parseCanonicalSlotBitmap(localSlot.bitmap, `slots[${localSlot.slot}].bitmap`);
  const merged = mergeAegisSlotCounters(
    localSlot.next_leaf,
    localBitmap,
    onchainSlot.nextLeaf,
    incomingBitmap
  );
  return {
    slot: localSlot.slot,
    capacity,
    next_leaf: merged.nextLeaf,
    bitmap: formatAegisSlotBitmap(merged.bitmap),
  };
}

export function reconcileAegisPqPublicWithOnchain(
  publicMetadata: AegisPqPublicMetadata,
  onchainState: AegisOnchainPqStateLike,
  expectedNetworkId?: number
): AegisPqPublicMetadata {
  const meta = validateAegisPqPublicMetadata(publicMetadata);
  if (!onchainState || typeof onchainState !== 'object') {
    throw new PqOnchainReconciliationError('On-chain getPqState result is unavailable');
  }
  if (!onchainState.initialized) return meta;
  if (expectedNetworkId !== undefined) {
    if (
      typeof onchainState.networkId !== 'number' ||
      !Number.isInteger(onchainState.networkId) ||
      onchainState.networkId !== expectedNetworkId
    ) {
      throw new PqOnchainReconciliationError(
        `On-chain PQ networkId ${String(onchainState.networkId)} does not match expected networkId ${expectedNetworkId}`
      );
    }
  }
  const slots = onchainState.slots;
  if (!Array.isArray(slots) || slots.length !== AEGIS_KEYSTORE_SLOT_COUNT) {
    throw new PqOnchainReconciliationError(
      'On-chain getPqState is initialized but did not return all 4 slot counters; refusing to sign with an unreconciled keystore'
    );
  }
  const rootRaw = typeof onchainState.xmssRootHex === 'string'
    ? onchainState.xmssRootHex.trim().replace(/^0x/i, '').toLowerCase()
    : '';
  if (!/^[0-9a-f]{64}$/.test(rootRaw) || rootRaw !== meta.root_hex) {
    throw new PqOnchainReconciliationError(
      'On-chain PQ root does not match the local keystore root; refusing to reconcile/sign'
    );
  }
  if (
    typeof onchainState.xmssHeight !== 'number' ||
    !Number.isInteger(onchainState.xmssHeight) ||
    onchainState.xmssHeight !== meta.height
  ) {
    throw new PqOnchainReconciliationError(
      `On-chain PQ height ${String(onchainState.xmssHeight)} does not match local keystore height ${meta.height}`
    );
  }
  const mergedSlots = meta.slots.map((slotInfo, idx) => {
    const chainSlot = slots[idx];
    if (!chainSlot || chainSlot.slot !== idx) {
      const found = slots.find((s) => s && s.slot === idx);
      if (!found) {
        throw new PqOnchainReconciliationError(
          `On-chain getPqState is missing slot ${idx}; refusing to sign with incomplete slot state`
        );
      }
      return mergeAegisPqSlotWithOnchain(slotInfo, found, meta.height);
    }
    return mergeAegisPqSlotWithOnchain(slotInfo, chainSlot, meta.height);
  });
  return validateAegisPqPublicMetadata({ ...meta, slots: mergedSlots });
}

// ------------------------------------------------------------
// Stateful slot reservation + commit-before-sign WOTS signing
// ------------------------------------------------------------

export interface AegisPqSignMessageFields {
  workchain?: number;
  contractAddr: Uint8Array;
  networkId?: number;
  validUntil: number;
  payloadHash: Uint8Array;
}

export interface AegisPqLeafReservation {
  slot: number;
  slotOffset: number;
  leafIdx: number;
}

export interface SignWithAegisPqKeystoreParams extends AegisWasmOption {
  keystore: AegisPqKeystoreV1;
  passphrase: PqPassphraseInput;
  slot?: number;
  leafIdx?: number;
  msgHash?: Uint8Array;
  message?: AegisPqSignMessageFields;
  validUntil?: number;
  activeLeaves?: number[];
  maxAttempts?: number;
  /**
   * Durable state commit callback. Invoked with the re-encrypted (fresh
   * salt/IV, AAD-updated) keystore BEFORE `signWots` is ever called. If the
   * callback throws, no signature is produced and the leaf remains unused.
   */
  commit: (updatedKeystore: AegisPqKeystoreV1) => void | Promise<void>;
}

export interface AegisPqSignResult {
  keystore: AegisPqKeystoreV1;
  reservation: AegisPqLeafReservation;
  signature: AegisWasmSignResult;
  msgHash: Uint8Array;
  rootHex: string;
  pkSeedHex: string;
  height: number;
}

function acceptSlotOffset(
  slot: number,
  nextLeaf: number,
  bitmap: bigint,
  offset: number,
  capacity: number
): { nextLeaf: number; bitmap: bigint } {
  if (nextLeaf >= capacity) {
    if (Number.isInteger(offset) && offset >= 0 && offset < nextLeaf) {
      const back = nextLeaf - 1 - offset;
      if (back < 64) {
        const mask = 1n << BigInt(back);
        if ((bitmap & mask) === 0n) {
          // Parity with contracts/contracts/common/wotsc256.tolk: an explicit
          // skipped leaf inside the 64-leaf replay window is still consumable
          // at the capacity boundary; only sequential allocation is exhausted.
          return { nextLeaf, bitmap: bitmap | mask };
        }
      }
      throw new LeafReuseError(
        `Device slot ${slot} leaf offset ${offset} was already consumed`
      );
    }
    throw new LeafExhaustedError(
      `Device slot ${slot} exhausted all ${capacity} leaves`
    );
  }
  if (!Number.isInteger(offset) || offset < 0 || offset >= capacity) {
    throw new LeafStateError(`offset must be an integer in [0, ${capacity - 1}]`);
  }
  if (offset >= nextLeaf) {
    const shift = offset + 1 - nextLeaf;
    const nextBitmap =
      shift >= 64 ? 1n : ((bitmap << BigInt(shift)) | 1n) & 0xffffffffffffffffn;
    return { nextLeaf: offset + 1, bitmap: nextBitmap };
  }
  const back = nextLeaf - 1 - offset;
  const mask = 1n << BigInt(back);
  if (back >= 64 || (bitmap & mask) !== 0n) {
    throw new LeafReuseError(
      `Device slot ${slot} leaf offset ${offset} was already consumed`
    );
  }
  return { nextLeaf, bitmap: bitmap | mask };
}

/**
 * Reserves a monotonic leaf in the requested slot, re-encrypts the updated
 * public metadata with fresh salt/IV, durably commits it via `commit`, and
 * ONLY THEN calls the real WASM `signWots` + `verifyWots`. Leaf reuse and
 * exhausted slots are hard-refused before any state changes.
 */
export async function signWithAegisPqKeystore(
  params: SignWithAegisPqKeystoreParams
): Promise<AegisPqSignResult> {
  if (!params || typeof params !== 'object') {
    throw new TypeError('signWithAegisPqKeystore expects an options object');
  }
  const ks = validateAegisPqKeystore(params.keystore);
  validatePassphraseInput(params.passphrase);
  if (typeof params.commit !== 'function') {
    throw new TypeError('commit callback is required (commit-before-sign)');
  }
  if (params.slot === undefined && params.leafIdx === undefined) {
    throw new LeafStateError('Either slot (0..3) or leafIdx is required');
  }
  if (params.slot !== undefined) {
    if (!Number.isInteger(params.slot) || params.slot < 0 || params.slot > 3) {
      throw new LeafStateError('Slot must be an integer in [0, 3]');
    }
  }
  const decrypted = await decryptAegisPqKeystore(ks, params.passphrase);
  const masterSeed = decrypted.masterSeed;
  let committedKeystore: AegisPqKeystoreV1 | null = null;
  try {
    // Loading/validating WASM MUST happen before the durable slot commit so a
    // missing/failed WASM fetch can never burn a one-time WOTS+C leaf.
    const wasm = await resolveAegisWasm(params);
    const height = ks.public.height;
    const capacity = 1 << (height - 2);
    let slot: number;
    let offset: number;
    if (params.leafIdx !== undefined) {
      if (
        !Number.isInteger(params.leafIdx) ||
        params.leafIdx < 0 ||
        params.leafIdx >= 1 << height
      ) {
        throw new LeafStateError(
          `leafIdx must be an integer in [0, ${(1 << height) - 1}]`
        );
      }
      const derivedSlot = Math.floor(params.leafIdx / capacity);
      const derivedOffset = params.leafIdx % capacity;
      if (params.slot !== undefined && params.slot !== derivedSlot) {
        throw new LeafStateError(
          `leafIdx ${params.leafIdx} belongs to slot ${derivedSlot}, not requested slot ${params.slot}`
        );
      }
      slot = derivedSlot;
      offset = derivedOffset;
    } else {
      slot = params.slot as number;
      offset = ks.public.slots[slot].next_leaf;
    }
    const currentSlot = ks.public.slots[slot];
    const accepted = acceptSlotOffset(
      slot,
      currentSlot.next_leaf,
      BigInt(currentSlot.bitmap),
      offset,
      capacity
    );
    const updatedSlots: AegisPqSlotInfo[] = ks.public.slots.map((s, idx) =>
      idx === slot
        ? {
            slot: s.slot,
            capacity: s.capacity,
            next_leaf: accepted.nextLeaf,
            bitmap: formatAegisSlotBitmap(accepted.bitmap),
          }
        : { ...s }
    );
    const updatedPublic = validateAegisPqPublicMetadata({
      ...ks.public,
      slots: updatedSlots,
    });
    const updatedKeystore = await encryptKeystoreWithPublic(
      updatedPublic,
      masterSeed,
      params.passphrase
    );

    // 1) Durable state commit MUST complete before any signature exists.
    await params.commit(updatedKeystore);
    committedKeystore = updatedKeystore;

    // 2) Only after commit: build msg_hash if requested, sign, self-verify.
    const leafIdx = slot * capacity + offset;
    let msgHash: Uint8Array;
    let validUntil: number;
    if (params.message) {
      if (typeof wasm.msgHash !== 'function') {
        throw new Error('Aegis PQ WASM instance does not expose msgHash');
      }
      const contractAddr = assertBytes(params.message.contractAddr, 'message.contractAddr', 32);
      const payloadHash = assertBytes(params.message.payloadHash, 'message.payloadHash', 32);
      validUntil = requireUint32Int(params.message.validUntil, 'message.validUntil');
      msgHash = wasm.msgHash({
        workchain: params.message.workchain ?? 0,
        contractAddr,
        networkId: params.message.networkId ?? -239,
        leafIdx,
        validUntil,
        payloadHash,
      });
    } else {
      if (!(params.msgHash instanceof Uint8Array) || params.msgHash.length !== 32) {
        throw new TypeError(
          'msgHash must be a 32-byte Uint8Array (or provide message fields)'
        );
      }
      msgHash = params.msgHash.slice();
      validUntil = requireUint32Int(params.validUntil ?? 0, 'validUntil');
    }
    if (!(msgHash instanceof Uint8Array) || msgHash.length !== 32) {
      throw new Error('WASM msgHash must be 32 bytes');
    }
    const pkSeed = hexToBytesStrict(ks.public.pk_seed_hex, 'public.pk_seed_hex', 32);
    const root = hexToBytesStrict(ks.public.root_hex, 'public.root_hex', 32);
    const signature = wasm.signWots({
      masterSeed,
      pkSeed,
      height,
      leafIdx,
      validUntil,
      msgHash,
      ...(params.activeLeaves !== undefined ? { activeLeaves: params.activeLeaves } : {}),
      ...(params.maxAttempts !== undefined ? { maxAttempts: params.maxAttempts } : {}),
    });
    if (!signature || signature.leafIdx !== leafIdx) {
      throw new Error('WASM signWots returned an unexpected leafIdx');
    }
    const selfVerified = wasm.verifyWots({
      msgHash,
      pkSeed,
      root,
      height,
      leafIdx,
      signature: signature.signature,
    });
    if (!selfVerified) {
      throw new Error('Generated WOTS signature failed WASM self-verification');
    }
    return {
      keystore: updatedKeystore,
      reservation: { slot, slotOffset: offset, leafIdx },
      signature,
      msgHash,
      rootHex: ks.public.root_hex,
      pkSeedHex: ks.public.pk_seed_hex,
      height,
    };
  } catch (err) {
    if (committedKeystore) {
      const failure = err instanceof Error ? err : new Error(String(err));
      try {
        (
          failure as Error & { committedKeystore?: AegisPqKeystoreV1 }
        ).committedKeystore = committedKeystore;
      } catch {
        // Frozen/sealed error objects keep their original shape.
      }
      throw failure;
    }
    throw err;
  } finally {
    masterSeed.fill(0);
  }
}

/** Extracts the durable committed keystore attached to post-commit failures. */
export function extractCommittedKeystoreFromError(
  err: unknown
): AegisPqKeystoreV1 | null {
  if (!err || typeof err !== 'object') return null;
  const candidate = (err as { committedKeystore?: unknown }).committedKeystore;
  if (!candidate) return null;
  try {
    return validateAegisPqKeystore(candidate);
  } catch {
    return null;
  }
}

// ------------------------------------------------------------
// Cross-tab Web Lock + vault CAS (single source of truth)
// ------------------------------------------------------------

export const AEGIS_KEYSTORE_LOCK_NAME = 'aegis-pq-keystore-v1';

export interface KeystoreLockManagerLike {
  request<T>(name: string, callback: () => T | Promise<T>): Promise<T>;
}

/** Thrown when the Web Locks API (`navigator.locks.request`) is unavailable (fail-closed). */
export class KeystoreLockUnavailableError extends Error {
  constructor(message = 'Cross-tab keystore lock unavailable: Web Locks API (navigator.locks.request) is unavailable (fail-closed)') {
    super(message);
    this.name = 'KeystoreLockUnavailableError';
  }
}

/**
 * Thrown when the caller's in-memory keystore snapshot is stale relative to
 * the encrypted vault (another tab or a prior post-commit failure advanced
 * the slot counters). Carries the latest vault keystore for UI reconciliation.
 */
export class BackupConfirmationRequiredError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BackupConfirmationRequiredError';
  }
}

export class PqOnchainReconciliationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PqOnchainReconciliationError';
  }
}

export class StaleKeystoreError extends Error {
  constructor(
    message: string,
    readonly currentKeystore: AegisPqKeystoreV1 | null = null
  ) {
    super(message);
    this.name = 'StaleKeystoreError';
  }
}

export function getAegisKeystoreLockManager(): KeystoreLockManagerLike | null {
  try {
    const nav = (globalThis as { navigator?: { locks?: unknown } }).navigator;
    const locks = nav?.locks as KeystoreLockManagerLike | undefined;
    if (locks && typeof locks.request === 'function') return locks;
  } catch {
    // SecurityError / unavailable navigator: caller fails closed.
  }
  return null;
}

const inProcessKeystoreLockTails = new Map<string, Promise<void>>();

async function withInProcessKeystoreMutex<T>(
  lockName: string,
  operation: () => Promise<T>
): Promise<T> {
  const previous = inProcessKeystoreLockTails.get(lockName) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const tail = previous.then(
    () => gate,
    () => gate
  );
  inProcessKeystoreLockTails.set(lockName, tail);
  await previous.catch(() => undefined);
  try {
    return await operation();
  } finally {
    release();
    if (inProcessKeystoreLockTails.get(lockName) === tail) {
      inProcessKeystoreLockTails.delete(lockName);
    }
  }
}

/**
 * Serializes keystore read-modify-write operations across tabs with the Web
 * Locks API (`navigator.locks.request`).
 *
 * FAIL CLOSED immediately with `KeystoreLockUnavailableError` when Web Locks
 * is unavailable: a non-atomic localStorage lease is not safe enough to guard
 * WOTS+C one-time leaf reservation (older WebViews could otherwise reuse a
 * leaf across tabs).
 */
export async function withAegisKeystoreLock<T>(
  operation: () => Promise<T>,
  lockManager: KeystoreLockManagerLike | null = getAegisKeystoreLockManager(),
  lockName: string = AEGIS_KEYSTORE_LOCK_NAME
): Promise<T> {
  if (!lockManager || typeof lockManager.request !== 'function') {
    throw new KeystoreLockUnavailableError(
      `Refusing unserialized keystore access for ${lockName}: Web Locks API (navigator.locks.request) is unavailable`
    );
  }
  return withInProcessKeystoreMutex(lockName, () =>
    lockManager.request(lockName, () => operation())
  );
}

export function sameAegisPqKeyIdentity(
  a: AegisPqPublicMetadata,
  b: AegisPqPublicMetadata
): boolean {
  return (
    a.scheme === b.scheme &&
    a.root_hex === b.root_hex &&
    a.pk_seed_hex === b.pk_seed_hex &&
    a.height === b.height &&
    a.fingerprint_sha256 === b.fingerprint_sha256
  );
}

/**
 * Enforces that a same-key keystore mutation never regresses any slot counter
 * or drops a consumed-bit window entry from an existing encrypted vault state.
 */
export function assertAegisPqPublicStateMonotonic(
  previous: AegisPqPublicMetadata,
  candidate: AegisPqPublicMetadata
): void {
  const prev = validateAegisPqPublicMetadata(previous);
  const next = validateAegisPqPublicMetadata(candidate);
  if (!sameAegisPqKeyIdentity(prev, next)) {
    throw new StaleKeystoreError(
      'Refusing to overwrite a different PQ keystore without explicit replacement confirmation'
    );
  }
  for (let i = 0; i < AEGIS_KEYSTORE_SLOT_COUNT; i++) {
    const pSlot = prev.slots[i];
    const nSlot = next.slots[i];
    const pBitmap = parseCanonicalSlotBitmap(pSlot.bitmap, `previous.slots[${i}].bitmap`);
    const nBitmap = parseCanonicalSlotBitmap(nSlot.bitmap, `candidate.slots[${i}].bitmap`);
    const merged = mergeAegisSlotCounters(
      pSlot.next_leaf,
      pBitmap,
      nSlot.next_leaf,
      nBitmap
    );
    if (nSlot.next_leaf > 0 && (nBitmap & 1n) !== 1n) {
      throw new StaleKeystoreError(
        `Refusing to persist invalid PQ keystore slot ${i}: candidate next_leaf=${nSlot.next_leaf} requires the latest consumed bit to be set`
      );
    }
    const windowLimit = Math.min(nSlot.next_leaf, 64);
    if (windowLimit < 64 && (nBitmap >> BigInt(windowLimit)) !== 0n) {
      throw new StaleKeystoreError(
        `Refusing to persist invalid PQ keystore slot ${i}: candidate bitmap has bits at or above the consumed window for next_leaf=${nSlot.next_leaf}`
      );
    }
    if (
      nSlot.next_leaf < pSlot.next_leaf ||
      merged.nextLeaf !== nSlot.next_leaf ||
      merged.bitmap !== nBitmap
    ) {
      throw new StaleKeystoreError(
        `Refusing to persist stale PQ keystore slot ${i}: candidate next_leaf=${nSlot.next_leaf} trails or loses consumed state from vault next_leaf=${pSlot.next_leaf}`
      );
    }
  }
}

function sameAegisPqPublicState(
  expected: AegisPqPublicMetadata,
  current: AegisPqPublicMetadata
): boolean {
  if (
    expected.scheme !== current.scheme ||
    expected.root_hex !== current.root_hex ||
    expected.pk_seed_hex !== current.pk_seed_hex ||
    expected.height !== current.height ||
    expected.leaf_count !== current.leaf_count ||
    expected.slot_capacity !== current.slot_capacity ||
    expected.fingerprint_sha256 !== current.fingerprint_sha256 ||
    expected.slots.length !== current.slots.length
  ) {
    return false;
  }
  for (let i = 0; i < expected.slots.length; i++) {
    const a = expected.slots[i];
    const b = current.slots[i];
    if (
      a.slot !== b.slot ||
      a.capacity !== b.capacity ||
      a.next_leaf !== b.next_leaf ||
      a.bitmap !== b.bitmap
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Compare-and-swap guard: validates that the encrypted vault still matches
 * the caller's in-memory snapshot before any leaf reservation/decryption.
 */
export function assertAegisKeystoreCurrentInVault(
  expectedKeystore: AegisPqKeystoreV1,
  currentVaultKeystore: AegisPqKeystoreV1 | null
): AegisPqKeystoreV1 {
  const expected = validateAegisPqKeystore(expectedKeystore);
  if (!currentVaultKeystore) {
    throw new StaleKeystoreError(
      'Persistent encrypted keystore vault is empty or was cleared; unlock or restore the keystore'
    );
  }
  const current = validateAegisPqKeystore(currentVaultKeystore);
  if (!sameAegisPqPublicState(expected.public, current.public)) {
    throw new StaleKeystoreError(
      'In-memory keystore snapshot is stale relative to the encrypted vault (another tab or prior commit advanced it); latest vault state reloaded — retry signing',
      current
    );
  }
  return current;
}

/** Re-reads the vault inside a lock and rejects stale in-memory snapshots. */
export function loadCurrentAegisKeystoreForSigning(
  vault: AegisPqKeystoreVault,
  expectedKeystore: AegisPqKeystoreV1
): AegisPqKeystoreV1 {
  return assertAegisKeystoreCurrentInVault(expectedKeystore, vault.loadKeystore());
}

export interface SignWithAegisPqKeystoreVaultParams
  extends Omit<SignWithAegisPqKeystoreParams, 'keystore' | 'commit'> {
  vault: AegisPqKeystoreVault;
  /** In-memory snapshot used for the vault CAS check inside the lock. */
  expectedKeystore: AegisPqKeystoreV1;
  lockManager?: KeystoreLockManagerLike | null;
  lockName?: string;
  onKeystoreLocked?: (current: AegisPqKeystoreV1) => void;
  /** Optional explicit durable persistence callback (defaults to vault.saveKeystore). */
  commit?: (updatedKeystore: AegisPqKeystoreV1) => void | Promise<void>;
}

/**
 * Single entry point for TMA WOTS+C signing:
 *   1. acquires the cross-tab `aegis-pq-keystore-v1` Web Lock;
 *   2. re-reads the encrypted vault and enforces CAS against the caller's
 *      in-memory snapshot (rejects stale concurrent callers);
 *   3. decrypts/reserves/re-encrypts and commits the advanced slot BEFORE
 *      any WASM signing call;
 *   4. attaches `committedKeystore` to any post-commit error so callers can
 *      reconcile even if WASM load/sign/self-verify fails.
 */
export async function signWithAegisPqKeystoreFromVault(
  params: SignWithAegisPqKeystoreVaultParams
): Promise<AegisPqSignResult> {
  if (!params || typeof params !== 'object') {
    throw new TypeError('signWithAegisPqKeystoreFromVault expects an options object');
  }
  const expected = validateAegisPqKeystore(params.expectedKeystore);
  return withAegisKeystoreLock(
    async () => {
      const currentRaw = params.vault.loadKeystore();
      const current = assertAegisKeystoreCurrentInVault(expected, currentRaw);
      if (!params.vault.isBackupConfirmed(current)) {
        throw new BackupConfirmationRequiredError(
          'Recovery-kit backup confirmation is required before signing with this keystore; complete the backup gate first'
        );
      }
      params.onKeystoreLocked?.(current);
      const {
        vault: _vault,
        expectedKeystore: _expected,
        lockManager: _lockManager,
        lockName: _lockName,
        onKeystoreLocked: _onLocked,
        commit,
        ...signParams
      } = params;
      return await signWithAegisPqKeystore({
        ...signParams,
        keystore: current,
        commit: async (updated) => {
          if (typeof commit === 'function') {
            await commit(updated);
          } else {
            params.vault.saveKeystore(updated);
          }
        },
      });
    },
    params.lockManager,
    params.lockName
  );
}

export interface SaveAegisPqKeystoreToVaultParams {
  vault: AegisPqKeystoreVault;
  keystore: unknown;
  /**
   * Snapshot read before the operation. `null` asserts the vault must still be
   * empty; a keystore asserts the vault still matches it via CAS. Omit only
   * for an explicit keep-latest replacement operation.
   */
  expectedKeystore?: AegisPqKeystoreV1 | null;
  /** Must be true only after the user explicitly confirmed replacing a different key. */
  allowReplace?: boolean;
  /** When provided, atomically persists the recovery-backup confirmation flag. */
  backupConfirmed?: boolean;
  lockManager?: KeystoreLockManagerLike | null;
  lockName?: string;
  onKeystoreLocked?: (current: AegisPqKeystoreV1 | null) => void;
}

/**
 * Single locked write path for create/import/restore/replace operations:
 *   1. acquires the cross-tab Web Lock;
 *   2. reloads the latest encrypted vault inside the lock;
 *   3. enforces CAS against the caller's pre-confirmation snapshot;
 *   4. refuses same-key writes that regress any WOTS+C slot counter/bitmap;
 *   5. requires allowReplace for a different key, then persists ciphertext.
 */
export async function saveAegisPqKeystoreToVaultLocked(
  params: SaveAegisPqKeystoreToVaultParams
): Promise<AegisPqKeystoreV1> {
  if (!params || typeof params !== 'object') {
    throw new TypeError('saveAegisPqKeystoreToVaultLocked expects an options object');
  }
  const candidate = validateAegisPqKeystore(params.keystore);
  return withAegisKeystoreLock(
    async () => {
      const current = params.vault.loadKeystore();
      params.onKeystoreLocked?.(current);
      if (params.expectedKeystore !== undefined) {
        if (params.expectedKeystore === null) {
          if (current !== null) {
            throw new StaleKeystoreError(
              'Encrypted keystore vault changed concurrently (another tab created a key); reload before retrying',
              current
            );
          }
        } else {
          assertAegisKeystoreCurrentInVault(params.expectedKeystore, current);
        }
      }
      if (current) {
        if (sameAegisPqKeyIdentity(current.public, candidate.public)) {
          assertAegisPqPublicStateMonotonic(current.public, candidate.public);
        } else if (params.allowReplace !== true) {
          throw new StaleKeystoreError(
            'Encrypted keystore vault already contains a different PQ keystore; explicit overwrite confirmation is required',
            current
          );
        }
      }
      const before = params.vault.snapshotRawState();
      try {
        params.vault.saveKeystore(candidate);
        if (typeof params.backupConfirmed === 'boolean') {
          params.vault.setBackupConfirmed(candidate, params.backupConfirmed);
        }
      } catch (err) {
        try {
          params.vault.restoreRawState(before);
        } catch {
          // If rollback itself fails, never leave a newly created key without
          // its explicit confirmation record (which would look legacy-confirmed).
          if (before.keystoreRaw === null) {
            try {
              params.vault.clear();
            } catch {
              // Best-effort cleanup while storage is failing.
            }
          }
        }
        throw err;
      }
      return candidate;
    },
    params.lockManager,
    params.lockName
  );
}

export interface ClearAegisPqKeystoreVaultLockedParams {
  vault: AegisPqKeystoreVault;
  /**
   * Snapshot read before the operation. `null` asserts the vault must still be
   * empty; a keystore asserts the vault still matches it via CAS. Omit only
   * for explicit low-level cleanup that intentionally accepts any current key.
   */
  expectedKeystore?: AegisPqKeystoreV1 | null;
  lockManager?: KeystoreLockManagerLike | null;
  lockName?: string;
}

/** Locked removal for explicit "replace key" flows. */
export async function clearAegisPqKeystoreVaultLocked(
  params: ClearAegisPqKeystoreVaultLockedParams
): Promise<void> {
  if (!params || typeof params !== 'object') {
    throw new TypeError('clearAegisPqKeystoreVaultLocked expects an options object');
  }
  return withAegisKeystoreLock(
    async () => {
      if (params.expectedKeystore !== undefined) {
        const current = params.vault.loadKeystore();
        if (params.expectedKeystore === null) {
          if (current !== null) {
            throw new StaleKeystoreError(
              'Encrypted keystore vault changed concurrently (another tab created or replaced a key); reload before deleting',
              current
            );
          }
        } else {
          assertAegisKeystoreCurrentInVault(params.expectedKeystore, current);
        }
      }
      params.vault.clear();
    },
    params.lockManager,
    params.lockName
  );
}

export interface ExportAegisPqKeystoreFromVaultParams {
  vault: AegisPqKeystoreVault;
  passphrase: PqPassphraseInput;
  /** In-memory fallback used only when the persistent vault is empty. */
  fallbackKeystore?: AegisPqKeystoreV1 | null;
  lockManager?: KeystoreLockManagerLike | null;
  lockName?: string;
  onKeystoreLocked?: (latest: AegisPqKeystoreV1) => void;
}

/**
 * Exports a fresh salt/IV re-encrypted copy of the LATEST vault keystore under
 * the cross-tab lock. Read-only: storage is never overwritten by export, so a
 * stale unlocked snapshot can never roll back advanced slot counters.
 */
export async function exportAegisPqKeystoreFromVaultLocked(
  params: ExportAegisPqKeystoreFromVaultParams
): Promise<{ keystore: AegisPqKeystoreV1; latest: AegisPqKeystoreV1; json: string }> {
  if (!params || typeof params !== 'object') {
    throw new TypeError('exportAegisPqKeystoreFromVaultLocked expects an options object');
  }
  validatePassphraseInput(params.passphrase);
  return withAegisKeystoreLock(
    async () => {
      const stored = params.vault.loadKeystore();
      const baseRaw = stored ?? params.fallbackKeystore ?? null;
      if (!baseRaw) {
        throw new Error('No encrypted Tinta PQ Keystore v1 stored to export');
      }
      const latest = validateAegisPqKeystore(baseRaw);
      if (stored) params.onKeystoreLocked?.(latest);
      const fresh = await reencryptAegisPqKeystore(latest, params.passphrase);
      return {
        keystore: fresh,
        latest,
        json: exportAegisPqKeystoreJson(fresh),
      };
    },
    params.lockManager,
    params.lockName
  );
}

export interface ReconcileAegisPqKeystoreWithOnchainParams {
  vault: AegisPqKeystoreVault;
  passphrase: PqPassphraseInput;
  onchainState: AegisOnchainPqStateLike | null | undefined;
  /** CAS snapshot for pre-sign; omit to reload latest inside the lock. */
  expectedKeystore?: AegisPqKeystoreV1 | null;
  lockManager?: KeystoreLockManagerLike | null;
  lockName?: string;
  onKeystoreLocked?: (current: AegisPqKeystoreV1) => void;
  /** Expected TON networkId (e.g. -239 mainnet, -3 testnet); enforced when on-chain state is initialized. */
  expectedNetworkId?: number;
}

/**
 * Monotonic on-chain slot reconciliation under the cross-tab Web Lock:
 *   - loads/CAS-checks latest encrypted keystore;
 *   - requires a complete initialized getPqState result or fails closed;
 *   - fast-forwards local next_leaf/bitmap to max(local, onchain) with merged
 *     consumed windows (never trailing on-chain consumed leaves);
 *   - re-encrypts with fresh salt/IV only when state actually advanced;
 *   - NEVER writes a keystore that regresses counters.
 */
export async function reconcileAegisPqKeystoreWithOnchainStateFromVault(
  params: ReconcileAegisPqKeystoreWithOnchainParams
): Promise<{ keystore: AegisPqKeystoreV1; updated: boolean }> {
  if (!params || typeof params !== 'object') {
    throw new TypeError('reconcileAegisPqKeystoreWithOnchainStateFromVault expects an options object');
  }
  validatePassphraseInput(params.passphrase);
  return withAegisKeystoreLock(
    async () => {
      const raw = params.vault.loadKeystore();
      if (!raw) {
        throw new StaleKeystoreError(
          'Persistent encrypted keystore vault is empty or was cleared; unlock or restore the keystore'
        );
      }
      const current =
        params.expectedKeystore
          ? assertAegisKeystoreCurrentInVault(params.expectedKeystore, raw)
          : validateAegisPqKeystore(raw);
      params.onKeystoreLocked?.(current);
      if (!params.onchainState) {
        throw new PqOnchainReconciliationError(
          'On-chain getPqState is unavailable; refusing to proceed without PQ slot reconciliation'
        );
      }
      if (!params.onchainState.initialized) {
        return { keystore: current, updated: false };
      }
      const nextPublic = reconcileAegisPqPublicWithOnchain(
        current.public,
        params.onchainState,
        params.expectedNetworkId
      );
      if (sameAegisPqPublicState(current.public, nextPublic)) {
        return { keystore: current, updated: false };
      }
      const decrypted = await decryptAegisPqKeystore(current, params.passphrase);
      let updated: AegisPqKeystoreV1;
      try {
        updated = await encryptKeystoreWithPublic(
          nextPublic,
          decrypted.masterSeed,
          params.passphrase
        );
      } finally {
        decrypted.masterSeed.fill(0);
      }
      assertAegisPqPublicStateMonotonic(current.public, updated.public);
      params.vault.saveKeystore(updated);
      return { keystore: updated, updated: true };
    },
    params.lockManager,
    params.lockName
  );
}

export interface SetAegisPqKeystoreBackupConfirmedParams {
  vault: AegisPqKeystoreVault;
  keystore: unknown;
  confirmed: boolean;
  lockManager?: KeystoreLockManagerLike | null;
  lockName?: string;
}

/** Locked persistence for the explicit recovery-backup confirmation flag. */
export async function setAegisPqKeystoreBackupConfirmedLocked(
  params: SetAegisPqKeystoreBackupConfirmedParams
): Promise<void> {
  if (!params || typeof params !== 'object') {
    throw new TypeError('setAegisPqKeystoreBackupConfirmedLocked expects an options object');
  }
  const ks = validateAegisPqKeystore(params.keystore);
  return withAegisKeystoreLock(
    async () => {
      const current = params.vault.loadKeystore();
      if (!current) {
        throw new StaleKeystoreError(
          'Persistent encrypted keystore vault is empty or was cleared; cannot record backup confirmation'
        );
      }
      if (
        !sameAegisPqKeyIdentity(current.public, ks.public) ||
        current.public.fingerprint_sha256 !== ks.public.fingerprint_sha256
      ) {
        throw new StaleKeystoreError(
          'Refusing to record backup confirmation for a stale or different PQ keystore than the one stored in the vault',
          current
        );
      }
      params.vault.setBackupConfirmed(current, params.confirmed === true);
    },
    params.lockManager,
    params.lockName
  );
}

export interface ReserveNextAegisPqKeystoreLeafParams {
  vault: AegisPqKeystoreVault;
  expectedKeystore: AegisPqKeystoreV1;
  passphrase: PqPassphraseInput;
  slot: number;
  lockManager?: KeystoreLockManagerLike | null;
  lockName?: string;
  onKeystoreLocked?: (current: AegisPqKeystoreV1) => void;
}

export interface ReserveNextAegisPqKeystoreLeafResult {
  keystore: AegisPqKeystoreV1;
  reservation: AegisPqLeafReservation;
}

/**
 * Reserves the next leaf in a slot by advancing the encrypted keystore vault
 * atomically (fresh salt/IV + updated AAD) under the cross-tab Web Lock.
 */
export async function reserveNextAegisPqKeystoreLeaf(
  params: ReserveNextAegisPqKeystoreLeafParams
): Promise<ReserveNextAegisPqKeystoreLeafResult> {
  if (!params || typeof params !== 'object') {
    throw new TypeError('reserveNextAegisPqKeystoreLeaf expects an options object');
  }
  const expected = validateAegisPqKeystore(params.expectedKeystore);
  validatePassphraseInput(params.passphrase);
  if (!Number.isInteger(params.slot) || params.slot < 0 || params.slot > 3) {
    throw new LeafStateError('Slot must be an integer in [0, 3]');
  }
  return withAegisKeystoreLock(
    async () => {
      const current = assertAegisKeystoreCurrentInVault(
        expected,
        params.vault.loadKeystore()
      );
      if (!params.vault.isBackupConfirmed(current)) {
        throw new BackupConfirmationRequiredError(
          'Recovery-kit backup confirmation is required before reserving leaves for this keystore; complete the backup gate first'
        );
      }
      params.onKeystoreLocked?.(current);
      const capacity = 1 << (current.public.height - 2);
      const slotInfo = current.public.slots[params.slot];
      const offset = slotInfo.next_leaf;
      const accepted = acceptSlotOffset(
        params.slot,
        slotInfo.next_leaf,
        BigInt(slotInfo.bitmap),
        offset,
        capacity
      );
      const decrypted = await decryptAegisPqKeystore(current, params.passphrase);
      const masterSeed = decrypted.masterSeed;
      let updatedKeystore: AegisPqKeystoreV1;
      try {
        const updatedSlots: AegisPqSlotInfo[] = current.public.slots.map((s, idx) =>
          idx === params.slot
            ? {
                slot: s.slot,
                capacity: s.capacity,
                next_leaf: accepted.nextLeaf,
                bitmap: formatAegisSlotBitmap(accepted.bitmap),
              }
            : { ...s }
        );
        const updatedPublic = validateAegisPqPublicMetadata({
          ...current.public,
          slots: updatedSlots,
        });
        updatedKeystore = await encryptKeystoreWithPublic(
          updatedPublic,
          masterSeed,
          params.passphrase
        );
      } finally {
        masterSeed.fill(0);
      }
      params.vault.saveKeystore(updatedKeystore);
      return {
        keystore: updatedKeystore,
        reservation: {
          slot: params.slot,
          slotOffset: offset,
          leafIdx: params.slot * capacity + offset,
        },
      };
    },
    params.lockManager,
    params.lockName
  );
}

export function peekNextAegisPqLeaf(
  keystore: AegisPqKeystoreV1,
  slot: number
): AegisPqLeafReservation | null {
  const ks = validateAegisPqKeystore(keystore);
  if (!Number.isInteger(slot) || slot < 0 || slot > 3) {
    throw new LeafStateError('Slot must be an integer in [0, 3]');
  }
  const info = ks.public.slots[slot];
  if (info.next_leaf >= ks.public.slot_capacity) return null;
  return {
    slot,
    slotOffset: info.next_leaf,
    leafIdx: slot * ks.public.slot_capacity + info.next_leaf,
  };
}

export async function verifyAegisPqSignature(
  params: {
    keystore?: AegisPqKeystoreV1;
    rootHex?: string;
    pkSeedHex?: string;
    height?: number;
    msgHash: Uint8Array;
    leafIdx: number;
    signature: Uint8Array | AegisWasmSignResult;
  } & AegisWasmOption
): Promise<boolean> {
  let rootHex = params.rootHex;
  let pkSeedHex = params.pkSeedHex;
  let height = params.height;
  if (params.keystore) {
    const ks = validateAegisPqKeystore(params.keystore);
    rootHex = ks.public.root_hex;
    pkSeedHex = ks.public.pk_seed_hex;
    height = ks.public.height;
  }
  if (!rootHex || !pkSeedHex || height === undefined) {
    throw new Error('verifyAegisPqSignature requires keystore or rootHex/pkSeedHex/height');
  }
  return verifyAegisPqWots({
    msgHash: params.msgHash,
    rootHex,
    pkSeedHex,
    height,
    leafIdx: params.leafIdx,
    signature: params.signature,
    ...(params.wasm ? { wasm: params.wasm } : {}),
    ...(params.loadWasm ? { loadWasm: params.loadWasm } : {}),
    ...(params.loadAegisWasm ? { loadAegisWasm: params.loadAegisWasm } : {}),
  });
}
