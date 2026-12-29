/**
 * aegisWasm.mjs — Zero-dependency ES module loader for `aegis_pq_wasm.wasm`.
 *
 * Works in modern browsers / TMA WebViews and Node.js using only standard
 * `WebAssembly.instantiate`. No wasm-bindgen / wasm-pack / npm dependencies.
 *
 * Every WASM linear-memory allocation is released through `aegis_zeroize_free`
 * inside a `finally` block so seeds and key material never linger in memory.
 */

export const ERRORS = Object.freeze({
  NULL_PTR: -1,
  INVALID_ARG: -2,
  OUTPUT_TOO_SMALL: -3,
  LEAF_NOT_ACTIVE: -4,
  GRINDING_EXHAUSTED: -5,
  ORACLE_INVALID: -6,
  ORACLE_EMPTY: -7,
  ORACLE_FEED_NOT_FOUND: -8,
});

export const WOTS_L = 136;
export const WOTS_CHAIN_BYTES = 32;
export const WOTS_SIGNATURE_PREFIX_BYTES = 4;
export const ORACLE_LEAF_BYTES = 38;
export const ORACLE_PROOF_STEP_BYTES = 33;

/** Binary compact WOTS signature size: 4 + 136*32 + height*32 bytes. */
export function wotsSignatureByteLength(height) {
  const h = toU32(height, 'height', 2, 16);
  return WOTS_SIGNATURE_PREFIX_BYTES + WOTS_L * WOTS_CHAIN_BYTES + h * 32;
}

const ERROR_TEXT = Object.freeze({
  '-1': 'null pointer',
  '-2': 'invalid argument / malformed input',
  '-3': 'output buffer too small',
  '-4': 'leaf not active in sparse tree',
  '-5': 'grinding exhausted',
  '-6': 'invalid or duplicate Oracle feed id',
  '-7': 'empty Oracle leaves',
  '-8': 'Oracle feed not found',
});

const DEFAULT_WASM_URL = new URL(
  '../target/wasm32-unknown-unknown/release/aegis_pq_wasm.wasm',
  import.meta.url
);

export class AegisWasmError extends Error {
  constructor(code, fnName) {
    super(`${fnName} failed with code ${code} (${ERROR_TEXT[String(code)] || 'unknown error'})`);
    this.name = 'AegisWasmError';
    this.code = code;
  }
}

function toBytes(value, name, requiredLength) {
  let bytes;
  if (value instanceof Uint8Array) {
    bytes = value;
  } else if (value instanceof ArrayBuffer) {
    bytes = new Uint8Array(value);
  } else if (ArrayBuffer.isView(value)) {
    bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  } else {
    throw new TypeError(`${name} must be a Uint8Array (or ArrayBuffer/view)`);
  }
  if (requiredLength !== undefined && bytes.length !== requiredLength) {
    throw new RangeError(`${name} must be exactly ${requiredLength} bytes, got ${bytes.length}`);
  }
  return bytes;
}

function toU32(value, name, min = 0, max = 0xffffffff) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer in ${min}..=${max}, got ${String(value)}`);
  }
  return value >>> 0;
}

function toI32(value, name, min = -0x80000000, max = 0x7fffffff) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer in ${min}..=${max}, got ${String(value)}`);
  }
  return value | 0;
}

function toBigIntU64(value, name) {
  let v;
  if (typeof value === 'bigint') {
    v = value;
  } else if (typeof value === 'number' && Number.isSafeInteger(value)) {
    v = BigInt(value);
  } else if (typeof value === 'string' && /^[0-9]+$/.test(value.trim())) {
    v = BigInt(value.trim());
  } else {
    throw new TypeError(`${name} must be a non-negative integer, bigint, or decimal string`);
  }
  if (v < 0n || v > 0xffffffffffffffffn) {
    throw new RangeError(`${name} must fit in u64`);
  }
  return v;
}

function toBigIntU128(value, name) {
  let v;
  if (typeof value === 'bigint') {
    v = value;
  } else if (typeof value === 'number' && Number.isSafeInteger(value)) {
    v = BigInt(value);
  } else if (typeof value === 'string') {
    const s = value.trim();
    if (/^0x[0-9a-fA-F]+$/.test(s) || /^[0-9]+$/.test(s)) {
      v = BigInt(s);
    } else {
      throw new TypeError(`${name} must be a decimal/0x-hex string, number, or bigint`);
    }
  } else {
    throw new TypeError(`${name} must be a decimal/0x-hex string, number, or bigint`);
  }
  if (v < 0n || v > (1n << 128n) - 1n) {
    throw new RangeError(`${name} must fit in u128`);
  }
  return v;
}

function bigintToBytesBE(value, length) {
  const out = new Uint8Array(length);
  let x = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string') throw new TypeError('hex must be a string');
  let s = hex.trim();
  if (s.startsWith('0x') || s.startsWith('0X')) s = s.slice(2);
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) {
    throw new TypeError('hex string must have even length and only hex digits');
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  const b = toBytes(bytes, 'bytes');
  let out = '';
  for (let i = 0; i < b.length; i++) {
    out += b[i].toString(16).padStart(2, '0');
  }
  return out;
}

function encodeActiveLeaves(activeLeaves, height) {
  if (!Array.isArray(activeLeaves)) {
    throw new TypeError('activeLeaves must be an array of u32 leaf indices');
  }
  if (activeLeaves.length > (1 << 20)) {
    throw new RangeError('too many activeLeaves');
  }
  const limit = 2 ** height;
  const out = new Uint8Array(activeLeaves.length * 4);
  const view = new DataView(out.buffer);
  for (let i = 0; i < activeLeaves.length; i++) {
    const leaf = toU32(activeLeaves[i], `activeLeaves[${i}]`);
    if (leaf >= limit) {
      throw new RangeError(`activeLeaves[${i}] = ${leaf} is out of range for height ${height}`);
    }
    view.setUint32(i * 4, leaf, true);
  }
  return out;
}

function parseTreeParams(params, requireMsgHash) {
  if (!params || typeof params !== 'object') {
    throw new TypeError('expected an options object');
  }
  const masterSeed = toBytes(params.masterSeed, 'masterSeed', 32);
  const pkSeed = toBytes(params.pkSeed, 'pkSeed', 32);
  const height = toU32(params.height, 'height', 2, 16);
  const sparse = params.activeLeaves !== undefined && params.activeLeaves !== null;
  const activeBytes = sparse ? encodeActiveLeaves(params.activeLeaves, height) : new Uint8Array(0);
  const activeCount = sparse ? params.activeLeaves.length : 0;
  let msgHash = null;
  if (requireMsgHash) {
    msgHash = toBytes(params.msgHash, 'msgHash', 32);
  }
  return {
    masterSeed,
    pkSeed,
    height,
    mode: sparse ? 1 : 0,
    activeBytes,
    activeCount,
    msgHash,
  };
}

function encodeOracleLeaf(leaf, name = 'leaf') {
  if (!leaf || typeof leaf !== 'object') {
    throw new TypeError(`${name} must be an object`);
  }
  const feedId = toU32(leaf.feedId, `${name}.feedId`, 0, 0xffff);
  const priceWad = toBigIntU128(leaf.priceWad, `${name}.priceWad`);
  const sigmaWad = toBigIntU128(leaf.sigmaWad, `${name}.sigmaWad`);
  const sampleTs = toU32(leaf.sampleTs, `${name}.sampleTs`);
  const out = new Uint8Array(ORACLE_LEAF_BYTES);
  out[0] = (feedId >>> 8) & 0xff;
  out[1] = feedId & 0xff;
  out.set(bigintToBytesBE(priceWad, 16), 2);
  out.set(bigintToBytesBE(sigmaWad, 16), 18);
  out[34] = (sampleTs >>> 24) & 0xff;
  out[35] = (sampleTs >>> 16) & 0xff;
  out[36] = (sampleTs >>> 8) & 0xff;
  out[37] = sampleTs & 0xff;
  return out;
}

function encodeOracleLeaves(leaves) {
  if (!Array.isArray(leaves)) {
    throw new TypeError('leaves must be an array of Oracle feed objects');
  }
  if (leaves.length === 0) {
    throw new RangeError('leaves must contain at least one Oracle feed');
  }
  if (leaves.length > 0xffffffff) {
    throw new RangeError('too many Oracle leaves');
  }
  const out = new Uint8Array(leaves.length * ORACLE_LEAF_BYTES);
  for (let i = 0; i < leaves.length; i++) {
    out.set(encodeOracleLeaf(leaves[i], `leaves[${i}]`), i * ORACLE_LEAF_BYTES);
  }
  return out;
}

const REQUIRED_EXPORTS = [
  'memory',
  'aegis_alloc',
  'aegis_zeroize_free',
  'aegis_msg_hash',
  'aegis_epoch_payload_hash',
  'aegis_xmss_compute_root',
  'aegis_wots_sign',
  'aegis_wots_verify',
  'aegis_oracle_merkle_root',
  'aegis_oracle_merkle_proof',
  'aegis_oracle_merkle_verify',
];

export class AegisWasm {
  constructor(instance) {
    if (!instance || !instance.exports) {
      throw new TypeError('AegisWasm requires a WebAssembly.Instance');
    }
    for (const name of REQUIRED_EXPORTS) {
      if (!(name in instance.exports)) {
        throw new Error(`aegis_pq_wasm.wasm is missing required export "${name}"`);
      }
    }
    this.instance = instance;
    this._exports = instance.exports;
  }

  _allocInto(bytes, allocations) {
    const len = bytes.length;
    if (len === 0) return 0;
    const ptr = this._exports.aegis_alloc(len);
    if (ptr === 0) {
      throw new Error('aegis_alloc failed (out of WASM linear memory)');
    }
    // Refresh the memory view: aegis_alloc may have grown linear memory.
    new Uint8Array(this._exports.memory.buffer, ptr, len).set(bytes);
    allocations.push({ ptr, len });
    return ptr;
  }

  _allocZeroed(len, allocations) {
    if (len === 0) return 0;
    const ptr = this._exports.aegis_alloc(len);
    if (ptr === 0) {
      throw new Error('aegis_alloc failed (out of WASM linear memory)');
    }
    allocations.push({ ptr, len });
    return ptr;
  }

  _readOut(ptr, len) {
    if (len === 0) return new Uint8Array(0);
    return new Uint8Array(this._exports.memory.buffer, ptr, len).slice();
  }

  _freeAll(allocations) {
    for (const { ptr, len } of allocations) {
      if (ptr !== 0 && len > 0) {
        // Volatile-zeroize + free ALL WASM linear-memory blocks (including seeds).
        this._exports.aegis_zeroize_free(ptr, len);
      }
    }
    allocations.length = 0;
  }

  _check(rc, fnName) {
    if (rc < 0) throw new AegisWasmError(rc, fnName);
    return rc;
  }

  /** Computes `msg_hash = SHA256(DOM_MSG || workchain || contract || network || leaf || expiry || payload_hash)`. */
  msgHash(params) {
    if (!params || typeof params !== 'object') throw new TypeError('expected an options object');
    const workchain = toI32(params.workchain ?? 0, 'workchain', -128, 127);
    const contractAddr = toBytes(params.contractAddr, 'contractAddr', 32);
    const networkId = toI32(params.networkId ?? -239, 'networkId');
    const leafIdx = toU32(params.leafIdx, 'leafIdx');
    const validUntil = toU32(params.validUntil, 'validUntil');
    const payloadHash = toBytes(params.payloadHash, 'payloadHash', 32);
    const allocations = [];
    try {
      const contractPtr = this._allocInto(contractAddr, allocations);
      const payloadPtr = this._allocInto(payloadHash, allocations);
      const outPtr = this._allocZeroed(32, allocations);
      const rc = this._exports.aegis_msg_hash(
        workchain,
        contractPtr,
        networkId,
        leafIdx,
        validUntil,
        payloadPtr,
        outPtr
      );
      this._check(rc, 'aegis_msg_hash');
      return this._readOut(outPtr, 32);
    } finally {
      this._freeAll(allocations);
    }
  }

  /** Computes `epoch_payload_hash = SHA256(DOM_ORACLE || epoch_id[u64] || epoch_ts[u32] || root[32])`. */
  epochPayloadHash(params) {
    if (!params || typeof params !== 'object') throw new TypeError('expected an options object');
    const epochId = toBigIntU64(params.epochId, 'epochId');
    const epochTs = toU32(params.epochTs, 'epochTs');
    const root = toBytes(params.root, 'root', 32);
    const allocations = [];
    try {
      const rootPtr = this._allocInto(root, allocations);
      const outPtr = this._allocZeroed(32, allocations);
      const rc = this._exports.aegis_epoch_payload_hash(epochId, epochTs, rootPtr, outPtr);
      this._check(rc, 'aegis_epoch_payload_hash');
      return this._readOut(outPtr, 32);
    } finally {
      this._freeAll(allocations);
    }
  }

  /**
   * Computes the XMSS root. Omit `activeLeaves` for a full tree; pass an array
   * (including `[]`) to use sparse mode (`XmssTree::new_sparse`).
   */
  computeXmssRoot(params) {
    const p = parseTreeParams(params, false);
    const allocations = [];
    try {
      const masterPtr = this._allocInto(p.masterSeed, allocations);
      const pkPtr = this._allocInto(p.pkSeed, allocations);
      const activePtr = this._allocInto(p.activeBytes, allocations);
      const outPtr = this._allocZeroed(32, allocations);
      const rc = this._exports.aegis_xmss_compute_root(
        masterPtr,
        pkPtr,
        p.height,
        p.mode,
        activePtr,
        p.activeCount,
        outPtr
      );
      this._check(rc, 'aegis_xmss_compute_root');
      return this._readOut(outPtr, 32);
    } finally {
      this._freeAll(allocations);
    }
  }

  /**
   * Signs a 32-byte `msgHash` with WOTS+C-256-Fast, returning the compact
   * binary signature plus parsed counter/chains/authPath.
   */
  signWots(params) {
    const p = parseTreeParams(params, true);
    const leafIdx = toU32(params.leafIdx, 'leafIdx');
    if (leafIdx >= 2 ** p.height) {
      throw new RangeError(`leafIdx ${leafIdx} is out of range for height ${p.height}`);
    }
    const validUntil = toU32(params.validUntil ?? 0, 'validUntil');
    const maxAttempts =
      params.maxAttempts === undefined ? 0 : toU32(params.maxAttempts, 'maxAttempts');
    const sigLen = wotsSignatureByteLength(p.height);
    const allocations = [];
    try {
      const masterPtr = this._allocInto(p.masterSeed, allocations);
      const pkPtr = this._allocInto(p.pkSeed, allocations);
      const msgPtr = this._allocInto(p.msgHash, allocations);
      const activePtr = this._allocInto(p.activeBytes, allocations);
      const outPtr = this._allocZeroed(sigLen, allocations);
      const rc = this._exports.aegis_wots_sign(
        masterPtr,
        pkPtr,
        p.height,
        p.mode,
        activePtr,
        p.activeCount,
        leafIdx,
        validUntil,
        msgPtr,
        maxAttempts,
        outPtr,
        sigLen
      );
      this._check(rc, 'aegis_wots_sign');
      const blob = this._readOut(outPtr, sigLen);
      return parseWotsBlob(blob, leafIdx, validUntil, p.msgHash);
    } finally {
      this._freeAll(allocations);
    }
  }

  /**
   * Verifies a compact binary signature against `msgHash`, `pkSeed`, `root`,
   * `height`, and `leafIdx`. Returns `true`/`false`; malformed arguments or a
   * malformed signature blob throw.
   */
  verifyWots(params) {
    if (!params || typeof params !== 'object') throw new TypeError('expected an options object');
    const msgHash = toBytes(params.msgHash, 'msgHash', 32);
    const pkSeed = toBytes(params.pkSeed, 'pkSeed', 32);
    const root = toBytes(params.root, 'root', 32);
    const height = toU32(params.height, 'height', 2, 16);
    const leafIdx = toU32(params.leafIdx, 'leafIdx');
    if (leafIdx >= 2 ** height) {
      throw new RangeError(`leafIdx ${leafIdx} is out of range for height ${height}`);
    }
    let sigValue = params.signature;
    if (
      sigValue &&
      typeof sigValue === 'object' &&
      !(sigValue instanceof Uint8Array) &&
      !(sigValue instanceof ArrayBuffer) &&
      !ArrayBuffer.isView(sigValue) &&
      'signature' in sigValue
    ) {
      sigValue = sigValue.signature;
    }
    const expectedLen = wotsSignatureByteLength(height);
    const sigBlob = toBytes(sigValue, 'signature', expectedLen);
    const allocations = [];
    try {
      const msgPtr = this._allocInto(msgHash, allocations);
      const pkPtr = this._allocInto(pkSeed, allocations);
      const rootPtr = this._allocInto(root, allocations);
      const sigPtr = this._allocInto(sigBlob, allocations);
      const rc = this._exports.aegis_wots_verify(
        msgPtr,
        pkPtr,
        rootPtr,
        height,
        leafIdx,
        sigPtr,
        sigBlob.length
      );
      this._check(rc, 'aegis_wots_verify');
      return rc === 1;
    } finally {
      this._freeAll(allocations);
    }
  }

  /** Builds the Oracle Epoch Merkle root from `OracleFeed[]`. */
  oracleMerkleRoot(leaves) {
    const encoded = encodeOracleLeaves(leaves);
    const allocations = [];
    try {
      const leavesPtr = this._allocInto(encoded, allocations);
      const outPtr = this._allocZeroed(32, allocations);
      const rc = this._exports.aegis_oracle_merkle_root(
        leavesPtr,
        leaves.length,
        outPtr
      );
      this._check(rc, 'aegis_oracle_merkle_root');
      return this._readOut(outPtr, 32);
    } finally {
      this._freeAll(allocations);
    }
  }

  /** Builds a directional inclusion proof (33-byte steps) for `feedId`. */
  oracleMerkleProof(leaves, feedId) {
    const encoded = encodeOracleLeaves(leaves);
    const id = toU32(feedId, 'feedId', 0, 0xffff);
    const padded = nextPowerOfTwo(leaves.length);
    const depth = padded <= 1 ? 0 : Math.ceil(Math.log2(padded));
    const maxProofBytes = depth * ORACLE_PROOF_STEP_BYTES;
    const allocations = [];
    try {
      const leavesPtr = this._allocInto(encoded, allocations);
      const outPtr = this._allocZeroed(maxProofBytes, allocations);
      const rc = this._exports.aegis_oracle_merkle_proof(
        leavesPtr,
        leaves.length,
        id,
        outPtr,
        maxProofBytes
      );
      this._check(rc, 'aegis_oracle_merkle_proof');
      return this._readOut(outPtr, rc);
    } finally {
      this._freeAll(allocations);
    }
  }

  /** Verifies a single Oracle price leaf against `root` with a 33-byte-step proof. */
  verifyOracleProof(params) {
    if (!params || typeof params !== 'object') throw new TypeError('expected an options object');
    const leaf = encodeOracleLeaf(params.leaf, 'leaf');
    const root = toBytes(params.root, 'root', 32);
    const proof = toBytes(params.proof, 'proof');
    if (proof.length % ORACLE_PROOF_STEP_BYTES !== 0) {
      throw new RangeError(`proof length must be a multiple of ${ORACLE_PROOF_STEP_BYTES}`);
    }
    if (proof.length / ORACLE_PROOF_STEP_BYTES > 64) {
      throw new RangeError('proof has too many steps');
    }
    const allocations = [];
    try {
      const leafPtr = this._allocInto(leaf, allocations);
      const rootPtr = this._allocInto(root, allocations);
      const proofPtr = this._allocInto(proof, allocations);
      const rc = this._exports.aegis_oracle_merkle_verify(
        leafPtr,
        rootPtr,
        proofPtr,
        proof.length
      );
      this._check(rc, 'aegis_oracle_merkle_verify');
      return rc === 1;
    } finally {
      this._freeAll(allocations);
    }
  }

  /** Alias for `verifyOracleProof`. */
  oracleMerkleVerify(params) {
    return this.verifyOracleProof(params);
  }
}

function nextPowerOfTwo(n) {
  if (n <= 1) return 1;
  let p = 1;
  while (p < n) p *= 2;
  return p;
}

function parseWotsBlob(blob, leafIdx, validUntil, msgHash) {
  const dv = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const counter = dv.getUint32(0, false);
  const chains = [];
  let off = WOTS_SIGNATURE_PREFIX_BYTES;
  for (let i = 0; i < WOTS_L; i++) {
    chains.push(blob.slice(off, off + 32));
    off += 32;
  }
  const authPath = [];
  const remaining = blob.length - off;
  if (remaining % 32 !== 0) {
    throw new Error('internal error: malformed compact signature length');
  }
  const height = remaining / 32;
  for (let i = 0; i < height; i++) {
    authPath.push(blob.slice(off, off + 32));
    off += 32;
  }
  return {
    leafIdx,
    validUntil,
    counter,
    msgHash: msgHash.slice(),
    chains,
    authPath,
    signature: blob,
  };
}

async function loadBytesFromSource(source) {
  if (source instanceof WebAssembly.Module) {
    return { module: source };
  }
  if (source instanceof ArrayBuffer) {
    return { bytes: new Uint8Array(source) };
  }
  if (ArrayBuffer.isView(source)) {
    const bytes =
      source instanceof Uint8Array
        ? source
        : new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
    return { bytes };
  }
  if (typeof source === 'string' || source instanceof URL) {
    const isNode =
      typeof process !== 'undefined' &&
      process.versions &&
      typeof process.versions.node === 'string';
    if (isNode) {
      const href = source instanceof URL ? source.href : source;
      if (/^https?:\/\//i.test(href)) {
        const res = await fetch(href);
        if (!res.ok) throw new Error(`failed to fetch WASM: ${res.status} ${res.statusText}`);
        return { bytes: new Uint8Array(await res.arrayBuffer()) };
      }
      const { readFile } = await import('node:fs/promises');
      const data = await readFile(source);
      return { bytes: new Uint8Array(data.buffer, data.byteOffset, data.byteLength) };
    }
    const url = source instanceof URL ? source : new URL(source, import.meta.url);
    const res = await fetch(url);
    if (!res.ok) throw new Error(`failed to fetch WASM ${url}: ${res.status}`);
    return { bytes: new Uint8Array(await res.arrayBuffer()) };
  }
  throw new TypeError(
    'WASM source must be a URL/path string, URL, Uint8Array, ArrayBuffer, or WebAssembly.Module'
  );
}

/**
 * Instantiates the WASM module.
 * @param {string|URL|Uint8Array|ArrayBuffer|WebAssembly.Module} [source]
 *   Defaults to the freshly built `wasm-rs/target/wasm32-unknown-unknown/release/aegis_pq_wasm.wasm`
 *   relative to this module.
 * @returns {Promise<AegisWasm>}
 */
export async function loadAegisWasm(source = DEFAULT_WASM_URL) {
  const resolved = await loadBytesFromSource(source === null ? DEFAULT_WASM_URL : source);
  let instance;
  if (resolved.module) {
    instance = await WebAssembly.instantiate(resolved.module, {});
  } else {
    const result = await WebAssembly.instantiate(resolved.bytes, {});
    instance = result.instance;
  }
  return new AegisWasm(instance);
}
