import { createHash } from 'crypto';
import { Address, beginCell, Cell } from '@ton/core';

export const WOTS_N = 32;
export const WOTS_W = 4;
export const WOTS_W_MAX = 3;
export const WOTS_L = 136;
export const WOTS_TARGET_SUM = 254;
export const WOTS_VERIFY_STEPS = 154; // 136 * 3 - 254
export const WOTS_CHUNKS = 46; // 45 * 3 + 1

export const DOM_SK = Buffer.from('AEGISSK_', 'ascii');
export const DOM_MSG = Buffer.from('AEGISMSG', 'ascii');
export const DOM_DIGEST = Buffer.from('AEGISDIG', 'ascii');
export const DOM_CHAIN = Buffer.from('AEGISCHN', 'ascii');
export const DOM_CHUNK = Buffer.from('AEGISCHK', 'ascii');
export const DOM_LEAF = Buffer.from('AEGISLEA', 'ascii');
export const DOM_NODE = Buffer.from('AEGISNOD', 'ascii');

function sha256(...parts: Buffer[]): Buffer {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
}

function sha512(...parts: Buffer[]): Buffer {
  const h = createHash('sha512');
  for (const p of parts) h.update(p);
  return h.digest();
}

function u8(n: number): Buffer {
  return Buffer.from([n & 0xff]);
}

function u32BE(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function i32BE(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n, 0);
  return b;
}

function i8(n: number): Buffer {
  const b = Buffer.alloc(1);
  b.writeInt8(n, 0);
  return b;
}

export function deriveChainSk(
  masterSeed: Buffer,
  pkSeed: Buffer,
  leafIdx: number,
  chainIdx: number
): Buffer {
  return sha256(DOM_SK, masterSeed, pkSeed, u32BE(leafIdx), u8(chainIdx));
}

export function chainHash(
  val: Buffer,
  pkSeed: Buffer,
  leafIdx: number,
  chainIdx: number,
  startStep: number,
  endStep: number
): Buffer {
  let cur = val;
  const leafBuf = u32BE(leafIdx);
  const cBuf = u8(chainIdx);
  for (let step = startStep; step < endStep; step++) {
    cur = sha256(DOM_CHAIN, pkSeed, leafBuf, cBuf, u8(step), cur);
  }
  return cur;
}

export function computeMsgHash(
  workchain: number,
  contractAddrHash: Buffer,
  networkId: number,
  leafIdx: number,
  validUntil: number,
  payloadHash: Buffer
): Buffer {
  if (contractAddrHash.length !== 32) throw new Error('contractAddrHash must be 32B');
  if (payloadHash.length !== 32) throw new Error('payloadHash must be 32B');
  return sha256(
    DOM_MSG,
    i8(workchain),
    contractAddrHash,
    i32BE(networkId),
    u32BE(leafIdx),
    u32BE(validUntil),
    payloadHash
  );
}

export function computeMsgHashForAddress(
  addr: Address,
  networkId: number,
  leafIdx: number,
  validUntil: number,
  payloadHash: Buffer
): Buffer {
  return computeMsgHash(addr.workChain, addr.hash, networkId, leafIdx, validUntil, payloadHash);
}

export function extractDigits(msgHash: Buffer, counter: number): { digits: number[]; sum: number } {
  const digest = sha512(DOM_DIGEST, msgHash, u32BE(counter));
  const digits = new Array<number>(WOTS_L);
  let sum = 0;
  for (let i = 0; i < WOTS_L; i++) {
    const byte = digest[i >> 2];
    const shift = 6 - 2 * (i & 3);
    const d = (byte >> shift) & 0x03;
    digits[i] = d;
    sum += d;
  }
  return { digits, sum };
}

export function grindCounter(msgHash: Buffer, maxAttempts = 5_000_000): { counter: number; digits: number[] } {
  const prefix = Buffer.concat([DOM_DIGEST, msgHash]);
  const cBuf = Buffer.alloc(4);
  for (let counter = 0; counter < maxAttempts; counter++) {
    cBuf.writeUInt32BE(counter >>> 0, 0);
    const digest = sha512(prefix, cBuf);
    let sum = 0;
    for (let j = 0; j < 34; j++) {
      const b = digest[j];
      sum += (b >> 6) + ((b >> 4) & 3) + ((b >> 2) & 3) + (b & 3);
    }
    if (sum === WOTS_TARGET_SUM) {
      const digits = new Array<number>(WOTS_L);
      for (let i = 0; i < WOTS_L; i++) {
        digits[i] = (digest[i >> 2] >> (6 - 2 * (i & 3))) & 0x03;
      }
      return { counter, digits };
    }
  }
  throw new Error(`Failed to find target sum ${WOTS_TARGET_SUM} within ${maxAttempts} trials`);
}

export function compressLeaf(endpoints: Buffer[], pkSeed: Buffer, leafIdx: number): Buffer {
  if (endpoints.length !== WOTS_L) throw new Error(`Expected ${WOTS_L} endpoints`);
  const leafBuf = u32BE(leafIdx);

  // Step 1: 46 chunk hashes (45 × 3 + 1 × 1)
  const chunks = new Array<Buffer>(WOTS_CHUNKS);
  for (let c = 0; c < 45; c++) {
    chunks[c] = sha256(
      DOM_CHUNK,
      pkSeed,
      leafBuf,
      u8(c),
      endpoints[3 * c],
      endpoints[3 * c + 1],
      endpoints[3 * c + 2]
    );
  }
  chunks[45] = sha256(DOM_CHUNK, pkSeed, leafBuf, u8(45), endpoints[135]);

  // Step 2: level 1 fold (11 × 4 + 1 × 2 = 12)
  const g = new Array<Buffer>(12);
  for (let k = 0; k < 11; k++) {
    g[k] = sha256(
      DOM_LEAF,
      pkSeed,
      leafBuf,
      u8(1),
      u8(k),
      chunks[4 * k],
      chunks[4 * k + 1],
      chunks[4 * k + 2],
      chunks[4 * k + 3]
    );
  }
  g[11] = sha256(DOM_LEAF, pkSeed, leafBuf, u8(1), u8(11), chunks[44], chunks[45]);

  // Step 3: level 2 fold (3 × 4 = 3)
  const h = new Array<Buffer>(3);
  for (let j = 0; j < 3; j++) {
    h[j] = sha256(
      DOM_LEAF,
      pkSeed,
      leafBuf,
      u8(2),
      u8(j),
      g[4 * j],
      g[4 * j + 1],
      g[4 * j + 2],
      g[4 * j + 3]
    );
  }

  // Step 4: final leaf
  return sha256(DOM_LEAF, pkSeed, leafBuf, u8(3), u8(0), h[0], h[1], h[2]);
}

export function hashNode(
  pkSeed: Buffer,
  lvl: number,
  parentIdx: number,
  left: Buffer,
  right: Buffer
): Buffer {
  return sha256(DOM_NODE, pkSeed, u8(lvl), u32BE(parentIdx), left, right);
}

export function computeLeafPublicKey(masterSeed: Buffer, pkSeed: Buffer, leafIdx: number): Buffer {
  const endpoints = new Array<Buffer>(WOTS_L);
  for (let i = 0; i < WOTS_L; i++) {
    const sk = deriveChainSk(masterSeed, pkSeed, leafIdx, i);
    endpoints[i] = chainHash(sk, pkSeed, leafIdx, i, 0, WOTS_W_MAX);
  }
  return compressLeaf(endpoints, pkSeed, leafIdx);
}

export interface WotsSignature {
  leafIdx: number;
  validUntil: number;
  counter: number;
  chains: Buffer[]; // length 136
  authPath: Buffer[]; // length H
}

export function packWotsSignatureCell(sig: WotsSignature): Cell {
  // Build 46-cell linear chain backwards: cell 45 has 1 value; cells 0..44 have 3 values + next ref
  let chainCell = beginCell().storeBuffer(sig.chains[135], 32).endCell();
  for (let c = 44; c >= 0; c--) {
    chainCell = beginCell()
      .storeBuffer(sig.chains[3 * c], 32)
      .storeBuffer(sig.chains[3 * c + 1], 32)
      .storeBuffer(sig.chains[3 * c + 2], 32)
      .storeRef(chainCell)
      .endCell();
  }

  // Build auth path linked list (up to 3 siblings per cell)
  const authGroups: Buffer[][] = [];
  for (let i = 0; i < sig.authPath.length; i += 3) {
    authGroups.push(sig.authPath.slice(i, i + 3));
  }
  let authCell: Cell | null = null;
  for (let g = authGroups.length - 1; g >= 0; g--) {
    const b = beginCell();
    for (const sib of authGroups[g]) {
      b.storeBuffer(sib, 32);
    }
    if (authCell) b.storeRef(authCell);
    authCell = b.endCell();
  }

  const root = beginCell().storeUint(sig.counter, 32).storeRef(chainCell);
  if (authCell) root.storeRef(authCell);
  return root.endCell();
}

export function packWotsAuthEnvelope(sig: WotsSignature): Cell {
  return beginCell()
    .storeUint(sig.leafIdx, 32)
    .storeUint(sig.validUntil, 32)
    .storeRef(packWotsSignatureCell(sig))
    .endCell();
}

export function verifyWotsSignatureLocal(
  sig: WotsSignature,
  msgHash: Buffer,
  pkSeed: Buffer,
  expectedRoot: Buffer
): boolean {
  const { digits, sum } = extractDigits(msgHash, sig.counter);
  if (sum !== WOTS_TARGET_SUM) return false;
  const endpoints = new Array<Buffer>(WOTS_L);
  for (let i = 0; i < WOTS_L; i++) {
    endpoints[i] = chainHash(sig.chains[i], pkSeed, sig.leafIdx, i, digits[i], WOTS_W_MAX);
  }
  let node = compressLeaf(endpoints, pkSeed, sig.leafIdx);
  let idx = sig.leafIdx;
  for (let lvl = 0; lvl < sig.authPath.length; lvl++) {
    const sib = sig.authPath[lvl];
    const [left, right] = (idx & 1) === 0 ? [node, sib] : [sib, node];
    node = hashNode(pkSeed, lvl, idx >>> 1, left, right);
    idx >>>= 1;
  }
  return node.equals(expectedRoot);
}

/**
 * Lightweight sparse-capable XMSS keypair generator.
 * Note: For H=12 (4096 leaves), computing every leaf eagerly in pure JS takes a few seconds;
 * in tests we support small heights (e.g. H=2 or H=4) OR deterministic sparse leaf caching,
 * while keeping the EXACT same hashNode/compressLeaf/root formulas for H=12 and H=16.
 * Use Rust `crypto-rs` for fast full H=12/H=16 tree builds and production signing.
 */
export class XmssKeypair {
  readonly masterSeed: Buffer;
  readonly pkSeed: Buffer;
  readonly height: number;
  readonly layers: Buffer[][];
  readonly root: Buffer;

  constructor(masterSeed: Buffer, pkSeed: Buffer, height: number, precomputedLeaves?: Buffer[]) {
    if (masterSeed.length !== 32 || pkSeed.length !== 32) {
      throw new Error('masterSeed and pkSeed must be 32 bytes');
    }
    if (height < 2 || height > 16) throw new Error('height must be in 2..16');
    this.masterSeed = masterSeed;
    this.pkSeed = pkSeed;
    this.height = height;
    const total = 1 << height;
    const leaves = precomputedLeaves ?? new Array<Buffer>(total);
    if (!precomputedLeaves) {
      for (let i = 0; i < total; i++) {
        leaves[i] = computeLeafPublicKey(masterSeed, pkSeed, i);
      }
    }
    this.layers = [leaves];
    let cur = leaves;
    for (let lvl = 0; lvl < height; lvl++) {
      const next = new Array<Buffer>(cur.length >>> 1);
      for (let i = 0; i < next.length; i++) {
        next[i] = hashNode(pkSeed, lvl, i, cur[2 * i], cur[2 * i + 1]);
      }
      this.layers.push(next);
      cur = next;
    }
    this.root = cur[0];
  }

  /**
   * Builds a valid height-H root for unit/gas testing quickly by computing only the
   * specified active leaves and filling unused sibling subtrees with deterministic hashes.
   */
  static createFastForTesting(
    masterSeed: Buffer,
    pkSeed: Buffer,
    height: number,
    activeLeafIndices: number[]
  ): {
    root: Buffer;
    sign: (leafIdx: number, validUntil: number, msgHash: Buffer) => WotsSignature;
    authPath: (leafIdx: number) => Buffer[];
  } {
    const activeSet = new Set(activeLeafIndices);
    const cache = new Map<string, Buffer>();

    const dummyHash = (lvl: number, idx: number): Buffer =>
      sha256(DOM_NODE, pkSeed, Buffer.from('DUMMY'), u8(lvl), u32BE(idx));

    const getNode = (lvl: number, idx: number): Buffer => {
      const key = `${lvl}:${idx}`;
      const hit = cache.get(key);
      if (hit) return hit;

      let res: Buffer;
      if (lvl === 0) {
        res = activeSet.has(idx)
          ? computeLeafPublicKey(masterSeed, pkSeed, idx)
          : dummyHash(0, idx);
      } else {
        const span = 1 << lvl;
        const start = idx * span;
        const end = start + span;
        let hasActive = false;
        for (const a of activeLeafIndices) {
          if (a >= start && a < end) {
            hasActive = true;
            break;
          }
        }
        if (!hasActive) {
          res = dummyHash(lvl, idx);
        } else {
          res = hashNode(pkSeed, lvl - 1, idx, getNode(lvl - 1, 2 * idx), getNode(lvl - 1, 2 * idx + 1));
        }
      }
      cache.set(key, res);
      return res;
    };

    const root = getNode(height, 0);

    const authPath = (leafIdx: number): Buffer[] => {
      if (!activeSet.has(leafIdx)) throw new Error(`Leaf ${leafIdx} not in active set`);
      const path: Buffer[] = [];
      let idx = leafIdx;
      for (let lvl = 0; lvl < height; lvl++) {
        path.push(getNode(lvl, idx ^ 1));
        idx >>>= 1;
      }
      return path;
    };

    const sign = (leafIdx: number, validUntil: number, msgHash: Buffer): WotsSignature => {
      const { counter, digits } = grindCounter(msgHash);
      const chains = new Array<Buffer>(WOTS_L);
      for (let i = 0; i < WOTS_L; i++) {
        const sk = deriveChainSk(masterSeed, pkSeed, leafIdx, i);
        chains[i] = chainHash(sk, pkSeed, leafIdx, i, 0, digits[i]);
      }
      return {
        leafIdx,
        validUntil,
        counter,
        chains,
        authPath: authPath(leafIdx),
      };
    };

    return { root, sign, authPath };
  }

  getAuthPath(leafIdx: number): Buffer[] {
    const path: Buffer[] = [];
    let idx = leafIdx;
    for (let lvl = 0; lvl < this.height; lvl++) {
      path.push(this.layers[lvl][idx ^ 1]);
      idx >>>= 1;
    }
    return path;
  }

  sign(leafIdx: number, validUntil: number, msgHash: Buffer): WotsSignature {
    const { counter, digits } = grindCounter(msgHash);
    const chains = new Array<Buffer>(WOTS_L);
    for (let i = 0; i < WOTS_L; i++) {
      const sk = deriveChainSk(this.masterSeed, this.pkSeed, leafIdx, i);
      chains[i] = chainHash(sk, this.pkSeed, leafIdx, i, 0, digits[i]);
    }
    return {
      leafIdx,
      validUntil,
      counter,
      chains,
      authPath: this.getAuthPath(leafIdx),
    };
  }
}
