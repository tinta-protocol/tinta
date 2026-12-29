import { createHash } from 'crypto';
import { DOM_ORACLE, FEED_IDS } from '../config/markets';
import { AggregatedFeed } from './aggregator';

export interface OraclePriceLeaf {
  feedId: number;
  priceWad: bigint;
  sigmaWad: bigint;
  sampleTs: number;
}

export interface OracleMerkleStep {
  isRight: boolean;
  sibling: Buffer;
}

export interface OracleProof {
  feedId: number;
  priceWad: bigint;
  sigmaWad: bigint;
  sampleTs: number;
  steps: OracleMerkleStep[];
}

export interface EpochBundle {
  epochId: bigint;
  epochTs: number;
  root: Buffer;
  rootHex: string;
  epochPayloadHash: Buffer;
  epochPayloadHashHex: string;
  leaves: OraclePriceLeaf[];
  proofsByFeed: Map<number, OracleProof>;
}

function sha256(...parts: Buffer[]): Buffer {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
}

const U16_MAX = 0xfffe; // 65534; 0xffff is reserved for padding leaves
const U32_MAX = 0xffffffff;
const U64_MAX = (1n << 64n) - 1n;
const U128_MAX = (1n << 128n) - 1n;

function requireRangeInt(value: unknown, min: number, max: number, field: string): number {
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new Error(`${field} must be an integer in [${min}, ${max}], got ${String(value)}`);
  }
  return value;
}

function u16BE(n: number, field: string, allowPaddingSentinel = false): Buffer {
  const max = allowPaddingSentinel ? 0xffff : U16_MAX;
  const v = requireRangeInt(n, 0, max, field);
  const b = Buffer.alloc(2);
  b.writeUInt16BE(v, 0);
  return b;
}

function u32BE(n: number, field: string): Buffer {
  const v = requireRangeInt(n, 0, U32_MAX, field);
  const b = Buffer.alloc(4);
  b.writeUInt32BE(v, 0);
  return b;
}

function u64BE(n: bigint, field: string): Buffer {
  if (typeof n !== 'bigint' || n < 0n || n > U64_MAX) {
    throw new Error(`${field} must be a u64 bigint in [0, 2^64-1]`);
  }
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(n, 0);
  return b;
}

function u128BE(n: bigint, field: string): Buffer {
  if (typeof n !== 'bigint') {
    throw new Error(`${field} must be a bigint`);
  }
  if (n < 0n || n > U128_MAX) {
    throw new Error(`${field} out of u128 range: ${n.toString()}`);
  }
  return Buffer.from(n.toString(16).padStart(32, '0'), 'hex');
}

function validateFeedId(feedId: unknown, field = 'feedId'): number {
  if (feedId === 0xffff) {
    throw new Error('Reserved padding feedId 0xffff is not allowed');
  }
  return requireRangeInt(feedId, 0, U16_MAX, field);
}

export function validateOraclePriceLeaf(leaf: OraclePriceLeaf): OraclePriceLeaf {
  if (!leaf || typeof leaf !== 'object') {
    throw new Error('Oracle leaf must be an object');
  }
  const feedId = validateFeedId(leaf.feedId);
  const priceWad = leaf.priceWad;
  const sigmaWad = leaf.sigmaWad;
  if (typeof priceWad !== 'bigint') throw new Error('priceWad must be a bigint');
  if (typeof sigmaWad !== 'bigint') throw new Error('sigmaWad must be a bigint');
  const sampleTs = requireRangeInt(leaf.sampleTs, 0, U32_MAX, 'sampleTs');
  return { feedId, priceWad, sigmaWad, sampleTs };
}

function hashOracleLeafInternal(leaf: OraclePriceLeaf, allowPaddingSentinel: boolean): Buffer {
  const feedId = allowPaddingSentinel
    ? requireRangeInt(leaf.feedId, 0, 0xffff, 'feedId')
    : validateFeedId(leaf.feedId).valueOf();
  const sampleTs = requireRangeInt(leaf.sampleTs, 0, U32_MAX, 'sampleTs');
  return sha256(
    DOM_ORACLE,
    Buffer.from([0x01]),
    u16BE(feedId, 'feedId', allowPaddingSentinel),
    u128BE(leaf.priceWad, 'priceWad'),
    u128BE(leaf.sigmaWad, 'sigmaWad'),
    u32BE(sampleTs, 'sampleTs')
  );
}

export function hashOracleLeaf(leaf: OraclePriceLeaf): Buffer {
  return hashOracleLeafInternal(leaf, false);
}

export function hashOracleNode(left: Buffer, right: Buffer): Buffer {
  if (!Buffer.isBuffer(left) || left.length !== 32 || !Buffer.isBuffer(right) || right.length !== 32) {
    throw new Error('hashOracleNode requires two 32-byte Buffers');
  }
  return sha256(DOM_ORACLE, Buffer.from([0x02]), left, right);
}

export function hashOracleEpochPayload(epochId: bigint, epochTs: number, root: Buffer): Buffer {
  if (!Buffer.isBuffer(root) || root.length !== 32) {
    throw new Error('epoch root must be a 32-byte Buffer');
  }
  const eb = u64BE(epochId, 'epochId');
  return sha256(DOM_ORACLE, eb, u32BE(epochTs, 'epochTs'), root);
}

export class OracleMerkleTree {
  readonly leaves: OraclePriceLeaf[];
  readonly layers: Buffer[][];
  readonly root: Buffer;

  constructor(leaves: OraclePriceLeaf[]) {
    if (!Array.isArray(leaves) || leaves.length === 0) {
      throw new Error('OracleMerkleTree requires >= 1 leaf');
    }
    const seenFeeds = new Set<number>();
    const validated: OraclePriceLeaf[] = [];
    for (const l of leaves) {
      if (l && l.feedId === 0xffff) {
        throw new Error('Reserved padding feedId 0xffff is not allowed');
      }
      const leaf = validateOraclePriceLeaf(l);
      if (seenFeeds.has(leaf.feedId)) {
        throw new Error(`Duplicate oracle feedId: ${leaf.feedId}`);
      }
      seenFeeds.add(leaf.feedId);
      validated.push(leaf);
    }
    const size = 1 << Math.ceil(Math.log2(Math.max(1, validated.length)));
    const padded = [...validated];
    while (padded.length < size) {
      padded.push({ feedId: 0xffff, priceWad: 0n, sigmaWad: 0n, sampleTs: 0 });
    }
    this.leaves = padded;
    const layer0 = padded.map((leaf, idx) =>
      hashOracleLeafInternal(leaf, idx >= validated.length)
    );
    this.layers = [layer0];
    let cur = layer0;
    while (cur.length > 1) {
      const next: Buffer[] = [];
      for (let i = 0; i < cur.length; i += 2) {
        next.push(hashOracleNode(cur[i], cur[i + 1]));
      }
      this.layers.push(next);
      cur = next;
    }
    this.root = cur[0];
  }

  proofForFeed(feedId: number): OracleProof {
    const id = validateFeedId(feedId, 'proofForFeed.feedId');
    const idx0 = this.leaves.findIndex((l) => l.feedId === id);
    if (idx0 < 0) throw new Error(`Feed ${id} not found`);
    const steps: OracleMerkleStep[] = [];
    let idx = idx0;
    for (let lvl = 0; lvl < this.layers.length - 1; lvl++) {
      const isRight = (idx & 1) === 0;
      const sibIdx = isRight ? idx + 1 : idx - 1;
      steps.push({ isRight, sibling: this.layers[lvl][sibIdx] });
      idx >>= 1;
    }
    const leaf = this.leaves[idx0];
    return {
      feedId: leaf.feedId,
      priceWad: leaf.priceWad,
      sigmaWad: leaf.sigmaWad,
      sampleTs: leaf.sampleTs,
      steps,
    };
  }

  static verifyProof(proof: OracleProof, root: Buffer): boolean {
    let cur = hashOracleLeaf(proof);
    for (const s of proof.steps) {
      cur = s.isRight ? hashOracleNode(cur, s.sibling) : hashOracleNode(s.sibling, cur);
    }
    return cur.equals(root);
  }
}

export interface BuildEpochBundleOptions {
  /**
   * Explicit feed ids that must be present in the epoch. Defaults to all
   * canonical market feeds (TON/USD, USDT/USD, tsTON/USD) so partial market
   * epochs cannot silently omit a feed.
   */
  requiredFeedIds?: number[];
  /**
   * Optional extra feed ids (>= 3) that may be included in the epoch tree when
   * their adapter set met `minSources`. Missing optional feeds never fail the
   * bundle; canonical feeds remain strictly mandatory.
   */
  extraFeedIds?: number[];
}

const CANONICAL_FEED_IDS: readonly number[] = Object.values(FEED_IDS)
  .slice()
  .sort((a, b) => a - b);

export function buildEpochBundle(
  epochId: bigint,
  epochTs: number,
  feeds: AggregatedFeed[],
  opts: BuildEpochBundleOptions = {}
): EpochBundle {
  // Strict early validation so invalid inputs never silently truncate.
  u64BE(epochId, 'epochId');
  u32BE(epochTs, 'epochTs');
  if (!Array.isArray(feeds)) throw new Error('feeds must be an array');

  const requiredRaw =
    opts.requiredFeedIds !== undefined ? opts.requiredFeedIds : CANONICAL_FEED_IDS;
  if (!Array.isArray(requiredRaw)) {
    throw new Error('requiredFeedIds must be an array of feed ids');
  }
  const requiredFeeds: number[] = [];
  const requiredSeen = new Set<number>();
  for (const id of requiredRaw) {
    const feedId = validateFeedId(id, 'requiredFeedIds[]');
    if (requiredSeen.has(feedId)) {
      throw new Error(`Duplicate required oracle feedId: ${feedId}`);
    }
    requiredSeen.add(feedId);
    requiredFeeds.push(feedId);
  }
  // Canonical market feeds (TON/USD, USDT/USD, tsTON/USD) are always mandatory:
  // caller overrides may add requirements but cannot omit any of 0, 1, 2.
  for (const canonical of CANONICAL_FEED_IDS) {
    if (!requiredSeen.has(canonical)) {
      throw new Error(
        `requiredFeedIds must include canonical feedId ${canonical}`
      );
    }
  }

  const extraSeen = new Set<number>();
  if (opts.extraFeedIds !== undefined) {
    if (!Array.isArray(opts.extraFeedIds)) {
      throw new Error('extraFeedIds must be an array of feed ids');
    }
    for (const id of opts.extraFeedIds) {
      const feedId = validateFeedId(id, 'extraFeedIds[]');
      if (feedId < 3) {
        throw new Error(`extraFeedIds must be >= 3, got ${feedId}`);
      }
      if (requiredSeen.has(feedId)) {
        throw new Error(`extraFeedId must not be a required feedId: ${feedId}`);
      }
      if (extraSeen.has(feedId)) {
        throw new Error(`Duplicate extra oracle feedId: ${feedId}`);
      }
      extraSeen.add(feedId);
    }
  }

  // L3: enforce feedId ∈ canonical ∪ extraFeedIds (matches Rust
  // `verify_feed_coverage`). Any unexpected feed id is rejected before hashing.
  const allowedFeedIds = new Set<number>([...CANONICAL_FEED_IDS, ...extraSeen]);

  const seenFeeds = new Set<number>();
  const leaves: OraclePriceLeaf[] = [];
  for (const f of feeds) {
    if (!f || typeof f !== 'object') throw new Error('Oracle feed entry must be an object');
    if (f.feedId === 0xffff) {
      throw new Error('Reserved padding feedId 0xffff is not allowed');
    }
    const feedId = validateFeedId(f.feedId);
    if (!allowedFeedIds.has(feedId)) {
      throw new Error(`Unexpected non-canonical oracle feedId: ${feedId}`);
    }
    if (seenFeeds.has(feedId)) {
      throw new Error(`Duplicate oracle feedId: ${feedId}`);
    }
    seenFeeds.add(feedId);
    const leaf = validateOraclePriceLeaf({
      feedId,
      priceWad: f.medianPriceWad,
      sigmaWad: f.sigma0Wad,
      sampleTs: f.sampleTs,
    });
    leaves.push(leaf);
  }
  for (const required of requiredFeeds) {
    if (!seenFeeds.has(required)) {
      throw new Error(`Missing required oracle feedId: ${required}`);
    }
  }
  leaves.sort((a, b) => a.feedId - b.feedId);

  const tree = new OracleMerkleTree(leaves);
  const epochPayloadHash = hashOracleEpochPayload(epochId, epochTs, tree.root);
  const proofsByFeed = new Map<number, OracleProof>();
  for (const leaf of leaves) {
    proofsByFeed.set(leaf.feedId, tree.proofForFeed(leaf.feedId));
  }

  return {
    epochId,
    epochTs,
    root: tree.root,
    rootHex: tree.root.toString('hex'),
    epochPayloadHash,
    epochPayloadHashHex: epochPayloadHash.toString('hex'),
    leaves,
    proofsByFeed,
  };
}
