import { createHash } from 'crypto';
import { beginCell, Cell } from '@ton/core';

export const DOM_ORACLE = Buffer.from('AEGISORC', 'ascii'); // 0x41454749534F5243

export interface OraclePriceLeaf {
  feedId: number;
  priceWad: bigint;
  sigmaWad: bigint;
  sampleTs: number;
}

export interface OracleMerkleStep {
  isRight: boolean; // true if sibling is on the right (current node is left)
  sibling: Buffer;
}

export interface OracleProof {
  feedId: number;
  priceWad: bigint;
  sigmaWad: bigint;
  sampleTs: number;
  steps: OracleMerkleStep[];
}

function u16BE(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n & 0xffff, 0);
  return b;
}

function u32BE(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function u128BE(n: bigint): Buffer {
  const hex = n.toString(16).padStart(32, '0');
  return Buffer.from(hex, 'hex');
}

function sha256(...parts: Buffer[]): Buffer {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
}

export function hashOracleLeaf(leaf: OraclePriceLeaf): Buffer {
  return sha256(
    DOM_ORACLE,
    Buffer.from([0x01]),
    u16BE(leaf.feedId),
    u128BE(leaf.priceWad),
    u128BE(leaf.sigmaWad),
    u32BE(leaf.sampleTs)
  );
}

export function hashOracleNode(left: Buffer, right: Buffer): Buffer {
  return sha256(DOM_ORACLE, Buffer.from([0x02]), left, right);
}

export function hashOracleEpochPayload(epochId: bigint, epochTs: number, root: Buffer): Buffer {
  const eb = Buffer.alloc(8);
  eb.writeBigUInt64BE(epochId, 0);
  return sha256(DOM_ORACLE, eb, u32BE(epochTs), root);
}

export class OracleMerkleTree {
  readonly leaves: OraclePriceLeaf[];
  readonly layers: Buffer[][];
  readonly root: Buffer;

  constructor(leaves: OraclePriceLeaf[]) {
    if (leaves.length === 0) throw new Error('OracleMerkleTree requires >= 1 leaf');
    const size = 1 << Math.ceil(Math.log2(Math.max(1, leaves.length)));
    const padded = [...leaves];
    while (padded.length < size) {
      padded.push({ feedId: 0xffff, priceWad: 0n, sigmaWad: 0n, sampleTs: 0 });
    }
    this.leaves = padded;
    const layer0 = padded.map(hashOracleLeaf);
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
    const idx0 = this.leaves.findIndex((l) => l.feedId === feedId);
    if (idx0 < 0) throw new Error(`Feed ${feedId} not found`);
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

export function packOracleProofCell(proof: OracleProof): Cell {
  if (proof.steps.length > 16) {
    throw new Error(`Oracle proof totalSteps ${proof.steps.length} exceeds max 16`);
  }
  // Pack Merkle path as linked list (1 direction bit + 256-bit sibling, up to 3 steps per cell)
  let pathCell: Cell | null = null;
  const chunks: OracleMerkleStep[][] = [];
  for (let i = 0; i < proof.steps.length; i += 3) {
    chunks.push(proof.steps.slice(i, i + 3));
  }
  for (let c = chunks.length - 1; c >= 0; c--) {
    const b = beginCell();
    b.storeUint(chunks[c].length, 8);
    for (const s of chunks[c]) {
      b.storeBit(s.isRight);
      b.storeBuffer(s.sibling, 32);
    }
    if (pathCell) b.storeRef(pathCell);
    pathCell = b.endCell();
  }

  const root = beginCell()
    .storeUint(proof.feedId, 16)
    .storeUint(proof.priceWad, 128)
    .storeUint(proof.sigmaWad, 128)
    .storeUint(proof.sampleTs, 32)
    .storeUint(proof.steps.length, 8);
  if (pathCell) root.storeRef(pathCell);
  return root.endCell();
}

export function packDualOracleProofCell(colProof: OracleProof, loanProof: OracleProof): Cell {
  return beginCell()
    .storeRef(packOracleProofCell(colProof))
    .storeRef(packOracleProofCell(loanProof))
    .endCell();
}
