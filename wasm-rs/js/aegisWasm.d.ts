export type U128Value = string | number | bigint;

export interface AegisMsgHashParams {
  workchain?: number; // i8, default 0
  contractAddr: Uint8Array; // 32 bytes
  networkId?: number; // i32, default -239
  leafIdx: number; // u32
  validUntil: number; // u32
  payloadHash: Uint8Array; // 32 bytes
}

export interface AegisEpochPayloadHashParams {
  epochId: U64Value; // u64 (passed to WASM as BigInt)
  epochTs: number; // u32
  root: Uint8Array; // 32 bytes
}

export type U64Value = bigint | number | string;

export interface AegisXmssRootParams {
  masterSeed: Uint8Array; // 32 bytes
  pkSeed: Uint8Array; // 32 bytes
  height: number; // 2..=16
  /** Omit for a full tree; pass an array (including []) for sparse mode. */
  activeLeaves?: number[];
}

export interface AegisSignWotsParams extends AegisXmssRootParams {
  leafIdx: number; // u32, < 2^height
  validUntil?: number; // u32, default 0
  msgHash: Uint8Array; // 32 bytes
  maxAttempts?: number; // u32, 0/undefined => 5,000,000
}

export interface AegisWotsSignResult {
  leafIdx: number;
  validUntil: number;
  counter: number;
  msgHash: Uint8Array;
  chains: Uint8Array[]; // 136 x 32 bytes
  authPath: Uint8Array[]; // height x 32 bytes
  /** Compact binary: counter[u32 BE] || 136 chains || height auth nodes. */
  signature: Uint8Array;
}

export interface AegisVerifyWotsParams {
  msgHash: Uint8Array; // 32 bytes
  pkSeed: Uint8Array; // 32 bytes
  root: Uint8Array; // 32 bytes
  height: number; // 2..=16
  leafIdx: number; // u32
  signature: Uint8Array | AegisWotsSignResult;
}

export interface AegisOraclePriceLeafInput {
  feedId: number; // u16
  priceWad: U128Value;
  sigmaWad: U128Value;
  sampleTs: number; // u32
}

export interface AegisVerifyOracleProofParams {
  leaf: AegisOraclePriceLeafInput;
  root: Uint8Array; // 32 bytes
  /** Concatenated 33-byte steps: is_right[u8] || sibling[32]. */
  proof: Uint8Array;
}

export const ERRORS: Readonly<Record<string, number>>;
export const WOTS_L: 136;
export const WOTS_CHAIN_BYTES: 32;
export const WOTS_SIGNATURE_PREFIX_BYTES: 4;
export const ORACLE_LEAF_BYTES: 38;
export const ORACLE_PROOF_STEP_BYTES: 33;

export function wotsSignatureByteLength(height: number): number;
export function hexToBytes(hex: string): Uint8Array;
export function bytesToHex(bytes: Uint8Array): string;

export class AegisWasmError extends Error {
  readonly code: number;
  constructor(code: number, fnName: string);
}

export class AegisWasm {
  readonly instance: WebAssembly.Instance;

  msgHash(params: AegisMsgHashParams): Uint8Array;
  epochPayloadHash(params: AegisEpochPayloadHashParams): Uint8Array;
  computeXmssRoot(params: AegisXmssRootParams): Uint8Array;
  signWots(params: AegisSignWotsParams): AegisWotsSignResult;
  verifyWots(params: AegisVerifyWotsParams): boolean;
  oracleMerkleRoot(leaves: AegisOraclePriceLeafInput[]): Uint8Array;
  oracleMerkleProof(leaves: AegisOraclePriceLeafInput[], feedId: number): Uint8Array;
  verifyOracleProof(params: AegisVerifyOracleProofParams): boolean;
  oracleMerkleVerify(params: AegisVerifyOracleProofParams): boolean;
}

export function loadAegisWasm(
  source?:
    | string
    | URL
    | Uint8Array
    | ArrayBuffer
    | ArrayBufferView
    | WebAssembly.Module
    | null
): Promise<AegisWasm>;
