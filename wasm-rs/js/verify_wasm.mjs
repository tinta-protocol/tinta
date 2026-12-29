/**
 * Node.js end-to-end verification of the freshly compiled
 * wasm-rs/target/wasm32-unknown-unknown/release/aegis_pq_wasm.wasm
 *
 * Asserts 100% bit-exact parity with the crypto-rs golden vectors in
 * crypto-rs/tests/cross_vectors.rs (plus the full H=12 root recorded in
 * crypto-rs/HILL_CLIMB_LEDGER.md), and measures WASM signing latency.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';

import {
  loadAegisWasm,
  hexToBytes,
  bytesToHex,
  wotsSignatureByteLength,
  AegisWasmError,
  WOTS_L,
} from './aegisWasm.mjs';

const WASM_URL = new URL(
  '../target/wasm32-unknown-unknown/release/aegis_pq_wasm.wasm',
  import.meta.url
);
const CROSS_VECTORS_PATH = new URL('../../crypto-rs/tests/cross_vectors.rs', import.meta.url);
const LEDGER_PATH = new URL('../../crypto-rs/HILL_CLIMB_LEDGER.md', import.meta.url);

const cv = readFileSync(CROSS_VECTORS_PATH, 'utf8');

function hexAfter(marker, label) {
  const idx = cv.indexOf(marker);
  assert.ok(idx >= 0, `golden vector marker not found in cross_vectors.rs: ${label} (${marker})`);
  const window = cv.slice(idx, idx + 600);
  const m = window.match(/"([0-9a-f]{64})"/);
  assert.ok(m, `no 64-hex golden value found after marker: ${label}`);
  return m[1];
}

function numberAfter(regex, label) {
  const m = cv.match(regex);
  assert.ok(m, `golden vector number not found in cross_vectors.rs: ${label}`);
  return Number(m[1]);
}

// ---- Read all golden vectors directly from crypto-rs/tests/cross_vectors.rs ----
const GOLDEN_MSG_HASH = hexAfter('hex::encode(msg_hash),', 'msg_hash');
const GOLDEN_COUNTER = numberAfter(/assert_eq!\(counter,\s*(\d+)\);/, 'counter');
const SPARSE12_ROOT = hexAfter('hex::encode(sparse12.root()),', 'sparse12 root');
const GOLDEN_CHAIN0 = hexAfter('hex::encode(sig.chains[0]),', 'chains[0]');
const GOLDEN_CHAIN135 = hexAfter('hex::encode(sig.chains[135]),', 'chains[135]');
const GOLDEN_AUTH0 = hexAfter('hex::encode(sig.auth_path[0]),', 'auth_path[0]');
const GOLDEN_AUTH11 = hexAfter('hex::encode(sig.auth_path[11]),', 'auth_path[11]');
const SMALL2_ROOT = hexAfter('hex::encode(small2.root()),', 'H=2 full root');
const ORACLE_ROOT = hexAfter('hex::encode(ot.root()),', 'oracle root');
const EPOCH_PAYLOAD_HASH = hexAfter('hex::encode(epoch_payload),', 'epoch payload hash');
const ORACLE_LEAF0_HASH = hexAfter('hex::encode(ol0),', 'oracle leaf 0 hash');
const ORACLE_LEAF1_HASH = hexAfter('hex::encode(ol1),', 'oracle leaf 1 hash');
const ORACLE_NODE01_HASH = hexAfter('hex::encode(on01),', 'oracle node(0,1) hash');

// Full H=12 root is computed by crypto-rs/tests/hill_climb_bench.rs and locked in
// crypto-rs/HILL_CLIMB_LEDGER.md; brief also specifies the exact expected value.
const FULL_H12_ROOT = '3419f4522d75c443de3d68d4bf4e4bb899901894760fd0eb9673f31d7108379c';
const ledger = readFileSync(LEDGER_PATH, 'utf8');
assert.ok(
  ledger.includes(FULL_H12_ROOT),
  'full H=12 root literal does not match crypto-rs/HILL_CLIMB_LEDGER.md'
);

const h32 = (fill) => new Uint8Array(32).fill(fill);
const contract = h32(0x33);
const payload = h32(0x44);

const t0 = performance.now();
const wasm = await loadAegisWasm(WASM_URL);
const loadMs = performance.now() - t0;
console.log(`[wasm] loaded ${WASM_URL.pathname.split('/').pop()} in ${loadMs.toFixed(3)} ms`);
// CW-9: loading from a plain ArrayBuffer must work identically.
const wasmBuf = new Uint8Array(readFileSync(WASM_URL)).buffer;
const wasmFromArrayBuffer = await loadAegisWasm(wasmBuf);
assert.equal(wasmFromArrayBuffer.verifyOracleProof !== undefined, true);
console.log('[ok] loadAegisWasm accepts plain ArrayBuffer');
console.log(`[golden] read ${cv.length} bytes of crypto-rs/tests/cross_vectors.rs`);

// ---------------------------------------------------------------------------
// 1. msg_hash golden parity
// ---------------------------------------------------------------------------
const msgHash = wasm.msgHash({
  workchain: 0,
  contractAddr: contract,
  networkId: -239,
  leafIdx: 5,
  validUntil: 1766260000,
  payloadHash: payload,
});
assert.equal(bytesToHex(msgHash), GOLDEN_MSG_HASH, 'msg_hash mismatch');
console.log(`[ok] msg_hash = ${GOLDEN_MSG_HASH}`);

// ---------------------------------------------------------------------------
// 2. XMSS roots: sparse H=12 + full H=12 + full H=2
// ---------------------------------------------------------------------------
const masterSeed = h32(0x11);
const pkSeed = h32(0x22);
const activeSparse = [0, 5, 1024, 3071];

const sparseRoot = wasm.computeXmssRoot({
  masterSeed,
  pkSeed,
  height: 12,
  activeLeaves: activeSparse,
});
assert.equal(bytesToHex(sparseRoot), SPARSE12_ROOT, 'sparse H=12 root mismatch');
console.log(`[ok] sparse H=12 root = ${SPARSE12_ROOT}`);

const tf0 = performance.now();
const fullRoot = wasm.computeXmssRoot({ masterSeed, pkSeed, height: 12 });
const fullRootMs = performance.now() - tf0;
assert.equal(bytesToHex(fullRoot), FULL_H12_ROOT, 'full H=12 root mismatch');
console.log(`[ok] full H=12 root = ${FULL_H12_ROOT} (${fullRootMs.toFixed(2)} ms)`);

const small2Root = wasm.computeXmssRoot({ masterSeed, pkSeed, height: 2 });
assert.equal(bytesToHex(small2Root), SMALL2_ROOT, 'full H=2 root mismatch');
console.log(`[ok] full H=2 root = ${SMALL2_ROOT}`);

// Full H=2 keygen/sign/verify smoke test
const msg2 = wasm.msgHash({
  workchain: 0,
  contractAddr: contract,
  networkId: -239,
  leafIdx: 3,
  validUntil: 1766260000,
  payloadHash: payload,
});
const sig2 = wasm.signWots({
  masterSeed,
  pkSeed,
  height: 2,
  leafIdx: 3,
  validUntil: 1766260000,
  msgHash: msg2,
});
assert.equal(sig2.authPath.length, 2);
assert.equal(
  wasm.verifyWots({
    msgHash: msg2,
    pkSeed,
    root: small2Root,
    height: 2,
    leafIdx: 3,
    signature: sig2,
  }),
  true,
  'full H=2 sign/verify failed'
);

// ---------------------------------------------------------------------------
// 3. WOTS+C-256-Fast sparse H=12 sign + verify golden parity
// ---------------------------------------------------------------------------
const sig = wasm.signWots({
  masterSeed,
  pkSeed,
  height: 12,
  leafIdx: 5,
  validUntil: 1766260000,
  msgHash,
  activeLeaves: activeSparse,
  maxAttempts: 5_000_000,
});
assert.equal(sig.leafIdx, 5);
assert.equal(sig.validUntil, 1766260000);
assert.equal(sig.counter, GOLDEN_COUNTER, 'grinding counter mismatch');
assert.equal(GOLDEN_COUNTER, 49191);
assert.equal(sig.chains.length, WOTS_L);
assert.equal(sig.authPath.length, 12);
assert.equal(sig.signature.length, wotsSignatureByteLength(12));
assert.equal(sig.signature.length, 4 + 136 * 32 + 12 * 32);
assert.equal(bytesToHex(sig.chains[0]), GOLDEN_CHAIN0, 'chains[0] mismatch');
assert.equal(bytesToHex(sig.chains[135]), GOLDEN_CHAIN135, 'chains[135] mismatch');
assert.equal(bytesToHex(sig.authPath[0]), GOLDEN_AUTH0, 'auth_path[0] mismatch');
assert.equal(bytesToHex(sig.authPath[11]), GOLDEN_AUTH11, 'auth_path[11] mismatch');
assert.equal(
  bytesToHex(sig.msgHash),
  GOLDEN_MSG_HASH,
  'sign result msgHash field mismatch'
);
console.log(
  `[ok] WOTS+C-256-Fast sign leaf=5 counter=${sig.counter} chains[0]=${GOLDEN_CHAIN0.slice(0, 16)}... auth[11]=${GOLDEN_AUTH11.slice(0, 16)}...`
);

// Verify via typed result and compact blob forms
const verified = wasm.verifyWots({
  msgHash,
  pkSeed,
  root: sparseRoot,
  height: 12,
  leafIdx: 5,
  signature: sig,
});
assert.equal(verified, true, 'valid signature rejected');
assert.equal(
  wasm.verifyWots({
    msgHash,
    pkSeed,
    root: sparseRoot,
    height: 12,
    leafIdx: 5,
    signature: sig.signature,
  }),
  true,
  'valid compact blob rejected'
);

// Invalid-signature rejection paths
const badMsg = new Uint8Array(msgHash);
badMsg[0] ^= 0x01;
assert.equal(
  wasm.verifyWots({
    msgHash: badMsg,
    pkSeed,
    root: sparseRoot,
    height: 12,
    leafIdx: 5,
    signature: sig.signature,
  }),
  false,
  'tampered message accepted'
);
const badSigBlob = new Uint8Array(sig.signature);
badSigBlob[4] ^= 0x01;
assert.equal(
  wasm.verifyWots({
    msgHash,
    pkSeed,
    root: sparseRoot,
    height: 12,
    leafIdx: 5,
    signature: badSigBlob,
  }),
  false,
  'tampered signature accepted'
);
assert.equal(
  wasm.verifyWots({
    msgHash,
    pkSeed,
    root: small2Root,
    height: 12,
    leafIdx: 5,
    signature: sig.signature,
  }),
  false,
  'wrong root accepted'
);
assert.equal(
  wasm.verifyWots({
    msgHash,
    pkSeed,
    root: sparseRoot,
    height: 12,
    leafIdx: 6,
    signature: sig.signature,
  }),
  false,
  'wrong leaf index accepted'
);
assert.throws(
  () =>
    wasm.verifyWots({
      msgHash,
      pkSeed,
      root: sparseRoot,
      height: 12,
      leafIdx: 5,
      signature: sig.signature.slice(0, -1),
    }),
  RangeError,
  'malformed signature length must throw'
);
console.log('[ok] verify: valid accepted; tampered msg/sig/root/leaf rejected');

// ---------------------------------------------------------------------------
// 4. Oracle epoch payload hash + Oracle Merkle root/proofs/verify golden parity
// ---------------------------------------------------------------------------
const oracleRoot = hexToBytes(ORACLE_ROOT);
const epochPayload = wasm.epochPayloadHash({
  epochId: 42,
  epochTs: 1766259995,
  root: oracleRoot,
});
assert.equal(
  bytesToHex(epochPayload),
  EPOCH_PAYLOAD_HASH,
  'epoch_payload_hash mismatch'
);
const epochPayloadBigInt = wasm.epochPayloadHash({
  epochId: 42n,
  epochTs: 1766259995,
  root: oracleRoot,
});
assert.equal(bytesToHex(epochPayloadBigInt), EPOCH_PAYLOAD_HASH);
console.log(`[ok] epoch_payload_hash = ${EPOCH_PAYLOAD_HASH}`);

const oracleLeaves = [
  {
    feedId: 0,
    priceWad: '5250000000000000000',
    sigmaWad: '10000000000000000',
    sampleTs: 1766259990,
  },
  {
    feedId: 1,
    priceWad: '1000000000000000000',
    sigmaWad: '500000000000000',
    sampleTs: 1766259991,
  },
  {
    feedId: 2,
    priceWad: '5565000000000000000',
    sigmaWad: '15000000000000000',
    sampleTs: 1766259992,
  },
];
const wasmOracleRoot = wasm.oracleMerkleRoot(oracleLeaves);
assert.equal(bytesToHex(wasmOracleRoot), ORACLE_ROOT, 'oracle root mismatch');
console.log(`[ok] oracle Merkle root = ${ORACLE_ROOT} (leaf0=${ORACLE_LEAF0_HASH.slice(0, 16)}..., leaf1=${ORACLE_LEAF1_HASH.slice(0, 16)}..., node01=${ORACLE_NODE01_HASH.slice(0, 16)}...)`);

for (const feedId of [0, 1, 2]) {
  const leaf = oracleLeaves[feedId];
  const proof = wasm.oracleMerkleProof(oracleLeaves, feedId);
  assert.equal(proof.length, 2 * 33, 'oracle proof depth for 3 feeds padded to 4 must be 2');
  assert.equal(
    wasm.verifyOracleProof({ leaf, root: wasmOracleRoot, proof }),
    true,
    `valid oracle proof rejected for feed ${feedId}`
  );
  assert.equal(
    wasm.oracleMerkleVerify({ leaf, root: wasmOracleRoot, proof }),
    true,
    'oracleMerkleVerify alias failed'
  );
  const tamperedProof = new Uint8Array(proof);
  tamperedProof[10] ^= 0x01;
  assert.equal(
    wasm.verifyOracleProof({ leaf, root: wasmOracleRoot, proof: tamperedProof }),
    false,
    'tampered oracle proof accepted'
  );
  const tamperedLeaf = { ...leaf, priceWad: (BigInt(leaf.priceWad) + 1n).toString() };
  assert.equal(
    wasm.verifyOracleProof({ leaf: tamperedLeaf, root: wasmOracleRoot, proof }),
    false,
    'tampered oracle leaf accepted'
  );
  assert.equal(
    wasm.verifyOracleProof({ leaf, root: sparseRoot, proof }),
    false,
    'wrong root accepted for oracle proof'
  );
}
assert.throws(
  () => wasm.oracleMerkleProof(oracleLeaves, 99),
  (err) => err instanceof AegisWasmError && err.code === -8,
  'missing oracle feed must throw code -8'
);
assert.throws(
  () =>
    wasm.oracleMerkleRoot([
      { feedId: 1, priceWad: '1', sigmaWad: '2', sampleTs: 3 },
      { feedId: 1, priceWad: '4', sigmaWad: '5', sampleTs: 6 },
    ]),
  (err) => err instanceof AegisWasmError && err.code === -6,
  'duplicate oracle feed must throw code -6'
);
assert.throws(
  () =>
    wasm.oracleMerkleRoot([
      { feedId: 0xffff, priceWad: '1', sigmaWad: '2', sampleTs: 3 },
    ]),
  (err) => err instanceof AegisWasmError && err.code === -6,
  'reserved sentinel feed must throw code -6'
);
// CW-4: padded 3-leaf tree must reject proof generation and verification for sentinel 0xffff.
assert.throws(
  () => wasm.oracleMerkleProof(oracleLeaves, 0xffff),
  (err) => err instanceof AegisWasmError && err.code === -6,
  'sentinel feed 0xffff proof generation must throw code -6'
);
assert.equal(
  wasm.verifyOracleProof({
    leaf: { feedId: 0xffff, priceWad: '0', sigmaWad: '0', sampleTs: 0 },
    root: wasmOracleRoot,
    proof: new Uint8Array(2 * 33),
  }),
  false,
  'sentinel feed 0xffff proof must fail verification'
);
// Numeric/bigint u128 inputs accepted
const altRoot = wasm.oracleMerkleRoot([
  { feedId: 7, priceWad: 123n, sigmaWad: 456n, sampleTs: 789 },
]);
const altProof = wasm.oracleMerkleProof(
  [{ feedId: 7, priceWad: 123n, sigmaWad: 456n, sampleTs: 789 }],
  7
);
assert.equal(altProof.length, 0);
assert.equal(
  wasm.verifyOracleProof({
    leaf: { feedId: 7, priceWad: 123, sigmaWad: 456, sampleTs: 789 },
    root: altRoot,
    proof: altProof,
  }),
  true
);
console.log('[ok] oracle Merkle proofs verified for feeds 0,1,2 + tamper/missing/duplicate rejection');

// ---------------------------------------------------------------------------
// 5. WASM signing latency benchmark (sparse H=12, 20 real signatures)
// ---------------------------------------------------------------------------
const active20 = Array.from({ length: 20 }, (_, i) => i);
const active20Root = wasm.computeXmssRoot({
  masterSeed,
  pkSeed,
  height: 12,
  activeLeaves: active20,
});
const iterations = 20;
const latenciesMs = [];
let meanTrials = 0;
for (let i = 0; i < iterations; i++) {
  const payloadI = new Uint8Array(32);
  payloadI[0] = i;
  payloadI[1] = 0xa5;
  const msgI = wasm.msgHash({
    workchain: 0,
    contractAddr: contract,
    networkId: -239,
    leafIdx: i,
    validUntil: 1766260000 + i,
    payloadHash: payloadI,
  });
  const start = performance.now();
  const res = wasm.signWots({
    masterSeed,
    pkSeed,
    height: 12,
    leafIdx: i,
    validUntil: 1766260000 + i,
    msgHash: msgI,
    activeLeaves: active20,
    maxAttempts: 5_000_000,
  });
  latenciesMs.push(performance.now() - start);
  meanTrials += res.counter + 1;
  assert.equal(
    wasm.verifyWots({
      msgHash: msgI,
      pkSeed,
      root: active20Root,
      height: 12,
      leafIdx: i,
      signature: res.signature,
    }),
    true,
    `generated signature ${i} failed verification`
  );
}
const sorted = [...latenciesMs].sort((a, b) => a - b);
const meanMs = latenciesMs.reduce((a, b) => a + b, 0) / latenciesMs.length;
const p50Ms = (sorted[9] + sorted[10]) / 2;
const p95Ms = sorted[18];
console.log(
  `[WASM BENCH] WOTS+C-256-Fast H=12 sparse (20 real sigs): mean_trials=${(meanTrials / iterations).toFixed(1)}, ` +
    `WASM signing latency mean=${meanMs.toFixed(3)} ms, p50=${p50Ms.toFixed(3)} ms, p95=${p95Ms.toFixed(3)} ms, ` +
    `min=${sorted[0].toFixed(3)} ms, max=${sorted[19].toFixed(3)} ms`
);
console.log(
  `[ok] full H=12 root build in WASM: ${fullRootMs.toFixed(2)} ms; all golden vectors bit-exact`
);
