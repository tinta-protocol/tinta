#!/usr/bin/env node
/**
 * Reproducibly syncs the compiled Aegis PQ WASM module and its zero-dependency
 * ES module loader into the TMA app so Vite serves `aegis_pq_wasm.wasm` from
 * `dist/tma/` without crossing Vite's root boundary.
 *
 * Sources (read-only, relative to the repository root):
 *   wasm-rs/target/wasm32-unknown-unknown/release/aegis_pq_wasm.wasm
 *   wasm-rs/js/aegisWasm.mjs
 *   wasm-rs/js/aegisWasm.d.ts
 *
 * Targets:
 *   src/tma/public/aegis_pq_wasm.wasm   (copied verbatim by Vite to dist/tma/)
 *   src/tma/src/wasm/aegisWasm.mjs
 *   src/tma/src/wasm/aegisWasm.d.ts
 *
 * The script is safe to run inside isolated services-only Docker build contexts:
 * if the `wasm-rs` build tree is absent but the synced local copy exists, it
 * keeps the checked-in artifact (and still verifies it is a valid wasm module).
 */
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
} from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const servicesRoot = path.resolve(scriptDir, '..');
const repoRoot = path.resolve(servicesRoot, '..');

const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);
// Pinned release artifact digest (AUD2-L10). Any rebuild that changes the
// module must deliberately update this digest and the CI parity step together.
const EXPECTED_WASM_SHA256 =
  'e3a280ff40247959a4b1a0504de04f290a4c9e1ae6079524453454d7526cac97';
const EXPECTED_WASM_BYTES = 106_592;

// Pinned release artifact digests for the zero-dependency JS loader and its
// TypeScript declarations. Both canonical sources (`wasm-rs/js/`) and synced
// TMA targets must match byte-for-byte; any intentional update must update
// these constants and the CI parity step together.
const EXPECTED_LOADER_SHA256 =
  '42d6fd050b38233be1799d27440fdb29856554eace7c4517d7e003cd1beebe08';
const EXPECTED_LOADER_BYTES = 21_684;
const EXPECTED_TYPES_SHA256 =
  'e7e7f1b3c00065913948c12de14150e3d36f3e1f4a53e9c0923cc7f75c0c6b44';
const EXPECTED_TYPES_BYTES = 3_293;

function assertPinnedArtifact(
  buf,
  { label, target, marker, expectedBytes, expectedSha256 }
) {
  if (buf.length !== expectedBytes) {
    throw new Error(
      `${label} byte size mismatch for ${target}: got ${buf.length}, expected ${expectedBytes}`
    );
  }
  const digest = createHash('sha256').update(buf).digest('hex');
  if (digest !== expectedSha256) {
    throw new Error(
      `${label} SHA-256 mismatch for ${target}: got ${digest}, expected ${expectedSha256}`
    );
  }
  const text = buf.toString('utf8');
  if (!text.includes(marker)) {
    throw new Error(`${label} is missing ${marker}: ${target}`);
  }
}

const artifacts = [
  {
    label: 'wasm',
    source: path.join(
      repoRoot,
      'wasm-rs/target/wasm32-unknown-unknown/release/aegis_pq_wasm.wasm'
    ),
    target: path.join(servicesRoot, 'src/tma/public/aegis_pq_wasm.wasm'),
    validate(buf) {
      if (buf.length === 0 || !buf.subarray(0, 4).equals(WASM_MAGIC)) {
        throw new Error(`not a valid WebAssembly binary: ${this.target}`);
      }
      if (buf.length !== EXPECTED_WASM_BYTES) {
        throw new Error(
          `wasm artifact byte size mismatch for ${this.target}: got ${buf.length}, expected ${EXPECTED_WASM_BYTES}`
        );
      }
      const digest = createHash('sha256').update(buf).digest('hex');
      if (digest !== EXPECTED_WASM_SHA256) {
        throw new Error(
          `wasm artifact SHA-256 mismatch for ${this.target}: got ${digest}, expected ${EXPECTED_WASM_SHA256}`
        );
      }
    },
  },
  {
    label: 'loader',
    source: path.join(repoRoot, 'wasm-rs/js/aegisWasm.mjs'),
    target: path.join(servicesRoot, 'src/tma/src/wasm/aegisWasm.mjs'),
    validate(buf) {
      assertPinnedArtifact(buf, {
        label: 'aegisWasm.mjs',
        target: this.target,
        marker: 'export async function loadAegisWasm',
        expectedBytes: EXPECTED_LOADER_BYTES,
        expectedSha256: EXPECTED_LOADER_SHA256,
      });
    },
  },
  {
    label: 'types',
    source: path.join(repoRoot, 'wasm-rs/js/aegisWasm.d.ts'),
    target: path.join(servicesRoot, 'src/tma/src/wasm/aegisWasm.d.ts'),
    validate(buf) {
      assertPinnedArtifact(buf, {
        label: 'aegisWasm.d.ts',
        target: this.target,
        marker: 'export function loadAegisWasm',
        expectedBytes: EXPECTED_TYPES_BYTES,
        expectedSha256: EXPECTED_TYPES_SHA256,
      });
    },
  },
];

let copied = 0;
let kept = 0;

for (const artifact of artifacts) {
  mkdirSync(path.dirname(artifact.target), { recursive: true });
  const hasSource = existsSync(artifact.source);
  if (hasSource) {
    const sourceBytes = readFileSync(artifact.source);
    artifact.validate.call(artifact, sourceBytes);
    const needsCopy =
      !existsSync(artifact.target) ||
      !statSync(artifact.target).isFile() ||
      !readFileSync(artifact.target).equals(sourceBytes);
    if (needsCopy) {
      copyFileSync(artifact.source, artifact.target);
      copied++;
      console.log(`[sync-wasm] copied ${artifact.label}: ${path.relative(repoRoot, artifact.source)} -> ${path.relative(repoRoot, artifact.target)} (${sourceBytes.length} bytes)`);
    } else {
      kept++;
      console.log(`[sync-wasm] up-to-date ${artifact.label}: ${path.relative(repoRoot, artifact.target)} (${sourceBytes.length} bytes)`);
    }
  } else {
    if (!existsSync(artifact.target)) {
      throw new Error(
        `[sync-wasm] missing ${artifact.label}: neither source ${artifact.source} nor synced copy ${artifact.target} exists`
      );
    }
    const targetBytes = readFileSync(artifact.target);
    artifact.validate.call(artifact, targetBytes);
    kept++;
    console.log(`[sync-wasm] source unavailable, keeping verified local copy ${path.relative(repoRoot, artifact.target)} (${targetBytes.length} bytes)`);
  }
  // Fail closed: always validate the final synced target against the pinned
  // digest/size (even after a copy) and confirm byte parity with the
  // canonical source whenever that source is present.
  const syncedBytes = readFileSync(artifact.target);
  artifact.validate.call(artifact, syncedBytes);
  if (hasSource) {
    const sourceBytes = readFileSync(artifact.source);
    if (!syncedBytes.equals(sourceBytes)) {
      throw new Error(
        `[sync-wasm] source/target parity drift for ${artifact.label}: ${path.relative(repoRoot, artifact.source)} != ${path.relative(repoRoot, artifact.target)}`
      );
    }
  }
}

// Always verify the final WASM artifact that Vite will serve.
const wasmTarget = artifacts[0].target;
const wasmBytes = readFileSync(wasmTarget);
artifacts[0].validate.call(artifacts[0], wasmBytes);
console.log(
  `[sync-wasm] done: ${copied} copied, ${kept} kept; aegis_pq_wasm.wasm = ${wasmBytes.length} bytes`
);
