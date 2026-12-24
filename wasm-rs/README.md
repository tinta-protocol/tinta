# `aegis-pq-wasm` — Pure WASM + Zero-Dependency JS/TS Loader

`crate-type = ["cdylib", "rlib"]`, built for `wasm32-unknown-unknown` with no
`wasm-bindgen` / `wasm-pack`. Exposes a linear-memory C ABI from
[`../crypto-rs`](../crypto-rs) (`aegis_pq`) and a typed zero-dependency ES
module wrapper.

```bash
./build-wasm.sh                 # cargo build --release --target wasm32-unknown-unknown + size report
cargo test --release            # native ABI parity tests
node js/verify_wasm.mjs         # end-to-end WASM golden-vector parity + latency
```

Release profile: `opt-level = 3`, `lto = true`, `codegen-units = 1`,
`panic = "abort"`, `strip = true`. All exported functions validate
pointers/lengths explicitly and return negative error codes instead of
panicking across FFI.

## Linear-memory ABI

All pointers are wasm32 linear-memory offsets. Fixed-size inputs are 32-byte
buffers unless noted. `u64` parameters (`epoch_id`) must be passed from JS as
`BigInt`.

| Export | Signature / behavior |
| :--- | :--- |
| `aegis_alloc(len)` | Zero-initialized allocation; returns `0` for `len == 0` or OOM |
| `aegis_zeroize_free(ptr, len)` | Volatile-zeroizes `len` bytes + compiler fence, then frees; `len` must equal original allocation length |
| `aegis_msg_hash` | `(workchain: i32, contract_addr: *const u8, network_id: i32, leaf_idx: u32, valid_until: u32, payload_hash: *const u8, out32: *mut u8) -> i32` |
| `aegis_epoch_payload_hash` | `(epoch_id: u64, epoch_ts: u32, root32: *const u8, out32: *mut u8) -> i32` |
| `aegis_xmss_compute_root` | `(master_seed32, pk_seed32, height: u32, mode: u32, active_leaves_le: *const u8, active_count: u32, out32) -> i32`; `mode 0` = full tree, `mode 1` = sparse tree over little-endian `u32` leaf indices |
| `aegis_wots_sign` | `(master_seed32, pk_seed32, height: u32, mode: u32, active_leaves_le: *const u8, active_count: u32, leaf_idx: u32, valid_until: u32, msg_hash32, max_attempts: u32, out_sig: *mut u8, out_sig_len: u32) -> i32`; `max_attempts == 0` => `5_000_000` |
| `aegis_wots_verify` | `(msg_hash32, pk_seed32, root32, height: u32, leaf_idx: u32, sig_blob: *const u8, sig_blob_len: u32) -> i32`; returns `1` valid, `0` invalid, `< 0` malformed input |
| `aegis_oracle_merkle_root` | `(leaves: *const u8, leaf_count: u32, out32: *mut u8) -> i32`; each leaf is 38 bytes (`feed_id[u16 BE] \|\| price_wad[u128 BE] \|\| sigma_wad[u128 BE] \|\| sample_ts[u32 BE]`) |
| `aegis_oracle_merkle_proof` | `(leaves, leaf_count, feed_id: u32, out_proof: *mut u8, out_proof_capacity: u32) -> i32`; returns proof byte length (`>= 0`, `0` for single-leaf tree) |
| `aegis_oracle_merkle_verify` | `(leaf38: *const u8, root32: *const u8, proof: *const u8, proof_len: u32) -> i32`; returns `1` valid, `0` invalid, `< 0` malformed |

### Compact binary formats

- **WOTS signature blob** (`4 + 136*32 + height*32` bytes; `4740` at `H=12`,
  `4868` at `H=16`):
  `counter[u32 BE] || chains[136][32B] || auth_path[height][32B]`.
- **Oracle proof**: concatenated 33-byte steps:
  `is_right[u8] (0|1) || sibling[32B]`.

### Error codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success (`verify` may also return `1`) |
| `-1` | Null pointer |
| `-2` | Invalid argument / malformed input / out-of-range leaf / invalid height |
| `-3` | Output buffer too small |
| `-4` | Leaf not active in sparse tree |
| `-5` | Grinding exhausted (`max_attempts` too small) |
| `-6` | Invalid or duplicate Oracle feed id (incl. reserved `0xffff`) |
| `-7` | Empty Oracle leaves |
| `-8` | Oracle feed not found |

`aegis_wots_sign` builds the tree from the seed, signs, writes the blob, drops
the tree (zeroizing its `master_seed` copy), and wipes its own seed guard before
returning. `aegis_zeroize_free` is the only free path used by the JS loader, and
every allocation is released in a `finally` block.

## JS/TS loader (`js/aegisWasm.mjs`, `js/aegisWasm.d.ts`)

Zero-dependency ES module; works in modern browsers / TMA WebViews and Node.js
via `WebAssembly.instantiate`. The default source resolves
`../target/wasm32-unknown-unknown/release/aegis_pq_wasm.wasm` relative to the
module; pass a URL/path, `Uint8Array`, `ArrayBuffer`, or `WebAssembly.Module`
explicitly when bundling/serving from another location.

```js
import { loadAegisWasm, hexToBytes, bytesToHex } from './aegisWasm.mjs';

const wasm = await loadAegisWasm(); // or loadAegisWasm(wasmBytesOrUrl)

const masterSeed = hexToBytes('11'.repeat(32));
const pkSeed = hexToBytes('22'.repeat(32));

// Full tree: omit activeLeaves. Sparse tree: pass activeLeaves (even []).
const root = wasm.computeXmssRoot({ masterSeed, pkSeed, height: 2 });

const msgHash = wasm.msgHash({
  workchain: 0,
  contractAddr: hexToBytes('33'.repeat(32)),
  networkId: -239,
  leafIdx: 3,
  validUntil: 1766260000,
  payloadHash: hexToBytes('44'.repeat(32)),
});

const signed = wasm.signWots({
  masterSeed,
  pkSeed,
  height: 2,
  leafIdx: 3,
  validUntil: 1766260000,
  msgHash,
});
// signed.signature (compact Uint8Array), signed.counter, signed.chains, signed.authPath

const ok = wasm.verifyWots({
  msgHash,
  pkSeed,
  root,
  height: 2,
  leafIdx: 3,
  signature: signed, // or signed.signature
});

const oracleLeaves = [
  { feedId: 0, priceWad: '5250000000000000000', sigmaWad: '10000000000000000', sampleTs: 1766259990 },
];
const oracleRoot = wasm.oracleMerkleRoot(oracleLeaves);
const proof = wasm.oracleMerkleProof(oracleLeaves, 0);
const validProof = wasm.verifyOracleProof({ leaf: oracleLeaves[0], root: oracleRoot, proof });

const epochHash = wasm.epochPayloadHash({ epochId: 42, epochTs: 1766259995, root: oracleRoot });
```

- `msgHash`: defaults `workchain = 0`, `networkId = -239`.
- `computeXmssRoot`: omitting `activeLeaves` selects the full tree; passing
  `activeLeaves` (including `[]`) selects sparse mode.
- `signWots` returns `{ leafIdx, validUntil, counter, msgHash, chains[136], authPath[height], signature }`.
- `verifyWots` returns `boolean`; malformed arguments/signature lengths throw
  `RangeError`/`TypeError`, WASM negative error codes throw `AegisWasmError`
  with `.code`.
- Oracle u128 fields accept decimal strings, `0x` hex strings, safe integers,
  or `bigint`; outputs are `Uint8Array`.
