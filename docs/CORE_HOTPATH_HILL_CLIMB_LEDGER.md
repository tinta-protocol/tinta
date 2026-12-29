# Core Hot-Path Hill-Climb Ledger (Campaign #2 — `aegis-core`)

Append-only experiment log. Never delete or overwrite prior rows (including
`REVERT`s). Target scope (production files only, single-hypothesis experiments):
`services-rs/crates/aegis-core/src/{u256.rs, address.rs, kyt.rs, liquidation.rs}`
and `services-rs/crates/aegis-core/src/ton/{stack.rs, boc_proof.rs}`.

Frozen benchmark harness:
`services-rs/crates/aegis-core/tests/core_hotpath_hill_climb_bench.rs`
(entry point `hill_climb_core_hot_path_bench`, `#[ignore]`).
SHA-256 of frozen harness at Exp #0:
`c12d22de7af4da54ce2e743895579e189ce92ae2fcf96941a53e1a02341d7cff`.

Command (every iteration):
`RUSTFLAGS="-D warnings" cargo test --release --locked --manifest-path services-rs/Cargo.toml -p aegis-core --test core_hotpath_hill_climb_bench -- --ignored --nocapture --test-threads=1`

Host: Apple M5 (arm64), 10 cores, 16 GiB RAM, macOS 27.2.1 (26B131).
Secondary test gate (every iteration):
`RUSTFLAGS="-D warnings" cargo test --release --locked --manifest-path services-rs/Cargo.toml -p aegis-core --lib --test financial_invariants_fuzz`

## Guardrails (executed on every benchmark run)

- Deterministic fixed-seed SplitMix64 fixtures; zero network; zero disk/env/
  wall-clock reads inside timed regions (`screen_at` uses explicit `now_sec`).
- Stages:
  - **S1** (`stack.rs`, `u256.rs`): stack JSON legacy v2 + v3 `@type` + typed
    `{type,value}` + malformed/oversize/nesting/overflow entries; `U256`
    decimal/hex conversion C1 cases (leading zeros, 78-digit max, >78 early
    reject, 78-digit overflow); VM stack `encode_vm_stack`/`decode_vm_stack`
    all variants + malformed BOCs (NaN, cont, `-2^256`, trailing bits, bad nil,
    unsupported tag, truncation/width/depth 513 rejects).
  - **S2** (`tlb_tx.rs`/`cell.rs` guards): deterministic 8-tx successful chain
    (`verify_and_parse_transaction_list`, `parse_transaction_boc`,
    `parse_transaction_cell`) + 10 adversarial tx-list mutations (wrong start
    hash/lt, max_count windows, wrong/masterchain account, non-monotonic lt,
    duplicate lt, broken hash link) + 24-level ordinary BOC chain and 6 tampered
    BOC mutations (`Cell::from_boc` + `ProofCell::from_boc`).
  - **S3** (`boc_proof.rs`): parse deep 128-level BOC, shared-cell DAG
    (9 raw -> 511 expanded nodes), MerkleProof + `unwrap_merkle_proof`,
    MerkleUpdate; `ProofSlice` mixed-width `read_uint`/`read_u64`/`read_bool`/
    `read_bits_256` over 3 fixture cells + width/underflow rejects; 9
    adversarial BOC rejects (4-ref DAG bomb, cycle, depth > 512, tampered
    MerkleProof hash, bad pruned mask, bad CRC/magic/truncation/trailing) +
    wrong-hash `unwrap_merkle_proof`, each asserted `< 1 ms`.
  - **S4** (`address.rs`): deterministic valid raw (lower/upper), friendly
    (bounce/non-bounce/testnet), masterchain/workchain-2 parse-only, trimmed
    raw; 26 invalid cases across every error branch; `parse_basechain` and
    `canonicalize_basechain` checks.
  - **S5** (`kyt.rs`): counting provider; fresh gateway cold 128 unique,
    warm 512 hits, TTL boundary at 1299/1300 + expiry purge at 1601, churn 512
    unique at `max_entries=64` with evicted/resident probes and shrink to 16
    (498 evictions), response parsers (C2 multi-item addressless reject, C4
    `sanctioned==true` -> Severe before `Unavailable`, duplicates, mismatches,
    malformed JSON), C5 `Unavailable` non-caching guardrails (provider verdict
    + empty denylist), C7 whitespace/control `api_key` rejection without leak.
  - **S6** (`math.rs`/`liquidation.rs`/`u256.rs`): `pade33_m6`, `exp_neg_ray`,
    directed rounding (`mul_div_floor/ceil_u128`, share/asset floor/ceil),
    `compute_irm_accrual` (incl. C3 extreme pre-clamp inputs), liquidation
    `scan_position` + `simulate_liquidation` over 17 scenarios (liquidatable,
    healthy, zombie, pendingWdc, C14 `i64::MAX` edge/wrap) + C15 market_id
    mismatch rejects.
- Golden SHA-256 digests asserted on every run (canonical fixed-width encoding,
  never `Debug` text; captured twice per process to prove determinism):
  - `S1_JSON`: `16b01ef6ddae14c93e9558c1a796a0302d2e4d7138b3f0ffd7fca5ab3e53fd89`
  - `S1_VM`: `c5203f55a65408a1bafbd1dc642bc3c7f32ba5d081b5254bbe9098b6a8fb33a6`
  - `S2_TXLIST`: `b793c6a6cca13fad1b9053e68e8547d02242c561e33a8df62bfae35ffc4c2486`
  - `S2_BOC`: `57105bb40f8a1278cfcd50704dd23e5649b62d8bbc6c9b024ba08bf0187344b3`
  - `S3_PARSE`: `f914662cab3e08b9243dd5e46b9bd1fd2f1812f87f04b4d5cb90f4b3945d75a7`
  - `S3_SLICE`: `656031248eed12ce560daa84561d41956f4c1797da828ab7bf9bfcdc05c94f3a`
  - `S3_ADV`: `0bed7d98a8a3705328772d5ac3e8525679192f39ac12655ae64caa1a4c0cd202`
  - `S4_ADDR`: `13d3433f5365d57b0e1ebd457d40bec5bf39adcfcf5f16eb8875cff07f00737b`
  - `S5_CACHE`: `ad7b5e08eba8fb6d92f30d6bf2b4e55ab0ee36dd2c39fd49c30d23fe372b1610`
  - `S5_PARSER`: `685833809bc9798b0a99c8f709cb368e41859b3d2ae62264fe1db7c24fc50b9f`
  - `S6_MATH`: `b91d496f1807c9fc4a51b9d57558861ed8ccd97557fe085b8355e618e83ecec6`
  - `S6_LIQ`: `06299bca87d97ee3fa9e51ecb51ff33bfe51218566aaeee48ec568b21a3d5632`
- Exact counters asserted per stage (calls, hits/misses, evictions, rejects,
  parsed items/bytes, cache lengths, C5/C7 rejects).

## Exp #0 (Baseline, frozen harness)

- Run 1 `total_us`: **median=41805.2**, min=41579.8, max=42192.5, spread=1.47%
- Run 2 `total_us`: **median=42176.2**, min=41947.4, max=43018.1, spread=2.54%
- Golden guardrails: 12/12 PASS in both runs (exact digests above)
- Baseline sanity spread calibration: total spread 1.47%-2.54%
- Ledger: KEEP=0, REVERT=0 (baseline)

| Component | Run1 median us | Run2 median us | % of total (Run1) |
|---|---:|---:|---:|
| **Stage S1 (stack/numbers total)** | **8566.1** | **8891.9** | **20.5%** |
| — s1_json (stack JSON + U256 conv) | 3622.1 | 3597.1 | 8.7% |
| — s1_vm (VM stack codec) | 4937.2 | 5297.5 | 11.8% |
| **Stage S2 (tx list / BOC total)** | **1402.0** | **1444.8** | **3.4%** |
| — s2_txlist | 1140.0 | 1156.8 | 2.7% |
| — s2_boc | 262.2 | 288.1 | 0.6% |
| **Stage S3 (BOC/Merkle/proof slice total)** | **2531.8** | **2536.9** | **6.1%** |
| — s3_parse | 208.5 | 215.2 | 0.5% |
| — s3_slice | 2149.5 | 2123.9 | 5.1% |
| — s3_adv | 179.1 | 185.5 | 0.4% |
| **Stage S4 (address total)** | **2084.0** | **2100.4** | **5.0%** |
| **Stage S5 (KYT cache/parser total)** | **4638.4** | **4667.3** | **11.1%** |
| — s5_cache | 4282.7 | 4294.8 | 10.2% |
| — s5_parser | 360.5 | 371.7 | 0.9% |
| **Stage S6 (math/IRM/liq total)** | **22592.9** | **22513.2** | **54.0%** |
| — s6_pade | 4351.2 | 4216.5 | 10.4% |
| — s6_rounding | 10464.5 | 10435.4 | 25.0% |
| — s6_irm | 1436.8 | 1446.5 | 3.4% |
| — s6_liquidation | 6329.5 | 6316.6 | 15.1% |

Dominant components: directed rounding `mul_div_*_u128` (25.0%),
liquidation scan/sim (15.1%), VM stack decode/encode (11.8%), Pade/exp
(10.4%), KYT cache churn (10.2%), stack JSON + U256 decimal/hex (8.7%),
ProofSlice reads (5.1%), address canonicalization (5.0%).

## Exp #1 — CH1: Native `u128` fast path in `mul_div_floor_u128` / `mul_div_ceil_u128` (`u256.rs`)

- Hypothesis: When `a * b` fits in `u128`, perform native `checked_mul` + `/`
  (and remainder-based `checked_add(1)` for ceil) instead of converting to
  `U256`, exact 256-bit `checked_mul`, and binary long division; retain the
  exact `U256` fallback (and identical error messages) for overflowing products.
  `c == 0` check stays first; `a == 0 || b == 0` returns `Ok(0)`; no new
  panics/unwraps.
- Frozen bench (clean rerun, `--test-threads=1`):
  - Golden guardrails: 12/12 PASS; all counters PASS.
  - `total_us`: median=38489.2 (min=38114.3, max=38557.9, spread=1.15%) vs
    Exp #0 41805.2/42176.2 → **−7.9% / −8.7%**.
  - `stage_s6`: 18905.0 vs 22592.9/22513.2 → **−16.3% / −16.0%**.
  - `s6_liquidation`: 2691.0 (spread 3.31%) vs 6329.5 → **−57.5%**.
  - `s6_irm`: 1255.0 vs 1436.8 → **−12.7%**.
  - `s6_rounding`: 10320.4 vs 10464.5 (fixtures mostly overflow `u128`, so
    fast path is rarely taken; −1.4% noise). `s6_pade`: 4609.0 vs 4351.2
    (noise; Pade numerators exceed `u128` and use fallback).
  - `stage_s1` 8639.9 vs 8566.1 (noise); S2/S3/S4/S5 unchanged within noise.
- Secondary tests: `aegis-core --lib` + `financial_invariants_fuzz` PASS
  (0 failed), 0 warnings.
- Decision: **KEEP**. Large real win across liquidation/IRM/total with bit-exact
  goldens and full fuzz parity.

## Exp #2 — CH2: Byte-chunked `CellBitReader` (`ton/stack.rs`)

- Hypothesis: Replace per-bit loops in `CellBitReader::read_u64_bits` and
  `read_u8`/`read_bytes_32` with chunked partial-byte + full-byte reads (and a
  direct 32-byte slice when aligned) while preserving exact MSB-first bit order
  and every truncation/bounds error message (`read_bit` unchanged).
- Frozen bench:
  - Golden guardrails: 12/12 PASS; all counters PASS.
  - `s1_vm`: 4448.0 (spread 10.06%, rerun 4546.8 spread 2.26%) vs Exp #1
    5018.6 (Exp #0 4937.2) → **−9.4% to −11.4%** / **−7.9% to −9.9%**.
  - `stage_s1`: 8195.5 (rerun 8181.0) vs Exp #1 8639.9 → **−5.1% / −5.3%**.
  - `total_us`: 38387.6 (rerun 37900.7) vs Exp #1 38489.2 → −0.3% / −1.5%
    (S1 gain offsets noise).
  - `s1_json` 3705.4/3618.2 vs 3603.6 (noise; untouched path).
- Secondary tests: `aegis-core --lib` 347/347 PASS; `financial_invariants_fuzz`
  15/15 PASS; 0 warnings.
- Decision: **KEEP**. Consistent targeted VM-codec win with bit-exact goldens.

## Exp #3 — CH3: Zero-clone `TonInt::parse(s)` on `Value::String` arms (`ton/stack.rs`)

- Hypothesis: Borrow `&str` directly from `Value::String(s)` in the v2 array
  and v3 `{type,value}` numeric decoders instead of `s.clone()`.
- Frozen bench:
  - Golden guardrails: 12/12 PASS; all counters PASS.
  - `s1_json`: 3692.9 (spread 6.91%) vs Exp #2 3705.4 / 3618.2 → no gain
    (−0.3% / +2.1%, noise).
  - `stage_s1`: 8184.3 vs 8195.5 / 8181.0 → flat (+0.1% / 0.0%).
  - `total_us`: 37904.4 vs 38387.6 / 37900.7 → within noise.
- Secondary tests: `aegis-core --lib` 347/347 PASS; `financial_invariants_fuzz`
  15/15 PASS; 0 warnings.
- Decision: **REVERT**. Target stage did not improve above noise. Reverted only
  the CH3 `Value::String` hunks (selective revert; preserved kept CH2
  `CellBitReader` edits in the same file).

## Exp #4 — CH4: Base-`10^19` decimal chunking + 64-bit nibble packing (`u256.rs`)

- Hypothesis: Replace per-digit `div_rem(10)` in `to_decimal_string` with
  `div_rem_u64(10^19)` chunking (5 chunks max, fixed `[u64;5]`), replace
  per-digit `checked_mul(16)+checked_add` in `from_hex_str` with right-to-left
  16-nibble `u64` limb packing, and replace per-digit decimal accumulation in
  `from_dec_str` with base-`10^19` limb chunks. C1 behavior is preserved
  bit-for-bit: the single validation/leading-zero/78-digit-bound pass is
  unchanged (no bignum work or early-reject change); <=78-digit overflow falls
  back to the legacy checked loop solely to reproduce the exact error text.
- Frozen bench:
  - Golden guardrails: 12/12 PASS; all counters PASS.
  - `s1_json`: 139.7 (spread 9.57%) vs Exp #3 3692.9 → **−96.2%**.
  - `stage_s1`: 4554.8 vs 8184.3 → **−44.3%**.
  - `s6_rounding`: 2923.6 vs 10550.3 → **−72.3%** (overflow `to_u128()`
    diagnostics format a 256-bit quotient via `to_decimal_string`).
  - `total_us`: 26507.7 (spread 3.29%) vs Exp #3 37904.4 → **−30.1%**;
    vs Exp #0 41805.2 → **−36.6%**.
  - Other stages unchanged within noise.
- Secondary tests: `aegis-core --lib` 347/347 PASS; `financial_invariants_fuzz`
  15/15 PASS; 0 warnings.
- Decision: **KEEP**. Massive conversion win with identical digests/counters.

## Exp #5 — CH5: Allocation-free `TonAddress::parse` (`address.rs`)

- Hypothesis: Remove heap allocations from address canonicalization: ASCII
  case-insensitive prefix checks (`eq_ignore_ascii_case`), direct nibble decode
  into `[u8; 32]` for raw addresses, stack `[u8; 48]` base64url normalization
  + `decode_slice` into `[u8; 36]` for friendly addresses; preserve every error
  branch/message (including non-ASCII whitespace/control check and valid-CRC
  unsupported tag rejection).
- Frozen bench:
  - Golden guardrails: 12/12 PASS; all counters PASS.
  - `s4_addr`: 1326.9 (spread 8.18%) vs Exp #4 2040.8 → **−35.0%**.
  - `s5_cache`: 3687.1 vs 4294.8 → **−14.1%** (KYT canonicalizes every address
    via `parse_basechain`).
  - `s5_parser`: 307.0 vs 361.9 → **−15.2%** (echo-address canonicalization).
  - `total_us`: 24520.5 (spread 4.02%) vs Exp #4 26507.7 → **−7.5%**;
    vs Exp #0 41805.2 → **−41.3%**.
  - S1/S6 flat within noise (S3 slice drift within host noise; code untouched).
- Secondary tests: `aegis-core --lib` 347/347 PASS; `financial_invariants_fuzz`
  15/15 PASS; 0 warnings.
- Decision: **KEEP**. Clean target win plus KYT knock-on improvement.

## Exp #6 — CH6 / C6: Indexed TTL expiry + oldest-sequence eviction (`kyt.rs`)

- Hypothesis: Replace the O(n) `entries.retain` scan on every `cache_insert`
  and O(n) `min_by_key` oldest eviction with a `BTreeSet<(expires_at, seq)>`
  expiry index + `BTreeMap<seq, address>` sequence index (`pop_first` eviction,
  incremental expired purge) and a single `get_mut` in `cache_get`. Preserve
  exact expiry predicate (`now_sec >= expires_at`), `max_entries` oldest-seq
  eviction order, replacement semantics, and C5 `Unavailable` non-caching.
- Frozen bench:
  - Golden guardrails: 12/12 PASS; all counters PASS (provider calls
    130/514/2, hits/misses, TTL boundary 1299/1300, expiry purge 1601,
    498 evictions, shrink 64→16 probes, C5 cache_len 0).
  - `s5_cache`: 3056.5 (spread 8.20%) vs Exp #5 3687.1 → **−17.1%**.
  - `stage_s5`: 3381.0 vs 4004.1 → **−15.6%**.
  - `total_us`: 24296.6 vs 24520.5 → **−0.9%**; vs Exp #0 41805.2 →
    **−41.9%**.
  - Other stages flat within noise.
- Secondary tests: `aegis-core --lib` 347/347 PASS; `financial_invariants_fuzz`
  15/15 PASS; 0 warnings.
- Decision: **KEEP**. Eviction/expiry churn substantially faster with exact
  cache semantics preserved.

## Exp #7 — CH9: Byte-chunked `ProofSlice::read_uint` / `read_bits_256` (`ton/boc_proof.rs`)

- Hypothesis: Replace per-bit loops in `ProofSlice::read_uint` with
  partial-byte + full-byte chunked reads, and read `read_bits_256` as a direct
  32-byte slice when byte-aligned or a 33-byte shifted slice when unaligned;
  preserve exact MSB-first bit order, 128-bit width cap, offset/underflow
  checks and error messages.
- Frozen bench:
  - Golden guardrails: 12/12 PASS; all counters PASS (including width>128 and
    underflow rejects).
  - `s3_slice`: 172.9 (spread 8.22%) vs Exp #6 1717.2 → **−89.9%**.
  - `stage_s3`: 568.2 vs 2108.7 → **−73.1%**.
  - `s3_adv` max reject still `< 1 ms` (181.2 us aggregate loop).
  - `total_us`: 22622.5 (spread 5.68%) vs Exp #6 24296.6 → **−6.9%**;
    vs Exp #0 41805.2 → **−45.9%**.
  - Other stages flat within noise.
- Secondary tests: `aegis-core --lib` 347/347 PASS; `financial_invariants_fuzz`
  15/15 PASS; 0 warnings.
- Decision: **KEEP**. Almost all ProofSlice read cost eliminated with
  bit-identical read outputs/errors.

## Exp #8 — CH11: Dedup `to_assets_ceil` / `compute_dynamic_lif_wad` (`liquidation.rs`)

- Hypothesis: Add internal helpers so `scan_position` passes a precomputed
  `to_assets_ceil` debt amount into `simulate_liquidation`, and
  `simulate_liquidation` reuses its already-computed LIF in an exact-to-target
  helper instead of recomputing `compute_dynamic_lif_wad` inside
  `compute_exact_to_target_repay`.
- Frozen bench:
  - Golden guardrails: 12/12 PASS; all counters PASS.
  - `s6_liquidation`: 2729.2 (spread 11.18%) vs Exp #7 2729.0 → **0.0%**
    (no improvement above noise).
  - `stage_s6`: 11534.4 vs 11344.6 → +1.7% (noise/regression).
  - `total_us`: 23383.3 vs 22622.5 → +3.4% (noise; other untouched stages
    drifted up).
- Secondary tests: `aegis-core --lib` 347/347 PASS; `financial_invariants_fuzz`
  15/15 PASS; 0 warnings.
- Decision: **REVERT**. Duplicate operations are already sub-noise after CH1's
  native `u128` fast path; reverted `liquidation.rs` to exact pre-experiment
  bytes via `git checkout --`.

## Experiment Summary (CH1–CH11; 8 iterations)

| Exp | Target | Hypothesis | Result | Key targeted metric (median us) |
|---:|---|---|---|---|
| 1 | CH1 `u256.rs` | native `u128` `mul_div_floor/ceil` fast path | KEEP | `s6_liquidation` 6329.5 → 2691.0 (−57.5%); `stage_s6` −16.3%; `total` −7.9% |
| 2 | CH2 `ton/stack.rs` | byte-chunked `CellBitReader` | KEEP | `s1_vm` 5018.6 → 4448.0/4546.8 (−9.4% to −11.4%); `stage_s1` −5.1% |
| 3 | CH3 `ton/stack.rs` | zero-clone `TonInt::parse` string arms | REVERT | `s1_json` 3692.9 vs 3705.4/3618.2 (no gain); `stage_s1` flat |
| 4 | CH4 `u256.rs` | base-`10^19` decimal + 64-bit nibble hex | KEEP | `s1_json` 3692.9 → 139.7 (−96.2%); `s6_rounding` −72.3%; `total` −30.1% |
| 5 | CH5 `address.rs` | allocation-free `TonAddress::parse` | KEEP | `s4_addr` 2040.8 → 1326.9 (−35.0%); `stage_s5` −14.1% (KYT); `total` −7.5% |
| 6 | CH6/C6 `kyt.rs` | indexed TTL expiry + oldest-seq eviction | KEEP | `s5_cache` 3687.1 → 3056.5 (−17.1%); `stage_s5` −15.6% |
| 7 | CH9 `ton/boc_proof.rs` | byte-chunked `ProofSlice` reads | KEEP | `s3_slice` 1717.2 → 172.9 (−89.9%); `stage_s3` −73.1% |
| 8 | CH11 `liquidation.rs` | dedup `to_assets_ceil` / dynamic LIF | REVERT | `s6_liquidation` 2729.2 vs 2729.0 (0.0%); `total` +3.4% noise |

Totals: **6 KEEP / 2 REVERT** (Exp #1, #2, #4, #5, #6, #7 KEEP;
Exp #3, #8 REVERT; `liquidation.rs` restored to exact pre-experiment bytes).

## Final Verification (frozen harness rerun + workspace suite)

Frozen harness SHA-256 (verified unchanged since Exp #0):
`c12d22de7af4da54ce2e743895579e189ce92ae2fcf96941a53e1a02341d7cff`.

Standalone frozen benchmark reruns (12/12 golden digests + all exact counters
PASS in both runs):
- Rerun 1: `total_us` median **22516.7** (min=22220.3, max=22749.3, spread=2.35%)
- Rerun 2: `total_us` median **22528.9** (min=22110.8, max=22880.7, spread=3.42%)

| Component | Exp #0 baseline median us | Final median us (Rerun 2) | Delta |
|---|---:|---:|---:|
| **total_us** | **41805.2** | **22528.9** | **−46.1%** |
| Stage S1 total | 8566.1 | 4709.7 | −45.0% |
| — s1_json | 3622.1 | 140.0 | −96.1% |
| — s1_vm | 4937.2 | 4568.7 | −7.5% |
| Stage S2 total | 1402.0 | 1438.2 | +2.6%* |
| — s2_txlist | 1140.0 | 1162.5 | +2.0%* |
| — s2_boc | 262.2 | 275.3 | +5.0%* |
| Stage S3 total | 2531.8 | 561.1 | −77.8% |
| — s3_parse | 208.5 | 211.8 | +1.6%* |
| — s3_slice | 2149.5 | 167.8 | −92.2% |
| — s3_adv | 179.1 | 183.3 | +2.3%* |
| Stage S4 total | 2084.0 | 1302.0 | −37.5% |
| Stage S5 total | 4638.4 | 3322.1 | −28.4% |
| — s5_cache | 4282.7 | 2992.3 | −30.1% |
| — s5_parser | 360.5 | 315.2 | −12.6% |
| Stage S6 total | 22592.9 | 11104.5 | −50.8% |
| — s6_pade | 4351.2 | 4294.4 | −1.3%* |
| — s6_rounding | 10464.5 | 2890.6 | −72.4% |
| — s6_irm | 1436.8 | 1200.3 | −16.5% |
| — s6_liquidation | 6329.5 | 2679.8 | −57.7% |

\* Unmodified stages/paths within host noise; all golden digests and counters
remain bit-for-bit identical.

Full workspace test suite (`RUSTFLAGS="-D warnings" cargo test --release --locked
--manifest-path services-rs/Cargo.toml --workspace`):
- 28 test suites: **789 passed, 0 failed, 11 ignored** (all ignored are
  pre-existing live/bench harnesses; `core_hotpath_hill_climb_bench` 1 ignored
  by design), 0 warnings under `-D warnings`.

Prior campaign guardrail (`aegis-indexer --test indexer_hill_climb_bench --
--ignored`):
- PASS: `1 passed; 0 failed; 0 ignored` (7.80s); **9/9** prior golden digests
  match verbatim (`A_CORS`, `A_POSITIONS`, `A_HISTORY`, `A_OHLCV`,
  `B_RESPONSES`, `B_METRICS`, `C_INGEST`, `C_ROLLUPS`,
  `C_HISTORY_SNAPSHOT`).

Diff hygiene:
- `git diff --check -- services-rs docs/CORE_HOTPATH_HILL_CLIMB_LEDGER.md` →
  clean.
- Touched/added files only: frozen bench `core_hotpath_hill_climb_bench.rs`,
  this ledger, and target files `u256.rs`, `address.rs`, `kyt.rs`,
  `ton/stack.rs`, `ton/boc_proof.rs`. Zero edits to `ton/cell.rs`,
  `Cargo.toml`/`Cargo.lock`, other ledgers, `aegis-indexer/`, `aegis-ohlcv/`,
  `cli-rs/`, `services/`, `contracts/`, `formal/`, `crypto-rs/`, `wasm-rs/`,
  `spec/`. Zero new `unsafe`, production `unwrap()`/`expect()`/`panic!()`/
  `unreachable!()`.
