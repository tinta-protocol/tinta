# Decoder Hot-Path Hill-Climb Ledger (Campaign #3)

Append-only experiment log. Never delete or overwrite prior rows (including
`REVERT`s). Target scope (single production file): `decoder.rs`.

Owned files:
- `services-rs/crates/aegis-ohlcv/src/decoder.rs`
- `services-rs/crates/aegis-ohlcv/tests/decoder_hotpath_hill_climb_bench.rs` (frozen at Exp #0)
- `docs/DECODER_HILL_CLIMB_LEDGER.md`

Frozen benchmark harness:
`services-rs/crates/aegis-ohlcv/tests/decoder_hotpath_hill_climb_bench.rs`
(entry point `decoder_hotpath_hill_climb_bench`, `#[ignore]`).
SHA-256 of frozen harness at Exp #0:
`114338fff8aef39bbe0163f9cb95043307de96d0fe023ef2f27371ce5918ab26`.

Command (every iteration):
`RUSTFLAGS="-D warnings" cargo test --release --locked --manifest-path services-rs/Cargo.toml -p aegis-ohlcv --test decoder_hotpath_hill_climb_bench -- --ignored --test-threads=1 --nocapture`

## Workload & guardrails (verified on every repeat)

- Deterministic offline 16-tx STON.fi v1+v2 batch parsed once (untimed) via
  `verify_and_parse_transaction_list`: mixed `hml_short`/`hml_long`/
  `hml_same` out-msgs BOC, inline + ref message bodies, Library exotic cell in
  inline `StateInit`, 9 successful swaps (6 v2 + 3 v1, buy/sell), 3 refunds
  (`non_success_exit_code`), 4 non-swap txs; plus 6 malformed/truncated body
  cases. Timed: `decode_swap_tlb_transaction` across all 16 txs + 6 malformed
  cases per iteration.
- Config: `ITERS=4096`, 2 warmups (discarded) + 7 measured repeats; sub-stages:
  `v2` (8 v2 swap/refund txs), `v1` (4 v1 swap/refund txs),
  `non_swap_reject` (4 non-swap txs + 6 malformed cases).
- Exact counters per iteration (accumulated from real return values):
  `swaps=9`, `rejected=3`, `non_success_exit_code=3`, `ignored_not_swap=4`,
  malformed `6/6` rejected with exact `DecodeError::code()`
  (`missing_body`, `invalid_boc`, `malformed_body` x4).
- Per-iteration `u64` checksum over returned swap fields/error codes asserted
  equal to `per_iter.wrapping_mul(ITERS)` on every repeat; last black-boxed
  output re-verified (counters, checksum, digests).
- Canonical SHA-256 golden digests (LE ints, bools 0/1, length-prefixed
  strings/bytes, `price.to_bits()`/`volume_quote.to_bits()`, explicit enum
  tags + `DecodeError::code()`), verified before timing and from last
  black-boxed output after every timed repeat:
  - `DEC_V1_TLB` = `b27879daa32f55645acd13ecc8f9268bf8fff0378eb5e8fa407a125b92d42a69`
  - `DEC_V2_TLB` = `3f497e9459925d3f358f97b4339b13e3706ff7d4e600a442532f56cde8443a7d`
  - `DEC_REJECT_TRACE` = `7b5ac8ec1d603b6de1585708adbd56a53db5eb976241427923a973e3e053536f`

## Exp #0 (Baseline, frozen harness)

Two runs before freezing confirmed byte-identical 64-hex digests (both runs
match pinned constants above). Run 1 had a first-repeat outlier:
`total_us` median=169660.162, min=169438.603, max=174338.785, spread=2.89%.
Canonical baseline (run 2, clean CPU):
`total_us` median=169315.849, min=168807.906, max=169765.921, spread=0.57%.
Sub-stages (run 2 medians):
- `v1_us`: median=44330.786, min=44155.941, max=44437.829, spread=0.64%
- `v2_us`: median=116652.999, min=116334.265, max=116942.326, spread=0.52%
- `non_swap_reject_us`: median=7860.744, min=7842.119, max=7915.900, spread=0.94%

Harness frozen SHA-256: `114338fff8aef39bbe0163f9cb95043307de96d0fe023ef2f27371ce5918ab26`.

## Experiment Log

Exp #0 | Baseline (frozen harness + golden digests/counters/checksum) | No changes; `decoder.rs` unchanged | total_us median=169315.849 (min=168807.906, max=169765.921, spread=0.57%); v1=44330.786, v2=116652.999, non_swap_reject=7860.744 | PASS (digests guardrail + last output, counters, checksum) | BASELINE | Frozen harness SHA-256 recorded before Exp #1; two Exp #0 runs byte-identical digests.
Exp #1 (DH1/CH12) | `BitReader::read_uint` reads bit-by-bit (up to 128 iterations per field); replace with partial leading byte + full-byte shift + trailing mask preserving MSB-first order, bounds checks, and exact `MalformedBody("body truncated")`; plus direct 4-byte `root_opcode` from `cell.data()[..4]` when `bit_len >= 32` | In `decoder.rs`: byte-chunked `BitReader::read_uint`; `root_opcode` checks `bit_len >= 32` and reads `data().get(..4)` as big-endian `u32` | Run 1 noisy: total_us median=165273.805 (min=164545.156, max=169803.155, spread=3.18%, −2.39%). Repeat clean: total_us median=162514.184 (min=161940.793, max=163223.352, spread=0.79%, Δ −4.02%); v1=42201.856 (min=41986.549, max=42325.030, spread=0.80%, Δ −4.80%); v2=112438.015 (min=112107.506, max=113016.922, spread=0.81%, Δ −3.61%); non_swap_reject=7346.022 (min=7309.511, max=7366.435, spread=0.77%, Δ −6.55%) | PASS (digests guardrail + last output, counters, checksum) | KEEP | >3% median gain with low spread on repeat; semantics/bounds/error strings preserved; golden digests bit-identical.
Exp #2 (DH2) | Out-message scanning (`find_matching_out_root_tlb`, `collect_v1_payments_tlb`) fully decodes every out-body BOC via `Cell::from_boc` (CRC32C + SHA-256 + allocations) even though only roots whose first 32 bits match the payout opcode matter; a conservative BOC root-opcode prefilter avoids full decode for provably non-matching roots while matching roots still use the full checked decoder | In `decoder.rs`: added `read_boc_be`, `inspect_boc_root_opcode` (bounds-checked header/cell walk, returns `None` on any anomaly to fall back), `boc_root_opcode_maybe_matches`; TLB-specific `find_matching_out_root_tlb` and `collect_v1_payments_tlb` use the prefilter, skip empty bodies, then run unchanged full BOC decode/parse for matches; raw path and generic helpers unchanged | total_us median=96492.656 (min=96232.652, max=96699.403, spread=0.48%, Δ −40.63% vs Exp #1); v1=20046.694 (min=19963.744, max=20070.040, spread=0.53%, Δ −52.50%); v2=68214.440 (min=68013.873, max=68384.458, spread=0.54%, Δ −39.33%); non_swap_reject=7725.549 (min=7716.819, max=7773.634, spread=0.74%, Δ +5.17%, path does not invoke prefilter; noise) | PASS (digests guardrail + last output, counters, checksum) | KEEP | Large clean win with spread 0.48%; matching payout bodies still fully decoded/validated, duplicate/malformed/skipped semantics unchanged, golden digests bit-identical.
Exp #3 (DH3) | `skip_address` performs `skip_bits(8) + skip_bits(256)` and separate anycast `skip_bits(depth)` bounds checks/updates for every standard address; collapse std/var address skipping into a single computed `skip_bits(total)` while preserving error variant/message | In `decoder.rs`: `skip_address` folded anycast depth + workchain/address bits into one checked `skip_bits` for `addr_std`/`addr_var`; `skip_anycast` inlined into branches (reverted after measurement) | Run 1: total_us median=93684.377 (min=93338.408, max=93990.191, spread=0.70%, Δ −2.91%); v1=19542.832, v2=66083.422, non_swap_reject=7547.673. Run 2 noisy: total_us median=94554.294 (min=94246.778, max=97010.475, spread=2.92%, Δ −2.01%) | PASS (digests guardrail + last output, counters, checksum) | REVERT | Median gain below 3% threshold (2.0–2.9%) and second run noisy; strict keep rule not met — reverted to Exp #2 state.
Exp #4 (DH4) | TLB decoder still calls `Cell::from_boc` (bit-by-bit CRC32C + SHA-256) for the in-body BOC and every matching payout body; `ProofCell::from_boc` uses fast slicing-by-8 CRC32C and shared backing. Use it as an ordinary-cell fast path for TLB body roots, falling back to `Cell::from_boc` on any proof parse error, non-single-root, exotic, or multi-level cell so exact legacy error variants/messages are preserved | In `decoder.rs`: added `BodyCell` trait implemented for `Cell` and `ProofCell`, generic `BitReader::new`, `root_opcode`, and `parse_v*_root` (using `ref_at`); added `proof_cell_tree_is_ordinary`, `DecodedRoot` enum with delegating parse methods, and `decode_boc_root_tlb` (ProofCell fast path with `Cell::from_boc` fallback); TLB swap/pay/payment paths use `decode_boc_root_tlb` and `DecodedRoot`; raw path unchanged | total_us median=49413.638 (min=49279.105, max=49624.618, spread=0.70%, Δ −48.79% vs Exp #2); v1=10908.636 (min=10869.978, max=10967.644, spread=0.90%, Δ −45.58%); v2=32315.399 (min=32249.366, max=32454.779, spread=0.64%, Δ −52.63%); non_swap_reject=5686.900 (min=5642.874, max=5703.317, spread=1.06%, Δ −26.39%) | PASS (digests guardrail + last output, counters, checksum) | KEEP | Large clean win with spread 0.70%; matching roots still fully validated; fallback preserves exotic/multi-root/error-message behavior; golden digests bit-identical.
Exp #5 (DH5) | The out-body opcode probe runs on every out message (96 probes/iteration) and parses generic BOC header fields/cell loop; the TLB body serializer emits a canonical layout (flags `0x41`, 1-byte size/offset, single root at index 0), so a dedicated full-validation fallback fast path in the probe avoids generic header/cell walking while preserving conservative `None` fallback on any deviation | In `decoder.rs`: extracted `root_data_opcode_match`; added canonical-layout fast path at top of `inspect_boc_root_opcode` (magic, `flags==0x41`, offset=1, cells>0, roots=1, root_idx=0, CRC trailer length, root d1/d2/data bounds; returns `None` to fall back on any deviation) | Run 1: total_us median=47538.970 (min=47398.539, max=47990.717, spread=1.25%, Δ −3.79% vs Exp #4); v1=10417.183, v2=31576.228, non_swap_reject=5060.614. Run 2 clean: total_us median=47648.789 (min=47544.229, max=47829.665, spread=0.60%, Δ −3.57%); v1=10398.575 (min=10367.505, max=10436.508, spread=0.66%, Δ −4.68%); v2=31496.123 (min=31426.620, max=31628.688, spread=0.64%, Δ −2.54%); non_swap_reject=5254.732 (min=5243.551, max=5307.550, spread=1.22%, Δ −7.60%) | PASS (digests guardrail + last output, counters, checksum) | KEEP | Repeat confirms >3% total gain with low spread 0.60%; probe remains conservative and only decides skip vs full checked decode; golden digests bit-identical.

## Final verification (Exp #5 accepted state)

- `RUSTFLAGS="-D warnings" cargo test --release --locked --manifest-path services-rs/Cargo.toml -p aegis-ohlcv`: exit 0; 83 passed, 0 failed, 8 ignored across lib (70), `decoder_live_fixtures` (13), and ignored live/bench suites; 0 warnings.
- Frozen bench final run: exit 0; `total_us` median=48189.412 (min=47979.832, max=48602.985, spread=1.29%); `v1_us` median=10573.307 (spread 1.22%); `v2_us` median=31985.991 (spread 1.06%); `non_swap_reject_us` median=5207.991 (spread 3.35%); guardrail + last-output golden digests match pinned constants; counters exact.
- Final vs Exp #0: `total_us` 169315.849 -> 48189.412 (Δ −71.54%); `v1_us` 44330.786 -> 10573.307 (Δ −76.15%); `v2_us` 116652.999 -> 31985.991 (Δ −72.58%); `non_swap_reject_us` 7860.744 -> 5207.991 (Δ −33.75%).
- Frozen harness SHA-256 unchanged: `114338fff8aef39bbe0163f9cb95043307de96d0fe023ef2f27371ce5918ab26`.
- `git diff --check -- services-rs/crates/aegis-ohlcv docs/DECODER_HILL_CLIMB_LEDGER.md`: exit 0. No absolute user-home paths or secrets in ledger; no new production `unsafe`/`unwrap()`/`expect()`/`panic!()`/`unreachable!()`/`todo!()`/`unimplemented!()` in `decoder.rs`.
- Kept production changes: DH1 (`read_uint` + direct `root_opcode`), DH2 (out-body BOC root-opcode prefilter), DH4 (`ProofCell::from_boc` fast root with `Cell::from_boc` fallback), DH5 (canonical BOC probe fast path). DH3 reverted.
