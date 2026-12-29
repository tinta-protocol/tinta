# Indexer Hill-Climb Ledger (Wave 4A — `aegis-indexer` & `aegis-ohlcv`)

Append-only experiment log. Never delete or overwrite prior rows (including
`REVERT`s). Target scope (production files only):
`services-rs/crates/aegis-indexer/src/{server.rs, state.rs, ton_gateway.rs, ohlcv.rs}`
and `services-rs/crates/aegis-ohlcv/src/aggregator.rs`.

Frozen benchmark harness:
`services-rs/crates/aegis-indexer/tests/indexer_hill_climb_bench.rs`
(entry point `hill_climb_indexer_hot_path_bench`, `#[ignore]`).
SHA-256 of frozen harness at Exp #0:
`c49ef856426605c2ec1305c58f4731e28635f1f0a0d9a8532726537dd2ec8041`.

Host: Apple M5 (arm64), 10 cores, 16 GiB RAM, macOS 27.2.1 (26B131).
Command (every iteration):
`RUSTFLAGS="-D warnings" cargo test --release --locked --manifest-path services-rs/Cargo.toml -p aegis-indexer --test indexer_hill_climb_bench -- --ignored --nocapture`

## Guardrails (executed on every benchmark run)

- Deterministic fixed-seed SplitMix64 fixtures; zero network; zero disk I/O
  inside any timed section.
- Stage A (`server.rs` via `build_router` + `oneshot`): CORS exact/normalized/
  disallowed Origin + overlong URI; `/api/v1/markets/0/positions?limit=50&offset=200`
  over 10k accounts x 2 positions + 1k discovery rows (total=11,000); history
  `24h`/`1y` over 2,048 high-res + 8,760 hourly points; OHLCV `1m&limit=1000`,
  `1h&limit=256`, and `304 If-None-Match`.
- Stage B (`TonReadGateway`): warm hits across `pq_state`, `wallet_balances`,
  `jetton_wallet_addr` (`wallet_address`), and `market_activity` (128 keys for
  PQ/wallet/jetton-wallet, 32 cached market-activity markets cycled to 128
  calls; default limit 12), serial + 16-task concurrent contention against a
  deterministic mock transport. Warm-hit phases assert zero total upstream
  calls; the `jetton_wallet_addr` fresh-bypass phase asserts zero
  `get_wallet_address` calls while reusing all 3 cached jetton wallet addresses
  per call. Exact cache counters / transport counts are asserted:
  `hits=1536, misses=928, coalesced=0, errors=0`; transport
  `pq=128, jw_addr=384, jw_data=1152, balance=384, tx=32`.
- Stage C (`OhlcvAggregator` & `IndexerState`): 20k deterministic swaps
  (18k unique + 2k duplicate attempts, shuffled), all 7 timeframe rollups
  (`1m/5m/15m/30m/1h/4h/1d`), and `record_market_history_snapshot` at full ring
  caps (2,048 high-res / 8,760 hourly per market).
- Golden SHA-256 digests asserted on every run:
  - `A_CORS`: `098f085790ed898fa5ad6b950626014fa86c8c7f8fd214013dd81e82ce84cb29`
  - `A_POSITIONS`: `362fa9c535ff73aeab6f3cc9e451fd2190cf7434810e3a13bdb44f07de0a7012`
  - `A_HISTORY`: `8504bc714a5df2cdbf466ee74a668faac2798c95aae076c06de680e36a4e0baf`
  - `A_OHLCV`: `ef77530488b4a804ef01f6c2c0ed9e6b610038e99e2139687cffd17b07a1e0e7`
  - `B_RESPONSES`: `803993f3f757c0c92d72424eb98f265aabac095426816f154624d73954c54cbc`
  - `B_METRICS`: `2e6c903193c78f8185eefc93e0e667cfb3517c432e260a7ae7a9eeef0bf9e73e`
  - `C_INGEST`: `d407fb842b7bc31cd1d96ef00661c3155fe347a0427befc9a0bc99c95992f475`
  - `C_ROLLUPS`: `043cc3d991820a362abe796b05a34f3f4de0c257bc922b531d515e2d7e85557b`
  - `C_HISTORY_SNAPSHOT`: `b9e9314ed432f3a41a37de2c0b79dad3bac9a19fd929160a211be46cc0c8bfd2`

## Exp #0 (Baseline, frozen harness)

- `total_us`: **median=61185.3**, min=54412.6, max=62711.6, spread=13.56%
- Golden guardrails: 9/9 PASS (exact digests above)
- Ledger: KEEP=0, REVERT=0 (baseline)

| Component | Median us | % of total_us |
|---|---:|---:|
| Stage A (HTTP/server total) | 17414.1 | 28.5% |
| — CORS + overlong URI | 80.9 | 0.1% |
| — market positions pagination | 15863.3 | 25.9% |
| — market history 24h + 1y | 668.4 | 1.1% |
| — OHLCV 1m/1h/304 | 796.2 | 1.3% |
| Stage B (`TonReadGateway` total) | 22996.4 | 37.6% |
| — pq_state serial | 1137.3 | 1.9% |
| — pq_state concurrent | 957.7 | 1.6% |
| — wallet_balances serial | 3829.7 | 6.3% |
| — wallet_balances concurrent | 864.3 | 1.4% |
| — wallet_address serial | 8894.5 | 14.5% |
| — wallet_address concurrent | 2136.4 | 3.5% |
| — market_activity serial | 3238.0 | 5.3% |
| — market_activity concurrent | 1673.1 | 2.7% |
| Stage C (aggregator/state total) | 20244.8 | 33.1% |
| — 20k swap ingestion | 16290.6 | 26.6% |
| — 7-timeframe rollups | 3891.2 | 6.4% |
| — history snapshot at full rings | 78.7 | 0.1% |

Dominant components: `/positions` pagination (25.9%), 20k swap ingestion
(26.6%), wallet_address/jetton-wallet cache path (18.0%), wallet_balances warm
hits (7.7%), 7-timeframe rollups (6.4%), market_activity serialization (5.3%).

## Exp #1 — H2: Borrowed exact-match Origin fast path (`server.rs`)

- Hypothesis: Skip `Url::parse` + temporary allocation on canonical allowlisted
  Origin headers by exact-matching against the stored allowlist entry and
  borrowing `&str` through `OriginHeaderState` instead of allocating `String`.
- Frozen bench: golden 9/9 PASS; all cache/upstream counters PASS.
  - `total_us`: median=61454.3 (min=37883.5, max=63619.9, spread=41.88%);
    rerun median=60216.0 (min=38932.0, max=62393.5, spread=38.96%)
  - `stage_a_cors`: median=93.6 (min=46.1, max=121.3, spread=80.32%);
    rerun median=83.4 (min=45.4, max=109.2, spread=76.51%)
  - Baseline: total=61185.3, CORS=80.9 (spread 62.34%).
- Decision: **REVERT**. Microbenchmark noise (spread 60-80%) dwarfs the
  theoretical CORS gain; median total and targeted CORS did not improve
  cleanly above noise. Reverted `server.rs` to exact pre-experiment bytes.

## Exp #2 — H3: Linear two-pointer sorted history merge (`server.rs`)

- Hypothesis: Query history while holding the read guard using borrowed slices
  and a linear two-pointer merge over sorted high-res/hourly rings (high-res
  overrides equal timestamps), cloning only the final <=256 response points
  instead of cloning both full rings + building a `BTreeMap`. Unsorted legacy
  inputs fall back to the exact prior `BTreeMap` merge.
- Frozen bench: golden 9/9 PASS; all cache/upstream counters PASS.
  - `stage_a_history`: median=189.0 (min=184.3, max=199.2, spread=7.89%);
    post-fallback rerun median=197.2 (min=195.6, max=204.8, spread=4.63%)
    vs baseline 668.4 (spread=5.44%) → **−70.5% to −71.7%**.
  - `total_us`: run 1 median=61090.5 (min=60771.6, max=61848.6, spread=1.76%);
    post-fallback median=63002.1 (spread=3.50%) vs baseline 61185.3;
    `stage_a` 17380.7/17508.5 vs 17414.1 (noise-level change).
- Unit tests: `aegis-indexer --lib server::tests` 39/39 PASS (after adding the
  defensive unsorted-input fallback caught by
  `history_24h_window_merges_hourly_when_high_res_does_not_cover_window`).
- Decision: **KEEP**. Clear targeted sub-stage win with zero total regression
  beyond run-to-run noise.

## Exp #3 — H4: Lightweight ref/key sort + page slice + HashSet discovery dedup (`server.rs`)

- Hypothesis: On `/api/v1/markets/:id/positions`, hold the read guard, collect
  lightweight borrowed entries, precompute account-position dedup sets with
  `HashSet`, sort by borrowed `(owner, positionAddress)` keys, slice the page
  first, and only then `serde_json::to_value` the <=limit page records (instead
  of materializing up to 11k `Value` DTOs and sorting them).
- Frozen bench: golden 9/9 PASS; all cache/upstream counters PASS.
  - `stage_a_positions`: median=4739.0 (min=3871.1, max=5101.0, spread=25.95%)
    vs pre-exp 16272.0 (spread=6.96%) → **−70.9%**.
  - `total_us`: median=49829.2 (min=49298.8, max=50830.2, spread=3.07%) vs
    pre-exp 61090.5 → **−18.4%**.
  - `stage_a`: median=5977.4 vs 17380.7 (+ `stage_a_history` 258.2 carried).
- Unit tests: `aegis-indexer --lib server::tests` 39/39 PASS.
- Decision: **KEEP**.

## Exp #4 — H5: In-memory `VecDeque` O(1) history ring (`state.rs`, `server.rs`)

- Hypothesis: Store `market_history` / `market_history_hourly` rings as
  `VecDeque<MarketHistoryPoint>` with `push_back` + `pop_front` O(1) trimming
  (instead of `Vec::drain(0..excess)` memmove), while keeping the exact serde
  JSON-array checkpoint schema (verified byte-identical golden digest). History
  query reads the deque via `as_slices()` segments with no full clone.
- Frozen bench: golden 9/9 PASS (including exact `C_HISTORY_SNAPSHOT` digest);
  all cache/upstream counters PASS.
  - `stage_c_history_snapshot`: median=43.6 (min=27.6, max=49.0, spread=49.04%);
    rerun median=42.3 (min=26.4, max=44.2, spread=42.03%) vs pre-exp 82.0
    (min=80.4) → **−47% to −48%**.
  - `stage_a_history`: 277.1 / 267.4 vs pre-exp 258.2 (noise-level).
  - `total_us`: 50608.4 / 50783.7 vs pre-exp 49829.2 (within run noise).
- Unit tests: `aegis-indexer --lib` 157/157 PASS (state, server, daemon FK
  checkpoint/roundtrip tests all pass with unchanged JSON schema).
- Decision: **KEEP**.

## Exp #5 — H6: `Arc<V>` cache entries in `CoalescedCache` (`ton_gateway.rs`, `server.rs`)

- Hypothesis: Store cache values as `Arc<V>` so warm hits clone an `Arc`
  refcount under the mutex instead of deep-cloning `serde_json::Value` /
  `CachedMarketActivity`. Gateway methods return `Arc<Value>`; HTTP handlers
  serialize `&Value` via `json_response_ref` without an extra clone. Test
  assertions in `ton_gateway.rs` updated for `Arc` returns.
- Frozen bench: golden 9/9 PASS (HTTP JSON bodies byte-identical);
  all cache/upstream counters PASS (`hits=1536, misses=928`).
  - `stage_b_pq_serial`: 472.3 (min=137.2) vs pre-exp 1134.4 → **−58.4%**.
  - `stage_b_pq_concurrent`: 321.4 (min=181.9) vs pre-exp 1094.8 → **−70.6%**.
  - `stage_b_wallet_serial`: 4373.2 (min=1588.2) vs pre-exp 3854.0; min
    improved ~38% (outer allowlist cost dominates; noise).
  - `stage_b`: median=21708.7 vs pre-exp 23539.5 (**−7.8%**).
  - `total_us`: median=49524.1 (min=32453.6, max=49856.5) vs pre-exp
    50608.4/50783.7 (noise-level improvement, no regression).
- Unit tests: `aegis-indexer --lib` 157/157 PASS.
- Decision: **KEEP**.

## Exp #6 — H7: `OnceLock` pre-parsed mainnet jetton masters + allocation-free allowlist (`ton_gateway.rs`)

- Hypothesis: Parse the three mainnet jetton master addresses once via
  `OnceLock` instead of base64/CRC-parsing them on every wallet-balances call;
  replace per-symbol `Vec` allowlists with a 4-slot inline list (overflow `Vec`
  only for pathological custom allowlists) and clone-free/disjoint checks;
  replace `to_ascii_uppercase()` matching in `register_allowlist_entry` with
  `eq_ignore_ascii_case`.
- Frozen bench: golden 9/9 PASS; all cache/upstream counters PASS.
  - `stage_b_wallet_serial`: 1806.6 (min=1057.9) vs pre-exp 4373.2 (min=1588.2)
    → **−58.7%**.
  - `stage_b_wallet_concurrent`: 636.7 (min=546.0) vs pre-exp 1127.0 → **−43.5%**.
  - `stage_b_wallet_address_serial`: 7558.8 (min=4237.7) vs pre-exp 8435.0.
  - `stage_b`: median=15895.3 vs pre-exp 21708.7 → **−26.8%**.
  - `total_us`: median=37879.7 (min=28461.4; one 79.5ms OS-preemption outlier,
    max=79520.0) vs pre-exp 49524.1 → **−23.5%** median.
- Unit tests: `aegis-indexer --lib` 157/157 PASS.
- Decision: **KEEP**.

## Exp #7 — H8: Borrowed slice serialization in `get_market_activity` (`ton_gateway.rs`)

- Hypothesis: Serialize `&cached.entries[..min(limit, len)]` directly into the
  response `Value` instead of cloning the whole cached `Vec<ActivityEntry>` and
  truncating it first.
- Frozen bench: golden 9/9 PASS (byte-identical response JSON); all
  cache/upstream counters PASS.
  - `stage_b_activity_serial`: median=2330.4 (min=1844.2) / rerun 2327.8
    (min=1905.0) vs pre-exp 2796.8 → **−16.7%**.
  - `stage_b_activity_concurrent`: 785.5 / 783.8 vs pre-exp 926.3 → **−15.2%**.
  - `total_us`: 47520.5 / 47818.4 vs pre-exp 37879.7 (pre-exp had an
    anomalously fast machine run; same-session stages are noisy, H8 touches
    only market-activity serialization; no golden/counter drift).
- Unit tests: `aegis-indexer --lib` 157/157 PASS.
- Decision: **KEEP**.

## Exp #8 — H9: Linear merge in `OhlcvAggregator::merged_horizon` (`aggregator.rs`)

- Hypothesis: Represent rollups as sorted `Vec<RollupState>` (single-pass
  accumulation, no temporary `BTreeMap` node allocations) and linearly merge
  long-horizon `1h`/`1d` tiers with current `1m` rollups, preserving the exact
  `group_start >= earliest_1m` override rule. `candles_since` consumes the Vec.
- Frozen bench: golden 9/9 PASS (exact `C_ROLLUPS` / `C_INGEST` digests);
  all cache/upstream counters PASS.
  - `stage_c_rollups`: median=1380.9 (min=1203.4, max=1583.9, spread=27.56%)
    vs pre-exp 3928.5 → **−64.8%**.
  - `stage_c`: 19992.3 vs 20979.9; `total_us`: 45810.1 vs 47818.4.
- Unit tests: `aegis-ohlcv --lib` 69/69 PASS.
- Decision: **KEEP**.

## Exp #9 — H10: Single-pass OHLCV JSON/ETag serialization + lock-drop (`ohlcv.rs`, `server.rs`)

- Hypothesis: In `OhlcvRuntime::query_candles`, clone only the selected point
  window under the markets read lock, drop the lock, serialize the response
  body once, derive the strong ETag from those exact bytes, cache the bytes on
  `OhlcvResponse` (serde-skipped), and serve them via `into_json_bytes` without
  reserializing or copying. (Vec rollup already replaced BTreeMaps in H9.)
- Frozen bench: golden 9/9 PASS (exact `A_OHLCV` body + ETag + 304 headers);
  all cache/upstream counters PASS.
  - `stage_a_ohlcv`: median=569.3 (min=364.0, max=584.2, spread=38.69%) vs
    pre-exp run ~900-950 → **−37% to −40%** (golden-serialization exact).
  - `total_us`: median=44362.4 (min=23564.4, max=46472.1) vs pre-exp
    45810.1/47818.4.
- Unit tests: `aegis-indexer --lib` 157/157 PASS; `aegis-ohlcv --lib` 69/69 PASS.
- Decision: **KEEP**.

## Exp #10 — H11: Shared `Arc<str>` `tx_hash` across ingestion structures (`aggregator.rs`)

- Hypothesis: Allocate one `Arc<str>` per `ingest_swap` and share it across
  `OrderKey` (open/close bucket keys), both `seen` maps (`seen` + `seen_order`)
  and all three tiers, eliminating repeated `String` heap clones while keeping
  `SavedBucket`/`SavedSeen` checkpoint JSON types and bytes identical.
- Frozen bench: golden 9/9 PASS (exact `C_INGEST` / `C_ROLLUPS`);
  all cache/upstream counters PASS.
  - `stage_c_ingest`: median=15997.5 (min=15616.4, max=16808.5, spread=7.45%)
    vs pre-exp 18192.7 (min=8619 outlier) / 18568.3 → **−12% to −14%**.
  - `total_us`: median=43103.8 (min=40955.8, max=44145.3, spread=7.40%) vs
    pre-exp 44362.4.
- Unit tests: `aegis-ohlcv --lib` 69/69 PASS; `aegis-indexer --lib` 157/157 PASS
  (checkpoint roundtrip / seen-dedup tests updated for `Arc<str>` internal keys).
- Decision: **KEEP**.

## Experiment Summary (H2–H11; 10 iterations)

| Exp | Hypothesis | Result | Key targeted metric (median us) |
|---:|---|---|---|
| 1 | H2 Origin fast path | REVERT | CORS 80.9 → 93.6/83.4 (noise) |
| 2 | H3 linear history merge | KEEP | history 668.4 → 197.2 (−70.5%) |
| 3 | H4 ref/key sort + page slice + HashSet | KEEP | positions 16272.0 → 4739.0 (−70.9%) |
| 4 | H5 VecDeque history rings | KEEP | snapshot trim 82.0 → 42.3 (−48.4%) |
| 5 | H6 Arc cache entries | KEEP | pq serial 1134.4 → 472.3 (−58.4%) |
| 6 | H7 OnceLock masters + inline allowlist | KEEP | wallet serial 4373.2 → 1806.6 (−58.7%) |
| 7 | H8 borrowed activity slice | KEEP | activity serial 2796.8 → 2330.4 (−16.7%) |
| 8 | H9 linear Vec rollup merge | KEEP | rollups 3928.5 → 1380.9 (−64.8%) |
| 9 | H10 single-pass JSON/ETag + lock-drop | KEEP | OHLCV 900+ → 569.3 (−~37%) |
| 10 | H11 shared Arc<str> tx_hash | KEEP | ingest 18192.7 → 15997.5 (−12.1%) |

Totals: **9 KEEP / 1 REVERT** (H12 not attempted within the 8–10 iteration cap;
noted for a future campaign).

## Final Verification (frozen harness rerun + workspace suite)

Frozen harness SHA-256 (unchanged since Exp #0):
`c49ef856426605c2ec1305c58f4731e28635f1f0a0d9a8532726537dd2ec8041`.

Standalone frozen benchmark rerun (all 9 golden digests + cache counters PASS):
- `total_us`: **median=41395.7**, min=40975.7, max=43368.5, spread=5.78%

| Component | Exp #0 baseline median us | Final median us | Delta |
|---|---:|---:|---:|
| **total_us** | **61185.3** | **41395.7** | **−32.3%** |
| Stage A total | 17414.1 | 5188.2 | −70.2% |
| — CORS + overlong URI | 80.9 | 66.8 | −17.4% |
| — positions pagination | 15863.3 | 4239.2 | −73.3% |
| — history 24h + 1y | 668.4 | 313.0 | −53.2% |
| — OHLCV 1m/1h/304 | 796.2 | 574.8 | −27.8% |
| Stage B total | 22996.4 | 19140.2 | −16.8% |
| — pq_state serial | 1137.3 | 465.8 | −59.0% |
| — pq_state concurrent | 957.7 | 291.0 | −69.6% |
| — wallet_balances serial | 3829.7 | 4060.8 | +6.0%* |
| — wallet_balances concurrent | 864.3 | 729.4 | −15.6% |
| — wallet_address serial | 8894.5 | 8516.0 | −4.3% |
| — wallet_address concurrent | 2136.4 | 2051.8 | −4.0% |
| — market_activity serial | 3238.0 | 2335.9 | −27.9% |
| — market_activity concurrent | 1673.1 | 867.8 | −48.1% |
| Stage C total | 20244.8 | 17067.4 | −15.7% |
| — 20k swap ingestion | 16290.6 | 15880.3 | −2.5% |
| — 7-timeframe rollups | 3891.2 | 1148.2 | −70.5% |
| — history snapshot at full rings | 78.7 | 38.9 | −50.6% |

\* Final `wallet_balances serial` was noise-dominated on the shared host (H7
measured 1806.6 us vs 3829.7 baseline in its dedicated run); all golden/counter
guardrails passed.

Full workspace test suite (`RUSTFLAGS="-D warnings" cargo test --release --locked
--manifest-path services-rs/Cargo.toml --workspace`):

```
test result: ok. 331 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.56s
test result: ok. 0 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.13s
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.64s
test result: ok. 157 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.98s
test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 46 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.36s
test result: ok. 69 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s
test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 4 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 42 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.81s
test result: ok. 55 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.63s
```

Total workspace: 738 passed, 0 failed, 10 ignored (all doc-test suites 0
passed / 0 failed / 0 ignored), 0 warnings under `RUSTFLAGS="-D warnings"`.
Final ledger totals: **9 KEEP / 1 REVERT** (H2 REVERT; H3–H11 KEEP; H12 not
attempted within the 10-iteration cap).
