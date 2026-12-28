# ADNL Hill-Climb Ledger (Wave 6A — Level 2 Direct ADNL LiteClient)

Append-only experiment log. Never delete or overwrite prior rows (including
`REVERT`s). Target scope (6 production files only):
`tl.rs`, `adnl.rs`, `boc_proof.rs`, `tlb_tx.rs`, `lite.rs`,
`adnl_fetcher.rs`.

Frozen benchmark harness:
`services-rs/crates/aegis-ohlcv/tests/adnl_hill_climb_bench.rs`
(entry point `hill_climb_adnl_hot_path_bench`, `#[ignore]`).
SHA-256 of frozen harness at Exp #0:
`be496b6d483b60fe385cc06674bc77755a04ff2b500a2facf28bb62d0a05139c`.

Host: Apple M5 (arm64), 10 cores, 16 GiB RAM, macOS 27.2.1 (26B131).
Command (every iteration):
`RUSTFLAGS="-D warnings" cargo test --release --manifest-path services-rs/Cargo.toml -p aegis-ohlcv --test adnl_hill_climb_bench -- --ignored --nocapture`

## Guardrails (executed on every benchmark run)

- Golden Stage A: exact decrypted ADNL payload bytes for 8 B getTime response,
  16 KiB TransactionList, 64 KiB AccountState, 256 KiB heavy frame, and 32
  concurrent multiplexed queries over one loopback connection.
- Golden Stage B: exact `VerifiedAccountState` fields (status, balance,
  `last_trans_lt`, `last_trans_hash`) for basechain 2-root `shard_proof` +
  2-root `proof` with multi-level `ShardAccounts` 3-ref extra-currency forks
  and inline `StateInit`, and for GV19 `CompactMerkleUpdate`; exact root hashes
  for deep 128-level BOC (`d011cfc3...d83bca`, depth 128) and 9-raw-cell
  shared-cell DAG (511 expanded nodes, `d7b3de6f...e9839a`, depth 8).
- Golden Stage C: exact `Vec<DecodedSwap>` (all fields incl. `price.to_bits()`
  and `volume_quote.to_bits()`), `rejected=3`, `ignored_non_swap=4`, and
  `reject_reasons={"non_success_exit_code": 3}` over a 16-tx STON.fi v1+v2
  batch (Library exotic cell in inline `StateInit.code`, extra currencies,
  8-entry `HashmapE 15` `out_msgs` with `hml_short`/`hml_long`/`hml_same`,
  inline + ref bodies, mixed buy/sell/refund/non-swap).
- Adversarial set (13 cases, all must return `Err` and each `< 1 ms`):
  4-ref exponential DAG bomb, cyclic BOC, depth > 512 BOC, tampered
  `MerkleProof` hash, pruned-branch absence spoof, tampered `Account.addr`,
  tampered balance, tampered `last_trans_lt`, broken tx hash chain,
  non-monotonic `lt`, `outmsg_cnt` mismatch, tampered ADNL SHA-256 checksum,
  non-canonical `y = p + 3` Ed25519 pubkey.
- Non-regression sanity: `Cell::from_boc` roundtrip x100 (~100 us) and
  `OhlcvAggregator` ingest+rollup x100 (~80 us).
- `cold_handshake_us` telemetry (5 fresh Ed25519 ADNL handshakes, median)
  tracked as a guardrail, not part of `total_us`.

## Exp #0 (Baseline, frozen harness)

- `total_us`: **median=111755.7**, min=111562.0, max=112355.1, spread=0.71%
- `cold_handshake_us`: median=423.4, min=395.2, max=609.4
- Sanity: `Cell::from_boc` x100 = 101.6 us PASS; `OhlcvAggregator` x100 =
  80.2 us PASS
- Guardrails: PASS; Edge cases: 13/13 PASS (max 58.5 us)
- Workspace baseline: `cargo test --release --workspace` 19/19 suites ok,
  0 failed, 0 warnings.

| Component | Median us | % of total_us |
|---|---:|---:|
| Stage A (transport total) | 19128.7 | 17.1% |
| — gettime_100 (100x 64B roundtrips) | 6202.0 | 5.5% |
| — tx16k_20 (20x 16 KiB frames) | 4339.6 | 3.9% |
| — acct64k_5 (5x 64 KiB frames) | 3267.5 | 2.9% |
| — heavy256k_2 (2x 256 KiB frames) | 4891.1 | 4.4% |
| — mux32 (32 concurrent queries) | 458.6 | 0.4% |
| Stage B (proof verification total) | 15794.9 | 14.1% |
| — verify_full (base 2557.7 + GV19 1144.7) | 3702.4 | 3.3% |
| — from_boc_base_probe (standalone parse probe) | 2037.5 | 1.8% |
| — deep_dag_from_boc (deep128 2844.4 + DAG 6583.3) | 9427.6 | 8.4% |
| Stage C (tx pipeline total) | 76832.1 | 68.8% |
| — verify_parse_tx_list | 58073.7 | 52.0% |
| — tlb_tx_to_raw | 5225.1 | 4.7% |
| — decode_swap | 12891.4 | 11.5% |

Components >= 5% of `total_us`: `verify_parse_tx_list` (52.0%),
`decode_swap` (11.5%), `deep_dag_from_boc` (8.4%), `gettime_100` (5.5%), plus
the Stage A transport combined (17.1%). `decode_swap` lives in non-editable
`decoder.rs`/`cell.rs`; only upstream effects (less allocator/cache pressure)
can marginally affect it.

## Theoretical Ceiling Estimate (Apple M5, single core, 16 GiB)

- Hardware floors: SHA-256 ≈1–2 GB/s, AES-256-CTR ≈2–4 GB/s, table-driven
  CRC32C ≈1–3 GB/s (bit-by-bit currently ≈20–40 MB/s), loopback TCP roundtrip
  ≈15–25 us, `getrandom` ≈1–2 us/call.
- Stage A floor ≈6–9 ms: 100 small roundtrips ≈2–3 ms + 1.15 MiB bulk each
  direction (client + test-local mock server software crypto) ≈4–6 ms.
- Stage B floor ≈3–5 ms: verify ≈1.0–1.5 ms (4 proof BOCs + parsing) and
  deep 128-chain + 511-node shared DAG parse/hash ≈1.5–2.5 ms; standalone
  `from_boc` probe ≈0.5–0.8 ms.
- Stage C floor ≈28–40 ms: `verify_parse_tx_list` ≈15–25 ms after removing
  bit-by-bit CRC32C over 26.5 KB BOC, per-cell `Vec`/clone allocations,
  bit-by-bit `TlbSlice` reads and bit-by-bit inline-body copies;
  `decode_swap` ≈9–11 ms is dominated by non-editable `decoder.rs`/`cell.rs`
  (28.8k body BOC decodes per stage run); `tlb_tx_to_raw` ≈2–3 ms.
- **Total achievable floor ≈38–52 ms** (≈53–66% below Exp #0 baseline); hard
  floor without editing `decoder.rs`/`cell.rs` ≈40–48 ms.

## Experiment Log

Exp #0 | Baseline (frozen harness + guardrails) | Нет изменений; замер baseline | total_us median=111755.7 (min=111562.0, max=112355.1, spread=0.71%); Stage A 19128.7 / B 15794.9 / C 76832.1; cold_handshake=423.4 us | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 58.5 us) | BASELINE | Зафиксированы baseline, guardrails и теоретический предел; основные доли: verify_parse_tx_list 52.0%, decode_swap 11.5%, deep_dag_from_boc 8.4%, Stage A 17.1%.
Exp #1 | CRC32C bit-by-bit в `ProofCell::from_boc` — это O(8N) циклов на каждый BOC (26.5 KB tx-list BOC в Stage C, proof BOC в Stage B); табличный slicing-by-8 должен снять ~10-20% с `verify_parse_tx_list` (52.0%) и ускорить Stage B | В `boc_proof.rs`: добавлена const-генерируемая таблица CRC32C (8×256, reflected poly 0x82f63b78) и `crc32c_fast` (slicing-by-8), вызов в `ProofCell::from_boc` заменён на неё; `cell::crc32c` не тронут | total_us 111755.7 -> 104428.0 us (Δ −6.56%); Stage C 76832.1 -> 70099.9; verify_parse_tx_list 58073.7 -> 51137.7 (−12.0%); Stage B 15794.9 -> 14997.1; deep_dag 9427.6 -> 9166.9; Stage A 19128.7 -> 19243.1 (в пределах шума); cold_handshake 423.4 -> 527.9 us (код handshake не менялся, шум CPU; min 395->455) | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 50.5 us) | KEEP | Табличный CRC32C даёт чистый значимый выигрыш без изменения формата/проверок; следующий крупный резерв — per-cell аллокации/копии в `ProofCell::from_boc` и битовые циклы `tlb_tx.rs`.
Exp #2 | `ProofCell::from_boc` делает на каждую ячейку (и на каждую развёртку shared DAG) 4-5 heap-аллокаций (`RawCell.data.to_vec()`, `.refs Vec`, `ProofCell.data.clone()`, `hashes Vec`, `depths Vec`); замена на `Arc<[u8]>`, inline `[usize;4]` refs и фиксированные массивы hash/depth (≤4 уровней) должна резко ускорить `deep_dag_from_boc` (8.4%) и `verify_parse_tx_list` (48.9%) | В `boc_proof.rs`: `RawCell` хранит `Arc<[u8]>` и `[usize;4]+refs_len`; `ProofCell` хранит `Arc<[u8]>`, фиксированные `hashes/depths/pruned_*` массивы + `pruned_count`; все проверки/хэши/глубины и публичные методы без изменений | total_us 104428.0 -> 99696.8 us (Δ −4.53%); Stage B 14997.1 -> 12500.8 (−16.6%); deep_dag 9166.9 -> 8448.6 (deep128 2588->2095, DAG 6579->6353); verify_full 3224->2822; Stage C verify_parse 51137.7 -> 48708.0 (−4.75%); Stage A 19243->19353 (шум); cold_handshake 527.9 -> 534.5 (код не менялся, шум) | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 48.8 us) | KEEP | Устранены per-cell Vec-аллокации; `Arc` даёт разделяемую неизменяемую data для DAG-развёрток; guardrails и golden hashes бит-в-бит совпали.
Exp #3 | `TlbSlice::read_uint` и `read_bits_256` в `tlb_tx.rs` читают бит за битом (до 256 итераций на каждый 256-битный адрес/хэш; 128 сообщений × 2 адреса в Stage C); байт-ориентированное чтение с ведущим/хвостовым сдвигом и прямой срез 32 байт для выровненных 256-бит полей должно резко ускорить `verify_parse_tx_list` (48.9% → 42.6% доля) | В `tlb_tx.rs`: `TlbSlice::read_uint` переписан на ведущие неполные биты + полные байты + хвост без по-битного цикла; `read_bits_256` читает 32/33 байта сдвигом без `read_uint(128)`×2; все проверки границ/ошибок сохранены | total_us 99696.8 -> 89645.5 us (Δ −10.08%); Stage C 67842.9 -> 57575.5 (−15.1%); verify_parse_tx_list 48708.0 -> 38161.4 (−21.65%); Stage B 12500.8 -> 12696.8 (+1.6% шум, код не менялся); Stage A 19353.1 -> 19444.3 (+0.5% шум); cold_handshake 534.5 -> 507.7 | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 95.8 us) | KEEP | Быстрое байтовое чтение битовых полей убирает доминирующий цикл в разборе TL-B; следующий крупный резерв — копирование inline-тел сообщений и конвертация body → BOC в `verify_parse_tx_list`.
Exp #4 | `parse_message` конвертирует тело каждого сообщения через `proof_cell_to_ordinary_cell` (`Cell::new` + SHA-хэши) и `Cell::to_boc` (HashMap топосортировка + битовый CRC32C) + побитовый `CellBuilder` для inline-тел; 144 сообщения на итерацию → тысячи аллокаций. Прямая сериализация дерева `ProofCell` в канонический BOC тем же порядком ячеек и быстрым CRC должна убрать основную оставшуюся стоимость `verify_parse_tx_list` (32.5%) | В `tlb_tx.rs`: удалён `proof_cell_to_ordinary_cell`; добавлены `validate_body_tree`, `extract_inline_body_data` (байтовый сдвиг + padding bit), `encode_body_boc` (канонический BOC + `crc32c_fast`), `proof_body_to_boc` (BFS+reversed DFS порядок как в `Cell::to_boc`, дедуп по hash) и `inline_body_to_boc` (DFS preorder с дедупом); `boc_proof::crc32c_fast` сделан `pub(crate)` (публичный API не менялся) | total_us 89645.5 -> 75758.9 us (Δ −15.49%); Stage C 57575.5 -> 43848.9 (−23.8%); verify_parse_tx_list 38161.4 -> 24650.4 (−35.4%); Stage B 12696.8 -> 12637.5 (шум); Stage A 19444.3 -> 19244.7 (шум); cold_handshake 507.7 -> 516.2 | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 52.8 us) | KEEP | Прямой BOC-сериализатор сохраняет golden Stage C и все тесты; тело сообщения больше не клонируется в `Cell` и не хэшируется повторно.
Exp #5 | После Exp #2/3 `ProofCell` всё ещё ~336 байт (два массива `hashes`/`pruned_hashes` по 128 байт в каждом узле), поэтому развёртка shared DAG (511 узлов) и tx-list BOC копируют/обнуляют сотни КБ; вынос редких multi-level/pruned данных в `Option<Box<...>>` и inline только `hash0` должен ускорить `deep_dag_from_boc` (10.1–11.3%) и `verify_parse_tx_list` (32.5%) | В `boc_proof.rs`: `ProofCell` сжат до `hash0:[u8;32]`, `extra_hashes:Option<Box<[[u8;32];3]>>` (только multi-level), `depths:[u16;4]`, `pruned:Option<Box<PrunedMeta>>` (только PrunedBranch); `hash()`/`depth()` используют безопасные `get`/fallback; все вычисления и валидации идентичны | total_us 75758.9 -> 72061.2 us (Δ −4.88%); Stage B 12637.5 -> 10769.6 (−14.8%); deep_dag 8541.5 -> 7278.9 (deep128 2139->1860, DAG 6402->5419); verify_full 2844->2611; verify_parse_tx_list 24650.4 -> 22741.9 (−7.7%); Stage C 43848.9 -> 41958.2; Stage A 19244.7 -> 19344.1 (шум); cold_handshake 516.2 -> 400.4 | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 45.8 us) | KEEP | Малый размер `ProofCell` снижает копирование/кэш-давление; редкие multi-level/pruned аллокации не влияют на обычные ячейки.
Exp #6 | Shared-cell DAG (9 raw → 511 развёрнутых `ProofCell`) заново считает SHA-256 для каждой развёрнутой копии; кэш вычисленных метаданных по raw-индексу должен убрать 511→9 хэширований и ускорить `deep_dag_from_boc` (DAG 5.4 ms) | В `boc_proof.rs` (первая версия): `ComputedCellMeta` + `meta_cache: Vec<Option<ComputedCellMeta>>` для всех ячеек; `compute_cell_meta` вынесен из `construct_proof_cell` | total_us 72061.2 -> 69859.7 us (Δ −3.05%, но spread=5.60% из-за выброса repeat1=73.2 ms); Stage B 10769.6 -> 6698.6 (−37.8%, DAG 5419->1327); НО Stage C 41958.2 -> 43411.6 (+3.46% регрессия), verify_parse_tx_list 22741.9 -> 24054.7 (+5.8%): кэш аллоцируется/клонируется для каждой уникальной ячейки tx-list BOC; cold_handshake 400.4 -> 499.9 | PASS (guardrails PASS) | PASS (13/13, max 51.7 us) | REVERT | Идея кэша верна для DAG (−75% DAG), но безусловный кэш/клонирование метаданных на каждую уникальную ячейку регрессирует Stage C и шум даёт spread > выигрыша; откат к Exp #5, в Exp #7 кэшировать только реально shared raw-ячейки.
Exp #7 | Тот же кэш метаданных для shared-cell DAG, но кэшировать только raw-ячейки с фактической кратностью вхождения >1 (shared DAG / дублирующиеся roots), а для уникальных BOC (tx-list) оставить быстрый путь `build_proof_cell` без кэша/клонов; ожидается сохранить −75% DAG без регрессии Stage C | В `boc_proof.rs`: подсчёт `occurrences: Vec<u8>` при разборе refs/roots; `shared_indices` только для count>1; `build_proof_cell` (3 арг, без кэша) при пустом `shared_indices`, иначе `build_proof_cell_shared` с `meta_cache` по слотам; `ComputedCellMeta` с `Arc` для редких extra/pruned; `compute_cell_meta` + `make_proof_cell`; все проверки/ошибки/хэши идентичны | total_us 72061.2 -> 69377.8 us (Δ −3.71%, spread 0.84%); Stage B 10769.6 -> 7211.5 (−33.0%); deep_dag 7278.9 -> 3641.7 (deep128 1860->2075, DAG 5419->1567 −71%); verify_full 2611->2717; Stage C 41958.2 -> 42802.0 (+2.0%, verify_parse 22741.9 -> 23615.3 +3.8% — остаточная цена подсчёта `occurrences`/ветвления); Stage A 19344.1 -> 19296.2 (шум); cold_handshake 400.4 -> 406.1 | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 57.8 us) | KEEP | Кэш только shared-ячеек даёт −71% DAG; суммарный выигрыш 3.7% > spread 0.84%, Stage B −33%; небольшая цена +2% Stage C приемлема и будет перекрыта следующими оптимизациями tlb_tx (fast-path leaf body BOC).
Exp #8 | В `parse_message` большинство тел сообщений (dummy/не-swap out_msgs, leaf inline bodies) не имеет refs, но `proof_body_to_boc`/`inline_body_to_boc` всё равно строят HashMap, Vec всех ячеек, DFS/toposort и `BocCellData`; прямой fast-path для одноячеечного тела (канонический BOC + `crc32c_fast`) должен снять значительную часть `verify_parse_tx_list` (31.8%) | В `tlb_tx.rs`: добавлен `encode_leaf_body_boc` (1-cell BOC, точный заголовок/`d1`/`d2`/CRC32C как у `Cell::to_boc`); `proof_body_to_boc` при `root.refs().is_empty()` и inline-ветка `parse_message` при `rem_refs == 0` используют fast-path после прежней валидации `validate_body_tree`/извлечения битов | total_us 69377.8 -> 67859.2 us (Δ −2.19%, spread 1.10%); Stage C 42802.0 -> 40791.0 (−4.7%); verify_parse_tx_list 23615.3 -> 21558.2 (−8.7%); Stage B 7211.5 -> 7252.2 (шум); Stage A 19296.2 -> 19654.5 (+1.9% шум, код не менялся); cold_handshake 406.1 -> 387.9 | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 60.3 us) | KEEP | Fast-path одноячеечных тел убирает HashMap/Vec/DFS на 100+ сообщениях за итерацию; байты BOC и golden Stage C бит-в-бит совпадают.
Exp #9 | `ProofCell::from_boc` всегда выполняет полный `analyze_subtree` по всем raw-ячейкам с 3 Vec (`visit_state`/`memo_nodes`/`memo_height`), хотя для BOC без shared-ячеек (`occurrences<=1`) это ациклический лес и достаточно проверки глубины при сборке; пропуск analysis-прохода для полностью достижимых unique BOC должен ускорить `verify_parse_tx_list` (31.1%) и deep128 (5.0%) | В `boc_proof.rs`: после подсчёта `occurrences` и `shared_indices` при пустом `shared_indices` строится `build_proof_cell_unique` с подсчётом числа построенных узлов и inline depth-check; если `built_nodes == raw_cells.len()` — ранний возврат; иначе (недостижимые ячейки) или при shared-ячейках выполняется прежний полный `analyze_subtree` + expanded limit проверка; shared-путь без изменений | total_us 67859.2 -> 67004.3 us (Δ −1.26%, spread 0.99%; распределения не пересекаются: было 67670–68415, стало 66487–67150); verify_parse_tx_list 21558.2 -> 20848.7 (−3.3%); deep128 2027.7 -> 1779.5 (−12.2%); deep_dag 3609.6 -> 3346.9 (−7.3%); Stage B 7252.2 -> 7047.1 (−2.8%, verify_full 2740->2832 вклад шума); Stage C 40791.0 -> 40170.5; Stage A 19654.5 -> 19603.7 (шум); cold_handshake 387.9 -> 444.8 | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 66.4 us) | KEEP | Для уникальных BOC убран лишний обход графа и 3 аллокации; adversarial cycle/depth/DAG-bomb по-прежнему отклоняются (shared/fallback путь и inline depth-check).
Exp #10 | Каждый `RawCell` делает `Arc<[u8]>`-аллокацию/копию своих data (и `ProofCell` клонирует Arc на каждую ячейку/развёртку): ~700 мелких аллокаций на tx-list BOC и по аллокации на каждую ячейку proof/deep/DAG BOC. Один общий backing `Arc<[u8]>` на весь входной BOC + `(data_start,data_len)` в `RawCell`/`ProofCell` должен убрать все per-cell data-аллокации и копии (1 аллокация на BOC) | В `boc_proof.rs`: `RawCell`/`ProofCell` хранят `data_start:u32`, `data_len:u16` и общий `data_buf:Arc<[u8]>` (копия BOC после парсинга); `ProofCell::data()` возвращает срез через `checked_add`/`get`; `compute_cell_meta(entry, data, refs)` получает срез; `make_proof_cell`/`build_proof_cell_unique`/`build_proof_cell_shared` пробрасывают `backing`; все проверки/хэши/API `data()/refs()` без изменений | total_us 67004.3 -> 64046.9 us (Δ −4.41%, spread 0.60%); verify_parse_tx_list 20848.7 -> 18586.4 (−10.9%); deep128 1779.5 -> 1593.3 (−10.5%); Stage B 7047.1 -> 6655.3 (−5.6%); Stage C 40170.5 -> 37811.1 (−5.9%); Stage A 19603.7 -> 19591.9 (шум); cold_handshake 444.8 -> 503.7 (шум CPU, min 388.6) | PASS (workspace 19/19 suites, 0 warnings) | PASS (13/13, max 63.6 us) | KEEP | Одна копия BOC и один Arc на все дерево proof-ячеек eliminates ~700 malloc/free на итерацию; golden hashes/fields совпадают бит-в-бит.
Exp #11 | Приём кадров в `adnl.rs`: `read_exact_incremental` копирует каждый чанк через 16 KiB стек, а `handle_message` для ответа делает ещё одну аллокацию+копию `read_bytes()`; прямая запись в ограниченно растущий Vec + извлечение ответа in-place `copy_within`/`take` (новый `pub(crate) TlReader::read_bytes_location`) должно ускорить Stage A (30.6%: gettime 10.0% + bulk 19.9%) | В `adnl.rs`: `read_exact_incremental` делает `Vec::resize` по ≤16 KiB чанку и читает напрямую в `out`; `handle_message(inner, &mut body, frame_len)` валидирует answer bounds без копии и для ожидающего запроса сдвигает ответ в начало body (`copy_within`) и отдаёт `mem::take(body)`; `tl.rs`: добавлен `pub(crate) read_bytes_location` (публичный API не менялся) | total_us 64046.9 -> 64942.7 us (Δ +1.40%, spread 0.91%) — ухудшение; Stage A 19591.9 -> 19451.3 (−0.7%, в пределах шума); Stage B 6655.3 -> 6889.2 (+3.5%) и Stage C 37811.1 -> 38390.2 (+1.5%) — код этих стадий не менялся, но общий метрик хуже; cold_handshake 503.7 -> 507.3 | PASS (guardrails PASS) | PASS (13/13, max 53.1 us) | REVERT | Клиентский приём не является доминантой Stage A (большую часть времени занимает тестовый mock-сервер и TCP/задачи); изменение не дало выигрыша и итоговый метрик ухудшился — откат к Exp #10.
Exp #12 | Хэширование ячеек в `compute_cell_meta` вызывает `Sha256::update` 2-4 раза (d1/d2, data, depths, hashes); сборка непрерывного preimage в стековый `[u8;266]` и один `Sha256::digest` должна ускорить все `ProofCell::from_boc` (verify_parse_tx_list 29.0%, deep_dag 5.0%, verify_full 4.5%) | В `boc_proof.rs`: добавлены `MAX_HASH_PREIMAGE=266` и `#[inline(always)] extend_preimage`; PrunedBranch и каждый уровень обычных/Merkle ячеек собирают d1||d2||(data|prev_hash)||depths||hashes в стековый буфер и вызывают `Sha256::digest(&buf[..off])`; все проверки/ошибки/порядок байт сохранены | total_us 64046.9 -> 64722.0 us (Δ +1.05%, spread 1.26%) — ухудшение/в пределах шума; verify_parse_tx_list 18586.4 -> 19113.6 (+2.8%); Stage B 6655.3 -> 7048.8 (+5.9%, deep128 1593->1779, DAG 1584->1593); Stage C 37811.1 -> 38389.2 (+1.5%); Stage A 19591.9 -> 19284.2 (−1.6% шум); cold_handshake 503.7 -> 522.4 | PASS (guardrails PASS) | PASS (13/13, max 55.3 us) | REVERT | Копирование preimage в стек и один digest не быстрее потокового `Sha256::update` для коротких ячеек; метрик хуже — откат к Exp #10 (финальное состояние).

## Post-loop final verification (Exp #10 state restored)

- Snapshot `/tmp/aegis_adnl_hc_baseline/` restored all 6 target files after Exp #11/#12 REVERTs and was deleted after final verification.
- Final baseline-vs-final (Exp #0 -> Exp #10 accepted state):
  - Exp #0: total_us median **111755.7** (min 111562.0, max 112355.1, spread 0.71%); Stage A 19128.7 / B 15794.9 / C 76832.1; cold_handshake 423.4 us.
  - Exp #10 accepted state: total_us median **64046.9** (min 63903.6, max 64290.0, spread 0.60%) => **−42.69%**; Stage A 19591.9 / B 6655.3 / C 37811.1; verify_parse_tx_list 18586.4; deep_dag 3177.1; cold_handshake 503.7 us (code path unchanged; noisy CPU state).
  - Final verification rerun on identical Exp #10 state: total_us median **65115.0** (min 64449.1, max 65380.6, spread 1.43%); Stage A 19785.8 / B 6797.5 / C 38531.6; cold_handshake 198.7 us; guardrails PASS, 13/13 adversarial PASS (max 54.0 us), workspace 19/19 suites PASS, 0 warnings.
  - Clean standalone final rerun (no concurrent workspace test): total_us median **63221.5** (min 62847.8, max 63776.6, spread 1.47%) => **−43.43%** vs Exp #0; Stage A 19008.2 (30.1%) / Stage B 6543.2 (10.3%) / Stage C 37649.4 (59.6%); verify_parse_tx_list 18378.0; deep_dag 3155.0 (deep128 1584.7 + DAG 1570.3); cold_handshake 248.5 us; guardrails PASS, adversarial 13/13 PASS (max 67.8 us). Cold-handshake delta vs Exp #0 is environment/clock state only — handshake code path is byte-identical to baseline.
- Effective production changes kept: `boc_proof.rs` (Exp #1/#2/#5/#7/#9/#10) and `tlb_tx.rs` (Exp #3/#4/#8). `tl.rs`, `adnl.rs`, `lite.rs`, `adnl_fetcher.rs` are byte-identical to Exp #0 baseline.
- Budget: 12 iterations executed (Exp #1–#12); 9 KEEP, 3 REVERT (Exp #6, #11, #12; Exp #6 was superseded by Exp #7). Stop reason: iteration budget exhausted; remaining floor dominated by Stage A mock/transport (19.6–19.8 ms), non-editable decoder.rs/cell.rs `decode_swap` (13.3–13.4 ms), and `tlb_tx_to_raw` allocation-bound String contract (5.3–5.4 ms).

## Post-audit fix (Wave 6C)

- Wave 6B-1 (Security & anti-reward-hacking audit): **GO** (0 security findings, 0 `unsafe`, frozen harness SHA-256 verified; fixed summary line count typo `8 KEEP` -> `9 KEEP`).
- Wave 6B-2 (Bit-exact correctness & canonical BOC parity audit): verified Exp #1, #2, #3, #4, #5, #7, #8, #9, #10 clean; flagged **F-1 [High]** in `tlb_tx.rs::inline_body_to_boc` (DFS pre-order could emit backward refs on diamond-DAG inline message bodies).
- Fixed F-1 in `tlb_tx.rs::inline_body_to_boc` using canonical BFS discovery + reversed-ref DFS post-order topological sort (matching `Cell::to_boc` / `proof_body_to_boc`, enforcing `validate_body_tree(r, 1)` depth bound and strictly forward refs `parent_idx < child_idx`), plus unit test `inline_body_diamond_dag_matches_canonical_cell_to_boc_and_forward_refs` (symmetric 0-bit, symmetric 5-bit unaligned, asymmetric diamond).
- Post-fix final gate (clean release verification):
  - `adnl_hill_climb_bench`: `total_us` median **61909.8** (min 61475.9, max 62348.4, spread 1.41%, **−44.60%** vs Exp #0 baseline 111755.7); Stage A 19592.7 (31.6%) / Stage B 6478.8 (10.5%) / Stage C 35798.2 (57.8%); `verify_parse_tx_list` 18181.4 (−68.69% vs 58073.7); `deep_dag_from_boc` 3070.0 (−67.44% vs 9427.6); `cold_handshake_us` 529.1; guardrails PASS; adversarial 13/13 PASS (max 74.5 us).
  - Frozen harness SHA-256 unchanged: `be496b6d483b60fe385cc06674bc77755a04ff2b500a2facf28bb62d0a05139c`.
