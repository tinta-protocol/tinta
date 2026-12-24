# 04 — Full Post-Quantum Cryptography (`WOTS+C-256-Fast` / CNSA 2.0 Cat 5)

**Policy:** Full Post-Quantum authorization across the entire protocol by default — motivated by the December 2, 2026 NSA/CISA/ONCD + Big Tech PQC acceleration directive and the January 1, 2027 CNSA 2.0 Category 5 gate. Zero ECC trust in protocol authorization; zero lattice exposure (immune to both TVM's >1M gas wall for Falcon-512/EPERVIER/HAWK and lattice cryptanalysis uncertainty).

---

## 1. Unified Primitive Parameters (`WOTS+C-256-Fast`)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Security Level | **CNSA 2.0 Cat 5** (128-bit Grover PQ) | Matches SHA-256 second-preimage resistance with tweakable `pk_seed` randomization |
| Hash output `n` | **32 bytes (256 bits)** | Native TVM `HASHEXT_SHA256` (`1/33 gas/byte`, cheapest hash in TVM) |
| Winternitz base `w` | **4** (2 bits/digit, `d_i ∈ {0,1,2,3}`) | Minimizes **total TON fee** (`compute + fwd_fee`) over `w=8` and `w=16` |
| Number of chains `L` | **136** (`136 × 2 = 272` bits) | `128` base chains + `8` extra chains to compensate target-sum grinding entropy loss |
| Target sum `S` | **254** *(exact equality: `Σ d_i == 254`)* | Zero checksum chains; skewed above mean `204` to cut on-chain hashes by ~25% |
| Fixed verify chain work `V` | **`136 × 3 - 254 = 154` hashes** | Constant-work chain loop; deterministic TVM gas |
| Expected grinding `E[grind]` | **≈ 53,949 SHA-512 trials** | Exact DP entropy = **256.28 bits** (`> 256.0` Cat 5 target!); ~5–25 ms in Rust/WASM |
| Tree height `H` | **`12`** (default, 4,096 leaves) / **`16`** (65,536 leaves) | Configurable per root; stored as `xmss_height: uint8` |
| Device subtree slots | **4 disjoint slots** (`slot = leaf_idx >> (H - 2)`) | Multi-device signing without cross-device leaf collision |
| Replay window per slot | `(next_leaf: uint16, bitmap: uint64)` | 40 bytes total for all 4 devices; handles out-of-order delivery up to 64 leaves |

---

## 2. Domain Separation Constants (8-Byte Big-Endian `uint64`)

Every distinct hash role uses a globally unique 8-byte ASCII prefix:

| Constant | Hex (`uint64`) | ASCII | Role |
| :--- | :--- | :--- | :--- |
| `DOM_SK` | `0x4145474953534B5F` | `"AEGISSK_"` | Secret chain seed derivation (off-chain only) |
| `DOM_MSG` | `0x41454749534D5347` | `"AEGISMSG"` | Replay-protected message hash |
| `DOM_DIGEST` | `0x4145474953444947` | `"AEGISDIG"` | SHA-512 grinding digest → 136 × 2-bit digits |
| `DOM_CHAIN` | `0x414547495343484E` | `"AEGISCHN"` | WOTS+C chain step hash |
| `DOM_CHUNK` | `0x414547495343484B` | `"AEGISCHK"` | Per-cell (3-endpoint) chunk compression |
| `DOM_LEAF` | `0x41454749534C4541` | `"AEGISLEA"` | Fixed 4-ary leaf fold (`46 → 12 → 3 → 1`) |
| `DOM_NODE` | `0x41454749534E4F44` | `"AEGISNOD"` | XMSS Merkle internal node |
| `DOM_ORACLE` | `0x41454749534F5243` | `"AEGISORC"` | Oracle epoch price leaf & Merkle tree |

---

## 3. Exact Hash Constructions (Bit-Exact Across Tolk, TS, Rust)

### 3.1 Secret Key Derivation (Off-Chain)
```text
sk[leaf_idx][i] = SHA256(DOM_SK[8B] || master_seed[32B] || pk_seed[32B] || leaf_idx[u32,4B] || i[u8,1B])
```
`chain(val, leaf_idx, i, start_step, end_step)`: for `step = start_step` while `step < end_step`:
```text
val = SHA256(DOM_CHAIN[8B] || pk_seed[32B] || leaf_idx[u32,4B] || i[u8,1B] || step[u8,1B] || val[32B])
```
Signature element `sig_i = chain(sk[leaf_idx][i], leaf_idx, i, 0, d_i)`.  
Verification finishes `e_i = chain(sig_i, leaf_idx, i, d_i, 3)`.

### 3.2 Domain-Separated Message Hash
```text
msg_hash = SHA256(
    DOM_MSG[8B] || workchain[i8,1B] || contract_addr[32B] ||
    network_id[i32,4B] || leaf_idx[u32,4B] || valid_until[u32,4B] ||
    payload_hash[32B]
)
```
Total: `85 bytes`. Binds every signature to exact chain (`network_id`), workchain, contract address, leaf index, expiry timestamp, and canonical action payload hash.

### 3.3 Grinding Digest (Single `HASHEXT_SHA512`)
```text
digest[64B] = SHA512(DOM_DIGEST[8B] || msg_hash[32B] || counter[u32,4B])
```
Extract the first **34 bytes** (272 bits), big-endian:
For `i ∈ 0..135`: `d_i = (digest[i >> 2] >> (6 - 2 * (i & 3))) & 0x03`.  
Validity check: **`Σ_{i=0}^{135} d_i == 254`**.

### 3.4 Canonical TVM Cell Wire Format (`sig_cell`)
- **Root `sig_cell`:**
  - Bits: `counter: uint32` (32 bits)
  - Ref 0: `chain_head` — linked list of **46 cells**:
    - Cells `c = 0..44`: `3 × 256-bit` chain values (`768 bits`, `sig[3c]`, `sig[3c+1]`, `sig[3c+2]`) + 1 next ref (`cell c+1`).
    - Cell `c = 45`: `1 × 256-bit` chain value (`256 bits`, `sig[135]`), 0 refs.
    - Max depth: `46 << 512`. Total chain bytes: `136 × 32 = 4,352 B`.
  - Ref 1: `auth_head` — linked list of Merkle sibling cells:
    - Each cell holds up to `3 × 256-bit` sibling hashes (`768 bits`) + optional next ref.
    - For `H = 12`: exactly **4 cells** (3 siblings each, `384 B`).
    - For `H = 16`: **6 cells** (5 × 3 + 1 × 1 siblings, `512 B`).

### 3.5 Single-Call Chunk Leaf Compression (Zero Binary L-Tree)
Using TVM `HASHEXT_SHA256` directly across Builder/Slice stack items (zero `ENDC` in hot loops):
1. **Chunks (`c = 0..44`, 3 endpoints each):**
   `ch[c] = SHA256(DOM_CHUNK[8B] || pk_seed[32B] || leaf_idx[u32,4B] || c[u8,1B] || e[3c][32B] || e[3c+1][32B] || e[3c+2][32B])`
2. **Last chunk (`c = 45`, 1 endpoint):**
   `ch[45] = SHA256(DOM_CHUNK[8B] || pk_seed[32B] || leaf_idx[u32,4B] || 45[u8,1B] || e[135][32B])`
3. **Level 1 fold (`k = 0..11`):**
   - For `k = 0..10`: `g[k] = SHA256(DOM_LEAF[8B] || pk_seed[32B] || leaf_idx[u32,4B] || 1[u8,1B] || k[u8,1B] || ch[4k] || ch[4k+1] || ch[4k+2] || ch[4k+3])`
   - For `k = 11`: `g[11] = SHA256(DOM_LEAF[8B] || pk_seed[32B] || leaf_idx[u32,4B] || 1[u8,1B] || 11[u8,1B] || ch[44] || ch[45])`
4. **Level 2 fold (`j = 0..2`):**
   `h[j] = SHA256(DOM_LEAF[8B] || pk_seed[32B] || leaf_idx[u32,4B] || 2[u8,1B] || j[u8,1B] || g[4j] || g[4j+1] || g[4j+2] || g[4j+3])`
5. **Final leaf:**
   `leaf = SHA256(DOM_LEAF[8B] || pk_seed[32B] || leaf_idx[u32,4B] || 3[u8,1B] || 0[u8,1B] || h[0] || h[1] || h[2])`

### 3.6 Merkle Path Verification
Start `node = leaf`, `idx = leaf_idx`. For `lvl = 0 .. H-1`:
- Load `sib[32B]` from `auth_head`.
- If `(idx & 1) == 0`: `(left, right) = (node, sib)` else `(left, right) = (sib, node)`.
- `node = SHA256(DOM_NODE[8B] || pk_seed[32B] || lvl[u8,1B] || (idx >> 1)[u32,4B] || left[32B] || right[32B])`
- `idx = idx >> 1`.
Accept iff `node == xmss_root`.

---

## 4. 4-Device Subtree Slot Anti-Reuse State Machine

Let `slot_bits = H - 2` (`10` for `H=12`, `14` for `H=16`), `slot_mask = (1 << slot_bits) - 1`:
- `slot = leaf_idx >> slot_bits` (must satisfy `0 <= slot < 4`)
- `offset = leaf_idx & slot_mask`

Each slot stores `(next_leaf: uint16, bitmap: uint64)` initially `(0, 0)`. Bit `k` (`0 <= k < 64`) tracks whether leaf `next_leaf - 1 - k` has been consumed:
- **If `offset >= next_leaf`:**
  - `shift = offset + 1 - next_leaf`
  - `bitmap = (shift >= 64) ? 1 : (((bitmap << shift) & 0xFFFFFFFFFFFFFFFF) | 1)`
  - `next_leaf = offset + 1`
- **Else (`offset < next_leaf`):**
  - `back = next_leaf - 1 - offset`
  - If `back >= 64`: **REJECT (`ERR_PQ_LEAF_REUSED`)**
  - If `(bitmap & (1 << back)) != 0`: **REJECT (`ERR_PQ_LEAF_REUSED`)**
  - `bitmap = bitmap | (1 << back)`

**Strict Rule:** Update and commit the slot state **before** dispatching any outbound message. On bounce, clients must always sign retries with a **fresh unused `leaf_idx`**, never reusing the bounced leaf.

---

## 5. Epoch-Merkle Pull-Oracle Format

To avoid executing `k-of-m` `WOTS+C-256` verifications on every borrow/liquidate transaction:
1. **`OracleEpochVerifier`** receives `OP_ORACLE_UPDATE_EPOCH` signed by a `k-of-m` `WOTS+C-256` quorum (production: `3-of-5`; default test fixture: `2-of-3`) covering `payload_hash = SHA256(DOM_ORACLE || epoch_id[u64] || epoch_ts[u32] || epoch_price_root[u256])`.
2. **Price Leaf Format:**
   ```text
   leaf = SHA256(DOM_ORACLE[8B] || 0x01[u8] || feed_id[u16] || price_wad[u128] || sigma_wad[u128] || sample_ts[u32])
   ```
3. **Merkle Internal Node (sorted-free directional path):**
   ```text
   node = SHA256(DOM_ORACLE[8B] || 0x02[u8] || left[32B] || right[32B])
   ```
4. **Per-Tx Proof Cost:** Each `Borrow`, `Withdraw`, or `Liquidate` supplies `epoch_id`, `(feed_id, price_wad, sigma_wad, sample_ts)`, and a compact path (depth 0–8) verified in ~2,400–6,000 TVM gas.

---

## 6. Protocol-Wide PQ Coverage & Compatibility

1. **`UserPosition`:** Mandatory `WOTS+C-256` on `WithdrawCol`, `WithdrawSup`, `Borrow`, `RotateRoot`, `EmergencyExit`. Optional `tep911_backup_hash: uint256` stores the user's TON TEP-911 backup commitment (`ML-DSA-44` + `SLH-DSA-SHA2-192s`) for future L1 PQ wallet migration.
2. **`GuardianTimelock`:** Mandatory `k-of-m` `WOTS+C-256` quorum on every action (`pause`, `unpause`, `queue`, `cancel`, `register_market`, `rotate_guardian`).
3. **`OracleEpochVerifier`:** Mandatory `k-of-m` `WOTS+C-256` quorum on every epoch price root update.
4. **`gas_credit = 10,000` Defense:** All PQ-authenticated calls enter via **internal messages** (sender or permissionless relayer attaches TON upfront). External messages are unconditionally rejected before `accept_message`.
5. **Off-Chain Transport:** TMA ↔ Backend (`indexer`, `oracle-relayer` internal bus) enforces **PQ-TLS 1.3** hybrid key exchange (`X25519MLKEM768` / `ML-KEM-1024`) to prevent harvest-now-decrypt-later attacks.
