//! Pure `wasm32-unknown-unknown` ABI for Aegis TON-PQ (`WOTS+C-256-Fast`).
//!
//! No `wasm-bindgen` / `wasm-pack` dependency: everything is exposed as
//! `#[no_mangle] pub extern "C"` functions over linear memory. All input
//! pointers/lengths are validated explicitly (no panics/unwraps across FFI)
//! and the release profile uses `panic = "abort"`.
//!
//! # ABI summary (all pointers are wasm32 linear-memory offsets)
//!
//! - `aegis_alloc(len) -> *mut u8`: zero-initialized allocation; returns 0 on
//!   failure or `len == 0`.
//! - `aegis_zeroize_free(ptr, len)`: volatile-zeroizes `len` bytes, emits a
//!   compiler fence, then frees. `len` MUST equal the original `aegis_alloc`
//!   length.
//! - `aegis_msg_hash(workchain, contract_addr32, network_id, leaf_idx,
//!   valid_until, payload_hash32, out32) -> i32`
//! - `aegis_epoch_payload_hash(epoch_id: u64, epoch_ts: u32, root32,
//!   out32) -> i32` (pass `epoch_id` as JS `BigInt`).
//! - `aegis_xmss_compute_root(master_seed32, pk_seed32, height, mode,
//!   active_leaves_le, active_count, out32) -> i32`
//!   `mode = 0`: full tree (`XmssTree::new`), `active_leaves` ignored.
//!   `mode = 1`: sparse tree (`XmssTree::new_sparse`) over `active_leaves`
//!   encoded as little-endian `u32` values (`active_count * 4` bytes).
//! - `aegis_wots_sign(master_seed32, pk_seed32, height, mode,
//!   active_leaves_le, active_count, leaf_idx, valid_until, msg_hash32,
//!   max_attempts, out_sig, out_sig_len) -> i32`
//!   Writes compact binary signature:
//!   `counter[u32 BE] || chains[136 * 32B] || auth_path[height * 32B]`.
//!   `max_attempts == 0` uses the library default `5_000_000`.
//! - `aegis_wots_verify(msg_hash32, pk_seed32, root32, height, leaf_idx,
//!   sig_blob, sig_blob_len) -> i32`: `1` valid, `0` invalid, `< 0` malformed.
//! - `aegis_oracle_merkle_root(leaves, leaf_count, out32) -> i32`
//!   Each leaf is 38 bytes:
//!   `feed_id[u16 BE] || price_wad[u128 BE] || sigma_wad[u128 BE] ||
//!   sample_ts[u32 BE]`.
//! - `aegis_oracle_merkle_verify(leaf38, root32, proof, proof_len) -> i32`:
//!   `1` valid, `0` invalid, `< 0` malformed. Each proof step is 33 bytes:
//!   `is_right[u8] (0 or 1) || sibling[32B]`.
//! - `aegis_oracle_merkle_proof(leaves, leaf_count, feed_id, out_proof,
//!   out_proof_capacity) -> i32`: returns proof byte length (>= 0) or `< 0`.
//!
//! Error codes: `-1` null pointer, `-2` invalid argument/malformed input,
//! `-3` output buffer too small, `-4` leaf not active in sparse tree,
//! `-5` grinding exhausted, `-6` invalid/duplicate Oracle feed id,
//! `-7` empty Oracle leaves, `-8` Oracle feed not found.

use core::alloc::Layout;
use core::ptr;
use core::sync::atomic::Ordering;

use aegis_pq::{
    compute_msg_hash, hash_oracle_epoch_payload, OracleMerkleStep, OracleMerkleTree,
    OraclePriceLeaf, OracleProof, PqError, WotsSignature, XmssTree, WOTS_L,
};

pub const ERR_NULL_PTR: i32 = -1;
pub const ERR_INVALID_ARG: i32 = -2;
pub const ERR_OUTPUT_TOO_SMALL: i32 = -3;
pub const ERR_LEAF_NOT_ACTIVE: i32 = -4;
pub const ERR_GRINDING_EXHAUSTED: i32 = -5;
pub const ERR_ORACLE_INVALID: i32 = -6;
pub const ERR_ORACLE_EMPTY: i32 = -7;
pub const ERR_ORACLE_FEED_NOT_FOUND: i32 = -8;

pub const ORACLE_LEAF_BYTES: usize = 38;
pub const ORACLE_PROOF_STEP_BYTES: usize = 33;
pub const MAX_ORACLE_PROOF_STEPS: usize = 64;
pub const DEFAULT_MAX_ATTEMPTS: u32 = 5_000_000;
/// Height is capped at 16, so a tree has at most 2^16 leaves. Bounding the
/// sparse `active_leaves` input to 65,536 entries prevents hostile counts from
/// forcing large allocations or unbounded hashing work across FFI.
pub const MAX_ACTIVE_LEAVES: usize = 1 << 16;
/// Maximum Oracle Merkle leaves accepted over the FFI (~2.5 MiB encoded).
pub const MAX_ORACLE_LEAVES: usize = 1 << 16;
/// Hard cap for a single linear-memory allocation (64 MiB). The JS loader only
/// allocates small message/signature buffers; a hostile `aegis_alloc(u32::MAX)`
/// returns null instead of triggering an abort/OOM trap.
pub const MAX_ALLOC_BYTES: usize = 64 * 1024 * 1024;

const MODE_FULL: u32 = 0;
const MODE_SPARSE: u32 = 1;

struct Wipe32([u8; 32]);

impl Drop for Wipe32 {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: valid uniquely borrowed u8.
            unsafe { ptr::write_volatile(byte, 0) };
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

// ============================================================================
// Linear-memory helpers
// ============================================================================

/// Bounds-check a linear-memory range **before** creating any raw slice or
/// performing a copy. On `wasm32-unknown-unknown`, `memory_size(0)` reports the
/// current linear memory in 64 KiB pages; on native unit-test hosts there is no
/// wasm linear memory, so pointer validity is checked by the tests themselves.
#[inline]
fn linear_mem_range_ok(addr: usize, len: usize) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        match addr.checked_add(len) {
            Some(end) => {
                let pages = core::arch::wasm32::memory_size(0);
                let mem_bytes = pages.saturating_mul(65_536);
                end <= mem_bytes
            }
            None => false,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (addr, len);
        true
    }
}

#[inline]
fn ptr_range_ok(p: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if p.is_null() {
        return false;
    }
    linear_mem_range_ok(p as usize, len)
}

#[inline]
fn mut_ptr_range_ok(p: *mut u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if p.is_null() {
        return false;
    }
    linear_mem_range_ok(p as usize, len)
}

/// Allocates `len` zero-initialized bytes in linear memory. Returns null on
/// failure, when `len == 0`, or when `len` exceeds [`MAX_ALLOC_BYTES`].
#[no_mangle]
pub extern "C" fn aegis_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_ALLOC_BYTES {
        return ptr::null_mut();
    }
    let layout = match Layout::from_size_align(len, 1) {
        Ok(l) => l,
        Err(_) => return ptr::null_mut(),
    };
    // SAFETY: layout has non-zero size.
    let raw = unsafe { std::alloc::alloc(layout) };
    if raw.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: `raw` is a fresh allocation of at least `len` bytes.
    unsafe { ptr::write_bytes(raw, 0, len) };
    raw
}

/// Volatile-zeroizes `len` bytes, emits a compiler fence, then frees the block.
/// `len` must be the exact length passed to `aegis_alloc`. Out-of-range or
/// invalid arguments are refused without touching memory.
#[no_mangle]
pub extern "C" fn aegis_zeroize_free(raw: *mut u8, len: usize) {
    if raw.is_null() || len == 0 || len > MAX_ALLOC_BYTES {
        return;
    }
    if !mut_ptr_range_ok(raw, len) {
        return;
    }
    // SAFETY: caller guarantees `raw` is a live allocation of `len` bytes;
    // range check above also guarantees volatile writes stay inside linear memory.
    unsafe {
        for i in 0..len {
            ptr::write_volatile(raw.add(i), 0);
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        if let Ok(layout) = Layout::from_size_align(len, 1) {
            std::alloc::dealloc(raw, layout);
        }
    }
}

/// Copies `len` bytes from linear memory into an owned Vec.
/// Returns `None` if the range is null, overflows, or falls outside linear memory.
#[inline]
unsafe fn copy_in(p: *const u8, len: usize) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    if !ptr_range_ok(p, len) {
        return None;
    }
    let mut out = vec![0u8; len];
    ptr::copy_nonoverlapping(p, out.as_mut_ptr(), len);
    Some(out)
}

/// Copies exactly 32 bytes from linear memory.
#[inline]
unsafe fn read32(p: *const u8) -> Option<[u8; 32]> {
    if !ptr_range_ok(p, 32) {
        return None;
    }
    let mut out = [0u8; 32];
    ptr::copy_nonoverlapping(p, out.as_mut_ptr(), 32);
    Some(out)
}

/// Copies a 32-byte secret into a volatile-wipe-on-drop guard.
#[inline]
unsafe fn read_secret32(p: *const u8) -> Option<Wipe32> {
    read32(p).map(Wipe32)
}

#[inline]
unsafe fn write_out(p: *mut u8, bytes: &[u8]) -> bool {
    if !mut_ptr_range_ok(p, bytes.len()) {
        return false;
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
    true
}

fn validate_height(height: u32) -> Result<u8, i32> {
    if (2..=16).contains(&height) {
        Ok(height as u8)
    } else {
        Err(ERR_INVALID_ARG)
    }
}

fn map_pq_error(e: PqError) -> i32 {
    match e {
        PqError::LeafNotActive(_) => ERR_LEAF_NOT_ACTIVE,
        PqError::GrindingExhausted(_) => ERR_GRINDING_EXHAUSTED,
        PqError::EmptyOracleLeaves => ERR_ORACLE_EMPTY,
        PqError::InvalidOracleFeedId(_) | PqError::DuplicateOracleFeedId(_) => {
            ERR_ORACLE_INVALID
        }
        PqError::OracleFeedNotFound(_) => ERR_ORACLE_FEED_NOT_FOUND,
        _ => ERR_INVALID_ARG,
    }
}

/// Reads `active_count` little-endian u32 leaf indices (4 bytes each) from memory.
fn read_active_leaves(p: *const u8, count: u32) -> Result<Vec<u32>, i32> {
    let count = count as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_ACTIVE_LEAVES {
        return Err(ERR_INVALID_ARG);
    }
    let byte_len = count.checked_mul(4).ok_or(ERR_INVALID_ARG)?;
    // SAFETY: pointer validated inside copy_in.
    let bytes = unsafe { copy_in(p, byte_len) }.ok_or(ERR_NULL_PTR)?;
    let mut out = Vec::with_capacity(count);
    for chunk in bytes.chunks_exact(4) {
        out.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Ok(out)
}

fn validate_active_leaves_for_height(active: &[u32], height: u8) -> Result<(), i32> {
    let limit = 1u32 << height;
    if active.iter().any(|&l| l >= limit) {
        return Err(ERR_INVALID_ARG);
    }
    Ok(())
}

fn build_tree(
    master: &[u8; 32],
    pk_seed: &[u8; 32],
    height: u8,
    mode: u32,
    active: &[u32],
) -> Result<XmssTree, PqError> {
    match mode {
        MODE_FULL => XmssTree::new(*master, *pk_seed, height),
        MODE_SPARSE => XmssTree::new_sparse(*master, *pk_seed, height, active),
        _ => Err(PqError::InvalidHeight(0)),
    }
}

// ============================================================================
// Hashing exports
// ============================================================================

#[no_mangle]
pub extern "C" fn aegis_msg_hash(
    workchain: i32,
    contract_addr_ptr: *const u8,
    network_id: i32,
    leaf_idx: u32,
    valid_until: u32,
    payload_hash_ptr: *const u8,
    out_ptr: *mut u8,
) -> i32 {
    if !(-128..=127).contains(&workchain) {
        return ERR_INVALID_ARG;
    }
    if contract_addr_ptr.is_null() || payload_hash_ptr.is_null() || out_ptr.is_null() {
        return ERR_NULL_PTR;
    }
    // SAFETY: pointers null-checked above; caller provides 32-byte buffers.
    let contract = match unsafe { read32(contract_addr_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let payload = match unsafe { read32(payload_hash_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let msg_hash = compute_msg_hash(
        workchain as i8,
        &contract,
        network_id,
        leaf_idx,
        valid_until,
        &payload,
    );
    // SAFETY: out_ptr null-checked above; caller allocates 32 bytes.
    if unsafe { write_out(out_ptr, &msg_hash) } {
        0
    } else {
        ERR_NULL_PTR
    }
}

#[no_mangle]
pub extern "C" fn aegis_epoch_payload_hash(
    epoch_id: u64,
    epoch_ts: u32,
    root_ptr: *const u8,
    out_ptr: *mut u8,
) -> i32 {
    if root_ptr.is_null() || out_ptr.is_null() {
        return ERR_NULL_PTR;
    }
    // SAFETY: pointer null-checked above; caller provides 32-byte buffer.
    let root = match unsafe { read32(root_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let hash = hash_oracle_epoch_payload(epoch_id, epoch_ts, &root);
    // SAFETY: out_ptr null-checked above; caller allocates 32 bytes.
    if unsafe { write_out(out_ptr, &hash) } {
        0
    } else {
        ERR_NULL_PTR
    }
}

// ============================================================================
// XMSS root / WOTS sign / WOTS verify
// ============================================================================

#[no_mangle]
pub extern "C" fn aegis_xmss_compute_root(
    master_seed_ptr: *const u8,
    pk_seed_ptr: *const u8,
    height: u32,
    mode: u32,
    active_leaves_ptr: *const u8,
    active_count: u32,
    out_ptr: *mut u8,
) -> i32 {
    let height = match validate_height(height) {
        Ok(h) => h,
        Err(code) => return code,
    };
    if !matches!(mode, MODE_FULL | MODE_SPARSE) {
        return ERR_INVALID_ARG;
    }
    if master_seed_ptr.is_null() || pk_seed_ptr.is_null() || out_ptr.is_null() {
        return ERR_NULL_PTR;
    }
    // Parse/validate public inputs BEFORE touching the secret master seed so
    // malformed inputs never leave temporary secret copies around.
    let active = if mode == MODE_SPARSE {
        match read_active_leaves(active_leaves_ptr, active_count) {
            Ok(v) => v,
            Err(code) => return code,
        }
    } else {
        Vec::new()
    };
    if let Err(code) = validate_active_leaves_for_height(&active, height) {
        return code;
    }
    // SAFETY: pointer null-checked; caller provides 32-byte buffers.
    let master = match unsafe { read_secret32(master_seed_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let pk_seed = match unsafe { read32(pk_seed_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let tree = match build_tree(&master.0, &pk_seed, height, mode, &active) {
        Ok(t) => t,
        Err(e) => return map_pq_error(e),
    };
    let root = tree.root();
    drop(tree);
    // `master` guard wipes on return.
    // SAFETY: out_ptr null-checked; caller allocates 32 bytes.
    if unsafe { write_out(out_ptr, &root) } {
        0
    } else {
        ERR_NULL_PTR
    }
}

#[no_mangle]
pub extern "C" fn aegis_wots_sign(
    master_seed_ptr: *const u8,
    pk_seed_ptr: *const u8,
    height: u32,
    mode: u32,
    active_leaves_ptr: *const u8,
    active_count: u32,
    leaf_idx: u32,
    valid_until: u32,
    msg_hash_ptr: *const u8,
    max_attempts: u32,
    out_sig_ptr: *mut u8,
    out_sig_len: u32,
) -> i32 {
    let height = match validate_height(height) {
        Ok(h) => h,
        Err(code) => return code,
    };
    if !matches!(mode, MODE_FULL | MODE_SPARSE) {
        return ERR_INVALID_ARG;
    }
    if master_seed_ptr.is_null()
        || pk_seed_ptr.is_null()
        || msg_hash_ptr.is_null()
        || out_sig_ptr.is_null()
    {
        return ERR_NULL_PTR;
    }
    let leaf_limit = 1u32 << height;
    if leaf_idx >= leaf_limit {
        return ERR_INVALID_ARG;
    }
    let required_len = 4usize
        .saturating_add(WOTS_L * 32)
        .saturating_add((height as usize) * 32);
    if (out_sig_len as usize) < required_len {
        return ERR_OUTPUT_TOO_SMALL;
    }
    // Parse/validate all public inputs before reading the secret master seed.
    let active = if mode == MODE_SPARSE {
        match read_active_leaves(active_leaves_ptr, active_count) {
            Ok(v) => v,
            Err(code) => return code,
        }
    } else {
        Vec::new()
    };
    if let Err(code) = validate_active_leaves_for_height(&active, height) {
        return code;
    }
    // SAFETY: pointers null-checked; caller provides 32-byte buffers.
    let master = match unsafe { read_secret32(master_seed_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let pk_seed = match unsafe { read32(pk_seed_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let msg_hash = match unsafe { read32(msg_hash_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let tree = match build_tree(&master.0, &pk_seed, height, mode, &active) {
        Ok(t) => t,
        Err(e) => return map_pq_error(e),
    };
    let attempts = if max_attempts == 0 {
        DEFAULT_MAX_ATTEMPTS
    } else {
        max_attempts
    };
    let sig = match tree.sign_with_max_attempts(leaf_idx, valid_until, &msg_hash, attempts) {
        Ok((sig, _trials)) => sig,
        Err(e) => return map_pq_error(e),
    };
    // XmssTree::drop zeroizes its master_seed copy; `master` guard wipes this copy.
    drop(tree);
    if sig.chains.len() != WOTS_L || sig.auth_path.len() != height as usize {
        return ERR_INVALID_ARG;
    }
    let mut blob = Vec::with_capacity(required_len);
    blob.extend_from_slice(&sig.counter.to_be_bytes());
    for chain in &sig.chains {
        blob.extend_from_slice(chain);
    }
    for node in &sig.auth_path {
        blob.extend_from_slice(node);
    }
    if blob.len() != required_len {
        return ERR_INVALID_ARG;
    }
    // SAFETY: out_sig_ptr null-checked; caller allocated at least out_sig_len >= required_len.
    if unsafe { write_out(out_sig_ptr, &blob) } {
        0
    } else {
        ERR_NULL_PTR
    }
}

#[no_mangle]
pub extern "C" fn aegis_wots_verify(
    msg_hash_ptr: *const u8,
    pk_seed_ptr: *const u8,
    root_ptr: *const u8,
    height: u32,
    leaf_idx: u32,
    sig_blob_ptr: *const u8,
    sig_blob_len: u32,
) -> i32 {
    let height = match validate_height(height) {
        Ok(h) => h,
        Err(code) => return code,
    };
    if msg_hash_ptr.is_null()
        || pk_seed_ptr.is_null()
        || root_ptr.is_null()
        || sig_blob_ptr.is_null()
    {
        return ERR_NULL_PTR;
    }
    if leaf_idx >= (1u32 << height) {
        return ERR_INVALID_ARG;
    }
    let required_len = 4usize
        .saturating_add(WOTS_L * 32)
        .saturating_add((height as usize) * 32);
    if sig_blob_len as usize != required_len {
        return ERR_INVALID_ARG;
    }
    // SAFETY: pointers null-checked; caller provides 32-byte buffers and blob.
    let msg_hash = match unsafe { read32(msg_hash_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let pk_seed = match unsafe { read32(pk_seed_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let root = match unsafe { read32(root_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    // SAFETY: pointer null-checked and exact length validated.
    let blob = match unsafe { copy_in(sig_blob_ptr, required_len) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let counter = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let mut offset = 4usize;
    let mut chains = Vec::with_capacity(WOTS_L);
    for _ in 0..WOTS_L {
        let mut h = [0u8; 32];
        h.copy_from_slice(&blob[offset..offset + 32]);
        chains.push(h);
        offset += 32;
    }
    let mut auth_path = Vec::with_capacity(height as usize);
    for _ in 0..height as usize {
        let mut h = [0u8; 32];
        h.copy_from_slice(&blob[offset..offset + 32]);
        auth_path.push(h);
        offset += 32;
    }
    if offset != required_len {
        return ERR_INVALID_ARG;
    }
    let sig = WotsSignature {
        leaf_idx,
        valid_until: 0,
        counter,
        chains,
        auth_path,
    };
    if aegis_pq::verify_with_height(&sig, &msg_hash, &pk_seed, &root, height) {
        1
    } else {
        0
    }
}

// ============================================================================
// Oracle Epoch Merkle exports
// ============================================================================

fn parse_oracle_leaves(bytes: &[u8]) -> Result<Vec<OraclePriceLeaf>, i32> {
    if bytes.is_empty() || bytes.len() % ORACLE_LEAF_BYTES != 0 {
        return Err(ERR_INVALID_ARG);
    }
    let mut leaves = Vec::with_capacity(bytes.len() / ORACLE_LEAF_BYTES);
    for chunk in bytes.chunks_exact(ORACLE_LEAF_BYTES) {
        let feed_id = u16::from_be_bytes([chunk[0], chunk[1]]);
        let mut price = [0u8; 16];
        price.copy_from_slice(&chunk[2..18]);
        let mut sigma = [0u8; 16];
        sigma.copy_from_slice(&chunk[18..34]);
        let sample_ts = u32::from_be_bytes([chunk[34], chunk[35], chunk[36], chunk[37]]);
        leaves.push(OraclePriceLeaf {
            feed_id,
            price_wad: u128::from_be_bytes(price),
            sigma_wad: u128::from_be_bytes(sigma),
            sample_ts,
        });
    }
    Ok(leaves)
}

fn read_oracle_leaves(leaves_ptr: *const u8, leaf_count: u32) -> Result<Vec<OraclePriceLeaf>, i32> {
    let leaf_count = leaf_count as usize;
    if leaf_count == 0 {
        return Err(ERR_ORACLE_EMPTY);
    }
    if leaf_count > MAX_ORACLE_LEAVES {
        return Err(ERR_INVALID_ARG);
    }
    let total = leaf_count
        .checked_mul(ORACLE_LEAF_BYTES)
        .ok_or(ERR_INVALID_ARG)?;
    // SAFETY: copy_in validates pointer + linear-memory bounds and handles null/len.
    let bytes = unsafe { copy_in(leaves_ptr, total) }.ok_or(ERR_NULL_PTR)?;
    parse_oracle_leaves(&bytes)
}

#[no_mangle]
pub extern "C" fn aegis_oracle_merkle_root(
    leaves_ptr: *const u8,
    leaf_count: u32,
    out_ptr: *mut u8,
) -> i32 {
    if out_ptr.is_null() {
        return ERR_NULL_PTR;
    }
    let leaves = match read_oracle_leaves(leaves_ptr, leaf_count) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let tree = match OracleMerkleTree::new(&leaves) {
        Ok(t) => t,
        Err(e) => return map_pq_error(e),
    };
    let root = tree.root();
    // SAFETY: out_ptr null-checked; caller allocates 32 bytes.
    if unsafe { write_out(out_ptr, &root) } {
        0
    } else {
        ERR_NULL_PTR
    }
}

#[no_mangle]
pub extern "C" fn aegis_oracle_merkle_proof(
    leaves_ptr: *const u8,
    leaf_count: u32,
    feed_id: u32,
    out_proof_ptr: *mut u8,
    out_proof_capacity: u32,
) -> i32 {
    if feed_id > u16::MAX as u32 {
        return ERR_INVALID_ARG;
    }
    let leaves = match read_oracle_leaves(leaves_ptr, leaf_count) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let tree = match OracleMerkleTree::new(&leaves) {
        Ok(t) => t,
        Err(e) => return map_pq_error(e),
    };
    let proof = match tree.proof_for_feed(feed_id as u16) {
        Ok(p) => p,
        Err(e) => return map_pq_error(e),
    };
    let needed = match proof
        .steps
        .len()
        .checked_mul(ORACLE_PROOF_STEP_BYTES)
    {
        Some(n) => n,
        None => return ERR_INVALID_ARG,
    };
    if (out_proof_capacity as usize) < needed {
        return ERR_OUTPUT_TOO_SMALL;
    }
    if needed == 0 {
        return 0;
    }
    if out_proof_ptr.is_null() {
        return ERR_NULL_PTR;
    }
    let mut blob = Vec::with_capacity(needed);
    for step in &proof.steps {
        blob.push(if step.is_right { 1u8 } else { 0u8 });
        blob.extend_from_slice(&step.sibling);
    }
    // SAFETY: out_proof_ptr null-checked; caller allocated capacity >= needed.
    if unsafe { write_out(out_proof_ptr, &blob) } {
        needed as i32
    } else {
        ERR_NULL_PTR
    }
}

#[no_mangle]
pub extern "C" fn aegis_oracle_merkle_verify(
    leaf_ptr: *const u8,
    root_ptr: *const u8,
    proof_ptr: *const u8,
    proof_len: u32,
) -> i32 {
    if leaf_ptr.is_null() || root_ptr.is_null() {
        return ERR_NULL_PTR;
    }
    let proof_len = proof_len as usize;
    if proof_len % ORACLE_PROOF_STEP_BYTES != 0 {
        return ERR_INVALID_ARG;
    }
    let step_count = proof_len / ORACLE_PROOF_STEP_BYTES;
    if step_count > MAX_ORACLE_PROOF_STEPS {
        return ERR_INVALID_ARG;
    }
    if proof_len > 0 && proof_ptr.is_null() {
        return ERR_NULL_PTR;
    }
    // SAFETY: leaf_ptr null-checked; caller provides 38 bytes.
    let leaf_bytes = match unsafe { copy_in(leaf_ptr, ORACLE_LEAF_BYTES) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let leaves = match parse_oracle_leaves(&leaf_bytes) {
        Ok(v) => v,
        Err(code) => return code,
    };
    // SAFETY: root_ptr null-checked; caller provides 32 bytes.
    let root = match unsafe { read32(root_ptr) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    // SAFETY: proof pointer checked (non-null when proof_len > 0).
    let proof_bytes = match unsafe { copy_in(proof_ptr, proof_len) } {
        Some(v) => v,
        None => return ERR_NULL_PTR,
    };
    let mut steps = Vec::with_capacity(step_count);
    for chunk in proof_bytes.chunks_exact(ORACLE_PROOF_STEP_BYTES) {
        let dir = chunk[0];
        if dir > 1 {
            return ERR_INVALID_ARG;
        }
        let mut sibling = [0u8; 32];
        sibling.copy_from_slice(&chunk[1..33]);
        steps.push(OracleMerkleStep {
            is_right: dir == 1,
            sibling,
        });
    }
    let leaf = match leaves.into_iter().next() {
        Some(l) => l,
        None => return ERR_ORACLE_EMPTY,
    };
    let proof = OracleProof {
        feed_id: leaf.feed_id,
        price_wad: leaf.price_wad,
        sigma_wad: leaf.sigma_wad,
        sample_ts: leaf.sample_ts,
        steps,
    };
    if OracleMerkleTree::verify_proof(&proof, &root) {
        1
    } else {
        0
    }
}
