//! Exotic-cell BOC parser and cryptographic AccountState Merkle proof verifier.
//!
//! This module intentionally does not change `Cell::from_boc` (which remains an
//! ordinary-cell-only parser).  Instead it implements a strict, bounds-checked
//! parser for TON cells including all exotic cell types used in Merkle proofs
//! (`PrunedBranch`, `Library`, `MerkleProof`, `MerkleUpdate`), with multi-level
//! hashing and depth computation matching the TON reference implementation.

use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::address::TonAddress;
use crate::error::{CoreError, CoreResult};
use crate::ton::tl::{AccountStateRaw, BlockIdExt};

const CRC32C_POLY: u32 = 0x82f6_3b78;

const fn build_crc32c_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut k = 1;
    while k < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = tables[k - 1][i];
            tables[k][i] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            i += 1;
        }
        k += 1;
    }
    tables
}

static CRC32C_TABLES: [[u32; 256]; 8] = build_crc32c_tables();

/// Slicing-by-8 CRC32C (Castagnoli, reflected poly 0x82f63b78), bit-identical
/// to `crate::ton::cell::crc32c` but ~tens of times faster on large BOCs.
pub(crate) fn crc32c_fast(data: &[u8]) -> u32 {
    let t = &CRC32C_TABLES;
    let mut crc = 0xffff_ffffu32;
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let lo = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc;
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = t[7][(lo & 0xff) as usize]
            ^ t[6][((lo >> 8) & 0xff) as usize]
            ^ t[5][((lo >> 16) & 0xff) as usize]
            ^ t[4][((lo >> 24) & 0xff) as usize]
            ^ t[3][(hi & 0xff) as usize]
            ^ t[2][((hi >> 8) & 0xff) as usize]
            ^ t[1][((hi >> 16) & 0xff) as usize]
            ^ t[0][((hi >> 24) & 0xff) as usize];
    }
    for &byte in remainder {
        crc = t[0][((crc ^ byte as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

pub const MAX_BOC_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BOC_CELLS: usize = 65_536;
pub const MAX_BOC_ROOTS: usize = 64;
pub const MAX_BOC_DEPTH: usize = 512;

const MAX_CELL_BITS: usize = 1023;
const MAX_CELL_REFS: usize = 4;
const MAX_LEVEL: u8 = 3;
const MAX_TREE_DEPTH: u16 = 1024;

const CELL_TAG_PRUNED_BRANCH: u8 = 1;
const CELL_TAG_LIBRARY: u8 = 2;
const CELL_TAG_MERKLE_PROOF: u8 = 3;
const CELL_TAG_MERKLE_UPDATE: u8 = 4;

const PRUNED_BRANCH_MIN_BITS: usize = 288;
const LIBRARY_BITS: usize = 264;
const MERKLE_PROOF_BITS: usize = 280;
const MERKLE_UPDATE_BITS: usize = 552;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellType {
    Ordinary = 0,
    PrunedBranch = 1,
    Library = 2,
    MerkleProof = 3,
    MerkleUpdate = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct LevelMask(pub u8);

impl LevelMask {
    pub fn level(&self) -> u8 {
        let v = self.0 as u32;
        (32 - v.leading_zeros()) as u8
    }

    pub fn apply(&self, level: u8) -> LevelMask {
        if level >= MAX_LEVEL {
            LevelMask(self.0 & 0b111)
        } else {
            LevelMask(self.0 & ((1u8 << level) - 1))
        }
    }

    pub fn is_significant(&self, level: u8) -> bool {
        if level == 0 {
            return true;
        }
        if level > 8 {
            return false;
        }
        ((self.0 >> (level - 1)) & 1) != 0
    }

    pub fn hash_index(&self) -> usize {
        self.0.count_ones() as usize
    }
}

#[derive(Clone, Debug)]
struct PrunedMeta {
    hashes: [[u8; 32]; 3],
    depths: [u16; 3],
    count: u8,
}

#[derive(Clone, Debug)]
struct ComputedCellMeta {
    cell_type: CellType,
    level_mask: LevelMask,
    hash0: [u8; 32],
    extra_hashes: Option<Arc<[[u8; 32]; 3]>>,
    depths: [u16; 4],
    pruned: Option<Arc<PrunedMeta>>,
}

#[derive(Clone, Debug)]
pub struct ProofCell {
    data_buf: Arc<[u8]>,
    data_start: u32,
    data_len: u16,
    bit_len: usize,
    refs: Vec<ProofCell>,
    cell_type: CellType,
    level_mask: LevelMask,
    /// First computed hash (index 0), or the representation hash for a
    /// `PrunedBranch`.
    hash0: [u8; 32],
    /// Computed hashes for dense indices 1..=3; allocated only for multi-level
    /// cells (level mask != 0).
    extra_hashes: Option<Arc<[[u8; 32]; 3]>>,
    /// Dense computed depths (for non-pruned cells); 0 for `PrunedBranch`.
    depths: [u16; 4],
    /// Stored hashes/depths of a `PrunedBranch`; `None` for all other cells.
    pruned: Option<Arc<PrunedMeta>>,
}

impl ProofCell {
    pub fn from_boc(bytes: &[u8]) -> CoreResult<Vec<ProofCell>> {
        if bytes.len() > MAX_BOC_INPUT_BYTES {
            return Err(CoreError::Protocol(format!(
                "BOC exceeds maximum input size {} > {MAX_BOC_INPUT_BYTES}",
                bytes.len()
            )));
        }
        if bytes.len() < 4 {
            return Err(CoreError::Protocol("BOC too short".to_string()));
        }
        let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != 0xb5ee_9c72 {
            return Err(CoreError::Protocol(format!(
                "unsupported BOC magic {magic:#010x}"
            )));
        }
        if bytes.len() < 6 {
            return Err(CoreError::Protocol("truncated BOC header".to_string()));
        }
        let mut pos = 4usize;
        let flags = bytes[pos];
        pos += 1;
        let has_idx = (flags & 0x80) != 0;
        let has_crc32c = (flags & 0x40) != 0;
        let has_cache_bits = (flags & 0x20) != 0;
        let flag_bits = (flags >> 3) & 0x03;
        if has_cache_bits || flag_bits != 0 {
            return Err(CoreError::Protocol(
                "unsupported BOC cache/flags bits".to_string(),
            ));
        }
        let size_bytes = (flags & 0x07) as usize;
        if !(1..=4).contains(&size_bytes) {
            return Err(CoreError::Protocol("invalid BOC size_bytes".to_string()));
        }
        let offset_bytes = bytes[pos] as usize;
        pos += 1;
        if !(1..=8).contains(&offset_bytes) {
            return Err(CoreError::Protocol("invalid BOC offset_bytes".to_string()));
        }
        let cells_num = read_be_var(bytes, &mut pos, size_bytes, bytes.len())?;
        let roots_num = read_be_var(bytes, &mut pos, size_bytes, bytes.len())?;
        let absent_num = read_be_var(bytes, &mut pos, size_bytes, bytes.len())?;
        if absent_num != 0 {
            return Err(CoreError::Protocol(
                "unsupported BOC with absent cells".to_string(),
            ));
        }
        if cells_num == 0 || cells_num > MAX_BOC_CELLS {
            return Err(CoreError::Protocol(format!(
                "BOC cells count {cells_num} outside supported bound {MAX_BOC_CELLS}"
            )));
        }
        if roots_num == 0 || roots_num > MAX_BOC_ROOTS {
            return Err(CoreError::Protocol(format!(
                "BOC roots count {roots_num} outside supported bound {MAX_BOC_ROOTS}"
            )));
        }
        if roots_num > cells_num {
            return Err(CoreError::Protocol(
                "BOC roots count exceeds cells count".to_string(),
            ));
        }
        let total_cell_size = read_be_var(bytes, &mut pos, offset_bytes, bytes.len())?;
        if total_cell_size > bytes.len() {
            return Err(CoreError::Protocol(
                "BOC total cell size exceeds input length".to_string(),
            ));
        }
        let min_cell_bytes = cells_num
            .checked_mul(2)
            .ok_or_else(|| CoreError::Protocol("BOC cell size overflow".to_string()))?;
        if total_cell_size < min_cell_bytes {
            return Err(CoreError::Protocol(
                "BOC total cell size smaller than minimum cell headers".to_string(),
            ));
        }
        let mut root_indices = Vec::with_capacity(roots_num);
        for _ in 0..roots_num {
            let idx = read_be_var(bytes, &mut pos, size_bytes, bytes.len())?;
            if idx >= cells_num {
                return Err(CoreError::Protocol(
                    "BOC root index out of range".to_string(),
                ));
            }
            root_indices.push(idx);
        }
        if has_idx {
            let skip = cells_num
                .checked_mul(offset_bytes)
                .ok_or_else(|| CoreError::Protocol("BOC index overflow".to_string()))?;
            pos = pos
                .checked_add(skip)
                .ok_or_else(|| CoreError::Protocol("BOC index overflow".to_string()))?;
            if pos > bytes.len() {
                return Err(CoreError::Protocol("truncated BOC index".to_string()));
            }
        }
        let body_end = pos
            .checked_add(total_cell_size)
            .ok_or_else(|| CoreError::Protocol("BOC size overflow".to_string()))?;
        if body_end > bytes.len() {
            return Err(CoreError::Protocol("truncated BOC cell data".to_string()));
        }
        if has_crc32c {
            if body_end.checked_add(4) != Some(bytes.len()) {
                return Err(CoreError::Protocol("invalid BOC CRC trailer".to_string()));
            }
            let expected = u32::from_le_bytes([
                bytes[body_end],
                bytes[body_end + 1],
                bytes[body_end + 2],
                bytes[body_end + 3],
            ]);
            let actual = crc32c_fast(&bytes[..body_end]);
            if expected != actual {
                return Err(CoreError::Protocol("BOC CRC32C mismatch".to_string()));
            }
        } else if body_end != bytes.len() {
            return Err(CoreError::Protocol(
                "invalid BOC trailer (unexpected trailing bytes)".to_string(),
            ));
        }

        let mut raw_cells: Vec<RawCell> = Vec::with_capacity(cells_num);
        let mut occurrences: Vec<u8> = vec![0; cells_num];
        let mut cursor = pos;
        for _ in 0..cells_num {
            if cursor
                .checked_add(2)
                .map(|e| e > body_end)
                .unwrap_or(true)
            {
                return Err(CoreError::Protocol("truncated BOC cell".to_string()));
            }
            let d1 = bytes[cursor];
            let d2 = bytes[cursor + 1];
            cursor += 2;
            let refs_count = (d1 & 0x07) as usize;
            if refs_count > MAX_CELL_REFS {
                return Err(CoreError::Protocol(
                    "too many refs in BOC cell".to_string(),
                ));
            }
            let exotic = (d1 & 0x08) != 0;
            let has_hashes = (d1 & 0x10) != 0;
            let d1_level_mask = d1 >> 5;
            if has_hashes {
                let hash_count = (d1_level_mask.count_ones() as usize)
                    .checked_add(1)
                    .ok_or_else(|| CoreError::Protocol("BOC hash skip overflow".to_string()))?;
                let skip = hash_count
                    .checked_mul(34)
                    .ok_or_else(|| CoreError::Protocol("BOC hash skip overflow".to_string()))?;
                cursor = cursor
                    .checked_add(skip)
                    .ok_or_else(|| CoreError::Protocol("BOC hash skip overflow".to_string()))?;
                if cursor > body_end {
                    return Err(CoreError::Protocol("truncated BOC cell hashes".to_string()));
                }
            }
            let data_bytesize = (d2 as usize).div_ceil(2);
            let padding_added = (d2 & 1) != 0;
            if padding_added && data_bytesize == 0 {
                return Err(CoreError::Protocol(
                    "invalid padded BOC cell data length".to_string(),
                ));
            }
            let data_end = cursor
                .checked_add(data_bytesize)
                .ok_or_else(|| CoreError::Protocol("BOC cell data overflow".to_string()))?;
            if data_end > body_end {
                return Err(CoreError::Protocol("truncated BOC cell data".to_string()));
            }
            let data_start = cursor;
            let raw_data = &bytes[cursor..data_end];
            cursor = data_end;
            let bit_len = if data_bytesize == 0 {
                0
            } else if padding_added {
                let last = raw_data[data_bytesize - 1];
                if last == 0 {
                    return Err(CoreError::Protocol(
                        "invalid padded BOC cell: all-zero padded byte".to_string(),
                    ));
                }
                let tz = last.trailing_zeros() as usize;
                let bit_len = (data_bytesize - 1) * 8 + (7 - tz);
                if bit_len.is_multiple_of(8) {
                    return Err(CoreError::Protocol(
                        "invalid padded BOC cell: non-canonical padding".to_string(),
                    ));
                }
                bit_len
            } else {
                data_bytesize * 8
            };
            if bit_len > MAX_CELL_BITS {
                return Err(CoreError::Protocol(format!(
                    "cell bits overflow: {bit_len} > {MAX_CELL_BITS}"
                )));
            }
            let mut refs = [0usize; 4];
            for r_slot in refs.iter_mut().take(refs_count) {
                let r = read_be_var(bytes, &mut cursor, size_bytes, body_end)?;
                if r >= cells_num {
                    return Err(CoreError::Protocol(
                        "BOC ref index out of range".to_string(),
                    ));
                }
                *r_slot = r;
                if let Some(slot) = occurrences.get_mut(r) {
                    *slot = slot.saturating_add(1);
                }
            }
            raw_cells.push(RawCell {
                data_start: data_start as u32,
                data_len: data_bytesize as u16,
                bit_len,
                d2,
                exotic,
                d1_level_mask,
                refs,
                refs_len: refs_count as u8,
            });
        }
        if cursor != body_end {
            return Err(CoreError::Protocol(
                "BOC trailing bytes inside cell section".to_string(),
            ));
        }

        let backing: Arc<[u8]> = Arc::from(bytes);
        // The expanded tree size is bounded by MAX_BOC_CELLS; only raw cells
        // that expand to more than one ProofCell occurrence (shared DAG nodes
        // or duplicate roots) need metadata caching. A BOC where every raw
        // cell occurs at most once forms disjoint acyclic trees rooted at the
        // declared roots, so depth is checked inline while building and the
        // memoized graph-analysis pass can be skipped when all cells are
        // reachable. Any unreachable cells / shared cells keep the full
        // memoized validation path below.
        for &idx in &root_indices {
            if let Some(slot) = occurrences.get_mut(idx) {
                *slot = slot.saturating_add(1);
            }
        }
        let shared_indices: Vec<usize> = occurrences
            .iter()
            .enumerate()
            .filter_map(|(idx, &count)| if count > 1 { Some(idx) } else { None })
            .collect();
        let mut roots = Vec::with_capacity(root_indices.len());
        if shared_indices.is_empty() {
            let mut built_nodes = 0usize;
            for &idx in &root_indices {
                let (root, count) = build_proof_cell_unique(idx, &raw_cells, &backing, 0)?;
                built_nodes = built_nodes.saturating_add(count);
                roots.push(root);
            }
            if built_nodes == raw_cells.len() {
                return Ok(roots);
            }
        }

        // Memoized graph validation: reject cycles, excessive nesting depth and
        // exponential DAG expansion *before* materializing shared ProofCell
        // trees.
        let mut visit_state: Vec<u8> = vec![0; raw_cells.len()];
        let mut memo_nodes: Vec<usize> = vec![0; raw_cells.len()];
        let mut memo_height: Vec<usize> = vec![0; raw_cells.len()];
        for idx in 0..raw_cells.len() {
            analyze_subtree(
                idx,
                &raw_cells,
                &mut visit_state,
                &mut memo_nodes,
                &mut memo_height,
                0,
            )?;
        }
        let mut expanded_total = 0usize;
        for &idx in &root_indices {
            expanded_total = expanded_total.saturating_add(memo_nodes[idx]);
            if expanded_total > MAX_BOC_CELLS {
                return Err(CoreError::InvalidInput(
                    "boc expanded cell graph exceeds limit".to_string(),
                ));
            }
        }
        if shared_indices.is_empty() {
            return Ok(roots);
        }
        let mut meta_cache: Vec<Option<ComputedCellMeta>> =
            Vec::with_capacity(shared_indices.len());
        meta_cache.resize_with(shared_indices.len(), || None);
        for &idx in &root_indices {
            roots.push(build_proof_cell_shared(
                idx,
                &raw_cells,
                &backing,
                0,
                &occurrences,
                &shared_indices,
                &mut meta_cache,
            )?);
        }
        Ok(roots)
    }

    pub fn hash(&self, level: u8) -> [u8; 32] {
        let idx = self.level_mask.apply(level).hash_index();
        if self.cell_type == CellType::PrunedBranch {
            if let Some(pruned) = &self.pruned {
                if idx < pruned.count as usize {
                    return pruned.hashes.get(idx).copied().unwrap_or(self.hash0);
                }
            }
            self.hash0
        } else if idx == 0 {
            self.hash0
        } else {
            self.extra_hashes
                .as_ref()
                .and_then(|extra| extra.get(idx - 1).copied())
                .unwrap_or(self.hash0)
        }
    }

    pub fn representation_hash(&self) -> [u8; 32] {
        self.hash(self.level())
    }

    pub fn depth(&self, level: u8) -> u16 {
        let idx = self.level_mask.apply(level).hash_index();
        if self.cell_type == CellType::PrunedBranch {
            if let Some(pruned) = &self.pruned {
                if idx < pruned.count as usize {
                    return pruned.depths.get(idx).copied().unwrap_or(0);
                }
            }
            0
        } else {
            self.depths.get(idx).copied().unwrap_or(0)
        }
    }

    pub fn cell_type(&self) -> CellType {
        self.cell_type
    }

    pub fn level(&self) -> u8 {
        self.level_mask.level()
    }

    pub fn level_mask(&self) -> LevelMask {
        self.level_mask
    }

    pub fn bit_len(&self) -> usize {
        self.bit_len
    }

    pub fn data(&self) -> &[u8] {
        let start = self.data_start as usize;
        let len = self.data_len as usize;
        start
            .checked_add(len)
            .and_then(|end| self.data_buf.get(start..end))
            .unwrap_or(&[])
    }

    pub fn refs(&self) -> &[ProofCell] {
        &self.refs
    }
}

struct RawCell {
    data_start: u32,
    data_len: u16,
    bit_len: usize,
    d2: u8,
    exotic: bool,
    d1_level_mask: u8,
    refs: [usize; 4],
    refs_len: u8,
}

fn raw_cell_data<'a>(backing: &'a [u8], entry: &RawCell) -> &'a [u8] {
    let start = entry.data_start as usize;
    let len = entry.data_len as usize;
    start
        .checked_add(len)
        .and_then(|end| backing.get(start..end))
        .unwrap_or(&[])
}

fn read_be_var(bytes: &[u8], pos: &mut usize, n: usize, limit: usize) -> CoreResult<usize> {
    if n == 0 || n > 8 {
        return Err(CoreError::Protocol(
            "invalid BOC integer byte width".to_string(),
        ));
    }
    let end = pos
        .checked_add(n)
        .ok_or_else(|| CoreError::Protocol("BOC integer overflow".to_string()))?;
    if end > limit || end > bytes.len() {
        return Err(CoreError::Protocol("truncated BOC integer".to_string()));
    }
    let mut v: u64 = 0;
    for _ in 0..n {
        v = (v << 8) | bytes[*pos] as u64;
        *pos += 1;
    }
    usize::try_from(v).map_err(|_| CoreError::Protocol("BOC integer too large".to_string()))
}

fn analyze_subtree(
    idx: usize,
    raw: &[RawCell],
    state: &mut [u8],
    memo_nodes: &mut [usize],
    memo_height: &mut [usize],
    depth: usize,
) -> CoreResult<(usize, usize)> {
    if idx >= raw.len() {
        return Err(CoreError::Protocol(
            "BOC ref index out of range".to_string(),
        ));
    }
    if state[idx] == 1 {
        return Err(CoreError::Protocol("cyclic BOC references".to_string()));
    }
    if depth > MAX_BOC_DEPTH {
        return Err(CoreError::InvalidInput(format!(
            "boc cell nesting exceeds max depth {MAX_BOC_DEPTH}"
        )));
    }
    if state[idx] == 2 {
        let height = memo_height[idx];
        if depth
            .checked_add(height)
            .map(|total| total > MAX_BOC_DEPTH)
            .unwrap_or(true)
        {
            return Err(CoreError::InvalidInput(format!(
                "boc cell nesting exceeds max depth {MAX_BOC_DEPTH}"
            )));
        }
        return Ok((memo_nodes[idx], height));
    }
    state[idx] = 1;
    let entry = &raw[idx];
    let mut total = 1usize;
    let mut height = 0usize;
    for &child_idx in &entry.refs[..entry.refs_len as usize] {
        let (child_nodes, child_height) = analyze_subtree(
            child_idx,
            raw,
            state,
            memo_nodes,
            memo_height,
            depth + 1,
        )?;
        total = total.saturating_add(child_nodes);
        if total > MAX_BOC_CELLS {
            return Err(CoreError::InvalidInput(
                "boc expanded cell graph exceeds limit".to_string(),
            ));
        }
        let candidate_height = child_height.saturating_add(1);
        if candidate_height > height {
            height = candidate_height;
        }
        if height > MAX_BOC_DEPTH
            || depth
                .checked_add(height)
                .map(|total_height| total_height > MAX_BOC_DEPTH)
                .unwrap_or(true)
        {
            return Err(CoreError::InvalidInput(format!(
                "boc cell nesting exceeds max depth {MAX_BOC_DEPTH}"
            )));
        }
    }
    state[idx] = 2;
    memo_nodes[idx] = total;
    memo_height[idx] = height;
    Ok((total, height))
}

fn make_proof_cell(
    entry: &RawCell,
    backing: &Arc<[u8]>,
    refs: Vec<ProofCell>,
    meta: ComputedCellMeta,
) -> ProofCell {
    ProofCell {
        data_buf: Arc::clone(backing),
        data_start: entry.data_start,
        data_len: entry.data_len,
        bit_len: entry.bit_len,
        refs,
        cell_type: meta.cell_type,
        level_mask: meta.level_mask,
        hash0: meta.hash0,
        extra_hashes: meta.extra_hashes,
        depths: meta.depths,
        pruned: meta.pruned,
    }
}

fn build_proof_cell_unique(
    idx: usize,
    raw: &[RawCell],
    backing: &Arc<[u8]>,
    depth: usize,
) -> CoreResult<(ProofCell, usize)> {
    if depth > MAX_BOC_DEPTH {
        return Err(CoreError::Protocol(format!(
            "BOC cell nesting exceeds max depth {MAX_BOC_DEPTH}"
        )));
    }
    let entry = raw
        .get(idx)
        .ok_or_else(|| CoreError::Protocol("BOC ref index out of range".to_string()))?;
    let child_refs = &entry.refs[..entry.refs_len as usize];
    let mut refs = Vec::with_capacity(child_refs.len());
    let mut built_nodes = 1usize;
    for &child_idx in child_refs {
        let (child, count) = build_proof_cell_unique(child_idx, raw, backing, depth + 1)?;
        built_nodes = built_nodes.saturating_add(count);
        refs.push(child);
    }
    let data = raw_cell_data(backing, entry);
    let meta = compute_cell_meta(entry, data, &refs)?;
    Ok((make_proof_cell(entry, backing, refs, meta), built_nodes))
}

fn build_proof_cell_shared(
    idx: usize,
    raw: &[RawCell],
    backing: &Arc<[u8]>,
    depth: usize,
    occurrences: &[u8],
    shared_indices: &[usize],
    meta_cache: &mut [Option<ComputedCellMeta>],
) -> CoreResult<ProofCell> {
    if depth > MAX_BOC_DEPTH {
        return Err(CoreError::Protocol(format!(
            "BOC cell nesting exceeds max depth {MAX_BOC_DEPTH}"
        )));
    }
    let entry = raw
        .get(idx)
        .ok_or_else(|| CoreError::Protocol("BOC ref index out of range".to_string()))?;
    let child_refs = &entry.refs[..entry.refs_len as usize];
    let mut refs = Vec::with_capacity(child_refs.len());
    for &child_idx in child_refs {
        refs.push(build_proof_cell_shared(
            child_idx,
            raw,
            backing,
            depth + 1,
            occurrences,
            shared_indices,
            meta_cache,
        )?);
    }
    let shared_pos = if occurrences.get(idx).copied().unwrap_or(0) > 1 {
        shared_indices.binary_search(&idx).ok()
    } else {
        None
    };
    let data = raw_cell_data(backing, entry);
    let meta = if let Some(pos) = shared_pos {
        if let Some(cached) = meta_cache.get(pos).and_then(|c| c.as_ref()) {
            cached.clone()
        } else {
            let computed = compute_cell_meta(entry, data, &refs)?;
            if let Some(slot) = meta_cache.get_mut(pos) {
                *slot = Some(computed.clone());
            }
            computed
        }
    } else {
        compute_cell_meta(entry, data, &refs)?
    };
    Ok(make_proof_cell(entry, backing, refs, meta))
}

fn compute_cell_meta(
    entry: &RawCell,
    data: &[u8],
    refs: &[ProofCell],
) -> CoreResult<ComputedCellMeta> {
    let refs_count = refs.len();
    if refs_count > MAX_CELL_REFS {
        return Err(CoreError::Protocol(
            "too many refs in BOC cell".to_string(),
        ));
    }
    let expected_bytes = entry.bit_len.div_ceil(8);
    if data.len() != expected_bytes {
        return Err(CoreError::Protocol(
            "cell data length does not match bit length".to_string(),
        ));
    }
    let (cell_type, computed_mask) = if !entry.exotic {
        let mut mask = 0u8;
        for r in refs {
            mask |= r.level_mask.0;
        }
        (CellType::Ordinary, LevelMask(mask))
    } else {
        if entry.bit_len < 8 || data.is_empty() {
            return Err(CoreError::Protocol(
                "exotic cell shorter than tag".to_string(),
            ));
        }
        match data[0] {
            CELL_TAG_PRUNED_BRANCH => {
                if !refs.is_empty() {
                    return Err(CoreError::Protocol(
                        "PrunedBranch cell must not have refs".to_string(),
                    ));
                }
                if entry.bit_len < PRUNED_BRANCH_MIN_BITS || data.len() < 2 {
                    return Err(CoreError::Protocol(
                        "PrunedBranch cell is too short".to_string(),
                    ));
                }
                let mask = LevelMask(data[1]);
                if mask.0 > 0x07 {
                    return Err(CoreError::Protocol(
                        "PrunedBranch level mask out of range".to_string(),
                    ));
                }
                let lvl = mask.level();
                if !(1..=MAX_LEVEL).contains(&lvl) {
                    return Err(CoreError::Protocol(
                        "PrunedBranch level must be in 1..=3".to_string(),
                    ));
                }
                let expected_hashes = mask
                    .apply(lvl - 1)
                    .hash_index()
                    .checked_add(1)
                    .ok_or_else(|| CoreError::Protocol("PrunedBranch hash count overflow".to_string()))?;
                let expected_bits = expected_hashes
                    .checked_mul(256 + 16)
                    .and_then(|v| v.checked_add(16))
                    .ok_or_else(|| CoreError::Protocol("PrunedBranch bit length overflow".to_string()))?;
                if entry.bit_len != expected_bits {
                    return Err(CoreError::Protocol(format!(
                        "PrunedBranch bit length mismatch: expected {expected_bits}, got {}",
                        entry.bit_len
                    )));
                }
                (CellType::PrunedBranch, mask)
            }
            CELL_TAG_LIBRARY => {
                if !refs.is_empty() || entry.bit_len != LIBRARY_BITS {
                    return Err(CoreError::Protocol(
                        "invalid Library cell descriptor".to_string(),
                    ));
                }
                (CellType::Library, LevelMask(0))
            }
            CELL_TAG_MERKLE_PROOF => {
                if refs.len() != 1 || entry.bit_len != MERKLE_PROOF_BITS {
                    return Err(CoreError::Protocol(
                        "invalid MerkleProof cell descriptor".to_string(),
                    ));
                }
                if data.len() < 35 {
                    return Err(CoreError::Protocol(
                        "truncated MerkleProof cell".to_string(),
                    ));
                }
                let child_hash = refs[0].hash(0);
                if data[1..33] != child_hash[..] {
                    return Err(CoreError::Protocol(
                        "MerkleProof hash does not match reference".to_string(),
                    ));
                }
                let stored_depth = u16::from_be_bytes([data[33], data[34]]);
                if stored_depth != refs[0].depth(0) {
                    return Err(CoreError::Protocol(
                        "MerkleProof depth does not match reference".to_string(),
                    ));
                }
                let computed = LevelMask(refs[0].level_mask.0 >> 1);
                (CellType::MerkleProof, computed)
            }
            CELL_TAG_MERKLE_UPDATE => {
                if refs.len() != 2 || entry.bit_len != MERKLE_UPDATE_BITS {
                    return Err(CoreError::Protocol(
                        "invalid MerkleUpdate cell descriptor".to_string(),
                    ));
                }
                if data.len() < 69 {
                    return Err(CoreError::Protocol(
                        "truncated MerkleUpdate cell".to_string(),
                    ));
                }
                let old_hash = refs[0].hash(0);
                let new_hash = refs[1].hash(0);
                if data[1..33] != old_hash[..] {
                    return Err(CoreError::Protocol(
                        "MerkleUpdate old hash does not match reference".to_string(),
                    ));
                }
                if data[33..65] != new_hash[..] {
                    return Err(CoreError::Protocol(
                        "MerkleUpdate new hash does not match reference".to_string(),
                    ));
                }
                let old_depth = u16::from_be_bytes([data[65], data[66]]);
                let new_depth = u16::from_be_bytes([data[67], data[68]]);
                if old_depth != refs[0].depth(0) || new_depth != refs[1].depth(0) {
                    return Err(CoreError::Protocol(
                        "MerkleUpdate depth does not match reference".to_string(),
                    ));
                }
                let computed = LevelMask((refs[0].level_mask.0 | refs[1].level_mask.0) >> 1);
                (CellType::MerkleUpdate, computed)
            }
            other => {
                return Err(CoreError::Protocol(format!(
                    "invalid exotic cell type tag {other}"
                )));
            }
        }
    };
    if computed_mask.0 > 0x07 {
        return Err(CoreError::Protocol(
            "computed level mask out of range".to_string(),
        ));
    }
    if computed_mask.0 != entry.d1_level_mask {
        return Err(CoreError::Protocol(format!(
            "cell d1 level mask mismatch: descriptor has {}, computed {}",
            entry.d1_level_mask, computed_mask.0
        )));
    }

    if cell_type == CellType::PrunedBranch {
        let n = computed_mask.hash_index();
        if data.len() != 2 + 34 * n {
            return Err(CoreError::Protocol(
                "PrunedBranch data length mismatch".to_string(),
            ));
        }
        if n > 3 {
            return Err(CoreError::Protocol(
                "PrunedBranch hash count overflow".to_string(),
            ));
        }
        let mut pruned_hashes = [[0u8; 32]; 3];
        let mut pruned_depths = [0u16; 3];
        let mut off = 2usize;
        for slot in pruned_hashes.iter_mut().take(n) {
            slot.copy_from_slice(&data[off..off + 32]);
            off += 32;
        }
        for slot in pruned_depths.iter_mut().take(n) {
            let d = u16::from_be_bytes([data[off], data[off + 1]]);
            if d > MAX_TREE_DEPTH {
                return Err(CoreError::Protocol(
                    "PrunedBranch stored depth exceeds max depth".to_string(),
                ));
            }
            *slot = d;
            off += 2;
        }
        let d1 = (refs_count as u8) | 0x08 | ((computed_mask.0 & 0x07) << 5);
        let mut hasher = Sha256::new();
        hasher.update([d1, entry.d2]);
        hasher.update(data);
        let representation_hash: [u8; 32] = hasher.finalize().into();
        return Ok(ComputedCellMeta {
            cell_type,
            level_mask: computed_mask,
            hash0: representation_hash,
            extra_hashes: None,
            depths: [0u16; 4],
            pruned: Some(Arc::new(PrunedMeta {
                hashes: pruned_hashes,
                depths: pruned_depths,
                count: n as u8,
            })),
        });
    }

    let total_hash_count = computed_mask.hash_index() + 1;
    let mut hash0 = [0u8; 32];
    let mut extra_hashes: Option<[[u8; 32]; 3]> = None;
    let mut depths = [0u16; 4];
    let mut hash_count = 0usize;
    let is_merkle = matches!(
        cell_type,
        CellType::MerkleProof | CellType::MerkleUpdate
    );
    let exotic_bit = if entry.exotic { 0x08u8 } else { 0u8 };
    for level_index in 0..=computed_mask.level() {
        if !computed_mask.is_significant(level_index) {
            continue;
        }
        let effective = computed_mask.apply(level_index);
        let d1 = (refs_count as u8) | exotic_bit | ((effective.0 & 0x07) << 5);
        let mut hasher = Sha256::new();
        hasher.update([d1, entry.d2]);
        if level_index == 0 {
            hasher.update(data);
        } else {
            if hash_count == 0 {
                return Err(CoreError::Protocol(
                    "missing previous level hash".to_string(),
                ));
            }
            let previous = if hash_count == 1 {
                hash0
            } else {
                extra_hashes
                    .as_ref()
                    .and_then(|extra| extra.get(hash_count - 2).copied())
                    .unwrap_or(hash0)
            };
            hasher.update(previous);
        }
        let child_lvl = if is_merkle {
            level_index + 1
        } else {
            level_index
        };
        if child_lvl > MAX_LEVEL {
            return Err(CoreError::Protocol(
                "cell hash level out of range".to_string(),
            ));
        }
        let mut max_child_depth = 0u16;
        for child in refs {
            let child_depth = child.depth(child_lvl);
            if child_depth > max_child_depth {
                max_child_depth = child_depth;
            }
            hasher.update(child_depth.to_be_bytes());
        }
        let depth = if refs.is_empty() {
            0u16
        } else {
            let depth = max_child_depth
                .checked_add(1)
                .ok_or_else(|| CoreError::Protocol("cell depth overflow".to_string()))?;
            if depth > MAX_TREE_DEPTH {
                return Err(CoreError::Protocol(
                    "cell depth exceeds maximum 1024".to_string(),
                ));
            }
            depth
        };
        for child in refs {
            hasher.update(child.hash(child_lvl));
        }
        if hash_count >= 4 {
            return Err(CoreError::Protocol(
                "cell hash count overflow".to_string(),
            ));
        }
        let digest: [u8; 32] = hasher.finalize().into();
        if hash_count == 0 {
            hash0 = digest;
        } else {
            let extra = extra_hashes.get_or_insert([[0u8; 32]; 3]);
            let Some(slot) = extra.get_mut(hash_count - 1) else {
                return Err(CoreError::Protocol(
                    "cell hash count overflow".to_string(),
                ));
            };
            *slot = digest;
        }
        depths[hash_count] = depth;
        hash_count += 1;
    }
    if hash_count != total_hash_count {
        return Err(CoreError::Protocol(
            "cell hash count mismatch".to_string(),
        ));
    }

    Ok(ComputedCellMeta {
        cell_type,
        level_mask: computed_mask,
        hash0,
        extra_hashes: extra_hashes.map(Arc::new),
        depths,
        pruned: None,
    })
}

pub fn unwrap_merkle_proof<'a>(
    cell: &'a ProofCell,
    expected_hash: &[u8; 32],
) -> CoreResult<&'a ProofCell> {
    if cell.cell_type() != CellType::MerkleProof {
        return Err(CoreError::Protocol(
            "cell is not a MerkleProof".to_string(),
        ));
    }
    if cell.level() != 0 {
        return Err(CoreError::Protocol(
            "MerkleProof cell level must be zero".to_string(),
        ));
    }
    let data = cell.data();
    if cell.bit_len() != MERKLE_PROOF_BITS || data.len() < 35 {
        return Err(CoreError::Protocol(
            "invalid MerkleProof cell length".to_string(),
        ));
    }
    if data[1..33] != expected_hash[..] {
        return Err(CoreError::Protocol(
            "MerkleProof virtual hash mismatch".to_string(),
        ));
    }
    let child = cell.refs().first().ok_or_else(|| {
        CoreError::Protocol("MerkleProof cell has no reference".to_string())
    })?;
    if child.hash(0) != *expected_hash {
        return Err(CoreError::Protocol(
            "MerkleProof child hash mismatch".to_string(),
        ));
    }
    let stored_depth = u16::from_be_bytes([data[33], data[34]]);
    if child.depth(0) != stored_depth {
        return Err(CoreError::Protocol(
            "MerkleProof child depth mismatch".to_string(),
        ));
    }
    Ok(child)
}

#[derive(Clone, Debug)]
pub struct ProofSlice<'a> {
    cell: &'a ProofCell,
    bit_pos: usize,
    ref_pos: usize,
}

impl<'a> ProofSlice<'a> {
    pub fn new(cell: &'a ProofCell) -> CoreResult<Self> {
        match cell.cell_type() {
            CellType::PrunedBranch | CellType::Library => Err(CoreError::Protocol(
                "cannot parse pruned branch or library cell slice".to_string(),
            )),
            _ => Ok(Self {
                cell,
                bit_pos: 0,
                ref_pos: 0,
            }),
        }
    }

    pub fn remaining_bits(&self) -> usize {
        self.cell.bit_len.saturating_sub(self.bit_pos)
    }

    pub fn remaining_refs(&self) -> usize {
        self.cell.refs.len().saturating_sub(self.ref_pos)
    }

    fn read_bit(&mut self) -> CoreResult<u8> {
        if self.bit_pos >= self.cell.bit_len {
            return Err(CoreError::Protocol(
                "cell slice bit underflow".to_string(),
            ));
        }
        let byte = self.cell.data()[self.bit_pos / 8];
        let bit = (byte >> (7 - (self.bit_pos % 8))) & 1;
        self.bit_pos += 1;
        Ok(bit)
    }

    pub fn read_bool(&mut self) -> CoreResult<bool> {
        Ok(self.read_bit()? != 0)
    }

    pub fn read_uint(&mut self, bits: usize) -> CoreResult<u128> {
        if bits > 128 {
            return Err(CoreError::Protocol(
                "read_uint supports at most 128 bits".to_string(),
            ));
        }
        if self.remaining_bits() < bits {
            return Err(CoreError::Protocol(
                "cell slice bit underflow".to_string(),
            ));
        }
        if bits == 0 {
            return Ok(0);
        }
        let end = self
            .bit_pos
            .checked_add(bits)
            .ok_or_else(|| CoreError::Protocol("cell slice offset overflow".to_string()))?;
        let data = self.cell.data();
        let mut pos = self.bit_pos;
        let mut remaining = bits;
        let mut value: u128 = 0;
        let bit_off = pos & 7;
        if bit_off != 0 {
            let take = remaining.min(8 - bit_off);
            let byte = data
                .get(pos >> 3)
                .copied()
                .ok_or_else(|| CoreError::Protocol("cell slice bit underflow".to_string()))?;
            let shift = 8 - bit_off - take;
            value = u128::from((byte >> shift) & ((1u8 << take) - 1));
            remaining -= take;
            pos += take;
        }
        while remaining >= 8 {
            let byte = data
                .get(pos >> 3)
                .copied()
                .ok_or_else(|| CoreError::Protocol("cell slice bit underflow".to_string()))?;
            value = (value << 8) | u128::from(byte);
            remaining -= 8;
            pos += 8;
        }
        if remaining > 0 {
            let byte = data
                .get(pos >> 3)
                .copied()
                .ok_or_else(|| CoreError::Protocol("cell slice bit underflow".to_string()))?;
            value = (value << remaining) | u128::from(byte >> (8 - remaining));
        }
        self.bit_pos = end;
        Ok(value)
    }

    pub fn read_u8(&mut self) -> CoreResult<u8> {
        Ok(self.read_uint(8)? as u8)
    }

    pub fn read_u16(&mut self) -> CoreResult<u16> {
        Ok(self.read_uint(16)? as u16)
    }

    pub fn read_u32(&mut self) -> CoreResult<u32> {
        Ok(self.read_uint(32)? as u32)
    }

    pub fn read_i32(&mut self) -> CoreResult<i32> {
        Ok(self.read_u32()? as i32)
    }

    pub fn read_u64(&mut self) -> CoreResult<u64> {
        Ok(self.read_uint(64)? as u64)
    }

    pub fn read_i64(&mut self) -> CoreResult<i64> {
        Ok(self.read_u64()? as i64)
    }

    pub fn read_bits_256(&mut self) -> CoreResult<[u8; 32]> {
        if self.remaining_bits() < 256 {
            return Err(CoreError::Protocol(
                "cell slice bit underflow".to_string(),
            ));
        }
        let data = self.cell.data();
        let mut out = [0u8; 32];
        let start = self.bit_pos >> 3;
        let bit_off = self.bit_pos & 7;
        if bit_off == 0 {
            let src = data
                .get(start..start + 32)
                .ok_or_else(|| CoreError::Protocol("cell slice bit underflow".to_string()))?;
            out.copy_from_slice(src);
        } else {
            let src = data
                .get(start..start + 33)
                .ok_or_else(|| CoreError::Protocol("cell slice bit underflow".to_string()))?;
            let shift = bit_off;
            for i in 0..32 {
                out[i] = (src[i] << shift) | (src[i + 1] >> (8 - shift));
            }
        }
        self.bit_pos += 256;
        Ok(out)
    }

    pub fn skip_bits(&mut self, bits: usize) -> CoreResult<()> {
        if self.remaining_bits() < bits {
            return Err(CoreError::Protocol(
                "cell slice bit underflow".to_string(),
            ));
        }
        self.bit_pos = self
            .bit_pos
            .checked_add(bits)
            .ok_or_else(|| CoreError::Protocol("cell slice offset overflow".to_string()))?;
        Ok(())
    }

    pub fn read_var_uint_bounded(
        &mut self,
        n_bytes_bits: usize,
        max_len: usize,
    ) -> CoreResult<u128> {
        if n_bytes_bits > 8 {
            return Err(CoreError::Protocol(
                "varuint length prefix too wide".to_string(),
            ));
        }
        let len = self.read_uint(n_bytes_bits)?;
        let byte_len = usize::try_from(len)
            .map_err(|_| CoreError::Protocol("varuint length overflow".to_string()))?;
        if byte_len >= max_len {
            return Err(CoreError::Protocol(format!(
                "varuint byte length {byte_len} exceeds bound {max_len}"
            )));
        }
        let total_bits = byte_len
            .checked_mul(8)
            .ok_or_else(|| CoreError::Protocol("varuint length overflow".to_string()))?;
        if total_bits > 128 {
            return Err(CoreError::Protocol("varuint value overflow".to_string()));
        }
        self.read_uint(total_bits)
    }

    pub fn read_var_uint(&mut self, n_bytes_bits: usize) -> CoreResult<u128> {
        self.read_var_uint_bounded(n_bytes_bits, 16)
    }

    pub fn read_grams(&mut self) -> CoreResult<u128> {
        self.read_var_uint(4)
    }

    pub fn skip_currency_collection(&mut self) -> CoreResult<()> {
        let _grams = self.read_grams()?;
        let other_present = self.read_bool()?;
        if other_present {
            let _ = self.load_ref()?;
        }
        Ok(())
    }

    pub fn load_ref(&mut self) -> CoreResult<&'a ProofCell> {
        if self.ref_pos >= self.cell.refs.len() {
            return Err(CoreError::Protocol(
                "cell slice ref underflow".to_string(),
            ));
        }
        let cell = &self.cell.refs[self.ref_pos];
        self.ref_pos += 1;
        Ok(cell)
    }

    pub fn load_maybe_ref(&mut self) -> CoreResult<Option<&'a ProofCell>> {
        if self.read_bool()? {
            Ok(Some(self.load_ref()?))
        } else {
            Ok(None)
        }
    }

    pub fn load_ref_slice(&mut self) -> CoreResult<ProofSlice<'a>> {
        let cell = self.load_ref()?;
        ProofSlice::new(cell)
    }
}

fn bits_for_le(m: usize) -> usize {
    if m == 0 {
        0
    } else {
        usize::BITS as usize - m.leading_zeros() as usize
    }
}

pub fn read_hm_label(slice: &mut ProofSlice<'_>, m: usize) -> CoreResult<(Vec<bool>, usize)> {
    let first = slice.read_bool()?;
    if !first {
        // hml_short$0 len:(Unary ~n) s:(n * Bit)
        let mut n = 0usize;
        loop {
            let bit = slice.read_bool()?;
            if !bit {
                break;
            }
            n = n
                .checked_add(1)
                .ok_or_else(|| CoreError::Protocol("hm label length overflow".to_string()))?;
            if n > m {
                return Err(CoreError::Protocol(
                    "hm label length exceeds remaining key bits".to_string(),
                ));
            }
        }
        let mut label = Vec::with_capacity(n);
        for _ in 0..n {
            label.push(slice.read_bool()?);
        }
        Ok((label, n))
    } else {
        let second = slice.read_bool()?;
        if !second {
            // hml_long$10 n:(#<= m) s:(n * Bit)
            let n_bits = bits_for_le(m);
            let n = usize::try_from(slice.read_uint(n_bits)?).map_err(|_| {
                CoreError::Protocol("hm label length conversion overflow".to_string())
            })?;
            if n > m {
                return Err(CoreError::Protocol(
                    "hm label length exceeds remaining key bits".to_string(),
                ));
            }
            let mut label = Vec::with_capacity(n);
            for _ in 0..n {
                label.push(slice.read_bool()?);
            }
            Ok((label, n))
        } else {
            // hml_same$11 v:Bit n:(#<= m)
            let v = slice.read_bool()?;
            let n_bits = bits_for_le(m);
            let n = usize::try_from(slice.read_uint(n_bits)?).map_err(|_| {
                CoreError::Protocol("hm label length conversion overflow".to_string())
            })?;
            if n > m {
                return Err(CoreError::Protocol(
                    "hm label length exceeds remaining key bits".to_string(),
                ));
            }
            Ok((vec![v; n], n))
        }
    }
}

fn key_bit(key_bits: &[u8], pos: usize) -> bool {
    let byte = key_bits[pos / 8];
    ((byte >> (7 - (pos % 8))) & 1) != 0
}

fn hashmap_lookup_impl<'a>(
    root: &'a ProofCell,
    key_bits: &[u8],
    key_len: usize,
    augmented: bool,
) -> CoreResult<Option<ProofSlice<'a>>> {
    let total_bits = key_bits
        .len()
        .checked_mul(8)
        .ok_or_else(|| CoreError::Protocol("hashmap key length overflow".to_string()))?;
    if key_len > total_bits {
        return Err(CoreError::Protocol(
            "hashmap key length exceeds key bytes".to_string(),
        ));
    }
    let mut cell = root;
    let mut key_pos = 0usize;
    let mut remaining_key = key_len;
    loop {
        if cell.cell_type() != CellType::Ordinary {
            return Err(CoreError::Protocol(
                "hashmap node is not an ordinary cell".to_string(),
            ));
        }
        let mut slice = ProofSlice::new(cell)?;
        let (label, len) = read_hm_label(&mut slice, remaining_key)?;
        for (i, label_bit) in label.iter().enumerate() {
            let pos = key_pos
                .checked_add(i)
                .ok_or_else(|| CoreError::Protocol("hashmap key offset overflow".to_string()))?;
            if key_bit(key_bits, pos) != *label_bit {
                return Ok(None);
            }
        }
        key_pos = key_pos
            .checked_add(len)
            .ok_or_else(|| CoreError::Protocol("hashmap key offset overflow".to_string()))?;
        remaining_key -= len;
        if remaining_key == 0 {
            return Ok(Some(slice));
        }
        if augmented {
            if !(2..=3).contains(&slice.remaining_refs()) {
                return Err(CoreError::Protocol(
                    "augmented hashmap fork must have two or three references".to_string(),
                ));
            }
        } else if slice.remaining_refs() != 2 {
            return Err(CoreError::Protocol(
                "hashmap fork must have exactly two references".to_string(),
            ));
        }
        let left = slice.load_ref()?;
        let right = slice.load_ref()?;
        let bit = key_bit(key_bits, key_pos);
        key_pos = key_pos
            .checked_add(1)
            .ok_or_else(|| CoreError::Protocol("hashmap key offset overflow".to_string()))?;
        remaining_key -= 1;
        cell = if bit { right } else { left };
    }
}

pub fn hashmap_lookup<'a>(
    root: &'a ProofCell,
    key_bits: &[u8],
    key_len: usize,
) -> CoreResult<Option<ProofSlice<'a>>> {
    hashmap_lookup_impl(root, key_bits, key_len, false)
}

pub fn hashmap_aug_lookup<'a>(
    root: &'a ProofCell,
    key_bits: &[u8],
    key_len: usize,
) -> CoreResult<Option<ProofSlice<'a>>> {
    hashmap_lookup_impl(root, key_bits, key_len, true)
}

/// Lookup into a `ShardAccounts = HashmapAugE 256 ShardAccount DepthBalanceInfo`
/// tree. Every fork node's `DepthBalanceInfo` extra is validated and must be
/// fully consumed.
fn shard_accounts_lookup<'a>(
    root: &'a ProofCell,
    key_bits: &[u8],
    key_len: usize,
) -> CoreResult<Option<ProofSlice<'a>>> {
    let total_bits = key_bits
        .len()
        .checked_mul(8)
        .ok_or_else(|| CoreError::Protocol("hashmap key length overflow".to_string()))?;
    if key_len > total_bits {
        return Err(CoreError::Protocol(
            "hashmap key length exceeds key bytes".to_string(),
        ));
    }
    let mut cell = root;
    let mut key_pos = 0usize;
    let mut remaining_key = key_len;
    loop {
        if cell.cell_type() != CellType::Ordinary {
            return Err(CoreError::Protocol(
                "ShardAccounts node is not an ordinary cell".to_string(),
            ));
        }
        let mut slice = ProofSlice::new(cell)?;
        let (label, len) = read_hm_label(&mut slice, remaining_key)?;
        for (i, label_bit) in label.iter().enumerate() {
            let pos = key_pos
                .checked_add(i)
                .ok_or_else(|| CoreError::Protocol("hashmap key offset overflow".to_string()))?;
            if key_bit(key_bits, pos) != *label_bit {
                return Ok(None);
            }
        }
        key_pos = key_pos
            .checked_add(len)
            .ok_or_else(|| CoreError::Protocol("hashmap key offset overflow".to_string()))?;
        remaining_key -= len;
        if remaining_key == 0 {
            return Ok(Some(slice));
        }
        if !(2..=3).contains(&slice.remaining_refs()) {
            return Err(CoreError::Protocol(
                "ShardAccounts fork must have two or three references".to_string(),
            ));
        }
        let left = slice.load_ref()?;
        let right = slice.load_ref()?;
        // Fork extra: DepthBalanceInfo = split_depth:(#<= 30) balance:CurrencyCollection
        let split_depth = slice.read_uint(5)?;
        if split_depth > 30 {
            return Err(CoreError::Protocol(
                "invalid split_depth in ShardAccounts fork".to_string(),
            ));
        }
        let _grams = slice.read_grams()?;
        let other_present = slice.read_bool()?;
        if other_present {
            let _ = slice.load_ref()?;
        }
        if slice.remaining_bits() != 0 || slice.remaining_refs() != 0 {
            return Err(CoreError::Protocol(
                "unexpected trailing data in ShardAccounts fork".to_string(),
            ));
        }
        let bit = key_bit(key_bits, key_pos);
        key_pos = key_pos
            .checked_add(1)
            .ok_or_else(|| CoreError::Protocol("hashmap key offset overflow".to_string()))?;
        remaining_key -= 1;
        cell = if bit { right } else { left };
    }
}

pub fn shard_contains_address(shard: i64, account_hash: &[u8; 32]) -> bool {
    let s = shard as u64;
    if s == 0 {
        return false;
    }
    let lower = s.isolate_lowest_one();
    let mask = !lower.wrapping_mul(2).wrapping_sub(1);
    let addr_prefix = u64::from_be_bytes([
        account_hash[0],
        account_hash[1],
        account_hash[2],
        account_hash[3],
        account_hash[4],
        account_hash[5],
        account_hash[6],
        account_hash[7],
    ]);
    ((addr_prefix ^ s) & mask) == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountStatusKind {
    Uninit,
    Frozen,
    Active,
    NonExist,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedAccountState {
    Absent,
    Present {
        last_trans_lt: u64,
        last_trans_hash: [u8; 32],
        balance_nano: u128,
        status: AccountStatusKind,
    },
}

pub fn verify_and_extract_account_state(
    mc_block: &BlockIdExt,
    raw: &AccountStateRaw,
    account: &TonAddress,
) -> CoreResult<VerifiedAccountState> {
    if mc_block.workchain != -1 || mc_block.shard != i64::MIN || mc_block.seqno < 0 {
        return Err(CoreError::Protocol(
            "mc_block must identify a masterchain block (workchain -1, shard i64::MIN, seqno >= 0)"
                .to_string(),
        ));
    }
    if raw.id != *mc_block {
        return Err(CoreError::Protocol(
            "AccountState id does not match masterchain block".to_string(),
        ));
    }
    if raw.shardblk.seqno < 0 {
        return Err(CoreError::Protocol(
            "shardblk seqno must be non-negative".to_string(),
        ));
    }
    let mut mc_state_global_id: Option<i32> = None;
    let target_block_root_hash = if account.workchain != -1 {
        if raw.shardblk.workchain != account.workchain as i32 {
            return Err(CoreError::Protocol(
                "shardblk workchain does not match account workchain".to_string(),
            ));
        }
        if !shard_contains_address(raw.shardblk.shard, &account.hash) {
            return Err(CoreError::Protocol(
                "shardblk shard does not contain account address".to_string(),
            ));
        }
        let gid = with_verified_state_proof(
            &raw.shard_proof,
            &mc_block.root_hash,
            |block_global_id, mc_state| {
                let parts = parse_shard_state_unsplit(mc_state)?;
                verify_shard_state_identity(&parts, mc_block, block_global_id)?;
                verify_shard_descr_for_account(&parts, raw, account)?;
                Ok(parts.global_id)
            },
        )?;
        mc_state_global_id = Some(gid);
        raw.shardblk.root_hash
    } else {
        if raw.shardblk != *mc_block {
            return Err(CoreError::Protocol(
                "masterchain account shardblk must equal masterchain block".to_string(),
            ));
        }
        mc_block.root_hash
    };

    with_verified_state_proof(
        &raw.proof,
        &target_block_root_hash,
        |block_global_id, state| {
            let parts = parse_shard_state_unsplit(state)?;
            let expected_block = if account.workchain != -1 {
                &raw.shardblk
            } else {
                mc_block
            };
            verify_shard_state_identity(&parts, expected_block, block_global_id)?;
            if let Some(mc_gid) = mc_state_global_id {
                if parts.global_id != mc_gid {
                    return Err(CoreError::Protocol(
                        "shard state global_id does not match masterchain state global_id"
                            .to_string(),
                    ));
                }
            }
            extract_account_state(&parts, raw, account)
        },
    )
}

fn with_verified_state_proof<T>(
    proof_boc: &[u8],
    target_root_hash: &[u8; 32],
    f: impl FnOnce(i32, &ProofCell) -> CoreResult<T>,
) -> CoreResult<T> {
    let roots = ProofCell::from_boc(proof_boc)?;
    if roots.len() != 2 {
        return Err(CoreError::Protocol(format!(
            "expected exactly 2 proof roots, got {}",
            roots.len()
        )));
    }
    let block = unwrap_merkle_proof(&roots[0], target_root_hash)?;
    let (block_global_id, new_state_hash) = block_state_update_hash(block)?;
    let state = unwrap_merkle_proof(&roots[1], &new_state_hash)?;
    f(block_global_id, state)
}

fn block_state_update_hash(block: &ProofCell) -> CoreResult<(i32, [u8; 32])> {
    if block.cell_type() != CellType::Ordinary {
        return Err(CoreError::Protocol(
            "block cell must be an ordinary cell".to_string(),
        ));
    }
    let mut slice = ProofSlice::new(block)?;
    let tag = slice.read_u32()?;
    if tag != 0x11ef_55aa {
        return Err(CoreError::Protocol(
            "invalid block cell tag".to_string(),
        ));
    }
    let block_global_id = slice.read_u32()? as i32;
    let _info = slice.load_ref()?;
    let _value_flow = slice.load_ref()?;
    let state_update = slice.load_ref()?;
    let _extra = slice.load_ref()?;
    if slice.remaining_bits() != 0 || slice.remaining_refs() != 0 {
        return Err(CoreError::Protocol(
            "unexpected trailing data in block cell".to_string(),
        ));
    }
    match state_update.cell_type() {
        CellType::MerkleUpdate => {
            let data = state_update.data();
            if data.len() < 69 {
                return Err(CoreError::Protocol(
                    "truncated MerkleUpdate state_update".to_string(),
                ));
            }
            let mut new_state_hash = [0u8; 32];
            new_state_hash.copy_from_slice(&data[33..65]);
            Ok((block_global_id, new_state_hash))
        }
        CellType::Ordinary => {
            // GV19 compact Merkle update: an ordinary cell carrying the
            // 552-bit MerkleUpdate descriptor plus its old/new refs.
            if state_update.bit_len() != MERKLE_UPDATE_BITS || state_update.refs().len() != 2 {
                return Err(CoreError::Protocol(
                    "invalid CompactMerkleUpdate state_update shape".to_string(),
                ));
            }
            let data = state_update.data();
            if data.len() < 69 {
                return Err(CoreError::Protocol(
                    "truncated CompactMerkleUpdate state_update".to_string(),
                ));
            }
            if data[0] != 0x04 {
                return Err(CoreError::Protocol(
                    "invalid CompactMerkleUpdate tag".to_string(),
                ));
            }
            let old_depth = u16::from_be_bytes([data[65], data[66]]);
            let new_depth = u16::from_be_bytes([data[67], data[68]]);
            if old_depth > MAX_TREE_DEPTH || new_depth > MAX_TREE_DEPTH {
                return Err(CoreError::Protocol(
                    "CompactMerkleUpdate depth exceeds maximum 1024".to_string(),
                ));
            }
            let mut new_state_hash = [0u8; 32];
            new_state_hash.copy_from_slice(&data[33..65]);
            let new_ref = state_update.refs().get(1).ok_or_else(|| {
                CoreError::Protocol("CompactMerkleUpdate missing new_state ref".to_string())
            })?;
            match new_ref.cell_type() {
                CellType::MerkleProof => {
                    let rdata = new_ref.data();
                    if new_ref.bit_len() != MERKLE_PROOF_BITS || rdata.len() < 35 {
                        return Err(CoreError::Protocol(
                            "invalid CompactMerkleUpdate MerkleProof reference".to_string(),
                        ));
                    }
                    if rdata[1..33] != new_state_hash[..] {
                        return Err(CoreError::Protocol(
                            "CompactMerkleUpdate MerkleProof hash mismatch".to_string(),
                        ));
                    }
                    let proof_depth = u16::from_be_bytes([rdata[33], rdata[34]]);
                    if proof_depth != new_depth {
                        return Err(CoreError::Protocol(
                            "CompactMerkleUpdate MerkleProof depth mismatch".to_string(),
                        ));
                    }
                }
                CellType::PrunedBranch => {}
                other => {
                    return Err(CoreError::Protocol(format!(
                        "invalid CompactMerkleUpdate new_state reference type {other:?}"
                    )));
                }
            }
            Ok((block_global_id, new_state_hash))
        }
        other => Err(CoreError::Protocol(format!(
            "block state_update has unsupported cell type {other:?}"
        ))),
    }
}

struct ShardStateParts<'a> {
    global_id: i32,
    workchain_id: i32,
    shard_id: i64,
    seq_no: u32,
    accounts: &'a ProofCell,
    custom: Option<&'a ProofCell>,
}

fn verify_shard_state_identity(
    parts: &ShardStateParts<'_>,
    expected_block: &BlockIdExt,
    block_global_id: i32,
) -> CoreResult<()> {
    if parts.global_id != block_global_id {
        return Err(CoreError::Protocol(format!(
            "ShardStateUnsplit global_id {} does not match block global_id {}",
            parts.global_id, block_global_id
        )));
    }
    if parts.workchain_id != expected_block.workchain {
        return Err(CoreError::Protocol(format!(
            "ShardStateUnsplit workchain {} does not match block workchain {}",
            parts.workchain_id, expected_block.workchain
        )));
    }
    if parts.shard_id != expected_block.shard {
        return Err(CoreError::Protocol(format!(
            "ShardStateUnsplit shard {} does not match block shard {}",
            parts.shard_id, expected_block.shard
        )));
    }
    let expected_seq_no = u32::try_from(expected_block.seqno).map_err(|_| {
        CoreError::Protocol(format!(
            "block seqno {} is out of u32 range",
            expected_block.seqno
        ))
    })?;
    if parts.seq_no != expected_seq_no {
        return Err(CoreError::Protocol(format!(
            "ShardStateUnsplit seq_no {} does not match block seqno {}",
            parts.seq_no, expected_block.seqno
        )));
    }
    Ok(())
}

fn parse_shard_state_unsplit<'a>(cell: &'a ProofCell) -> CoreResult<ShardStateParts<'a>> {
    if cell.cell_type() != CellType::Ordinary {
        return Err(CoreError::Protocol(
            "ShardStateUnsplit must be an ordinary cell".to_string(),
        ));
    }
    let mut slice = ProofSlice::new(cell)?;
    if slice.read_u32()? != 0x9023_afe2 {
        return Err(CoreError::Protocol(
            "invalid ShardStateUnsplit tag".to_string(),
        ));
    }
    let global_id = slice.read_u32()? as i32;
    // ShardIdent: shard_ident$00 shard_pfx_bits:(#<= 60) workchain_id:int32 shard_prefix:uint64
    if slice.read_uint(2)? != 0 {
        return Err(CoreError::Protocol(
            "invalid ShardIdent tag".to_string(),
        ));
    }
    let pfx_bits = u32::try_from(slice.read_uint(6)?)
        .map_err(|_| CoreError::Protocol("invalid ShardIdent shard_pfx_bits".to_string()))?;
    if pfx_bits > 60 {
        return Err(CoreError::Protocol(
            "invalid ShardIdent shard_pfx_bits".to_string(),
        ));
    }
    let workchain_id = slice.read_u32()? as i32;
    let shard_prefix = slice.read_u64()?;
    if pfx_bits == 0 {
        if shard_prefix != 0 {
            return Err(CoreError::Protocol(
                "non-canonical ShardIdent shard_prefix for zero prefix bits".to_string(),
            ));
        }
    } else {
        let low_mask = (1u64 << (64 - pfx_bits)) - 1;
        if (shard_prefix & low_mask) != 0 {
            return Err(CoreError::Protocol(
                "non-canonical ShardIdent shard_prefix".to_string(),
            ));
        }
    }
    let shard_id = (shard_prefix | (1u64 << (63 - pfx_bits))) as i64;
    let seq_no = slice.read_u32()?;
    slice.skip_bits(32)?; // vert_seq_no
    slice.skip_bits(32)?; // gen_utime
    slice.skip_bits(64)?; // gen_lt
    slice.skip_bits(32)?; // min_ref_mc_seqno
    let _out_msg_queue_info = slice.load_ref()?;
    let _before_split = slice.read_bool()?;
    let accounts = slice.load_ref()?;
    let _extra_ref = slice.load_ref()?;
    let custom_bit = slice.read_bool()?;
    let custom = if custom_bit {
        Some(slice.load_ref()?)
    } else {
        None
    };
    if slice.remaining_bits() != 0 || slice.remaining_refs() != 0 {
        return Err(CoreError::Protocol(
            "unexpected trailing data in ShardStateUnsplit".to_string(),
        ));
    }
    Ok(ShardStateParts {
        global_id,
        workchain_id,
        shard_id,
        seq_no,
        accounts,
        custom,
    })
}

fn parse_mc_state_extra_shard_hashes(cell: &ProofCell) -> CoreResult<Option<&ProofCell>> {
    if cell.cell_type() != CellType::Ordinary {
        return Err(CoreError::Protocol(
            "McStateExtra must be an ordinary cell".to_string(),
        ));
    }
    let mut slice = ProofSlice::new(cell)?;
    if slice.read_u16()? != 0xcc26 {
        return Err(CoreError::Protocol(
            "invalid McStateExtra tag".to_string(),
        ));
    }
    let present = slice.read_bool()?;
    if !present {
        return Ok(None);
    }
    Ok(Some(slice.load_ref()?))
}

fn verify_shard_descr_for_account(
    parts: &ShardStateParts<'_>,
    raw: &AccountStateRaw,
    account: &TonAddress,
) -> CoreResult<()> {
    let custom = parts.custom.ok_or_else(|| {
        CoreError::Protocol("masterchain state missing McStateExtra".to_string())
    })?;
    let shard_hashes_root = parse_mc_state_extra_shard_hashes(custom)?.ok_or_else(|| {
        CoreError::Protocol("ShardHashes absent in McStateExtra".to_string())
    })?;
    let workchain_key = (account.workchain as i32).to_be_bytes();
    let mut chain = hashmap_lookup(shard_hashes_root, &workchain_key, 32)?
        .ok_or_else(|| CoreError::Protocol("workchain not found in ShardHashes".to_string()))?;
    let bt_root = chain.load_ref()?;
    if chain.remaining_bits() != 0 || chain.remaining_refs() != 0 {
        return Err(CoreError::Protocol(
            "trailing data in ShardHashes leaf".to_string(),
        ));
    }
    verify_bin_tree_shard_descr(bt_root, account, &raw.shardblk)
}

fn verify_bin_tree_shard_descr(
    bt_root: &ProofCell,
    account: &TonAddress,
    shardblk: &BlockIdExt,
) -> CoreResult<()> {
    let mut node = bt_root;
    let mut prefix: u64 = 0;
    let mut depth: usize = 0;
    loop {
        if node.cell_type() != CellType::Ordinary {
            return Err(CoreError::Protocol(
                "BinTree node must be an ordinary cell".to_string(),
            ));
        }
        let mut slice = ProofSlice::new(node)?;
        let is_fork = slice.read_bool()?;
        if !is_fork {
            let shard_descr_tag = slice.read_uint(4)?;
            if shard_descr_tag != 0x0b && shard_descr_tag != 0x0a {
                return Err(CoreError::Protocol(
                    "invalid ShardDescr tag".to_string(),
                ));
            }
            let seq_no = slice.read_u32()?;
            let _reg_mc_seqno = slice.read_u32()?;
            let _start_lt = slice.read_u64()?;
            let _end_lt = slice.read_u64()?;
            let root_hash = slice.read_bits_256()?;
            let file_hash = slice.read_bits_256()?;
            let expected_shard_id = prefix | (1u64 << (63 - depth));
            if (expected_shard_id as i64) != shardblk.shard {
                return Err(CoreError::Protocol(
                    "BinTree leaf shard prefix mismatch".to_string(),
                ));
            }
            let expected_seq_no = u32::try_from(shardblk.seqno).map_err(|_| {
                CoreError::Protocol("ShardDescr expected seqno is negative".to_string())
            })?;
            if seq_no != expected_seq_no {
                return Err(CoreError::Protocol(
                    "ShardDescr seq_no mismatch".to_string(),
                ));
            }
            if root_hash != shardblk.root_hash {
                return Err(CoreError::Protocol(
                    "ShardDescr root_hash mismatch".to_string(),
                ));
            }
            if file_hash != shardblk.file_hash {
                return Err(CoreError::Protocol(
                    "ShardDescr file_hash mismatch".to_string(),
                ));
            }
            return Ok(());
        }
        if depth >= 60 {
            return Err(CoreError::Protocol(
                "BinTree depth exceeds 60".to_string(),
            ));
        }
        let bit = account_hash_bit(&account.hash, depth);
        if bit {
            prefix |= 1u64 << (63 - depth);
        }
        depth += 1;
        let left = slice.load_ref()?;
        let right = slice.load_ref()?;
        if slice.remaining_bits() != 0 || slice.remaining_refs() != 0 {
            return Err(CoreError::Protocol(
                "trailing data in BinTree fork".to_string(),
            ));
        }
        node = if bit { right } else { left };
    }
}

fn account_hash_bit(hash: &[u8; 32], pos: usize) -> bool {
    ((hash[pos / 8] >> (7 - (pos % 8))) & 1) != 0
}

fn extract_account_state(
    parts: &ShardStateParts<'_>,
    raw: &AccountStateRaw,
    account: &TonAddress,
) -> CoreResult<VerifiedAccountState> {
    let accounts_cell = parts.accounts;
    if accounts_cell.cell_type() != CellType::Ordinary {
        return Err(CoreError::Protocol(
            "ShardAccounts cell must be an ordinary cell".to_string(),
        ));
    }
    let mut accounts_slice = ProofSlice::new(accounts_cell)?;
    let present = accounts_slice.read_bool()?;
    if !present {
        if !raw.state.is_empty() {
            return Err(CoreError::Protocol(
                "non-empty account state supplied for empty ShardAccounts".to_string(),
            ));
        }
        return Ok(VerifiedAccountState::Absent);
    }
    let hashmap_root = accounts_slice.load_ref()?;
    let maybe_leaf = shard_accounts_lookup(hashmap_root, &account.hash, 256)?;
    let mut leaf = match maybe_leaf {
        Some(leaf) => leaf,
        None => {
            if !raw.state.is_empty() {
                return Err(CoreError::Protocol(
                    "non-empty account state supplied for absent account".to_string(),
                ));
            }
            return Ok(VerifiedAccountState::Absent);
        }
    };

    // Leaf extra: DepthBalanceInfo = split_depth:(#<= 30) balance:CurrencyCollection
    let split_depth = leaf.read_uint(5)?;
    if split_depth > 30 {
        return Err(CoreError::Protocol(
            "invalid split_depth in DepthBalanceInfo".to_string(),
        ));
    }
    let depth_balance_grams = leaf.read_grams()?;
    let other_present = leaf.read_bool()?;
    if other_present {
        let _ = leaf.load_ref()?;
    }

    // Leaf value: ShardAccount = account:^Account last_trans_hash:bits256 last_trans_lt:uint64
    let account_ref = leaf.load_ref()?;
    let last_trans_hash = leaf.read_bits_256()?;
    let last_trans_lt = leaf.read_uint(64)? as u64;
    if leaf.remaining_bits() != 0 || leaf.remaining_refs() != 0 {
        return Err(CoreError::Protocol(
            "unexpected trailing data in ShardAccount leaf".to_string(),
        ));
    }

    if raw.state.is_empty() {
        return Err(CoreError::Protocol(
            "missing account state BOC for present account".to_string(),
        ));
    }
    let state_roots = ProofCell::from_boc(&raw.state)?;
    if state_roots.len() != 1 {
        return Err(CoreError::Protocol(format!(
            "expected exactly 1 account state root, got {}",
            state_roots.len()
        )));
    }
    let state_root = &state_roots[0];
    if state_root.cell_type() != CellType::Ordinary {
        return Err(CoreError::Protocol(
            "account state cell must be ordinary".to_string(),
        ));
    }
    if state_root.representation_hash() != account_ref.hash(0) {
        return Err(CoreError::Protocol(
            "account state hash does not match ShardAccount reference".to_string(),
        ));
    }
    if state_root.depth(0) != account_ref.depth(0) {
        return Err(CoreError::Protocol(
            "account state depth does not match ShardAccount reference".to_string(),
        ));
    }

    let (status, acc_last_trans_lt, balance_nano) =
        parse_account_cell(state_root, account, split_depth)?;
    if balance_nano != depth_balance_grams {
        return Err(CoreError::Protocol(
            "account balance does not match DepthBalanceInfo".to_string(),
        ));
    }
    // TON consensus invariant (crypto/block/transaction.cpp:493):
    // ShardAccount.last_trans_lt is the start lt of the last transaction, while
    // AccountStorage.last_trans_lt is its end lt (tx.lt + outmsg_cnt + 1).
    if acc_last_trans_lt.max(1) <= last_trans_lt {
        return Err(CoreError::Protocol(
            "account storage last_trans_end_lt must exceed ShardAccount last_trans_lt".to_string(),
        ));
    }
    Ok(VerifiedAccountState::Present {
        last_trans_lt,
        last_trans_hash,
        balance_nano,
        status,
    })
}

fn parse_account_cell(
    root: &ProofCell,
    expected_account: &TonAddress,
    expected_split_depth: u128,
) -> CoreResult<(AccountStatusKind, u64, u128)> {
    let mut slice = ProofSlice::new(root)?;
    if !slice.read_bool()? {
        return Err(CoreError::Protocol(
            "expected account$1 tag".to_string(),
        ));
    }
    let (anycast_depth, addr_workchain, addr_hash) = read_account_msg_address_int(&mut slice)?;
    if addr_workchain != expected_account.workchain {
        return Err(CoreError::Protocol(
            "Account.addr workchain does not match requested account".to_string(),
        ));
    }
    if addr_hash != expected_account.hash {
        return Err(CoreError::Protocol(
            "Account.addr hash does not match requested account".to_string(),
        ));
    }
    if expected_split_depth != u128::from(anycast_depth.unwrap_or(0)) {
        return Err(CoreError::Protocol(
            "DepthBalanceInfo split_depth does not match Account.addr anycast depth".to_string(),
        ));
    }
    skip_storage_info(&mut slice)?;

    // AccountStorage: last_trans_lt:uint64 balance:CurrencyCollection state:AccountState
    let acc_last_trans_lt = slice.read_u64()?;
    let balance_nano = slice.read_grams()?;
    let other_present = slice.read_bool()?;
    if other_present {
        let _ = slice.load_ref()?;
    }
    let status = if slice.read_bool()? {
        // account_active$1 _:StateInit
        parse_state_init_inline(&mut slice)?;
        AccountStatusKind::Active
    } else if slice.read_bool()? {
        // account_frozen$01 state_hash:bits256
        let _state_hash = slice.read_bits_256()?;
        AccountStatusKind::Frozen
    } else {
        // account_uninit$00
        AccountStatusKind::Uninit
    };
    if slice.remaining_bits() != 0 || slice.remaining_refs() != 0 {
        return Err(CoreError::Protocol(
            "unexpected trailing data in Account cell".to_string(),
        ));
    }
    Ok((status, acc_last_trans_lt, balance_nano))
}

fn parse_state_init_inline(slice: &mut ProofSlice<'_>) -> CoreResult<()> {
    // StateInit: split_depth:(Maybe (## 5)) special:(Maybe TickTock)
    //            code:(Maybe ^Cell) data:(Maybe ^Cell) library:(Maybe ^Cell)
    if slice.read_bool()? {
        let _split_depth = slice.read_uint(5)?;
    }
    if slice.read_bool()? {
        let _tick = slice.read_bool()?;
        let _tock = slice.read_bool()?;
    }
    let _code = slice.load_maybe_ref()?;
    let _data = slice.load_maybe_ref()?;
    let _library = slice.load_maybe_ref()?;
    Ok(())
}

fn read_account_msg_address_int(
    slice: &mut ProofSlice<'_>,
) -> CoreResult<(Option<u8>, i8, [u8; 32])> {
    let tag = slice.read_uint(2)?;
    if tag != 2 {
        return Err(CoreError::Protocol(
            "Account.addr must use addr_std$10".to_string(),
        ));
    }
    let anycast_depth = if slice.read_bool()? {
        let depth = usize::try_from(slice.read_uint(5)?).map_err(|_| {
            CoreError::Protocol("anycast depth conversion overflow".to_string())
        })?;
        if depth == 0 || depth > 30 {
            return Err(CoreError::Protocol("invalid anycast depth".to_string()));
        }
        slice.skip_bits(depth)?;
        Some(depth as u8)
    } else {
        None
    };
    let workchain = slice.read_uint(8)? as u8 as i8;
    let hash = slice.read_bits_256()?;
    Ok((anycast_depth, workchain, hash))
}

fn skip_storage_info(slice: &mut ProofSlice<'_>) -> CoreResult<()> {
    // StorageUsed: cells:(VarUInteger 7) bits:(VarUInteger 7)
    let _cells = slice.read_var_uint_bounded(3, 7)?;
    let _bits = slice.read_var_uint_bounded(3, 7)?;
    // StorageExtraInfo: storage_extra_none$000 | storage_extra_info$001 dict_hash:uint256
    let extra_tag = slice.read_uint(3)?;
    match extra_tag {
        0b000 => {}
        0b001 => {
            let _dict_hash = slice.read_bits_256()?;
        }
        _ => {
            return Err(CoreError::Protocol(
                "invalid StorageExtraInfo tag".to_string(),
            ));
        }
    }
    let _last_paid = slice.read_u32()?;
    let due_payment_present = slice.read_bool()?;
    if due_payment_present {
        let _due_payment = slice.read_grams()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;

    // ------------------------------------------------------------------
    // Minimal independent cell/BOC test builder
    // ------------------------------------------------------------------

    struct TB {
        data: Vec<u8>,
        bit_len: usize,
    }

    impl TB {
        fn new() -> Self {
            Self {
                data: Vec::new(),
                bit_len: 0,
            }
        }

        fn store_bit(&mut self, bit: bool) {
            if self.bit_len.is_multiple_of(8) {
                self.data.push(0);
            }
            if bit {
                let idx = self.bit_len / 8;
                self.data[idx] |= 1u8 << (7 - (self.bit_len % 8));
            }
            self.bit_len += 1;
        }

        fn store_uint(&mut self, value: u128, bits: usize) {
            assert!(bits <= 128, "store_uint supports <= 128 bits");
            for i in (0..bits).rev() {
                self.store_bit(((value >> i) & 1) != 0);
            }
        }

        fn store_u64(&mut self, value: u64, bits: usize) {
            self.store_uint(value as u128, bits);
        }

        fn store_bytes(&mut self, bytes: &[u8]) {
            for &b in bytes {
                self.store_uint(b as u128, 8);
            }
        }

        fn store_grams(&mut self, amount: u128) {
            if amount == 0 {
                self.store_uint(0, 4);
                return;
            }
            let bytes_needed = (128 - amount.leading_zeros() as usize).div_ceil(8);
            assert!(bytes_needed <= 15);
            self.store_uint(bytes_needed as u128, 4);
            self.store_uint(amount, bytes_needed * 8);
        }

        fn store_var_uint(&mut self, value: u128, len_bits: usize) {
            let bytes_needed = if value == 0 {
                0
            } else {
                (128 - value.leading_zeros() as usize).div_ceil(8)
            };
            self.store_uint(bytes_needed as u128, len_bits);
            if bytes_needed > 0 {
                self.store_uint(value, bytes_needed * 8);
            }
        }

        fn finish(mut self) -> (Vec<u8>, usize) {
            let bit_len = self.bit_len;
            if !bit_len.is_multiple_of(8) {
                let idx = bit_len / 8;
                if idx >= self.data.len() {
                    self.data.push(0);
                }
                self.data[idx] |= 1u8 << (7 - (bit_len % 8));
            }
            (self.data, bit_len)
        }
    }

    #[derive(Clone, Debug)]
    struct RawNode {
        level_mask: u8,
        exotic: bool,
        has_hashes: bool,
        data: Vec<u8>,
        bit_len: usize,
        refs: Vec<usize>,
    }

    impl RawNode {
        fn d1(&self) -> u8 {
            (self.refs.len() as u8)
                | ((self.exotic as u8) << 3)
                | ((self.has_hashes as u8) << 4)
                | (self.level_mask << 5)
        }

        fn d2(&self) -> u8 {
            let d2 = self.data.len() + self.bit_len / 8;
            assert!(d2 <= 0xFF);
            d2 as u8
        }

        fn size(&self, size_bytes: usize) -> usize {
            let hash_skip = if self.has_hashes {
                (self.level_mask.count_ones() as usize + 1) * 34
            } else {
                0
            };
            2 + hash_skip + self.data.len() + self.refs.len() * size_bytes
        }
    }

    fn push_be(out: &mut Vec<u8>, value: usize, bytes: usize) {
        for i in (0..bytes).rev() {
            out.push(((value >> (i * 8)) & 0xFF) as u8);
        }
    }

    fn encode_boc(nodes: &[RawNode], roots: &[usize], has_crc: bool, has_idx: bool) -> Vec<u8> {
        assert!(!nodes.is_empty());
        assert!(!roots.is_empty());
        let size_bytes = if nodes.len() <= 0xFF {
            1
        } else if nodes.len() <= 0xFFFF {
            2
        } else if nodes.len() <= 0xFF_FFFF {
            3
        } else {
            4
        };
        let offset_bytes = 4usize;
        let mut sizes = Vec::with_capacity(nodes.len());
        let mut total = 0usize;
        for node in nodes {
            total += node.size(size_bytes);
            sizes.push(total);
        }
        let flags = ((has_idx as u8) << 7) | ((has_crc as u8) << 6) | (size_bytes as u8 & 0x07);
        let mut out = Vec::new();
        out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
        out.push(flags);
        out.push(offset_bytes as u8);
        push_be(&mut out, nodes.len(), size_bytes);
        push_be(&mut out, roots.len(), size_bytes);
        push_be(&mut out, 0, size_bytes);
        push_be(&mut out, total, offset_bytes);
        for &root in roots {
            push_be(&mut out, root, size_bytes);
        }
        if has_idx {
            for &sz in &sizes {
                push_be(&mut out, sz, offset_bytes);
            }
        }
        for node in nodes {
            out.push(node.d1());
            out.push(node.d2());
            if node.has_hashes {
                let skip = (node.level_mask.count_ones() as usize + 1) * 34;
                out.extend(std::iter::repeat_n(0u8, skip));
            }
            out.extend_from_slice(&node.data);
            for &r in &node.refs {
                push_be(&mut out, r, size_bytes);
            }
        }
        assert_eq!(total, sizes.last().copied().unwrap_or(0));
        if has_crc {
            let crc = crate::ton::cell::crc32c(&out);
            out.extend_from_slice(&crc.to_le_bytes());
        }
        out
    }

    fn encode_subgraph(nodes: &[RawNode], roots: &[usize], has_crc: bool) -> Vec<u8> {
        fn remap(
            old_idx: usize,
            nodes: &[RawNode],
            map: &mut HashMap<usize, usize>,
            new_nodes: &mut Vec<RawNode>,
        ) -> usize {
            if let Some(&idx) = map.get(&old_idx) {
                return idx;
            }
            let node = &nodes[old_idx];
            let mut new_refs = Vec::with_capacity(node.refs.len());
            for &r in &node.refs {
                new_refs.push(remap(r, nodes, map, new_nodes));
            }
            let new_idx = new_nodes.len();
            let mut cloned = node.clone();
            cloned.refs = new_refs;
            new_nodes.push(cloned);
            map.insert(old_idx, new_idx);
            new_idx
        }

        let mut map = HashMap::new();
        let mut new_nodes = Vec::new();
        let mut new_roots = Vec::new();
        for &r in roots {
            new_roots.push(remap(r, nodes, &mut map, &mut new_nodes));
        }
        encode_boc(&new_nodes, &new_roots, has_crc, false)
    }

    fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    fn expected_hash(
        d1: u8,
        d2: u8,
        data: &[u8],
        child_depths: &[u16],
        child_hashes: &[[u8; 32]],
    ) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.push(d1);
        buf.push(d2);
        buf.extend_from_slice(data);
        for d in child_depths {
            buf.extend_from_slice(&d.to_be_bytes());
        }
        for h in child_hashes {
            buf.extend_from_slice(h);
        }
        sha256_parts(&[&buf])
    }

    fn bits_for_le_test(m: usize) -> usize {
        if m == 0 {
            0
        } else {
            usize::BITS as usize - m.leading_zeros() as usize
        }
    }

    struct Graph {
        nodes: Vec<RawNode>,
    }

    impl Graph {
        fn new() -> Self {
            Self { nodes: Vec::new() }
        }

        fn push(&mut self, node: RawNode) -> usize {
            let idx = self.nodes.len();
            self.nodes.push(node);
            idx
        }

        fn add_ordinary_bits(&mut self, tb: TB, refs: &[usize]) -> usize {
            let mut mask = 0u8;
            for &r in refs {
                mask |= self.nodes[r].level_mask;
            }
            let (data, bit_len) = tb.finish();
            self.push(RawNode {
                level_mask: mask,
                exotic: false,
                has_hashes: false,
                data,
                bit_len,
                refs: refs.to_vec(),
            })
        }

        fn add_library(&mut self, hash: [u8; 32]) -> usize {
            let mut data = vec![2u8];
            data.extend_from_slice(&hash);
            self.push(RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data,
                bit_len: 264,
                refs: Vec::new(),
            })
        }

        fn add_pruned(&mut self, mask: u8, hashes: &[[u8; 32]], depths: &[u16]) -> usize {
            assert_eq!(hashes.len(), depths.len());
            assert_eq!(mask.count_ones() as usize, hashes.len());
            let mut data = vec![1u8, mask];
            for h in hashes {
                data.extend_from_slice(h);
            }
            for d in depths {
                data.extend_from_slice(&d.to_be_bytes());
            }
            let bit_len = data.len() * 8;
            self.push(RawNode {
                level_mask: mask,
                exotic: true,
                has_hashes: false,
                data,
                bit_len,
                refs: Vec::new(),
            })
        }

        fn info(&self, idx: usize) -> ([u8; 32], u16, u8) {
            let boc = encode_subgraph(&self.nodes, &[idx], false);
            let roots = ProofCell::from_boc(&boc).expect("test helper graph should parse");
            let cell = &roots[0];
            (cell.hash(0), cell.depth(0), cell.level_mask().0)
        }

        fn add_merkle_proof(&mut self, child: usize) -> usize {
            let (child_hash, child_depth, child_mask) = self.info(child);
            let mut data = vec![3u8];
            data.extend_from_slice(&child_hash);
            data.extend_from_slice(&child_depth.to_be_bytes());
            assert_eq!(data.len(), 35);
            self.push(RawNode {
                level_mask: child_mask >> 1,
                exotic: true,
                has_hashes: false,
                data,
                bit_len: 280,
                refs: vec![child],
            })
        }

        fn add_merkle_update(&mut self, old: usize, new: usize) -> usize {
            let (old_hash, old_depth, old_mask) = self.info(old);
            let (new_hash, new_depth, new_mask) = self.info(new);
            let mut data = vec![4u8];
            data.extend_from_slice(&old_hash);
            data.extend_from_slice(&new_hash);
            data.extend_from_slice(&old_depth.to_be_bytes());
            data.extend_from_slice(&new_depth.to_be_bytes());
            assert_eq!(data.len(), 69);
            self.push(RawNode {
                level_mask: (old_mask | new_mask) >> 1,
                exotic: true,
                has_hashes: false,
                data,
                bit_len: 552,
                refs: vec![old, new],
            })
        }
    }

    fn parse_roots(nodes: &[RawNode], roots: &[usize]) -> Vec<ProofCell> {
        let boc = encode_subgraph(nodes, roots, true);
        ProofCell::from_boc(&boc).expect("BOC should parse")
    }

    fn parse_boc_nodes(nodes: &[RawNode], roots: &[usize]) -> CoreResult<Vec<ProofCell>> {
        let boc = encode_subgraph(nodes, roots, true);
        ProofCell::from_boc(&boc)
    }

    // ------------------------------------------------------------------
    // LevelMask / CellType
    // ------------------------------------------------------------------

    #[test]
    fn level_mask_and_cell_type_basics() {
        assert_eq!(CellType::Ordinary as u8, 0);
        assert_eq!(CellType::PrunedBranch as u8, 1);
        assert_eq!(CellType::Library as u8, 2);
        assert_eq!(CellType::MerkleProof as u8, 3);
        assert_eq!(CellType::MerkleUpdate as u8, 4);

        let zero = LevelMask(0);
        assert_eq!(zero.level(), 0);
        assert_eq!(zero.hash_index(), 0);
        assert!(zero.is_significant(0));
        assert!(!zero.is_significant(1));
        assert_eq!(zero.apply(0), LevelMask(0));

        let one = LevelMask(1);
        assert_eq!(one.level(), 1);
        assert_eq!(one.hash_index(), 1);
        assert!(one.is_significant(0));
        assert!(one.is_significant(1));
        assert!(!one.is_significant(2));
        assert_eq!(one.apply(0), LevelMask(0));
        assert_eq!(one.apply(1), LevelMask(1));

        let sparse = LevelMask(0b101);
        assert_eq!(sparse.level(), 3);
        assert_eq!(sparse.hash_index(), 2);
        assert!(sparse.is_significant(0));
        assert!(sparse.is_significant(1));
        assert!(!sparse.is_significant(2));
        assert!(sparse.is_significant(3));
        assert_eq!(sparse.apply(2), LevelMask(1));
        assert_eq!(sparse.apply(3), LevelMask(5));

        let seven = LevelMask(7);
        assert_eq!(seven.level(), 3);
        assert_eq!(seven.hash_index(), 3);
        assert!(seven.is_significant(3));
        assert_eq!(LevelMask(0x80).level(), 8);
    }

    // ------------------------------------------------------------------
    // Ordinary cells and BOC header/CRC checks
    // ------------------------------------------------------------------

    #[test]
    fn ordinary_cell_hash_matches_cell_rs_and_boc_flags() {
        // Padded cell (13 bits) without refs.
        let mut tb = TB::new();
        tb.store_uint(0x1ABC, 13);
        let (data, bit_len) = tb.finish();
        assert_eq!(bit_len, 13);
        let plain_cell = crate::ton::cell::Cell::new(&data, bit_len, Vec::new()).unwrap();
        let node = RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: data.clone(),
            bit_len,
            refs: Vec::new(),
        };
        for has_crc in [false, true] {
            for has_idx in [false, true] {
                let boc = encode_boc(std::slice::from_ref(&node), &[0], has_crc, has_idx);
                let roots = ProofCell::from_boc(&boc).unwrap();
                assert_eq!(roots.len(), 1);
                let cell = &roots[0];
                assert_eq!(cell.cell_type(), CellType::Ordinary);
                assert_eq!(cell.level(), 0);
                assert_eq!(cell.bit_len(), bit_len);
                assert_eq!(cell.data(), data.as_slice());
                assert_eq!(cell.hash(0), plain_cell.hash());
                assert_eq!(cell.representation_hash(), plain_cell.hash());
                assert_eq!(cell.depth(0), plain_cell.depth());
            }
        }

        // has_hashes flag: the stored hash section must be skipped.
        let mut with_hashes = node.clone();
        with_hashes.has_hashes = true;
        let boc = encode_boc(&[with_hashes], &[0], true, false);
        let roots = ProofCell::from_boc(&boc).unwrap();
        assert_eq!(roots[0].hash(0), plain_cell.hash());

        // Cell with a reference matches Cell::new (ordinary level 0 hashing).
        let child_cell = crate::ton::cell::Cell::new(&[], 0, Vec::new()).unwrap();
        let child_node = RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: Vec::new(),
            bit_len: 0,
            refs: Vec::new(),
        };
        let mut parent_tb = TB::new();
        parent_tb.store_uint(0xDEAD_BEEF, 32);
        let (pdata, pbits) = parent_tb.finish();
        let parent_cell =
            crate::ton::cell::Cell::new(&pdata, pbits, vec![child_cell.clone()]).unwrap();
        let parent_node = RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: pdata,
            bit_len: pbits,
            refs: vec![0],
        };
        let boc = encode_boc(&[child_node, parent_node], &[1], true, false);
        let roots = ProofCell::from_boc(&boc).unwrap();
        assert_eq!(roots[0].hash(0), parent_cell.hash());
        assert_eq!(roots[0].depth(0), parent_cell.depth());
        assert_eq!(roots[0].refs().len(), 1);
        assert_eq!(roots[0].refs()[0].hash(0), child_cell.hash());
    }

    #[test]
    fn boc_header_crc_padding_and_flags_are_strictly_validated() {
        let node = RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: vec![0x42],
            bit_len: 8,
            refs: Vec::new(),
        };
        let boc = encode_boc(std::slice::from_ref(&node), &[0], true, false);
        assert!(ProofCell::from_boc(&boc).is_ok());

        // CRC mismatch.
        let mut bad = boc.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(ProofCell::from_boc(&bad).is_err());

        // Trailing byte with CRC flag and without CRC flag.
        let mut trailing = boc.clone();
        trailing.push(0);
        assert!(ProofCell::from_boc(&trailing).is_err());
        let no_crc = encode_boc(std::slice::from_ref(&node), &[0], false, false);
        assert!(ProofCell::from_boc(&no_crc).is_ok());
        let mut trailing_no_crc = no_crc.clone();
        trailing_no_crc.push(0);
        assert!(ProofCell::from_boc(&trailing_no_crc).is_err());

        // Bad magic.
        let mut bad_magic = boc.clone();
        bad_magic[0] ^= 0xFF;
        assert!(ProofCell::from_boc(&bad_magic).is_err());

        // Cache bits / flag bits / size_bytes 0.
        let mut bad_flags = boc.clone();
        bad_flags[4] |= 0x20;
        assert!(ProofCell::from_boc(&bad_flags).is_err());
        let mut bad_flags2 = boc.clone();
        bad_flags2[4] |= 0x08;
        assert!(ProofCell::from_boc(&bad_flags2).is_err());
        let mut bad_size = boc.clone();
        bad_size[4] &= 0xF8;
        assert!(ProofCell::from_boc(&bad_size).is_err());
        // Non-zero absent-cells count.
        let mut bad_absent = boc.clone();
        bad_absent[8] = 1;
        assert!(ProofCell::from_boc(&bad_absent).is_err());

        // Exceeds hard input bound.
        let huge = vec![0u8; MAX_BOC_INPUT_BYTES + 1];
        assert!(ProofCell::from_boc(&huge).is_err());

        // Padded cell whose trailing padded byte is zero must be rejected.
        let zero_padded = RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: vec![0x00],
            bit_len: 1,
            refs: Vec::new(),
        };
        let bad_pad_boc = encode_boc(&[zero_padded], &[0], false, false);
        assert!(ProofCell::from_boc(&bad_pad_boc).is_err());

        // Non-canonical padding (completion bit in an extra full byte).
        let noncanon = RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: vec![0x00, 0x80],
            bit_len: 8,
            refs: Vec::new(),
        };
        let noncanon_boc = encode_boc(&[noncanon], &[0], false, false);
        assert!(ProofCell::from_boc(&noncanon_boc).is_err());
    }

    // ------------------------------------------------------------------
    // Exotic cells: PrunedBranch / Library / MerkleProof / MerkleUpdate
    // ------------------------------------------------------------------

    #[test]
    fn pruned_branch_and_library_multi_level_hashing() {
        // Mask 1 PrunedBranch: tag + mask + 1 hash + 1 depth = 288 bits.
        let h0 = [0x11u8; 32];
        let mut g = Graph::new();
        let pruned1 = g.add_pruned(1, &[h0], &[7]);
        let roots = parse_roots(&g.nodes, &[pruned1]);
        let cell = &roots[0];
        assert_eq!(cell.cell_type(), CellType::PrunedBranch);
        assert_eq!(cell.level(), 1);
        assert_eq!(cell.level_mask(), LevelMask(1));
        assert_eq!(cell.bit_len(), 288);
        assert_eq!(cell.refs().len(), 0);
        assert_eq!(cell.data()[0], 1);
        assert_eq!(cell.data()[1], 1);
        assert_eq!(cell.hash(0), h0);
        assert_eq!(cell.depth(0), 7);
        let repr1 = expected_hash(0x28, 0x48, cell.data(), &[], &[]);
        assert_eq!(cell.hash(1), repr1);
        assert_eq!(cell.hash(2), repr1);
        assert_eq!(cell.representation_hash(), repr1);
        assert_eq!(cell.depth(1), 0);
        assert_eq!(cell.depth(2), 0);

        // Mask 3 PrunedBranch: two stored hashes/depths, plus computed repr hash.
        let h0 = [0xA1u8; 32];
        let h1 = [0xB2u8; 32];
        let mut g = Graph::new();
        let pruned3 = g.add_pruned(3, &[h0, h1], &[5, 9]);
        let roots = parse_roots(&g.nodes, &[pruned3]);
        let cell = &roots[0];
        assert_eq!(cell.cell_type(), CellType::PrunedBranch);
        assert_eq!(cell.level(), 2);
        assert_eq!(cell.level_mask(), LevelMask(3));
        assert_eq!(cell.bit_len(), 560);
        assert_eq!(cell.data().len(), 70);
        assert_eq!(cell.data()[1], 3);
        assert_eq!(cell.hash(0), h0);
        assert_eq!(cell.hash(1), h1);
        let repr3 = expected_hash(0x68, 0x8C, cell.data(), &[], &[]);
        assert_eq!(cell.hash(2), repr3);
        assert_eq!(cell.hash(3), repr3);
        assert_eq!(cell.representation_hash(), repr3);
        assert_eq!(cell.depth(0), 5);
        assert_eq!(cell.depth(1), 9);
        assert_eq!(cell.depth(2), 0);
        assert_eq!(cell.depth(3), 0);

        // Library cell.
        let lib_hash = [0xC3u8; 32];
        let mut g = Graph::new();
        let lib = g.add_library(lib_hash);
        let roots = parse_roots(&g.nodes, &[lib]);
        let cell = &roots[0];
        assert_eq!(cell.cell_type(), CellType::Library);
        assert_eq!(cell.level(), 0);
        assert_eq!(cell.bit_len(), 264);
        assert_eq!(cell.data()[0], 2);
        assert_eq!(cell.data()[1..], lib_hash);
        let lib_hash_expected = expected_hash(0x08, 0x42, cell.data(), &[], &[]);
        assert_eq!(cell.hash(0), lib_hash_expected);
        assert_eq!(cell.representation_hash(), lib_hash_expected);
        assert_eq!(cell.depth(0), 0);
    }

    #[test]
    fn exotic_descriptor_validation_rejects_malformed_cells() {
        // PrunedBranch with mask 0 (level 0) is invalid.
        let mut mask0_data = vec![1u8, 0u8];
        mask0_data.extend_from_slice(&[0u8; 34]);
        assert!(parse_boc_nodes(
            &[RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data: mask0_data,
                bit_len: 288,
                refs: Vec::new(),
            }],
            &[0]
        )
        .is_err());

        // PrunedBranch level > 3 (mask 8).
        let pruned_bad_mask = RawNode {
            level_mask: 1,
            exotic: true,
            has_hashes: false,
            data: {
                let mut d = vec![1u8, 8u8];
                d.extend_from_slice(&[0u8; 32]);
                d.extend_from_slice(&0u16.to_be_bytes());
                d
            },
            bit_len: 288,
            refs: Vec::new(),
        };
        assert!(parse_boc_nodes(&[pruned_bad_mask], &[0]).is_err());

        // PrunedBranch bit length mismatch.
        let mut short_data = vec![1u8, 1u8];
        short_data.extend_from_slice(&[0u8; 32]);
        let pruned_short = RawNode {
            level_mask: 1,
            exotic: true,
            has_hashes: false,
            data: short_data,
            bit_len: 272,
            refs: Vec::new(),
        };
        assert!(parse_boc_nodes(&[pruned_short], &[0]).is_err());

        // PrunedBranch with a reference.
        let leaf = RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: Vec::new(),
            bit_len: 0,
            refs: Vec::new(),
        };
        let mut pdata = vec![1u8, 1u8];
        pdata.extend_from_slice(&[0u8; 32]);
        pdata.extend_from_slice(&0u16.to_be_bytes());
        let pruned_ref = RawNode {
            level_mask: 1,
            exotic: true,
            has_hashes: false,
            data: pdata.clone(),
            bit_len: 288,
            refs: vec![0],
        };
        assert!(parse_boc_nodes(&[leaf.clone(), pruned_ref], &[1]).is_err());

        // d1 level mask mismatch on PrunedBranch.
        let pruned_mismatch = RawNode {
            level_mask: 2,
            exotic: true,
            has_hashes: false,
            data: pdata,
            bit_len: 288,
            refs: Vec::new(),
        };
        assert!(parse_boc_nodes(&[pruned_mismatch], &[0]).is_err());

        // Library with wrong bit length / refs.
        let mut lib_data = vec![2u8];
        lib_data.extend_from_slice(&[0u8; 32]);
        assert!(parse_boc_nodes(
            &[RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data: lib_data.clone(),
                bit_len: 256,
                refs: Vec::new(),
            }],
            &[0]
        )
        .is_err());
        assert!(parse_boc_nodes(
            &[leaf.clone(), RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data: lib_data,
                bit_len: 264,
                refs: vec![0],
            }],
            &[1]
        )
        .is_err());

        // Unknown exotic tag.
        assert!(parse_boc_nodes(
            &[RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data: vec![9u8],
                bit_len: 8,
                refs: Vec::new(),
            }],
            &[0]
        )
        .is_err());

        // Exotic cell with fewer than 8 bits.
        assert!(parse_boc_nodes(
            &[RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data: vec![0x80],
                bit_len: 1,
                refs: Vec::new(),
            }],
            &[0]
        )
        .is_err());
    }

    #[test]
    fn merkle_proof_and_merkle_update_hashing_and_rejections() {
        // Child ordinary cell: 0x42 in 8 bits.
        let mut child_tb = TB::new();
        child_tb.store_uint(0x42, 8);
        let (child_data, child_bits) = child_tb.finish();
        let child_node = RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: child_data.clone(),
            bit_len: child_bits,
            refs: Vec::new(),
        };
        let child_hash = expected_hash(0x00, 0x02, &child_data, &[], &[]);

        // MerkleProof wrapping the ordinary child (level 0 mask).
        let mut g = Graph::new();
        let child = g.add_ordinary_bits({
            let mut b = TB::new();
            b.store_uint(0x42, 8);
            b
        }, &[]);
        let mp = g.add_merkle_proof(child);
        let roots = parse_roots(&g.nodes, &[mp]);
        let proof = &roots[0];
        assert_eq!(proof.cell_type(), CellType::MerkleProof);
        assert_eq!(proof.level(), 0);
        assert_eq!(proof.bit_len(), 280);
        assert_eq!(proof.refs().len(), 1);
        assert_eq!(proof.data()[0], 3);
        assert_eq!(&proof.data()[1..33], &child_hash);
        assert_eq!(u16::from_be_bytes([proof.data()[33], proof.data()[34]]), 0);
        // For mask 0, child level 1 == child level 0.
        let mp_hash = expected_hash(0x09, 0x46, proof.data(), &[0], &[child_hash]);
        assert_eq!(proof.hash(0), mp_hash);
        assert_eq!(proof.representation_hash(), mp_hash);
        assert_eq!(proof.depth(0), 1);

        let body = unwrap_merkle_proof(proof, &child_hash).unwrap();
        assert_eq!(body.hash(0), child_hash);
        assert!(unwrap_merkle_proof(proof, &[0x55; 32]).is_err());

        // Wrong embedded hash / depth must be rejected by the parser.
        let mut bad_hash_data = vec![3u8];
        bad_hash_data.extend_from_slice(&[0x99u8; 32]);
        bad_hash_data.extend_from_slice(&0u16.to_be_bytes());
        assert!(parse_boc_nodes(
            &[child_node.clone(), RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data: bad_hash_data,
                bit_len: 280,
                refs: vec![0],
            }],
            &[1]
        )
        .is_err());

        let mut bad_depth_data = vec![3u8];
        bad_depth_data.extend_from_slice(&child_hash);
        bad_depth_data.extend_from_slice(&1u16.to_be_bytes());
        assert!(parse_boc_nodes(
            &[child_node.clone(), RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data: bad_depth_data,
                bit_len: 280,
                refs: vec![0],
            }],
            &[1]
        )
        .is_err());

        // MerkleProof wrapping a level-2 PrunedBranch -> proof cell level 1.
        let h0 = [0x12u8; 32];
        let h1 = [0x34u8; 32];
        let mut g = Graph::new();
        let pruned = g.add_pruned(3, &[h0, h1], &[1, 2]);
        let mp = g.add_merkle_proof(pruned);
        let roots = parse_roots(&g.nodes, &[mp]);
        let proof = &roots[0];
        assert_eq!(proof.cell_type(), CellType::MerkleProof);
        assert_eq!(proof.level(), 1);
        assert!(unwrap_merkle_proof(proof, &h0).is_err());

        // MerkleUpdate wrapping two ordinary children.
        let mut child2_tb = TB::new();
        child2_tb.store_uint(0x77, 8);
        let (child2_data, _child2_bits) = child2_tb.finish();
        let child2_hash = expected_hash(0x00, 0x02, &child2_data, &[], &[]);
        let mut g = Graph::new();
        let c0 = g.add_ordinary_bits({
            let mut b = TB::new();
            b.store_uint(0x42, 8);
            b
        }, &[]);
        let c1 = g.add_ordinary_bits({
            let mut b = TB::new();
            b.store_uint(0x77, 8);
            b
        }, &[]);
        let mu = g.add_merkle_update(c0, c1);
        let roots = parse_roots(&g.nodes, &[mu]);
        let update = &roots[0];
        assert_eq!(update.cell_type(), CellType::MerkleUpdate);
        assert_eq!(update.level(), 0);
        assert_eq!(update.bit_len(), 552);
        assert_eq!(update.refs().len(), 2);
        assert_eq!(update.data()[0], 4);
        assert_eq!(&update.data()[1..33], &child_hash);
        assert_eq!(&update.data()[33..65], &child2_hash);
        assert_eq!(u16::from_be_bytes([update.data()[65], update.data()[66]]), 0);
        assert_eq!(u16::from_be_bytes([update.data()[67], update.data()[68]]), 0);
        let update_hash = expected_hash(
            0x0A,
            0x8A,
            update.data(),
            &[0, 0],
            &[child_hash, child2_hash],
        );
        assert_eq!(update.hash(0), update_hash);
        assert_eq!(update.depth(0), 1);
        assert_eq!(update.depth(1), 1);

        // Wrong MerkleUpdate embedded hashes / depths reject.
        let mut bad_mu_hash = vec![4u8];
        bad_mu_hash.extend_from_slice(&[0xAAu8; 32]);
        bad_mu_hash.extend_from_slice(&child2_hash);
        bad_mu_hash.extend_from_slice(&0u16.to_be_bytes());
        bad_mu_hash.extend_from_slice(&0u16.to_be_bytes());
        assert!(parse_boc_nodes(
            &[child_node.clone(), {
                let mut b = TB::new();
                b.store_uint(0x77, 8);
                let (d, l) = b.finish();
                RawNode {
                    level_mask: 0,
                    exotic: false,
                    has_hashes: false,
                    data: d,
                    bit_len: l,
                    refs: Vec::new(),
                }
            }, RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data: bad_mu_hash,
                bit_len: 552,
                refs: vec![0, 1],
            }],
            &[2]
        )
        .is_err());
        let mut bad_mu_depth = vec![4u8];
        bad_mu_depth.extend_from_slice(&child_hash);
        bad_mu_depth.extend_from_slice(&child2_hash);
        bad_mu_depth.extend_from_slice(&1u16.to_be_bytes());
        bad_mu_depth.extend_from_slice(&0u16.to_be_bytes());
        assert!(parse_boc_nodes(
            &[child_node.clone(), {
                let mut b = TB::new();
                b.store_uint(0x77, 8);
                let (d, l) = b.finish();
                RawNode {
                    level_mask: 0,
                    exotic: false,
                    has_hashes: false,
                    data: d,
                    bit_len: l,
                    refs: Vec::new(),
                }
            }, RawNode {
                level_mask: 0,
                exotic: true,
                has_hashes: false,
                data: bad_mu_depth,
                bit_len: 552,
                refs: vec![0, 1],
            }],
            &[2]
        )
        .is_err());
    }

    #[test]
    fn ordinary_multilevel_hashing_and_d1_level_mask_validation() {
        // PrunedBranch mask 3 child, parent ordinary cell with mask 3.
        let h0 = [0x21u8; 32];
        let h1 = [0x43u8; 32];
        let mut g = Graph::new();
        let pruned = g.add_pruned(3, &[h0, h1], &[4, 8]);
        let mut parent_tb = TB::new();
        parent_tb.store_uint(0xAB, 8);
        let parent = g.add_ordinary_bits(parent_tb, &[pruned]);
        let roots = parse_roots(&g.nodes, &[parent]);
        let p = &roots[0];
        assert_eq!(p.cell_type(), CellType::Ordinary);
        assert_eq!(p.level(), 2);
        assert_eq!(p.level_mask(), LevelMask(3));

        let pruned_raw = &g.nodes[pruned];
        let pruned_repr = expected_hash(0x68, 0x8C, &pruned_raw.data, &[], &[]);
        let pdata = &g.nodes[parent].data;
        let d2 = g.nodes[parent].d2();
        let e0 = expected_hash(0x01, d2, pdata, &[4], &[h0]);
        // At level 1 the body uses the previous computed hash, not the cell data.
        let mut pre1 = Vec::new();
        pre1.push(0x21);
        pre1.push(d2);
        pre1.extend_from_slice(&e0);
        pre1.extend_from_slice(&8u16.to_be_bytes());
        pre1.extend_from_slice(&h1);
        let e1 = sha256_parts(&[&pre1]);
        // For level 2, the pruned child returns its computed repr hash/depth 0.
        let mut pre2 = Vec::new();
        pre2.push(0x61);
        pre2.push(d2);
        pre2.extend_from_slice(&e1); // previous computed hash
        pre2.extend_from_slice(&0u16.to_be_bytes());
        pre2.extend_from_slice(&pruned_repr);
        let e2 = sha256_parts(&[&pre2]);
        assert_eq!(p.hash(0), e0);
        assert_eq!(p.hash(1), e1);
        assert_eq!(p.hash(2), e2);
        assert_eq!(p.hash(3), e2);
        assert_eq!(p.representation_hash(), e2);
        assert_eq!(p.depth(0), 5);
        assert_eq!(p.depth(1), 9);
        assert_eq!(p.depth(2), 1);
        assert_eq!(p.depth(3), 1);

        // Same parent with an inconsistent d1 level mask must be rejected.
        let mut bad_parent = g.nodes[parent].clone();
        bad_parent.level_mask = 0;
        assert!(parse_boc_nodes(&[g.nodes[pruned].clone(), bad_parent], &[1]).is_err());

        // Also reject an inconsistent d1 mask on a plain ordinary cell.
        let mut bad_plain = g.nodes[pruned].clone();
        bad_plain.exotic = false;
        bad_plain.level_mask = 1;
        // Descriptor now claims level mask 1 for an ordinary "tag=1" cell; it has
        // no refs, so computed mask is 0.
        assert!(parse_boc_nodes(&[bad_plain], &[0]).is_err());
    }

    // ------------------------------------------------------------------
    // Hashmap labels and lookup
    // ------------------------------------------------------------------

    fn store_hm_long_label(tb: &mut TB, m: usize, label: &[u8], label_bits: usize) {
        tb.store_uint(2, 2); // 10
        tb.store_uint(label_bits as u128, bits_for_le_test(m));
        for i in 0..label_bits {
            tb.store_bit(((label[i / 8] >> (7 - (i % 8))) & 1) != 0);
        }
    }

    #[test]
    fn hashmap_short_long_same_label_lookup() {
        // hml_short label 101, key_len 3, leaf value 0x42.
        let mut g = Graph::new();
        let mut tb = TB::new();
        tb.store_bit(false); // hml_short$0
        tb.store_bit(true);
        tb.store_bit(true);
        tb.store_bit(true);
        tb.store_bit(false); // unary terminator for n=3
        tb.store_bit(true);
        tb.store_bit(false);
        tb.store_bit(true);
        tb.store_uint(0x42, 8);
        let root = g.add_ordinary_bits(tb, &[]);
        let roots = parse_roots(&g.nodes, &[root]);
        let lookup = hashmap_lookup(&roots[0], &[0b1010_0000], 3)
            .unwrap()
            .expect("present key");
        let mut slice = lookup;
        assert_eq!(slice.read_u8().unwrap(), 0x42);
        assert!(hashmap_lookup(&roots[0], &[0b1000_0000], 3)
            .unwrap()
            .is_none());

        // hml_long label 16 bits, key_len 16, leaf value 0x1234.
        let mut g = Graph::new();
        let key = [0xABu8, 0xCDu8];
        let mut tb = TB::new();
        store_hm_long_label(&mut tb, 16, &key, 16);
        tb.store_uint(0x1234, 16);
        let root = g.add_ordinary_bits(tb, &[]);
        let roots = parse_roots(&g.nodes, &[root]);
        let mut slice = hashmap_lookup(&roots[0], &key, 16)
            .unwrap()
            .expect("present key");
        assert_eq!(slice.read_u16().unwrap(), 0x1234);
        assert!(hashmap_lookup(&roots[0], &[0xAB, 0xCC], 16)
            .unwrap()
            .is_none());

        // hml_same v=0 n=12, key_len 12, leaf value 0x7.
        let mut g = Graph::new();
        let mut tb = TB::new();
        tb.store_uint(3, 2); // 11
        tb.store_bit(false); // v = 0
        tb.store_uint(12, bits_for_le_test(12));
        tb.store_uint(0x7, 3);
        let root = g.add_ordinary_bits(tb, &[]);
        let roots = parse_roots(&g.nodes, &[root]);
        let mut slice = hashmap_lookup(&roots[0], &[0, 0], 12)
            .unwrap()
            .expect("present key");
        assert_eq!(slice.read_uint(3).unwrap(), 0x7);
        assert!(hashmap_lookup(&roots[0], &[0x10, 0x00], 12)
            .unwrap()
            .is_none());

        // hml_same v=1 n=4, key 1111..., leaf value 0x5.
        let mut g = Graph::new();
        let mut tb = TB::new();
        tb.store_uint(3, 2);
        tb.store_bit(true);
        tb.store_uint(4, bits_for_le_test(4));
        tb.store_uint(0x5, 4);
        let root = g.add_ordinary_bits(tb, &[]);
        let roots = parse_roots(&g.nodes, &[root]);
        let mut slice = hashmap_lookup(&roots[0], &[0xF0], 4)
            .unwrap()
            .expect("present key");
        assert_eq!(slice.read_uint(4).unwrap(), 0x5);
        assert!(hashmap_lookup(&roots[0], &[0x70], 4).unwrap().is_none());
    }

    #[test]
    fn hashmap_rejects_label_length_over_remaining_bits() {
        // hml_long n=9 while m=8.
        let mut g = Graph::new();
        let mut tb = TB::new();
        tb.store_uint(2, 2);
        tb.store_uint(9, bits_for_le_test(8));
        let root = g.add_ordinary_bits(tb, &[]);
        let roots = parse_roots(&g.nodes, &[root]);
        let mut slice = ProofSlice::new(&roots[0]).unwrap();
        assert!(read_hm_label(&mut slice, 8).is_err());
        assert!(hashmap_lookup(&roots[0], &[0], 8).is_err());

        // hml_short n=3 while m=2 (unary keeps going past m).
        let mut tb = TB::new();
        tb.store_bit(false);
        tb.store_bit(true);
        tb.store_bit(true);
        tb.store_bit(true);
        tb.store_bit(false);
        tb.store_bit(false);
        tb.store_bit(false);
        let root = g.nodes.len();
        g.add_ordinary_bits(tb, &[]);
        let roots = parse_roots(&g.nodes, &[root]);
        let mut slice = ProofSlice::new(&roots[0]).unwrap();
        assert!(read_hm_label(&mut slice, 2).is_err());

        // hml_same n=3 while m=2.
        let mut tb = TB::new();
        tb.store_uint(3, 2);
        tb.store_bit(true);
        tb.store_uint(3, bits_for_le_test(2));
        let root = g.nodes.len();
        g.add_ordinary_bits(tb, &[]);
        let roots = parse_roots(&g.nodes, &[root]);
        let mut slice = ProofSlice::new(&roots[0]).unwrap();
        assert!(read_hm_label(&mut slice, 2).is_err());
    }

    #[test]
    fn hashmap_fork_lookup_and_pruned_branch_fail_closed() {
        // Root label bit 0 (n=1, m=8), fork refs [pruned_left, right_leaf].
        // right_leaf label hml_same v=0 n=6, value 0x99.
        let mut g = Graph::new();
        let pruned = g.add_pruned(1, &[[0x11u8; 32]], &[1]);
        let mut right_tb = TB::new();
        right_tb.store_uint(3, 2); // hml_same
        right_tb.store_bit(false);
        right_tb.store_uint(6, bits_for_le_test(6));
        right_tb.store_uint(0x99, 8);
        let right = g.add_ordinary_bits(right_tb, &[]);
        let mut root_tb = TB::new();
        root_tb.store_bit(false); // hml_short
        root_tb.store_bit(true); // unary one 1
        root_tb.store_bit(false); // terminator => n = 1
        root_tb.store_bit(false); // label bit 0
        let root = g.add_ordinary_bits(root_tb, &[pruned, right]);
        let roots = parse_roots(&g.nodes, &[root]);

        // Key 0x40 = 0 1 000000: matches root label 0, branch bit 1 -> right.
        let mut slice = hashmap_lookup(&roots[0], &[0x40], 8)
            .unwrap()
            .expect("right leaf should be present");
        assert_eq!(slice.read_u8().unwrap(), 0x99);
        assert_eq!(slice.remaining_bits(), 0);

        // Key 0x00 = 0 0 ...: matching path reaches PrunedBranch -> Err, not None.
        assert!(hashmap_lookup(&roots[0], &[0x00], 8).is_err());

        // Key 0x80 = 1 ...: diverges on the unpruned root label -> proven absent.
        assert!(hashmap_lookup(&roots[0], &[0x80], 8)
            .unwrap()
            .is_none());

        // A PrunedBranch as the hashmap root itself is also rejected.
        let mut g2 = Graph::new();
        let pruned_root = g2.add_pruned(1, &[[0x22u8; 32]], &[2]);
        let roots2 = parse_roots(&g2.nodes, &[pruned_root]);
        assert!(hashmap_lookup(&roots2[0], &[0x00], 8).is_err());
        assert!(hashmap_aug_lookup(&roots2[0], &[0x00], 8).is_err());
    }

    #[test]
    fn hashmap_aug_lookup_returns_slice_before_extra() {
        let mut g = Graph::new();
        let key = [0x12u8];
        let mut tb = TB::new();
        store_hm_long_label(&mut tb, 8, &key, 8);
        tb.store_uint(0xAA, 8); // extra:Y
        tb.store_uint(0xBB, 8); // value:X
        let root = g.add_ordinary_bits(tb, &[]);
        let roots = parse_roots(&g.nodes, &[root]);
        let mut slice = hashmap_aug_lookup(&roots[0], &key, 8)
            .unwrap()
            .expect("present key");
        assert_eq!(slice.read_u8().unwrap(), 0xAA);
        assert_eq!(slice.read_u8().unwrap(), 0xBB);
        assert!(hashmap_aug_lookup(&roots[0], &[0x13], 8)
            .unwrap()
            .is_none());
    }

    #[test]
    fn hashmap_aug_lookup_accepts_three_ref_fork_and_plain_rejects_it() {
        let mut g = Graph::new();
        let left = g.add_ordinary_bits({
            let mut b = TB::new();
            b.store_bit(false); // hml_short$0
            b.store_bit(false); // unary_zero$0 (0-bit label)
            b.store_uint(0x11, 8);
            b
        }, &[]);
        let right = g.add_ordinary_bits({
            let mut b = TB::new();
            b.store_bit(false); // hml_short$0
            b.store_bit(false); // unary_zero$0 (0-bit label)
            b.store_uint(0x22, 8);
            b
        }, &[]);
        // Extra currency hashmap ref carried by HashmapAug fork nodes (e.g. ShardAccounts).
        let extra_currency_ref = g.add_ordinary_bits({
            let mut b = TB::new();
            b.store_uint(0x99, 8);
            b
        }, &[]);
        let mut root_tb = TB::new();
        root_tb.store_bit(false); // hml_short$0
        root_tb.store_bit(false); // unary_zero$0 (0-bit label -> 1-bit key fork)
        let root = g.add_ordinary_bits(root_tb, &[left, right, extra_currency_ref]);
        let roots = parse_roots(&g.nodes, &[root]);

        // Augmented lookup descends past the 3rd extra-currency ref.
        let mut slice_l = hashmap_aug_lookup(&roots[0], &[0x00], 1)
            .unwrap()
            .expect("left key");
        assert_eq!(slice_l.read_u8().unwrap(), 0x11);
        let mut slice_r = hashmap_aug_lookup(&roots[0], &[0x80], 1)
            .unwrap()
            .expect("right key");
        assert_eq!(slice_r.read_u8().unwrap(), 0x22);

        // Plain Hashmap lookup still strictly rejects a 3-ref fork node.
        assert!(hashmap_lookup(&roots[0], &[0x00], 1).is_err());
    }

    // ------------------------------------------------------------------
    // Shard prefix matching
    // ------------------------------------------------------------------

    #[test]
    fn shard_contains_address_vectors() {
        let all_zero = [0u8; 32];
        let all_ff = [0xFFu8; 32];
        let high_bit_one = {
            let mut h = [0u8; 32];
            h[0] = 0x80;
            h[7] = 0x01;
            h
        };
        let high_bit_zero = {
            let mut h = [0u8; 32];
            h[0] = 0x7F;
            h[7] = 0xFF;
            h
        };

        let full = 0x8000_0000_0000_0000u64 as i64;
        assert!(shard_contains_address(full, &all_zero));
        assert!(shard_contains_address(full, &all_ff));
        assert!(shard_contains_address(full, &high_bit_one));
        assert!(shard_contains_address(full, &high_bit_zero));

        let half_zero = 0x4000_0000_0000_0000u64 as i64;
        assert!(shard_contains_address(half_zero, &all_zero));
        assert!(shard_contains_address(half_zero, &high_bit_zero));
        assert!(!shard_contains_address(half_zero, &all_ff));
        assert!(!shard_contains_address(half_zero, &high_bit_one));

        let half_one = 0xC000_0000_0000_0000u64 as i64;
        assert!(shard_contains_address(half_one, &all_ff));
        assert!(shard_contains_address(half_one, &high_bit_one));
        assert!(!shard_contains_address(half_one, &all_zero));
        assert!(!shard_contains_address(half_one, &high_bit_zero));

        assert!(!shard_contains_address(0, &all_zero));
        assert!(!shard_contains_address(0, &all_ff));
    }

    // ------------------------------------------------------------------
    // Full synthetic AccountState proof scenarios
    // ------------------------------------------------------------------

    #[derive(Clone)]
    struct ScenarioCfg {
        masterchain: bool,
        present: bool,
        absent_via_map: bool,
        storage_extra_info: bool,
        due_payment_some: bool,
        extra_currencies: bool,
        status: AccountStatusKind,
        account_hash: [u8; 32],
        balance: u128,
        last_trans_lt: u64,
        last_trans_hash: [u8; 32],
        depth_balance_grams: Option<u128>,
        shard_account_lt: Option<u64>,
        pruned_spoof: bool,
        shard_seqno: u32,
        global_id: i32,
        mc_global_id: Option<i32>,
        state_global_id: Option<i32>,
        mc_state_global_id: Option<i32>,
        target_block_global_id: Option<i32>,
        mc_block_global_id: Option<i32>,
        state_workchain_id: Option<i32>,
        mc_state_workchain_id: Option<i32>,
        state_seqno: Option<u32>,
        mc_state_seqno: Option<u32>,
        shard_pfx_bits: u32,
        shard_prefix: u64,
        mc_shard_pfx_bits: u32,
        mc_shard_prefix: u64,
        account_cell_addr: Option<TonAddress>,
        account_addr_var: bool,
        account_anycast_depth: Option<u8>,
        leaf_split_depth: Option<u8>,
        storage_cells_len7: bool,
    }

    impl Default for ScenarioCfg {
        fn default() -> Self {
            Self {
                masterchain: false,
                present: true,
                absent_via_map: false,
                storage_extra_info: false,
                due_payment_some: false,
                extra_currencies: false,
                status: AccountStatusKind::Active,
                account_hash: [0xA5u8; 32],
                balance: 1_000_000_000,
                last_trans_lt: 42,
                last_trans_hash: [0x33u8; 32],
                depth_balance_grams: None,
                shard_account_lt: None,
                pruned_spoof: false,
                shard_seqno: 123,
                global_id: 0,
                mc_global_id: None,
                state_global_id: None,
                mc_state_global_id: None,
                target_block_global_id: None,
                mc_block_global_id: None,
                state_workchain_id: None,
                mc_state_workchain_id: None,
                state_seqno: None,
                mc_state_seqno: None,
                shard_pfx_bits: 0,
                shard_prefix: 0,
                mc_shard_pfx_bits: 0,
                mc_shard_prefix: 0,
                account_cell_addr: None,
                account_addr_var: false,
                account_anycast_depth: None,
                leaf_split_depth: None,
                storage_cells_len7: false,
            }
        }
    }

    struct Scenario {
        raw: AccountStateRaw,
        mc_block: BlockIdExt,
        account: TonAddress,
    }

    struct AccountSpec {
        balance: u128,
        last_lt: u64,
        status: AccountStatusKind,
        storage_extra_info: bool,
        due_payment_some: bool,
        extra_currencies: bool,
        addr_var: bool,
        anycast_depth: Option<u8>,
        storage_cells_len7: bool,
    }

    fn add_account_node(g: &mut Graph, addr: &TonAddress, spec: &AccountSpec) -> usize {
        let mut tb = TB::new();
        tb.store_bit(true); // account$1
        if spec.addr_var {
            tb.store_uint(3, 2); // addr_var$11
            tb.store_bit(false); // no anycast
            tb.store_uint(256, 9); // addr_len
            tb.store_uint(addr.workchain as u32 as u128, 32);
            tb.store_bytes(&addr.hash);
        } else {
            tb.store_uint(2, 2); // addr_std$10
            if let Some(depth) = spec.anycast_depth {
                tb.store_bit(true);
                tb.store_uint(depth as u128, 5);
                for _ in 0..depth {
                    tb.store_bit(false);
                }
            } else {
                tb.store_bit(false); // no anycast
            }
            tb.store_uint(addr.workchain as u8 as u128, 8);
            tb.store_bytes(&addr.hash);
        }
        // StorageUsed: cells, bits (VarUInteger 7 -> 3-bit length prefix)
        if spec.storage_cells_len7 {
            tb.store_uint(7, 3);
            tb.store_bytes(&[0u8; 7]);
        } else {
            tb.store_var_uint(1, 3);
        }
        tb.store_var_uint(0, 3);
        if spec.storage_extra_info {
            tb.store_uint(0b001, 3);
            tb.store_bytes(&[0x5Au8; 32]);
        } else {
            tb.store_uint(0b000, 3);
        }
        tb.store_uint(1234, 32); // last_paid
        tb.store_bit(spec.due_payment_some);
        if spec.due_payment_some {
            tb.store_grams(777);
        }
        // AccountStorage
        tb.store_u64(spec.last_lt, 64);
        tb.store_grams(spec.balance);
        tb.store_bit(spec.extra_currencies);
        let mut refs = Vec::new();
        if spec.extra_currencies {
            let extra = g.add_ordinary_bits(TB::new(), &[]);
            refs.push(extra);
        }
        match spec.status {
            AccountStatusKind::Active => {
                tb.store_bit(true); // account_active$1
                // Minimal StateInit: all five Maybe fields are absent.
                for _ in 0..5 {
                    tb.store_bit(false);
                }
            }
            AccountStatusKind::Frozen => {
                tb.store_bit(false);
                tb.store_bit(true);
                tb.store_bytes(&[0x77u8; 32]);
            }
            AccountStatusKind::Uninit => {
                tb.store_bit(false);
                tb.store_bit(false);
            }
            AccountStatusKind::NonExist => panic!("NonExist is not an Account cell state"),
        }
        g.add_ordinary_bits(tb, &refs)
    }

    fn encode_account_boc(addr: &TonAddress, spec: &AccountSpec) -> Vec<u8> {
        let mut g = Graph::new();
        let idx = add_account_node(&mut g, addr, spec);
        encode_subgraph(&g.nodes, &[idx], true)
    }

    fn store_empty_depth_balance(tb: &mut TB) {
        tb.store_uint(0, 5); // split_depth
        tb.store_grams(0); // balance grams
        tb.store_bit(false); // other extra currencies
    }

    #[allow(clippy::too_many_arguments)]
    fn build_shard_state_node(
        g: &mut Graph,
        accounts_idx: usize,
        workchain: i32,
        custom_extra: Option<usize>,
        global_id: i32,
        shard_pfx_bits: u32,
        shard_prefix: u64,
        seq_no: u32,
    ) -> usize {
        let out_msg = g.add_ordinary_bits(TB::new(), &[]);
        let extra_ref = g.add_ordinary_bits(TB::new(), &[]);
        let custom = custom_extra.is_some();
        let mut refs = vec![out_msg, accounts_idx, extra_ref];
        if let Some(extra) = custom_extra {
            refs.push(extra);
        }
        let mut tb = TB::new();
        tb.store_uint(0x9023_afe2, 32);
        tb.store_uint(global_id as u32 as u128, 32);
        tb.store_uint(0, 2); // ShardIdent tag
        tb.store_uint(shard_pfx_bits as u128, 6);
        tb.store_uint(workchain as u32 as u128, 32);
        tb.store_uint(shard_prefix as u128, 64);
        tb.store_uint(seq_no as u128, 32);
        tb.store_uint(100, 32); // vert_seq_no
        tb.store_uint(1_700_000_000, 32); // gen_utime
        tb.store_uint(0, 64); // gen_lt
        tb.store_uint(0, 32); // min_ref_mc_seqno
        tb.store_bit(false); // before_split
        tb.store_bit(custom);
        g.add_ordinary_bits(tb, &refs)
    }

    fn build_block_node(g: &mut Graph, state_update_idx: usize, global_id: i32) -> usize {
        let d1 = g.add_ordinary_bits(TB::new(), &[]);
        let d2 = g.add_ordinary_bits(TB::new(), &[]);
        let d3 = g.add_ordinary_bits(TB::new(), &[]);
        let mut tb = TB::new();
        tb.store_uint(0x11ef_55aa, 32);
        tb.store_uint(global_id as u32 as u128, 32);
        g.add_ordinary_bits(tb, &[d1, d2, state_update_idx, d3])
    }

    fn build_scenario(cfg: &ScenarioCfg) -> Scenario {
        let wc: i8 = if cfg.masterchain { -1 } else { 0 };
        let requested_account = TonAddress::new(wc, cfg.account_hash);
        let cell_account = cfg.account_cell_addr.unwrap_or(requested_account);
        let spec = AccountSpec {
            balance: cfg.balance,
            // AccountStorage.last_trans_lt is the end lt of the last transaction
            // (strictly greater than ShardAccount.last_trans_lt when non-zero).
            last_lt: cfg.last_trans_lt.saturating_add(1),
            status: cfg.status,
            storage_extra_info: cfg.storage_extra_info,
            due_payment_some: cfg.due_payment_some,
            extra_currencies: cfg.extra_currencies,
            addr_var: cfg.account_addr_var,
            anycast_depth: cfg.account_anycast_depth,
            storage_cells_len7: cfg.storage_cells_len7,
        };
        let mut g = Graph::new();
        let acct_idx = add_account_node(&mut g, &cell_account, &spec);
        let raw_state = if cfg.present {
            encode_subgraph(&g.nodes, &[acct_idx], true)
        } else {
            Vec::new()
        };
        let accounts_idx = if cfg.pruned_spoof {
            g.add_pruned(1, &[[0x11u8; 32]], &[3])
        } else if !cfg.present {
            if cfg.absent_via_map {
                let mut tb = TB::new();
                store_hm_long_label(&mut tb, 256, &[0u8; 32], 256);
                let root = g.add_ordinary_bits(tb, &[]);
                let mut wb = TB::new();
                wb.store_bit(true);
                store_empty_depth_balance(&mut wb);
                g.add_ordinary_bits(wb, &[root])
            } else {
                let mut wb = TB::new();
                wb.store_bit(false);
                store_empty_depth_balance(&mut wb);
                g.add_ordinary_bits(wb, &[])
            }
        } else {
            let mut leaf_tb = TB::new();
            store_hm_long_label(&mut leaf_tb, 256, &cfg.account_hash, 256);
            leaf_tb.store_uint(cfg.leaf_split_depth.unwrap_or(0) as u128, 5);
            leaf_tb.store_grams(cfg.depth_balance_grams.unwrap_or(cfg.balance));
            leaf_tb.store_bit(false);
            leaf_tb.store_bytes(&cfg.last_trans_hash);
            leaf_tb.store_u64(cfg.shard_account_lt.unwrap_or(cfg.last_trans_lt), 64);
            let leaf = g.add_ordinary_bits(leaf_tb, &[acct_idx]);
            let mut wb = TB::new();
            wb.store_bit(true);
            store_empty_depth_balance(&mut wb);
            g.add_ordinary_bits(wb, &[leaf])
        };
        let base_gid = cfg.global_id;
        let mc_gid = cfg.mc_global_id.unwrap_or(base_gid);
        let default_target_gid = if cfg.masterchain { mc_gid } else { base_gid };
        let target_state_gid = cfg.state_global_id.unwrap_or(default_target_gid);
        let target_block_gid = cfg
            .target_block_global_id
            .unwrap_or(default_target_gid);
        let mc_state_gid = cfg.mc_state_global_id.unwrap_or(mc_gid);
        let mc_block_gid = cfg.mc_block_global_id.unwrap_or(mc_gid);
        let shard_seqno = cfg.shard_seqno;
        let state_wc = cfg
            .state_workchain_id
            .unwrap_or(if cfg.masterchain { -1 } else { 0 });
        let state_seqno = cfg
            .state_seqno
            .unwrap_or(if cfg.masterchain { 1000 } else { shard_seqno });
        let mc_state_seqno = cfg.mc_state_seqno.unwrap_or(1000);
        let custom_extra = if cfg.masterchain {
            let mut eb = TB::new();
            eb.store_uint(0xcc26, 16);
            eb.store_bit(false);
            Some(g.add_ordinary_bits(eb, &[]))
        } else {
            None
        };
        let target_state_idx = build_shard_state_node(
            &mut g,
            accounts_idx,
            state_wc,
            custom_extra,
            target_state_gid,
            cfg.shard_pfx_bits,
            cfg.shard_prefix,
            state_seqno,
        );
        let old_state_idx = g.add_ordinary_bits(TB::new(), &[]);
        let update_idx = g.add_merkle_update(old_state_idx, target_state_idx);
        let target_block_idx = build_block_node(&mut g, update_idx, target_block_gid);
        let target_block_hash = g.info(target_block_idx).0;

        if cfg.masterchain {
            let mp_block = g.add_merkle_proof(target_block_idx);
            let mp_state = g.add_merkle_proof(target_state_idx);
            let proof_boc = encode_subgraph(&g.nodes, &[mp_block, mp_state], true);
            let mc_block = BlockIdExt {
                workchain: -1,
                shard: i64::MIN,
                seqno: 1000,
                root_hash: target_block_hash,
                file_hash: [0xCDu8; 32],
            };
            let raw = AccountStateRaw {
                id: mc_block.clone(),
                shardblk: mc_block.clone(),
                shard_proof: Vec::new(),
                proof: proof_boc,
                state: raw_state,
            };
            Scenario {
                raw,
                mc_block,
                account: requested_account,
            }
        } else {
            let shard_file_hash = [0xEFu8; 32];
            let mut bt_tb = TB::new();
            bt_tb.store_bit(false); // bt_leaf$0
            bt_tb.store_uint(0x0b, 4); // ShardDescr tag
            bt_tb.store_uint(shard_seqno as u128, 32);
            bt_tb.store_uint(0, 32); // reg_mc_seqno
            bt_tb.store_uint(0, 64); // start_lt
            bt_tb.store_uint(0, 64); // end_lt
            bt_tb.store_bytes(&target_block_hash);
            bt_tb.store_bytes(&shard_file_hash);
            let bt_leaf = g.add_ordinary_bits(bt_tb, &[]);

            let wc_key = 0i32.to_be_bytes();
            let mut hm_tb = TB::new();
            store_hm_long_label(&mut hm_tb, 32, &wc_key, 32);
            let hm_leaf = g.add_ordinary_bits(hm_tb, &[bt_leaf]);

            let mut extra_tb = TB::new();
            extra_tb.store_uint(0xcc26, 16);
            extra_tb.store_bit(true);
            let mc_extra = g.add_ordinary_bits(extra_tb, &[hm_leaf]);

            let mc_accounts_dummy = g.add_ordinary_bits(TB::new(), &[]);
            let mc_state_wc = cfg.mc_state_workchain_id.unwrap_or(-1);
            let mc_state_idx = build_shard_state_node(
                &mut g,
                mc_accounts_dummy,
                mc_state_wc,
                Some(mc_extra),
                mc_state_gid,
                cfg.mc_shard_pfx_bits,
                cfg.mc_shard_prefix,
                mc_state_seqno,
            );
            let mc_old_state = g.add_ordinary_bits(TB::new(), &[]);
            let mc_update_idx = g.add_merkle_update(mc_old_state, mc_state_idx);
            let mc_block_idx = build_block_node(&mut g, mc_update_idx, mc_block_gid);
            let mc_block_hash = g.info(mc_block_idx).0;
            let mp_mc_block = g.add_merkle_proof(mc_block_idx);
            let mp_mc_state = g.add_merkle_proof(mc_state_idx);
            let shard_proof_boc = encode_subgraph(&g.nodes, &[mp_mc_block, mp_mc_state], true);

            let mp_block = g.add_merkle_proof(target_block_idx);
            let mp_state = g.add_merkle_proof(target_state_idx);
            let proof_boc = encode_subgraph(&g.nodes, &[mp_block, mp_state], true);

            let mc_block = BlockIdExt {
                workchain: -1,
                shard: i64::MIN,
                seqno: 1000,
                root_hash: mc_block_hash,
                file_hash: [0xCDu8; 32],
            };
            let shardblk = BlockIdExt {
                workchain: 0,
                shard: i64::MIN,
                seqno: shard_seqno as i32,
                root_hash: target_block_hash,
                file_hash: shard_file_hash,
            };
            let raw = AccountStateRaw {
                id: mc_block.clone(),
                shardblk,
                shard_proof: shard_proof_boc,
                proof: proof_boc,
                state: raw_state,
            };
            Scenario {
                raw,
                mc_block,
                account: requested_account,
            }
        }
    }

    #[test]
    fn verify_account_state_valid_present_variants() {
        // Basechain present, storage_extra_none$000, Active.
        let cfg = ScenarioCfg::default();
        let sc = build_scenario(&cfg);
        let verified = verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account)
            .expect("valid basechain proof");
        assert_eq!(
            verified,
            VerifiedAccountState::Present {
                last_trans_lt: cfg.last_trans_lt,
                last_trans_hash: cfg.last_trans_hash,
                balance_nano: cfg.balance,
                status: AccountStatusKind::Active,
            }
        );

        // Basechain present, storage_extra_info$001, due_payment present, Frozen.
        let cfg = ScenarioCfg {
            storage_extra_info: true,
            due_payment_some: true,
            status: AccountStatusKind::Frozen,
            balance: 2_500_000_000,
            last_trans_lt: 77,
            last_trans_hash: [0x44u8; 32],
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        let verified = verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account)
            .expect("valid basechain proof with storage_extra_info");
        assert_eq!(
            verified,
            VerifiedAccountState::Present {
                last_trans_lt: cfg.last_trans_lt,
                last_trans_hash: cfg.last_trans_hash,
                balance_nano: cfg.balance,
                status: AccountStatusKind::Frozen,
            }
        );

        // Basechain present with extra currencies dictionary ref + Uninit state.
        let cfg = ScenarioCfg {
            storage_extra_info: true,
            extra_currencies: true,
            due_payment_some: true,
            status: AccountStatusKind::Uninit,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        let verified = verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account)
            .expect("valid basechain proof with extra currencies");
        assert_eq!(
            verified,
            VerifiedAccountState::Present {
                last_trans_lt: cfg.last_trans_lt,
                last_trans_hash: cfg.last_trans_hash,
                balance_nano: cfg.balance,
                status: AccountStatusKind::Uninit,
            }
        );

        // Masterchain present.
        let cfg = ScenarioCfg {
            masterchain: true,
            balance: 5_000_000_000,
            last_trans_lt: 99,
            last_trans_hash: [0x55u8; 32],
            account_hash: [0x12u8; 32],
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        let verified = verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account)
            .expect("valid masterchain proof");
        assert_eq!(
            verified,
            VerifiedAccountState::Present {
                last_trans_lt: cfg.last_trans_lt,
                last_trans_hash: cfg.last_trans_hash,
                balance_nano: cfg.balance,
                status: AccountStatusKind::Active,
            }
        );
    }

    #[test]
    fn verify_account_state_valid_absent() {
        // Empty HashmapAugE (present bit 0).
        let cfg = ScenarioCfg {
            present: false,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        let verified = verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account)
            .expect("valid absent proof");
        assert_eq!(verified, VerifiedAccountState::Absent);

        // Present hashmap whose unpruned label diverges from the queried key.
        let cfg = ScenarioCfg {
            present: false,
            absent_via_map: true,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        let verified = verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account)
            .expect("valid absent lookup proof");
        assert_eq!(verified, VerifiedAccountState::Absent);

        // Masterchain absent proof.
        let cfg = ScenarioCfg {
            masterchain: true,
            present: false,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        let verified = verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account)
            .expect("valid absent masterchain proof");
        assert_eq!(verified, VerifiedAccountState::Absent);
    }

    #[test]
    fn verify_account_state_rejects_shard_descr_tampering() {
        let cfg = ScenarioCfg::default();

        // Tampered shardblk root_hash.
        let sc = build_scenario(&cfg);
        let mut raw = sc.raw.clone();
        raw.shardblk.root_hash[0] ^= 0x01;
        assert!(verify_and_extract_account_state(&sc.mc_block, &raw, &sc.account).is_err());

        // Tampered shardblk seqno.
        let sc = build_scenario(&cfg);
        let mut raw = sc.raw.clone();
        raw.shardblk.seqno += 1;
        assert!(verify_and_extract_account_state(&sc.mc_block, &raw, &sc.account).is_err());

        // Negative shardblk seqno is rejected explicitly before any u32 cast.
        let sc = build_scenario(&cfg);
        let mut raw = sc.raw.clone();
        raw.shardblk.seqno = -1;
        assert!(verify_and_extract_account_state(&sc.mc_block, &raw, &sc.account).is_err());

        // Tampered shardblk file_hash.
        let sc = build_scenario(&cfg);
        let mut raw = sc.raw.clone();
        raw.shardblk.file_hash[0] ^= 0x01;
        assert!(verify_and_extract_account_state(&sc.mc_block, &raw, &sc.account).is_err());

        // Wrong shard prefix that still passes shard_contains_address, caught by
        // the BinTree leaf shard id equality check.
        let sc = build_scenario(&cfg);
        let mut raw = sc.raw.clone();
        raw.shardblk.shard = 0xC000_0000_0000_0000u64 as i64;
        assert!(shard_contains_address(raw.shardblk.shard, &sc.account.hash));
        assert!(verify_and_extract_account_state(&sc.mc_block, &raw, &sc.account).is_err());

        // Wrong shard prefix that fails shard_contains_address.
        let sc = build_scenario(&cfg);
        let mut raw = sc.raw.clone();
        raw.shardblk.shard = 0x4000_0000_0000_0000u64 as i64;
        assert!(verify_and_extract_account_state(&sc.mc_block, &raw, &sc.account).is_err());

        // Tampered AccountState id mismatch.
        let sc = build_scenario(&cfg);
        let mut raw = sc.raw.clone();
        raw.id.seqno += 1;
        assert!(verify_and_extract_account_state(&sc.mc_block, &raw, &sc.account).is_err());
    }

    #[test]
    fn verify_account_state_rejects_state_and_account_mismatches() {
        let cfg = ScenarioCfg::default();

        // Tampered raw.state cell: valid Account cell, but different balance, so
        // its hash does not match the ShardAccount reference in the proof.
        let sc = build_scenario(&cfg);
        let mut raw = sc.raw.clone();
        let tampered_spec = AccountSpec {
            balance: cfg.balance + 1,
            last_lt: cfg.last_trans_lt,
            status: AccountStatusKind::Active,
            storage_extra_info: false,
            due_payment_some: false,
            extra_currencies: false,
            addr_var: false,
            anycast_depth: None,
            storage_cells_len7: false,
        };
        raw.state = encode_account_boc(&sc.account, &tampered_spec);
        assert!(verify_and_extract_account_state(&sc.mc_block, &raw, &sc.account).is_err());

        // Tampered raw.state BOC not matching an Account hash even with correct
        // shape: replace with a BOC of a different ordinary cell.
        let sc = build_scenario(&cfg);
        let mut raw = sc.raw.clone();
        raw.state = {
            let mut g = Graph::new();
            let mut tb = TB::new();
            tb.store_uint(0x1234, 16);
            let idx = g.add_ordinary_bits(tb, &[]);
            encode_subgraph(&g.nodes, &[idx], true)
        };
        assert!(verify_and_extract_account_state(&sc.mc_block, &raw, &sc.account).is_err());

        // DepthBalanceInfo grams mismatch vs AccountStorage balance.
        let cfg = ScenarioCfg {
            depth_balance_grams: Some(1_000_000_001),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // ShardAccount last_trans_lt >= AccountStorage last_trans_end_lt must be rejected.
        let cfg = ScenarioCfg {
            shard_account_lt: Some(43),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
        let cfg = ScenarioCfg {
            shard_account_lt: Some(44),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
    }

    #[test]
    fn verify_account_state_rejects_pruned_branch_absence_spoofing() {
        // ShardAccounts reference is a PrunedBranch; it must fail closed rather
        // than being interpreted as an absence proof.
        let cfg = ScenarioCfg {
            present: false,
            pruned_spoof: true,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
    }

    // ------------------------------------------------------------------
    // DAG bomb / cycle / depth limits
    // ------------------------------------------------------------------

    #[test]
    fn rejects_four_ref_dag_bomb_and_cycles() {
        // Exponential DAG: 9 cells, each referencing the next cell 4 times.
        // Expanded tree has (4^9 - 1)/3 = 87,381 nodes > MAX_BOC_CELLS (65,536).
        let mut nodes = Vec::new();
        for i in 0..9 {
            let refs = if i < 8 { vec![i + 1; 4] } else { Vec::new() };
            nodes.push(RawNode {
                level_mask: 0,
                exotic: false,
                has_hashes: false,
                data: Vec::new(),
                bit_len: 0,
                refs,
            });
        }
        let boc = encode_boc(&nodes, &[0], true, false);
        assert!(ProofCell::from_boc(&boc).is_err());

        // Small shared DAG below the limit still parses.
        let small_nodes = vec![
            RawNode {
                level_mask: 0,
                exotic: false,
                has_hashes: false,
                data: Vec::new(),
                bit_len: 0,
                refs: Vec::new(),
            },
            RawNode {
                level_mask: 0,
                exotic: false,
                has_hashes: false,
                data: Vec::new(),
                bit_len: 0,
                refs: vec![0, 0],
            },
            RawNode {
                level_mask: 0,
                exotic: false,
                has_hashes: false,
                data: Vec::new(),
                bit_len: 0,
                refs: vec![1, 1, 1],
            },
        ];
        let small_boc = encode_boc(&small_nodes, &[2], true, false);
        let roots = ProofCell::from_boc(&small_boc).unwrap();
        assert_eq!(roots[0].refs().len(), 3);
        assert_eq!(roots[0].refs()[0].refs().len(), 2);

        // Direct self-cycle.
        let cyclic = vec![RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: Vec::new(),
            bit_len: 0,
            refs: vec![0],
        }];
        let cyclic_boc = encode_boc(&cyclic, &[0], true, false);
        assert!(ProofCell::from_boc(&cyclic_boc).is_err());

        // Two-node cycle.
        let two_cycle = vec![
            RawNode {
                level_mask: 0,
                exotic: false,
                has_hashes: false,
                data: Vec::new(),
                bit_len: 0,
                refs: vec![1],
            },
            RawNode {
                level_mask: 0,
                exotic: false,
                has_hashes: false,
                data: Vec::new(),
                bit_len: 0,
                refs: vec![0],
            },
        ];
        let two_cycle_boc = encode_boc(&two_cycle, &[0], false, false);
        assert!(ProofCell::from_boc(&two_cycle_boc).is_err());

        // Depth > MAX_BOC_DEPTH (512): a 514-cell chain has 513 edges.
        let mut deep = Vec::new();
        for i in 0..=MAX_BOC_DEPTH + 1 {
            let refs = if i < MAX_BOC_DEPTH + 1 {
                vec![i + 1]
            } else {
                Vec::new()
            };
            deep.push(RawNode {
                level_mask: 0,
                exotic: false,
                has_hashes: false,
                data: Vec::new(),
                bit_len: 0,
                refs,
            });
        }
        let deep_boc = encode_boc(&deep, &[0], false, false);
        assert!(ProofCell::from_boc(&deep_boc).is_err());
    }

    // ------------------------------------------------------------------
    // ProofSlice helper checks
    // ------------------------------------------------------------------

    #[test]
    fn proof_slice_helpers_and_fail_closed_cells() {
        let mut g = Graph::new();
        let pruned = g.add_pruned(1, &[[0x11u8; 32]], &[1]);
        let lib = g.add_library([0x22u8; 32]);
        let roots = parse_roots(&g.nodes, &[pruned, lib]);
        assert!(ProofSlice::new(&roots[0]).is_err());
        assert!(ProofSlice::new(&roots[1]).is_err());

        // Bits + refs cell for slice reads.
        let mut g = Graph::new();
        let void = g.add_ordinary_bits(TB::new(), &[]);
        let mut tb = TB::new();
        tb.store_uint(0x12, 8);
        tb.store_uint(0x3456, 16);
        tb.store_uint(0x789A_BCDE, 32);
        tb.store_bit(true);
        tb.store_bytes(&[0x5Au8; 32]);
        tb.store_uint(0x1234, 16);
        let cell_idx = g.add_ordinary_bits(tb, &[void]);
        let roots = parse_roots(&g.nodes, &[cell_idx]);
        let mut slice = ProofSlice::new(&roots[0]).unwrap();
        assert_eq!(slice.remaining_bits(), 8 + 16 + 32 + 1 + 256 + 16);
        assert_eq!(slice.remaining_refs(), 1);
        assert_eq!(slice.read_u8().unwrap(), 0x12);
        assert_eq!(slice.read_u16().unwrap(), 0x3456);
        assert_eq!(slice.read_u32().unwrap(), 0x789A_BCDE);
        assert!(slice.read_bool().unwrap());
        assert_eq!(slice.read_bits_256().unwrap(), [0x5Au8; 32]);
        assert_eq!(slice.read_u16().unwrap(), 0x1234);
        assert_eq!(slice.remaining_bits(), 0);
        assert!(slice.read_u8().is_err());
        assert!(slice.load_maybe_ref().is_err());
        slice.skip_bits(0).unwrap();

        // read_var_uint overflow: 8-bit length prefix saying 200 bytes.
        let mut g = Graph::new();
        let mut tb = TB::new();
        tb.store_uint(200, 8);
        let idx = g.add_ordinary_bits(tb, &[]);
        let roots = parse_roots(&g.nodes, &[idx]);
        let mut slice = ProofSlice::new(&roots[0]).unwrap();
        assert!(slice.read_var_uint(8).is_err());
        let mut slice = ProofSlice::new(&roots[0]).unwrap();
        assert!(slice.read_uint(129).is_err());

        // load_maybe_ref / load_ref_slice / load_ref.
        let mut g = Graph::new();
        let child = g.add_ordinary_bits({
            let mut b = TB::new();
            b.store_uint(0xAB, 8);
            b
        }, &[]);
        let mut tb = TB::new();
        tb.store_bit(true);
        tb.store_bit(false);
        let parent = g.add_ordinary_bits(tb, &[child]);
        let roots = parse_roots(&g.nodes, &[parent]);
        let mut slice = ProofSlice::new(&roots[0]).unwrap();
        assert!(slice.load_maybe_ref().unwrap().is_some());
        assert!(slice.load_maybe_ref().unwrap().is_none());
        let mut slice = ProofSlice::new(&roots[0]).unwrap();
        let mut child_slice = slice.load_ref_slice().unwrap();
        assert_eq!(child_slice.read_u8().unwrap(), 0xAB);
    }

    // ------------------------------------------------------------------
    // PoC regression tests: GV19 CompactMerkleUpdate, identity binding,
    // Account.addr / split_depth, VarUInteger bounds, ShardAccounts forks.
    // ------------------------------------------------------------------

    fn add_compact_merkle_update(
        g: &mut Graph,
        old_idx: usize,
        new_ref_idx: usize,
        tag: u8,
        new_hash: [u8; 32],
        old_depth: u16,
        new_depth: u16,
    ) -> usize {
        let (old_hash, _, _) = g.info(old_idx);
        let mut data = vec![tag];
        data.extend_from_slice(&old_hash);
        data.extend_from_slice(&new_hash);
        data.extend_from_slice(&old_depth.to_be_bytes());
        data.extend_from_slice(&new_depth.to_be_bytes());
        assert_eq!(data.len(), 69);
        let mut tb = TB::new();
        tb.store_bytes(&data);
        g.add_ordinary_bits(tb, &[old_idx, new_ref_idx])
    }

    fn build_compact_gv19_case(pruned: bool) -> (BlockIdExt, AccountStateRaw, TonAddress) {
        let account = TonAddress::new(-1, [0xA5u8; 32]);
        let mut g = Graph::new();
        let mut accounts_tb = TB::new();
        accounts_tb.store_bit(false); // empty ShardAccounts
        store_empty_depth_balance(&mut accounts_tb);
        let accounts_idx = g.add_ordinary_bits(accounts_tb, &[]);
        let state_idx =
            build_shard_state_node(&mut g, accounts_idx, -1, None, 0, 0, 0, 1000);
        let (state_hash, state_depth, _) = g.info(state_idx);
        let mp_state = g.add_merkle_proof(state_idx);
        let old_state_idx = g.add_ordinary_bits(TB::new(), &[]);
        let (_, old_depth, _) = g.info(old_state_idx);
        let new_ref_idx = if pruned {
            g.add_pruned(1, &[state_hash], &[state_depth])
        } else {
            mp_state
        };
        let compact_idx = add_compact_merkle_update(
            &mut g,
            old_state_idx,
            new_ref_idx,
            0x04,
            state_hash,
            old_depth,
            state_depth,
        );
        let block_idx = build_block_node(&mut g, compact_idx, 0);
        let block_hash = g.info(block_idx).0;
        let mp_block = g.add_merkle_proof(block_idx);
        let proof_boc = encode_subgraph(&g.nodes, &[mp_block, mp_state], true);
        let mc_block = BlockIdExt {
            workchain: -1,
            shard: i64::MIN,
            seqno: 1000,
            root_hash: block_hash,
            file_hash: [0xCDu8; 32],
        };
        let raw = AccountStateRaw {
            id: mc_block.clone(),
            shardblk: mc_block.clone(),
            shard_proof: Vec::new(),
            proof: proof_boc,
            state: Vec::new(),
        };
        (mc_block, raw, account)
    }

    #[derive(Clone, Copy)]
    enum CompactRefKind {
        MerkleProof,
        Ordinary,
    }

    fn build_compact_tampered_case(
        tag: u8,
        hash_mismatch: bool,
        new_depth_override: Option<u16>,
        ref_kind: CompactRefKind,
    ) -> CoreResult<VerifiedAccountState> {
        let account = TonAddress::new(-1, [0xA5u8; 32]);
        let mut g = Graph::new();
        let mut accounts_tb = TB::new();
        accounts_tb.store_bit(false);
        store_empty_depth_balance(&mut accounts_tb);
        let accounts_idx = g.add_ordinary_bits(accounts_tb, &[]);
        let state_idx =
            build_shard_state_node(&mut g, accounts_idx, -1, None, 0, 0, 0, 1000);
        let (state_hash, state_depth, _) = g.info(state_idx);
        let mp_state = g.add_merkle_proof(state_idx);
        let old_state_idx = g.add_ordinary_bits(TB::new(), &[]);
        let (_, old_depth, _) = g.info(old_state_idx);
        let new_ref_idx = match ref_kind {
            CompactRefKind::MerkleProof => mp_state,
            CompactRefKind::Ordinary => old_state_idx,
        };
        let data_new_hash = if hash_mismatch { [0xEEu8; 32] } else { state_hash };
        let new_depth = new_depth_override.unwrap_or(state_depth);
        let compact_idx = add_compact_merkle_update(
            &mut g,
            old_state_idx,
            new_ref_idx,
            tag,
            data_new_hash,
            old_depth,
            new_depth,
        );
        let block_idx = build_block_node(&mut g, compact_idx, 0);
        let block_hash = g.info(block_idx).0;
        let mp_block = g.add_merkle_proof(block_idx);
        let proof_boc = encode_subgraph(&g.nodes, &[mp_block, mp_state], true);
        let mc_block = BlockIdExt {
            workchain: -1,
            shard: i64::MIN,
            seqno: 1000,
            root_hash: block_hash,
            file_hash: [0xCDu8; 32],
        };
        let raw = AccountStateRaw {
            id: mc_block.clone(),
            shardblk: mc_block.clone(),
            shard_proof: Vec::new(),
            proof: proof_boc,
            state: Vec::new(),
        };
        verify_and_extract_account_state(&mc_block, &raw, &account)
    }

    #[test]
    fn compact_merkle_update_gv19_valid_and_tampered() {
        // Valid GV19 CompactMerkleUpdate with unpruned MerkleProof new ref.
        let (mc_block, raw, account) = build_compact_gv19_case(false);
        assert_eq!(
            verify_and_extract_account_state(&mc_block, &raw, &account).unwrap(),
            VerifiedAccountState::Absent
        );

        // Valid GV19 CompactMerkleUpdate with PrunedBranch new ref.
        let (mc_block, raw, account) = build_compact_gv19_case(true);
        assert_eq!(
            verify_and_extract_account_state(&mc_block, &raw, &account).unwrap(),
            VerifiedAccountState::Absent
        );

        // Bad tag.
        assert!(build_compact_tampered_case(
            0x05,
            false,
            None,
            CompactRefKind::MerkleProof
        )
        .is_err());

        // new_hash disagrees with the MerkleProof reference.
        assert!(build_compact_tampered_case(
            0x04,
            true,
            None,
            CompactRefKind::MerkleProof
        )
        .is_err());

        // Depth above 1024.
        assert!(build_compact_tampered_case(
            0x04,
            false,
            Some(1025),
            CompactRefKind::MerkleProof
        )
        .is_err());

        // MerkleProof depth disagrees with CompactMerkleUpdate new_depth.
        assert!(build_compact_tampered_case(
            0x04,
            false,
            Some(77),
            CompactRefKind::MerkleProof
        )
        .is_err());

        // Wrong new_ref cell type (ordinary instead of MerkleProof/PrunedBranch).
        assert!(build_compact_tampered_case(
            0x04,
            false,
            None,
            CompactRefKind::Ordinary
        )
        .is_err());

        // PrunedBranch ref is accepted even if embedded depth differs from the
        // compact descriptor (parser only validates MerkleProof refs).
        let (mc_block, raw, account) = build_compact_gv19_case(true);
        assert!(verify_and_extract_account_state(&mc_block, &raw, &account).is_ok());
    }

    #[test]
    fn verify_account_state_enforces_mc_block_and_workchain_binding() {
        let sc = build_scenario(&ScenarioCfg::default());

        // Non-masterchain mc_block identity.
        let mut bad_mc = sc.mc_block.clone();
        bad_mc.workchain = 0;
        let mut bad_raw = sc.raw.clone();
        bad_raw.id.workchain = 0;
        assert!(verify_and_extract_account_state(&bad_mc, &bad_raw, &sc.account).is_err());

        let mut bad_mc = sc.mc_block.clone();
        bad_mc.shard = 0;
        let mut bad_raw = sc.raw.clone();
        bad_raw.id.shard = 0;
        assert!(verify_and_extract_account_state(&bad_mc, &bad_raw, &sc.account).is_err());

        let mut bad_mc = sc.mc_block.clone();
        bad_mc.seqno = -1;
        let mut bad_raw = sc.raw.clone();
        bad_raw.id.seqno = -1;
        assert!(verify_and_extract_account_state(&bad_mc, &bad_raw, &sc.account).is_err());

        // Masterchain account requires raw.shardblk == mc_block.
        let mc_cfg = ScenarioCfg {
            masterchain: true,
            ..ScenarioCfg::default()
        };
        let mc_sc = build_scenario(&mc_cfg);
        let mut raw = mc_sc.raw.clone();
        raw.shardblk.seqno += 1;
        assert!(verify_and_extract_account_state(&mc_sc.mc_block, &raw, &mc_sc.account).is_err());

        // State workchain mismatches expected block workchain.
        let cfg = ScenarioCfg {
            masterchain: true,
            state_workchain_id: Some(0),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        let cfg = ScenarioCfg {
            state_workchain_id: Some(-1),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        let cfg = ScenarioCfg {
            mc_state_workchain_id: Some(0),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
    }

    #[test]
    fn verify_account_state_enforces_global_id_seqno_and_shard_identity() {
        // State global_id mismatches its own block's global_id.
        let cfg = ScenarioCfg {
            state_global_id: Some(7),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // Block global_id mismatches state global_id.
        let cfg = ScenarioCfg {
            target_block_global_id: Some(7),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // Basechain shard_state.global_id != mc_state.global_id (each matches
        // its own block's global_id).
        let cfg = ScenarioCfg {
            global_id: 1,
            mc_global_id: Some(2),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // Matching non-zero global_id across both chains succeeds.
        let cfg = ScenarioCfg {
            global_id: 9,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_ok());

        // Masterchain state global_id mismatches its mc block in basechain proof.
        let cfg = ScenarioCfg {
            mc_state_global_id: Some(5),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // seq_no mismatches.
        let cfg = ScenarioCfg {
            state_seqno: Some(124),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        let cfg = ScenarioCfg {
            masterchain: true,
            state_seqno: Some(1001),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        let cfg = ScenarioCfg {
            mc_state_seqno: Some(999),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // Non-canonical shard_prefix for pfx_bits = 1.
        let cfg = ScenarioCfg {
            shard_pfx_bits: 1,
            shard_prefix: 1,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        let cfg = ScenarioCfg {
            mc_shard_pfx_bits: 1,
            mc_shard_prefix: 1,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // Canonical pfx_bits = 1 gives shard_id 0x4000... which mismatches the
        // expected shardblk.shard (i64::MIN). Account hash top bit 0 passes
        // shard_contains_address and BinTree leaf checks so the identity check
        // is what rejects it.
        let mut hash = [0xA5u8; 32];
        hash[0] = 0x25;
        let cfg = ScenarioCfg {
            shard_pfx_bits: 1,
            shard_prefix: 0,
            account_hash: hash,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(shard_contains_address(sc.raw.shardblk.shard, &hash));
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // pfx_bits = 0 with non-zero shard_prefix is non-canonical.
        let cfg = ScenarioCfg {
            shard_pfx_bits: 0,
            shard_prefix: 0x8000_0000_0000_0000u64,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
    }

    #[test]
    fn verify_account_state_rejects_account_addr_anycast_and_storage_tampering() {
        // Different workchain in Account.addr.
        let cfg = ScenarioCfg {
            account_cell_addr: Some(TonAddress::new(1, [0xA5; 32])),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // Different hash in Account.addr.
        let cfg = ScenarioCfg {
            account_cell_addr: Some(TonAddress::new(0, [0xA6; 32])),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // addr_var in Account.addr rejected.
        let cfg = ScenarioCfg {
            account_addr_var: true,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // Matching anycast depth and DepthBalanceInfo split_depth succeeds.
        let cfg = ScenarioCfg {
            account_anycast_depth: Some(5),
            leaf_split_depth: Some(5),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_ok());

        // Anycast depth vs split_depth mismatch rejected.
        let cfg = ScenarioCfg {
            account_anycast_depth: Some(5),
            leaf_split_depth: Some(0),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // Non-zero split_depth with no anycast rejected.
        let cfg = ScenarioCfg {
            leaf_split_depth: Some(5),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // Anycast depth 0 and 31 rejected.
        let cfg = ScenarioCfg {
            account_anycast_depth: Some(0),
            leaf_split_depth: Some(0),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        let cfg = ScenarioCfg {
            account_anycast_depth: Some(31),
            leaf_split_depth: Some(31),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

        // StorageUsed VarUInteger 7 with length == 7 rejected.
        let cfg = ScenarioCfg {
            storage_cells_len7: true,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
    }

    fn graph_with_shard_accounts_fork(
        refs_extra: usize,
        other_present: bool,
        trailing_bit: bool,
        split_depth: u128,
    ) -> Vec<ProofCell> {
        let mut g = Graph::new();
        let left = g.add_ordinary_bits(
            {
                let mut b = TB::new();
                b.store_bit(false);
                b.store_bit(false);
                b.store_uint(0x11, 8);
                b
            },
            &[],
        );
        let right = g.add_ordinary_bits(
            {
                let mut b = TB::new();
                b.store_bit(false);
                b.store_bit(false);
                b.store_uint(0x22, 8);
                b
            },
            &[],
        );
        let extra = g.add_ordinary_bits(
            {
                let mut b = TB::new();
                b.store_uint(0x33, 8);
                b
            },
            &[],
        );
        let mut refs = vec![left, right];
        for _ in 0..refs_extra {
            refs.push(extra);
        }
        let mut root_tb = TB::new();
        root_tb.store_bit(false); // hml_short
        root_tb.store_bit(false); // 0-bit label
        root_tb.store_uint(split_depth, 5);
        root_tb.store_uint(0, 4); // grams len 0
        root_tb.store_bit(other_present);
        if trailing_bit {
            root_tb.store_bit(true);
        }
        let root = g.add_ordinary_bits(root_tb, &refs);
        parse_roots(&g.nodes, &[root])
    }

    fn account_with_state_init_tail(
        account: &TonAddress,
        trailing_bit: bool,
        trailing_ref: bool,
    ) -> ProofCell {
        let mut g = Graph::new();
        let extra_ref = if trailing_ref {
            Some(g.add_ordinary_bits(TB::new(), &[]))
        } else {
            None
        };
        let mut tb = TB::new();
        tb.store_bit(true); // account$1
        tb.store_uint(2, 2); // addr_std$10
        tb.store_bit(false); // no anycast
        tb.store_uint(account.workchain as u8 as u128, 8);
        tb.store_bytes(&account.hash);
        tb.store_var_uint(0, 3); // StorageUsed cells
        tb.store_var_uint(0, 3); // StorageUsed bits
        tb.store_uint(0b000, 3); // storage_extra_none
        tb.store_uint(1234, 32); // last_paid
        tb.store_bit(false); // no due payment
        tb.store_u64(43, 64); // AccountStorage last_trans_lt
        tb.store_grams(1_000); // balance
        tb.store_bit(false); // no extra currencies
        tb.store_bit(true); // account_active$1
        for _ in 0..5 {
            tb.store_bit(false); // inline StateInit with all Maybe fields absent
        }
        if trailing_bit {
            tb.store_bit(true);
        }
        let mut refs = Vec::new();
        if let Some(extra) = extra_ref {
            refs.push(extra);
        }
        let idx = g.add_ordinary_bits(tb, &refs);
        parse_roots(&g.nodes, &[idx])
            .into_iter()
            .next()
            .expect("one account root")
    }

    #[test]
    fn parse_account_cell_rejects_trailing_bits_and_refs_after_inline_state_init() {
        let account = TonAddress::new(0, [0xA5; 32]);
        let valid = account_with_state_init_tail(&account, false, false);
        assert_eq!(
            parse_account_cell(&valid, &account, 0).unwrap(),
            (AccountStatusKind::Active, 43, 1_000)
        );
        let trailing_bit = account_with_state_init_tail(&account, true, false);
        let err = parse_account_cell(&trailing_bit, &account, 0).unwrap_err();
        assert!(
            err.to_string()
                .contains("unexpected trailing data in Account cell"),
            "{err}"
        );
        let trailing_ref = account_with_state_init_tail(&account, false, true);
        let err = parse_account_cell(&trailing_ref, &account, 0).unwrap_err();
        assert!(
            err.to_string()
                .contains("unexpected trailing data in Account cell"),
            "{err}"
        );
    }

    #[test]
    fn shard_accounts_fork_validates_extra_and_ref_count() {
        // Valid 2-ref fork (no extra currencies).
        let roots = graph_with_shard_accounts_fork(0, false, false, 0);
        let mut slice = shard_accounts_lookup(&roots[0], &[0x00], 1)
            .unwrap()
            .expect("left leaf");
        assert_eq!(slice.read_u8().unwrap(), 0x11);
        let mut slice = shard_accounts_lookup(&roots[0], &[0x80], 1)
            .unwrap()
            .expect("right leaf");
        assert_eq!(slice.read_u8().unwrap(), 0x22);

        // Valid 3-ref fork (extra currencies ref present).
        let roots = graph_with_shard_accounts_fork(1, true, false, 0);
        assert!(shard_accounts_lookup(&roots[0], &[0x00], 1)
            .unwrap()
            .is_some());

        // Four refs rejected.
        let roots = graph_with_shard_accounts_fork(2, false, false, 0);
        assert!(shard_accounts_lookup(&roots[0], &[0x00], 1).is_err());

        // Trailing bits rejected.
        let roots = graph_with_shard_accounts_fork(0, false, true, 0);
        assert!(shard_accounts_lookup(&roots[0], &[0x00], 1).is_err());

        // Trailing 3rd ref when other_present == false rejected.
        let roots = graph_with_shard_accounts_fork(1, false, false, 0);
        assert!(shard_accounts_lookup(&roots[0], &[0x00], 1).is_err());

        // other_present == true without 3rd ref rejected.
        let roots = graph_with_shard_accounts_fork(0, true, false, 0);
        assert!(shard_accounts_lookup(&roots[0], &[0x00], 1).is_err());

        // split_depth > 30 rejected.
        let roots = graph_with_shard_accounts_fork(0, false, false, 31);
        assert!(shard_accounts_lookup(&roots[0], &[0x00], 1).is_err());
    }
}
