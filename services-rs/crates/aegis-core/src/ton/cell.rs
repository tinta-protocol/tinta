//! TON TL-B cell builder, canonical cell hash, BOC serialization and a minimal
//! BOC reader for decoding address slices returned by `runGetMethod`.

use sha2::{Digest, Sha256};

use crate::address::{Hash32, TonAddress};
use crate::error::{CoreError, CoreResult};
use crate::u256::U256;

pub const MAX_CELL_BITS: usize = 1023;
pub const MAX_CELL_REFS: usize = 4;
/// Hard bounds for untrusted BOC decoding (prevents allocation/CPU/stack DoS).
pub const MAX_BOC_CELLS: usize = 65_536;
pub const MAX_BOC_ROOTS: usize = 64;
pub const MAX_BOC_DEPTH: usize = 512;

#[derive(Clone, Debug)]
pub struct Cell {
    pub(crate) data: Vec<u8>, // padded data bytes (padding = 1 then zeros)
    pub(crate) bit_len: usize,
    pub(crate) refs: Vec<Cell>,
    hash: Hash32,
    depth: u16,
}

impl PartialEq for Cell {
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash
    }
}

impl Eq for Cell {}

impl Cell {
    pub fn new(data: &[u8], bit_len: usize, refs: Vec<Cell>) -> CoreResult<Self> {
        if bit_len > MAX_CELL_BITS {
            return Err(CoreError::Protocol(format!(
                "cell bits overflow: {bit_len} > {MAX_CELL_BITS}"
            )));
        }
        if refs.len() > MAX_CELL_REFS {
            return Err(CoreError::Protocol(format!(
                "cell refs overflow: {} > {MAX_CELL_REFS}",
                refs.len()
            )));
        }
        let expected_bytes = (bit_len + 7) / 8;
        if data.len() < expected_bytes {
            return Err(CoreError::Protocol(
                "cell data shorter than bit length".to_string(),
            ));
        }
        let mut padded = vec![0u8; expected_bytes];
        padded.copy_from_slice(&data[..expected_bytes]);
        // Clear bits past bit_len and set the mandatory completion padding bit.
        let rem = bit_len % 8;
        if rem != 0 {
            let last = expected_bytes - 1;
            let keep_mask = 0xFFu8 << (8 - rem);
            padded[last] &= keep_mask;
            padded[last] |= 1u8 << (7 - rem);
        }
        let depth = if refs.is_empty() {
            0u16
        } else {
            let max_child = refs.iter().map(|r| r.depth).max().unwrap_or(0);
            max_child
                .checked_add(1)
                .ok_or_else(|| CoreError::Protocol("cell depth overflow".to_string()))?
        };
        let d1 = refs.len() as u8; // ordinary, level mask 0
        let d2 = (padded.len() + bit_len / 8) as u8;
        let mut h = Sha256::new();
        h.update([d1, d2]);
        h.update(&padded);
        for r in &refs {
            h.update(r.depth.to_be_bytes());
        }
        for r in &refs {
            h.update(r.hash);
        }
        let hash: Hash32 = h.finalize().into();
        Ok(Self {
            data: padded,
            bit_len,
            refs,
            hash,
            depth,
        })
    }

    pub fn hash(&self) -> Hash32 {
        self.hash
    }

    pub fn hash_hex(&self) -> String {
        hex::encode(self.hash)
    }

    pub fn depth(&self) -> u16 {
        self.depth
    }

    pub fn bit_len(&self) -> usize {
        self.bit_len
    }

    pub fn refs(&self) -> &[Cell] {
        &self.refs
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Reads a big-endian unsigned integer from an arbitrary bit offset.
    pub fn read_uint_bits(&self, offset: usize, bits: usize) -> CoreResult<U256> {
        let end = offset
            .checked_add(bits)
            .ok_or_else(|| CoreError::Protocol("cell bit range overflow".to_string()))?;
        if bits == 0 || bits > 256 || end > self.bit_len {
            return Err(CoreError::Protocol(format!(
                "cell bit range out of bounds (offset={offset}, bits={bits}, len={})",
                self.bit_len
            )));
        }
        let mut out = U256::ZERO;
        for i in 0..bits {
            let pos = offset + i;
            let byte = self.data[pos / 8];
            let bit = (byte >> (7 - (pos % 8))) & 1;
            let mut limbs = out.0;
            // shift left by 1 across 4 limbs
            let mut carry = bit as u64;
            for limb in limbs.iter_mut() {
                let new_carry = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = new_carry;
            }
            out = U256(limbs);
        }
        Ok(out)
    }

    /// Decodes a standard internal address slice (267 bits) and rejects
    /// anycast / non-Basechain addresses.
    pub fn parse_basechain_address_slice(&self) -> CoreResult<TonAddress> {
        if self.bit_len < 267 {
            return Err(CoreError::Address(
                "address slice is shorter than 267 bits".to_string(),
            ));
        }
        let tag = self.read_uint_bits(0, 2)?.low_u64();
        if tag != 2 {
            return Err(CoreError::Address(
                "expected addr_std internal address (tag 10)".to_string(),
            ));
        }
        let anycast = self.read_uint_bits(2, 1)?.low_u64();
        if anycast != 0 {
            return Err(CoreError::Address(
                "anycast address is not allowed".to_string(),
            ));
        }
        let wc_raw = self.read_uint_bits(3, 8)?.low_u64() as u8;
        let wc = wc_raw as i8;
        if wc != 0 {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {wc}"
            )));
        }
        let hash_u = self.read_uint_bits(11, 256)?;
        Ok(TonAddress::new(wc, hash_u.to_be_bytes()))
    }

    /// Decodes a required standard Basechain address at `bit_offset` (T-08:
    /// rejects masterchain, other workchains, anycast and non-`addr_std`).
    pub fn parse_basechain_address_at(&self, bit_offset: usize) -> CoreResult<TonAddress> {
        if self.bit_len < bit_offset.saturating_add(267) {
            return Err(CoreError::Address(
                "address slice is shorter than 267 bits".to_string(),
            ));
        }
        let tag = self.read_uint_bits(bit_offset, 2)?.low_u64();
        if tag != 2 {
            return Err(CoreError::Address(
                "expected addr_std internal address (tag 10)".to_string(),
            ));
        }
        let anycast = self.read_uint_bits(bit_offset + 2, 1)?.low_u64();
        if anycast != 0 {
            return Err(CoreError::Address(
                "anycast address is not allowed".to_string(),
            ));
        }
        let wc_raw = self.read_uint_bits(bit_offset + 3, 8)?.low_u64() as u8;
        let wc = wc_raw as i8;
        if wc != 0 {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {wc}"
            )));
        }
        let hash_u = self.read_uint_bits(bit_offset + 11, 256)?;
        Ok(TonAddress::new(wc, hash_u.to_be_bytes()))
    }

    /// Decodes an optional `address?` field: `addr_none$00` (exactly two bits
    /// at `bit_offset`) maps to `None`; `addr_std` must be Basechain (`wc=0`).
    /// Masterchain / anycast / addr_var / addr_extern are rejected (T-08).
    pub fn parse_optional_basechain_address_at(
        &self,
        bit_offset: usize,
    ) -> CoreResult<Option<TonAddress>> {
        if self.bit_len < bit_offset.saturating_add(2) {
            return Err(CoreError::Address(
                "optional address slice shorter than 2 bits".to_string(),
            ));
        }
        let tag = self.read_uint_bits(bit_offset, 2)?.low_u64();
        match tag {
            0 => {
                if self.bit_len != bit_offset + 2 {
                    return Err(CoreError::Address(
                        "addr_none address slice contains trailing bits".to_string(),
                    ));
                }
                Ok(None)
            }
            2 => self.parse_basechain_address_at(bit_offset).map(Some),
            other => Err(CoreError::Address(format!(
                "unsupported address tag {other} for optional Basechain address"
            ))),
        }
    }

    /// Serializes the cell (and all unique descendants) as a standard BOC.
    /// Defaults match `@ton/core` `Cell.toBoc()` (`idx=false`, `crc32=true`).
    pub fn to_boc(&self) -> Vec<u8> {
        self.to_boc_opts(false, true)
    }

    pub fn to_boc_opts(&self, has_idx: bool, has_crc32c: bool) -> Vec<u8> {
        let sorted = topological_sort(self);
        let cells_num = sorted.len();
        let bits_for = |v: usize| -> usize {
            if v == 0 {
                0
            } else {
                (usize::BITS - v.leading_zeros()) as usize
            }
        };
        let size_bytes = std::cmp::max((bits_for(cells_num) + 7) / 8, 1);
        let mut cell_sizes = Vec::with_capacity(cells_num);
        let mut total_cell_size = 0usize;
        for (cell, _) in &sorted {
            let sz = 2 + cell.data.len() + cell.refs.len() * size_bytes;
            total_cell_size += sz;
            cell_sizes.push(total_cell_size);
        }
        let offset_bytes = std::cmp::max((bits_for(total_cell_size) + 7) / 8, 1);

        let mut out = Vec::with_capacity(total_cell_size + 64);
        out.extend_from_slice(&0xb5ee9c72u32.to_be_bytes());
        let flags_byte = ((has_idx as u8) << 7)
            | ((has_crc32c as u8) << 6)
            | (0u8 << 5)
            | (0u8 << 3)
            | (size_bytes as u8 & 0x07);
        out.push(flags_byte);
        out.push(offset_bytes as u8);
        write_be_var(&mut out, cells_num, size_bytes);
        write_be_var(&mut out, 1, size_bytes); // roots
        write_be_var(&mut out, 0, size_bytes); // absent
        write_be_var(&mut out, total_cell_size, offset_bytes);
        write_be_var(&mut out, 0, size_bytes); // root index
        if has_idx {
            for sz in &cell_sizes {
                write_be_var(&mut out, *sz, offset_bytes);
            }
        }
        for (cell, ref_idxs) in &sorted {
            let d1 = cell.refs.len() as u8; // ordinary, level 0
            let d2 = (cell.data.len() + cell.bit_len / 8) as u8;
            out.push(d1);
            out.push(d2);
            out.extend_from_slice(&cell.data);
            for r in ref_idxs {
                write_be_var(&mut out, *r, size_bytes);
            }
        }
        if has_crc32c {
            let crc = crc32c(&out);
            out.extend_from_slice(&crc.to_le_bytes());
        }
        out
    }

    pub fn to_boc_base64(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(self.to_boc())
    }

    /// Parses a single-root BOC (used to decode address slices from RPC
    /// stack items). Supports the standard `0xb5ee9c72` magic with optional
    /// index and CRC32C.
    pub fn from_boc(bytes: &[u8]) -> CoreResult<Vec<Cell>> {
        if bytes.len() < 4 {
            return Err(CoreError::Protocol("BOC too short".to_string()));
        }
        let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != 0xb5ee9c72 {
            return Err(CoreError::Protocol(format!(
                "unsupported BOC magic {magic:#010x}"
            )));
        }
        let mut pos = 4usize;
        if bytes.len() < pos + 2 {
            return Err(CoreError::Protocol("truncated BOC header".to_string()));
        }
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
        if size_bytes == 0 || size_bytes > 4 {
            return Err(CoreError::Protocol("invalid BOC size_bytes".to_string()));
        }
        let offset_bytes = *bytes
            .get(pos)
            .ok_or_else(|| CoreError::Protocol("truncated BOC header".to_string()))?
            as usize;
        pos += 1;
        if offset_bytes == 0 || offset_bytes > 8 {
            return Err(CoreError::Protocol("invalid BOC offset_bytes".to_string()));
        }
        let cells_num = read_be_var(bytes, &mut pos, size_bytes)?;
        let roots_num = read_be_var(bytes, &mut pos, size_bytes)?;
        let _absent = read_be_var(bytes, &mut pos, size_bytes)?;
        let total_cell_size = read_be_var(bytes, &mut pos, offset_bytes)?;
        if roots_num == 0 {
            return Err(CoreError::Protocol("BOC has no roots".to_string()));
        }
        if cells_num == 0 || cells_num > MAX_BOC_CELLS {
            return Err(CoreError::Protocol(format!(
                "BOC cells count {cells_num} outside supported bound {MAX_BOC_CELLS}"
            )));
        }
        if cells_num > bytes.len() / 2 {
            return Err(CoreError::Protocol(
                "BOC cells count exceeds available bytes".to_string(),
            ));
        }
        if roots_num > MAX_BOC_ROOTS || roots_num > cells_num {
            return Err(CoreError::Protocol(format!(
                "BOC roots count {roots_num} exceeds bound"
            )));
        }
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
            let idx = read_be_var(bytes, &mut pos, size_bytes)?;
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
            let actual = crc32c(&bytes[..body_end]);
            if expected != actual {
                return Err(CoreError::Protocol("BOC CRC32C mismatch".to_string()));
            }
        }
        let mut raw_cells: Vec<RawCell> = Vec::with_capacity(cells_num);
        let mut cursor = pos;
        for _ in 0..cells_num {
            if cursor.checked_add(2).map(|e| e > body_end).unwrap_or(true) {
                return Err(CoreError::Protocol("truncated BOC cell".to_string()));
            }
            let d1 = bytes[cursor];
            let d2 = bytes[cursor + 1];
            cursor += 2;
            let refs_count = (d1 & 0x07) as usize;
            let exotic = (d1 & 0x08) != 0;
            let has_hashes = (d1 & 0x10) != 0;
            let level_mask = d1 >> 5;
            if exotic {
                return Err(CoreError::Protocol("exotic cells unsupported".to_string()));
            }
            if refs_count > MAX_CELL_REFS {
                return Err(CoreError::Protocol("too many refs in BOC cell".to_string()));
            }
            if has_hashes {
                let hash_count = level_mask.count_ones() as usize + 1;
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
            let data_bytesize = (d2 as usize + 1) / 2;
            let padding_added = (d2 & 1) != 0;
            let data_end = cursor
                .checked_add(data_bytesize)
                .ok_or_else(|| CoreError::Protocol("BOC cell data overflow".to_string()))?;
            if data_end > body_end {
                return Err(CoreError::Protocol("truncated BOC cell data".to_string()));
            }
            let raw_data = &bytes[cursor..data_end];
            cursor = data_end;
            let bit_len = if data_bytesize == 0 {
                0
            } else if padding_added {
                unpad_bit_len(raw_data)
            } else {
                data_bytesize * 8
            };
            let mut refs = Vec::with_capacity(refs_count);
            for _ in 0..refs_count {
                let r = read_be_var(bytes, &mut cursor, size_bytes)?;
                if r >= cells_num {
                    return Err(CoreError::Protocol(
                        "BOC ref index out of range".to_string(),
                    ));
                }
                refs.push(r);
            }
            raw_cells.push(RawCell {
                data: raw_data.to_vec(),
                bit_len,
                refs,
            });
        }
        if cursor != body_end {
            return Err(CoreError::Protocol(
                "BOC trailing bytes inside cell section".to_string(),
            ));
        }
        // H-1: bound the *expanded* DAG-to-tree size before any recursive
        // cloning/building. A tiny BOC whose cells each reference a shared
        // child 4 times has only linear unique cells but expands to 4^depth
        // nodes when materialized as owned `Cell` trees. Memoize subtree node
        // counts per raw cell (saturating arithmetic) and reject any root whose
        // expanded tree would exceed MAX_BOC_CELLS (or depth MAX_BOC_DEPTH)
        // before cloning starts.
        let mut subtree_nodes: Vec<usize> = vec![0; raw_cells.len()];
        // 0 = unvisited, 1 = visiting (cycle guard), 2 = done.
        let mut visit_state: Vec<u8> = vec![0; raw_cells.len()];
        fn compute_subtree_nodes(
            idx: usize,
            raw: &[RawCell],
            memo: &mut [usize],
            state: &mut [u8],
            depth: usize,
        ) -> CoreResult<usize> {
            if state[idx] == 2 {
                return Ok(memo[idx]);
            }
            if state[idx] == 1 {
                return Err(CoreError::Protocol("cyclic BOC references".to_string()));
            }
            if depth > MAX_BOC_DEPTH {
                return Err(CoreError::InvalidInput(format!(
                    "boc expanded cell graph exceeds limit: BOC cell nesting exceeds max depth {MAX_BOC_DEPTH}"
                )));
            }
            let entry = raw
                .get(idx)
                .ok_or_else(|| CoreError::Protocol("BOC ref index out of range".to_string()))?;
            state[idx] = 1;
            let mut total = 1usize;
            for &r in &entry.refs {
                let child = compute_subtree_nodes(r, raw, memo, state, depth + 1)?;
                total = total.saturating_add(child);
                if total > MAX_BOC_CELLS {
                    return Err(CoreError::InvalidInput(
                        "boc expanded cell graph exceeds limit".to_string(),
                    ));
                }
            }
            state[idx] = 2;
            memo[idx] = total;
            Ok(total)
        }
        let mut expanded_total = 0usize;
        for &idx in &root_indices {
            let expanded = compute_subtree_nodes(
                idx,
                &raw_cells,
                &mut subtree_nodes,
                &mut visit_state,
                0,
            )?;
            expanded_total = expanded_total.saturating_add(expanded);
            if expanded_total > MAX_BOC_CELLS {
                return Err(CoreError::InvalidInput(
                    "boc expanded cell graph exceeds limit".to_string(),
                ));
            }
        }
        let mut built: Vec<Option<Cell>> = vec![None; raw_cells.len()];
        fn build_cell(
            idx: usize,
            raw: &[RawCell],
            built: &mut Vec<Option<Cell>>,
            stack: &mut Vec<usize>,
            depth: usize,
        ) -> CoreResult<Cell> {
            if depth > MAX_BOC_DEPTH {
                return Err(CoreError::Protocol(format!(
                    "BOC cell nesting exceeds max depth {MAX_BOC_DEPTH}"
                )));
            }
            if let Some(c) = &built[idx] {
                return Ok(c.clone());
            }
            if stack.contains(&idx) {
                return Err(CoreError::Protocol("cyclic BOC references".to_string()));
            }
            let entry = raw
                .get(idx)
                .ok_or_else(|| CoreError::Protocol("BOC ref index out of range".to_string()))?;
            stack.push(idx);
            let mut ref_cells = Vec::with_capacity(entry.refs.len());
            for &r in &entry.refs {
                ref_cells.push(build_cell(r, raw, built, stack, depth + 1)?);
            }
            stack.pop();
            let cell = Cell::new(&entry.data, entry.bit_len, ref_cells)?;
            built[idx] = Some(cell.clone());
            Ok(cell)
        }
        let mut roots = Vec::with_capacity(root_indices.len());
        for idx in root_indices {
            roots.push(build_cell(
                idx,
                &raw_cells,
                &mut built,
                &mut Vec::new(),
                0,
            )?);
        }
        Ok(roots)
    }
}

struct RawCell {
    data: Vec<u8>,
    bit_len: usize,
    refs: Vec<usize>,
}

fn unpad_bit_len(padded: &[u8]) -> usize {
    for i in (0..padded.len()).rev() {
        let byte = padded[i];
        if byte != 0 {
            let lowbit = byte & byte.wrapping_neg();
            let bit_pos = if (lowbit & 1) == 0 {
                lowbit.trailing_zeros() as usize + 1
            } else {
                1
            };
            return i * 8 + (8 - bit_pos);
        }
    }
    0
}

fn read_be_var(bytes: &[u8], pos: &mut usize, n: usize) -> CoreResult<usize> {
    if *pos + n > bytes.len() {
        return Err(CoreError::Protocol("truncated BOC integer".to_string()));
    }
    let mut v: u64 = 0;
    for _ in 0..n {
        v = (v << 8) | bytes[*pos] as u64;
        *pos += 1;
    }
    usize::try_from(v).map_err(|_| CoreError::Protocol("BOC integer too large".to_string()))
}

fn write_be_var(out: &mut Vec<u8>, value: usize, n: usize) {
    for i in (0..n).rev() {
        out.push(((value >> (i * 8)) & 0xFF) as u8);
    }
}

fn topological_sort(root: &Cell) -> Vec<(Cell, Vec<usize>)> {
    use std::collections::HashMap;
    struct Node {
        cell: Cell,
        refs: Vec<Hash32>,
    }
    let mut all_cells: Vec<Node> = Vec::new();
    let mut index_by_hash: HashMap<Hash32, usize> = HashMap::new();
    let mut not_perm: Vec<usize> = Vec::new();
    let mut pending: Vec<Cell> = vec![root.clone()];
    while !pending.is_empty() {
        let cells = std::mem::take(&mut pending);
        for cell in cells {
            let h = cell.hash();
            if index_by_hash.contains_key(&h) {
                continue;
            }
            let idx = all_cells.len();
            index_by_hash.insert(h, idx);
            let ref_hashes: Vec<Hash32> = cell.refs.iter().map(|r| r.hash()).collect();
            for r in &cell.refs {
                pending.push(r.clone());
            }
            all_cells.push(Node {
                cell,
                refs: ref_hashes,
            });
            not_perm.push(idx);
        }
    }
    let mut sorted: Vec<usize> = Vec::new();
    let mut temp_mark: Vec<usize> = Vec::new();
    fn visit(
        idx: usize,
        all_cells: &[Node],
        index_by_hash: &HashMap<Hash32, usize>,
        not_perm: &mut Vec<usize>,
        temp_mark: &mut Vec<usize>,
        sorted: &mut Vec<usize>,
    ) {
        if !not_perm.contains(&idx) {
            return;
        }
        if temp_mark.contains(&idx) {
            return; // DAG guaranteed by hash-addressed immutable cells
        }
        temp_mark.push(idx);
        let refs = &all_cells[idx].refs;
        for r in refs.iter().rev() {
            if let Some(&child) = index_by_hash.get(r) {
                visit(child, all_cells, index_by_hash, not_perm, temp_mark, sorted);
            }
        }
        sorted.push(idx);
        temp_mark.retain(|&x| x != idx);
        not_perm.retain(|&x| x != idx);
    }
    while let Some(&first) = not_perm.first() {
        visit(
            first,
            &all_cells,
            &index_by_hash,
            &mut not_perm,
            &mut temp_mark,
            &mut sorted,
        );
    }
    let mut indexes: HashMap<usize, usize> = HashMap::new();
    for (i, &idx) in sorted.iter().rev().enumerate() {
        indexes.insert(idx, i);
    }
    let mut result = Vec::with_capacity(sorted.len());
    for &idx in sorted.iter().rev() {
        let node = &all_cells[idx];
        let refs = node
            .refs
            .iter()
            .map(|h| *index_by_hash.get(h).expect("ref exists"))
            .map(|child| *indexes.get(&child).expect("ref indexed"))
            .collect();
        result.push((node.cell.clone(), refs));
    }
    result
}

/// CRC32C (Castagnoli, reflected poly 0x82f63b78), matching `@ton/core`.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x82f6_3b78;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

// ============================================================================
// Bit-level cell builder
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct CellBuilder {
    data: Vec<u8>,
    bit_len: usize,
    refs: Vec<Cell>,
}

impl CellBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bits(&self) -> usize {
        self.bit_len
    }

    pub fn refs_count(&self) -> usize {
        self.refs.len()
    }

    fn ensure_capacity(&self, extra_bits: usize) -> CoreResult<()> {
        if self.bit_len + extra_bits > MAX_CELL_BITS {
            return Err(CoreError::Protocol(format!(
                "cell builder overflow: {} + {extra_bits} > {MAX_CELL_BITS}",
                self.bit_len
            )));
        }
        Ok(())
    }

    pub fn store_bit(&mut self, value: bool) -> CoreResult<&mut Self> {
        self.ensure_capacity(1)?;
        if self.bit_len % 8 == 0 {
            self.data.push(0);
        }
        if value {
            let idx = self.bit_len / 8;
            self.data[idx] |= 1u8 << (7 - (self.bit_len % 8));
        }
        self.bit_len += 1;
        Ok(self)
    }

    pub fn store_uint_u256(&mut self, value: U256, bits: usize) -> CoreResult<&mut Self> {
        if bits > 256 {
            return Err(CoreError::Protocol(
                "store_uint supports at most 256 bits".to_string(),
            ));
        }
        if bits < 256 && value.bit_len() > bits as u32 {
            return Err(CoreError::Protocol(format!(
                "value {} does not fit in {bits} bits",
                value
            )));
        }
        self.ensure_capacity(bits)?;
        for i in (0..bits).rev() {
            let limb = i / 64;
            let bit = (value.0[limb] >> (i % 64)) & 1;
            self.store_bit(bit != 0)?;
        }
        Ok(self)
    }

    pub fn store_uint_u128(&mut self, value: u128, bits: usize) -> CoreResult<&mut Self> {
        self.store_uint_u256(U256::from_u128(value), bits)
    }

    pub fn store_uint_u64(&mut self, value: u64, bits: usize) -> CoreResult<&mut Self> {
        self.store_uint_u256(U256::from_u64(value), bits)
    }

    /// Stores a signed two's-complement integer in `bits` bits (1..=64).
    pub fn store_int_i64(&mut self, value: i64, bits: usize) -> CoreResult<&mut Self> {
        if bits == 0 || bits > 64 {
            return Err(CoreError::Protocol(
                "store_int supports 1..=64 bits".to_string(),
            ));
        }
        if bits == 1 {
            if value != 0 && value != -1 {
                return Err(CoreError::Protocol(
                    "1-bit signed value must be 0 or -1".to_string(),
                ));
            }
            return self.store_bit(value == -1);
        }
        let min = -(1i128 << (bits - 1));
        let max_exclusive = 1i128 << (bits - 1);
        let v = value as i128;
        if v < min || v >= max_exclusive {
            return Err(CoreError::Protocol(format!(
                "signed value {value} out of range for {bits} bits"
            )));
        }
        let masked: u64 = if v < 0 {
            ((1i128 << bits) + v) as u64
        } else {
            v as u64
        };
        let masked = if bits == 64 {
            masked
        } else {
            masked & ((1u64 << bits) - 1)
        };
        self.store_uint_u64(masked, bits)
    }

    pub fn store_bytes(&mut self, bytes: &[u8]) -> CoreResult<&mut Self> {
        self.ensure_capacity(bytes.len() * 8)?;
        for &b in bytes {
            self.store_uint_u64(b as u64, 8)?;
        }
        Ok(self)
    }

    /// TON `storeCoins` (varuint with 4-bit byte-length prefix).
    pub fn store_coins(&mut self, amount: u128) -> CoreResult<&mut Self> {
        if amount == 0 {
            return self.store_uint_u64(0, 4);
        }
        let bytes_needed = ((128 - amount.leading_zeros() as usize) + 7) / 8;
        if bytes_needed > 15 {
            return Err(CoreError::Protocol(
                "coins amount exceeds 15-byte varuint".to_string(),
            ));
        }
        self.store_uint_u64(bytes_needed as u64, 4)?;
        self.store_uint_u128(amount, bytes_needed * 8)?;
        Ok(self)
    }

    /// TON `storeAddress` for an internal `addr_std` address without anycast.
    pub fn store_address(&mut self, address: &TonAddress) -> CoreResult<&mut Self> {
        self.ensure_capacity(267)?;
        self.store_uint_u64(2, 2)?; // addr_std$10
        self.store_bit(false)?; // no anycast
        self.store_int_i64(address.workchain as i64, 8)?;
        self.store_bytes(&address.hash)?;
        Ok(self)
    }

    pub fn store_ref(&mut self, cell: Cell) -> CoreResult<&mut Self> {
        if self.refs.len() >= MAX_CELL_REFS {
            return Err(CoreError::Protocol("too many cell references".to_string()));
        }
        self.refs.push(cell);
        Ok(self)
    }

    pub fn build(&mut self) -> CoreResult<Cell> {
        let data = std::mem::take(&mut self.data);
        let bit_len = self.bit_len;
        let refs = std::mem::take(&mut self.refs);
        self.bit_len = 0;
        Cell::new(&data, bit_len, refs)
    }
}

/// Helper to convert a 32-byte buffer to a U256.
pub fn bytes32_to_u256(bytes: &[u8]) -> CoreResult<U256> {
    U256::from_be_slice(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cell_hash_and_boc_are_deterministic() {
        let cell = CellBuilder::new().build().unwrap();
        assert_eq!(cell.bit_len(), 0);
        // Known TON empty cell hash:
        // 96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7
        assert_eq!(
            cell.hash_hex(),
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        );
        let boc = cell.to_boc();
        let roots = Cell::from_boc(&boc).unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].hash(), cell.hash());
    }

    #[test]
    fn cell_builder_roundtrips_boc_with_refs_and_padding() {
        let child = CellBuilder::new()
            .store_uint_u64(0xdead_beef, 32)
            .unwrap()
            .build()
            .unwrap();
        let mut b = CellBuilder::new();
        b.store_uint_u64(0xae40_0001, 32).unwrap();
        b.store_uint_u64(42, 64).unwrap();
        b.store_bit(true).unwrap();
        b.store_ref(child.clone()).unwrap();
        let root = b.build().unwrap();
        assert_eq!(root.bit_len(), 97);
        let boc = root.to_boc();
        let roots = Cell::from_boc(&boc).unwrap();
        assert_eq!(roots[0].hash(), root.hash());
        assert_eq!(roots[0].bit_len(), 97);
        assert_eq!(roots[0].refs()[0].hash(), child.hash());
        // Roundtrip with idx + crc off/on combinations.
        for idx in [false, true] {
            for crc in [false, true] {
                let b = root.to_boc_opts(idx, crc);
                let parsed = Cell::from_boc(&b).unwrap();
                assert_eq!(parsed[0].hash(), root.hash());
            }
        }
    }

    #[test]
    fn address_cell_slice_decodes_basechain_and_rejects_anycast() {
        let addr = TonAddress::parse_basechain("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c")
            .unwrap();
        let cell = CellBuilder::new()
            .store_address(&addr)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(cell.bit_len(), 267);
        let decoded = cell.parse_basechain_address_slice().unwrap();
        assert_eq!(decoded, addr);
        let boc = cell.to_boc();
        let parsed = Cell::from_boc(&boc).unwrap();
        assert_eq!(parsed[0].parse_basechain_address_slice().unwrap(), addr);
    }

    #[test]
    fn store_coins_matches_varuint_layout() {
        let c0 = CellBuilder::new().store_coins(0).unwrap().build().unwrap();
        assert_eq!(c0.bit_len(), 4);
        let c1 = CellBuilder::new().store_coins(1).unwrap().build().unwrap();
        assert_eq!(c1.bit_len(), 4 + 8);
        let c2 = CellBuilder::new()
            .store_coins(255)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(c2.bit_len(), 4 + 8);
        let c3 = CellBuilder::new()
            .store_coins(256)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(c3.bit_len(), 4 + 16);
        assert!(CellBuilder::new().store_coins(1u128 << 120).is_err());
    }
    #[test]
    fn hostile_boc_counts_sizes_and_deep_nesting_are_rejected_without_oom() {
        // Minimal header claiming huge cell/root/size counts must error early.
        let mut bad = vec![0xb5u8, 0xee, 0x9c, 0x72];
        // flags: no idx, no crc, size_bytes=1
        bad.push(0x01);
        bad.push(1); // offset bytes
        bad.extend_from_slice(&[0xff, 0xff, 0x00, 0xff]); // cells=255 roots=255 absent=0 total=255
        assert!(Cell::from_boc(&bad).is_err());
        let mut huge = vec![0xb5u8, 0xee, 0x9c, 0x72, 0x03, 1];
        // size_bytes=3, cells_num=0xffffff, roots=1, absent=0, total=0
        huge.extend_from_slice(&[0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0, 0, 0, 0]);
        assert!(Cell::from_boc(&huge).is_err());
        // Root index out of range.
        let mut bad_root = vec![0xb5u8, 0xee, 0x9c, 0x72, 0x01, 1];
        bad_root.extend_from_slice(&[1, 1, 0, 2, 5]); // cells=1 roots=1 absent=0 total=2 root=5
        bad_root.extend_from_slice(&[0, 0]); // one empty-ish cell header
        assert!(Cell::from_boc(&bad_root).is_err());
        // Deep nesting > MAX_BOC_DEPTH rejected (no stack overflow).
        let mut cell = CellBuilder::new().build().unwrap();
        for _ in 0..(MAX_BOC_DEPTH + 5) {
            cell = CellBuilder::new()
                .store_bit(false)
                .unwrap()
                .store_ref(cell)
                .unwrap()
                .build()
                .unwrap();
        }
        let boc = cell.to_boc();
        let err = Cell::from_boc(&boc).unwrap_err();
        assert!(err.to_string().contains("nesting") || err.to_string().contains("depth"), "{err}");
        // Truncated / cyclic BOC references rejected.
        let mut ab = CellBuilder::new();
        ab.store_bit(true).unwrap();
        let a = ab.build().unwrap();
        let mut bb = CellBuilder::new();
        bb.store_bit(false).unwrap();
        bb.store_ref(a.clone()).unwrap();
        let b = bb.build().unwrap();
        let boc_b = b.to_boc();
        assert!(Cell::from_boc(&boc_b[..boc_b.len() - 2]).is_err());
        // read_uint_bits overflow offset is rejected.
        assert!(a.read_uint_bits(usize::MAX, 1).is_err());
    }

    /// Minimal 4-ref DAG BOC: `depth` cells each referencing the next level 4
    /// times plus one leaf. Only `depth + 1` unique cells, but 4^depth
    /// expanded nodes when materialized. For depth 10 this is exactly 73 bytes;
    /// for depth 12, 85 bytes.
    fn four_ref_dag_bomb_boc(depth: usize) -> Vec<u8> {
        let cells_num = depth + 1;
        let total_cell_size = depth * 6 + 2;
        assert_eq!(cells_num, cells_num as u8 as usize);
        assert!(total_cell_size <= 255);
        let mut out = Vec::with_capacity(11 + total_cell_size);
        out.extend_from_slice(&0xb5ee9c72u32.to_be_bytes());
        out.push(0x01); // no idx, no crc, size_bytes = 1
        out.push(0x01); // offset_bytes = 1
        out.push(cells_num as u8);
        out.push(1); // roots
        out.push(0); // absent
        out.push(total_cell_size as u8);
        out.push(0); // root index 0
        for i in 0..depth {
            out.push(4); // 4 refs, ordinary, level 0
            out.push(0); // no data bits
            for _ in 0..4 {
                out.push((i + 1) as u8);
            }
        }
        out.push(0); // leaf cell: no refs, no data
        out.push(0);
        out
    }

    #[test]
    fn dag_bomb_bocs_are_rejected_fast_before_expansion() {
        let bomb10 = four_ref_dag_bomb_boc(10);
        assert_eq!(bomb10.len(), 73);
        let start = std::time::Instant::now();
        let err = Cell::from_boc(&bomb10).unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            matches!(
                &err,
                CoreError::InvalidInput(msg) if msg == "boc expanded cell graph exceeds limit"
            ),
            "unexpected error: {err:?}"
        );
        assert!(elapsed < std::time::Duration::from_millis(10), "{elapsed:?}");

        let bomb12 = four_ref_dag_bomb_boc(12);
        assert_eq!(bomb12.len(), 85);
        let start = std::time::Instant::now();
        let err = Cell::from_boc(&bomb12).unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            matches!(
                &err,
                CoreError::InvalidInput(msg) if msg == "boc expanded cell graph exceeds limit"
            ),
            "unexpected error: {err:?}"
        );
        assert!(elapsed < std::time::Duration::from_millis(10), "{elapsed:?}");
    }
}
