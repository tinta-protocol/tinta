//! Raw TL-B Transaction parser and cryptographic hash-chain verifier.

use crate::address::TonAddress;
use crate::error::{CoreError, CoreResult};
use crate::ton::boc_proof::{crc32c_fast, CellType, ProofCell};
use crate::ton::cell::Cell;

pub const MAX_TX_LIST_BOC_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_TX_LIST_COUNT: usize = 64;
pub const MAX_OUT_MSGS: usize = 256;
pub const MAX_MESSAGE_BODY_CELLS: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTlbMessage {
    pub msg_type: &'static str, // "int_msg", "ext_in_msg", "ext_out_msg"
    pub bounced: bool,
    pub src: Option<TonAddress>,
    pub dest: Option<TonAddress>,
    pub created_lt: u64,
    pub body_boc: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTlbComputePhase {
    pub skipped: bool,
    pub success: bool,
    pub exit_code: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTlbActionPhase {
    pub success: bool,
    pub result_code: i64,
    pub skipped_actions: u64,
    pub total_actions: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTlbTransaction {
    pub hash: [u8; 32],
    pub account_addr: [u8; 32],
    pub lt: u64,
    pub prev_trans_hash: [u8; 32],
    pub prev_trans_lt: u64,
    pub utime: u64,
    pub outmsg_cnt: u16,
    pub orig_status: &'static str, // "uninit", "frozen", "active", "nonexist"
    pub end_status: &'static str,
    pub aborted: bool,
    pub compute_phase: Option<ParsedTlbComputePhase>,
    pub action_phase: Option<ParsedTlbActionPhase>,
    pub success: bool,
    pub in_msg: Option<ParsedTlbMessage>,
    pub out_msgs: Vec<ParsedTlbMessage>,
}

// ============================================================================
// Checked bit + ref slice
// ============================================================================

struct TlbSlice<'a> {
    cell: &'a ProofCell,
    bit_pos: usize,
    ref_pos: usize,
}

impl<'a> TlbSlice<'a> {
    fn new(cell: &'a ProofCell) -> CoreResult<Self> {
        if cell.cell_type() != CellType::Ordinary {
            return Err(CoreError::Protocol(format!(
                "TL-B expected ordinary cell, got {:?}",
                cell.cell_type()
            )));
        }
        Ok(Self {
            cell,
            bit_pos: 0,
            ref_pos: 0,
        })
    }

    fn remaining_bits(&self) -> usize {
        self.cell.bit_len().saturating_sub(self.bit_pos)
    }

    fn remaining_refs(&self) -> usize {
        self.cell.refs().len().saturating_sub(self.ref_pos)
    }

    fn read_uint(&mut self, bits: usize) -> CoreResult<u128> {
        if bits > 128 {
            return Err(CoreError::Protocol(format!(
                "TL-B read_uint supports at most 128 bits, got {bits}"
            )));
        }
        let end = self
            .bit_pos
            .checked_add(bits)
            .ok_or_else(|| CoreError::Protocol("TL-B bit position overflow".to_string()))?;
        if end > self.cell.bit_len() {
            return Err(CoreError::Protocol(format!(
                "TL-B bit underflow: need {} bits at offset {}, cell has {} bits",
                bits,
                self.bit_pos,
                self.cell.bit_len()
            )));
        }
        if bits == 0 {
            return Ok(0);
        }
        let data = self.cell.data();
        let mut pos = self.bit_pos;
        let mut remaining = bits;
        let mut value = 0u128;
        let bit_off = pos & 7;
        if bit_off != 0 {
            let take = remaining.min(8 - bit_off);
            let byte = data[pos >> 3];
            let shift = 8 - bit_off - take;
            let chunk = ((byte >> shift) & ((1u8 << take) - 1)) as u128;
            value = chunk;
            remaining -= take;
            pos += take;
        }
        while remaining >= 8 {
            value = (value << 8) | data[pos >> 3] as u128;
            remaining -= 8;
            pos += 8;
        }
        if remaining > 0 {
            let byte = data[pos >> 3];
            value = (value << remaining) | (byte >> (8 - remaining)) as u128;
        }
        self.bit_pos = end;
        Ok(value)
    }

    fn read_int(&mut self, bits: usize) -> CoreResult<i64> {
        if bits > 64 {
            return Err(CoreError::Protocol(format!(
                "TL-B read_int supports at most 64 bits, got {bits}"
            )));
        }
        if bits == 0 {
            return Ok(0);
        }
        let raw = self.read_uint(bits)? as u64;
        if bits == 64 {
            Ok(raw as i64)
        } else {
            let shift = 64 - bits;
            Ok(((raw << shift) as i64) >> shift)
        }
    }

    fn read_bool(&mut self) -> CoreResult<bool> {
        Ok(self.read_uint(1)? != 0)
    }

    fn read_bits_256(&mut self) -> CoreResult<[u8; 32]> {
        let start = self.bit_pos;
        let end = start
            .checked_add(256)
            .ok_or_else(|| CoreError::Protocol("TL-B bit position overflow".to_string()))?;
        if end > self.cell.bit_len() {
            return Err(CoreError::Protocol(format!(
                "TL-B bit underflow: need 256 bits at offset {}, cell has {} bits",
                start,
                self.cell.bit_len()
            )));
        }
        let data = self.cell.data();
        let start_byte = start >> 3;
        let bit_off = start & 7;
        let mut out = [0u8; 32];
        if bit_off == 0 {
            let Some(src) = data.get(start_byte..start_byte + 32) else {
                return Err(CoreError::Protocol(
                    "TL-B 256-bit slice out of cell data".to_string(),
                ));
            };
            out.copy_from_slice(src);
        } else {
            let Some(src) = data.get(start_byte..start_byte + 33) else {
                return Err(CoreError::Protocol(
                    "TL-B 256-bit slice out of cell data".to_string(),
                ));
            };
            let rshift = 8 - bit_off;
            for i in 0..32 {
                out[i] = (src[i] << bit_off) | (src[i + 1] >> rshift);
            }
        }
        self.bit_pos = end;
        Ok(out)
    }

    fn skip_bits(&mut self, bits: usize) -> CoreResult<()> {
        let end = self
            .bit_pos
            .checked_add(bits)
            .ok_or_else(|| CoreError::Protocol("TL-B skip overflow".to_string()))?;
        if end > self.cell.bit_len() {
            return Err(CoreError::Protocol(format!(
                "TL-B bit underflow: skip {} bits at offset {}, cell has {} bits",
                bits,
                self.bit_pos,
                self.cell.bit_len()
            )));
        }
        self.bit_pos = end;
        Ok(())
    }

    fn load_ref(&mut self) -> CoreResult<&'a ProofCell> {
        let cell: &'a ProofCell = self.cell;
        let refs = cell.refs();
        let r = refs.get(self.ref_pos).ok_or_else(|| {
            CoreError::Protocol(format!(
                "TL-B ref underflow: need ref {}, cell has {} refs",
                self.ref_pos,
                refs.len()
            ))
        })?;
        self.ref_pos += 1;
        Ok(r)
    }

    fn load_maybe_ref(&mut self) -> CoreResult<Option<&'a ProofCell>> {
        if self.read_bool()? {
            Ok(Some(self.load_ref()?))
        } else {
            Ok(None)
        }
    }

    fn read_var_uint_bounded(
        &mut self,
        prefix_bits: usize,
        max_len: usize,
    ) -> CoreResult<u128> {
        if prefix_bits > 8 {
            return Err(CoreError::Protocol(format!(
                "TL-B varuint length prefix too wide: {prefix_bits} bits"
            )));
        }
        let len = self.read_uint(prefix_bits)? as usize;
        if len >= max_len {
            return Err(CoreError::Protocol(format!(
                "TL-B varuint byte length {len} exceeds bound {max_len}"
            )));
        }
        let total_bits = len
            .checked_mul(8)
            .ok_or_else(|| CoreError::Protocol("TL-B varuint length overflow".to_string()))?;
        if total_bits > 128 {
            return Err(CoreError::Protocol(format!(
                "TL-B varuint byte length {len} exceeds 128-bit value bound"
            )));
        }
        self.read_uint(total_bits)
    }

    fn read_grams(&mut self) -> CoreResult<u128> {
        // Gram = VarUInteger 16
        self.read_var_uint_bounded(4, 16)
    }

    fn skip_currency_collection(&mut self) -> CoreResult<()> {
        let _grams = self.read_grams()?;
        let other = self.read_bool()?;
        if other {
            let _ = self.load_ref()?;
        }
        Ok(())
    }

    /// Read `MsgAddressInt` (addr_std$10 or addr_var$11 only).
    /// `addr_var$11` is unsupported for internal message addresses and is
    /// rejected; external inbound destinations tolerate it as an unrepresentable
    /// address (`Ok(None)`) to preserve message/body extraction compatibility.
    fn read_msg_address_int(
        &mut self,
        tolerate_unsupported_var: bool,
    ) -> CoreResult<Option<TonAddress>> {
        let tag = self.read_uint(2)?;
        match tag {
            2 => {
                // addr_std$10 anycast:(Maybe Anycast) workchain:int8 addr:bits256
                let anycast = self.skip_anycast_if_present()?;
                let workchain = self.read_int(8)? as i8;
                let hash = self.read_bits_256()?;
                if anycast {
                    Ok(None)
                } else {
                    Ok(Some(TonAddress::new(workchain, hash)))
                }
            }
            3 => {
                if !tolerate_unsupported_var {
                    return Err(CoreError::Protocol(
                        "unsupported MsgAddressInt addr_var$11 in message".to_string(),
                    ));
                }
                // addr_var$11 anycast:(Maybe Anycast) addr_len:(## 9)
                // workchain:int32 addr:(bits addr_len)
                let _anycast = self.skip_anycast_if_present()?;
                let addr_len = self.read_uint(9)? as usize;
                let _workchain = self.read_int(32)?;
                self.skip_bits(addr_len)?;
                Ok(None)
            }
            other => Err(CoreError::Protocol(format!(
                "invalid MsgAddressInt tag {other} in message"
            ))),
        }
    }

    /// Read `MsgAddressExt` (addr_none$00 or addr_extern$01 only).
    fn read_msg_address_ext(&mut self) -> CoreResult<Option<TonAddress>> {
        let tag = self.read_uint(2)?;
        match tag {
            0 => Ok(None), // addr_none$00
            1 => {
                // addr_extern$01 len:(## 9) external_address:(bits len)
                let len = self.read_uint(9)? as usize;
                self.skip_bits(len)?;
                Ok(None)
            }
            other => Err(CoreError::Protocol(format!(
                "invalid MsgAddressExt tag {other} in message"
            ))),
        }
    }

    fn skip_anycast_if_present(&mut self) -> CoreResult<bool> {
        if self.read_bool()? {
            // Anycast: depth:(#<= 30) rewrite_pfx:(bits depth)
            let depth = self.read_uint(5)? as usize;
            if !(1..=30).contains(&depth) {
                return Err(CoreError::Protocol(format!(
                    "invalid anycast depth {depth}"
                )));
            }
            self.skip_bits(depth)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

fn bit_width(n: usize) -> usize {
    if n == 0 {
        0
    } else {
        (usize::BITS - n.leading_zeros()) as usize
    }
}

// ============================================================================
// Message parsing
// ============================================================================

fn parse_state_init_inline(s: &mut TlbSlice<'_>) -> CoreResult<()> {
    // fixed_prefix_length:(Maybe (## 5))
    if s.read_bool()? {
        let _ = s.read_uint(5)?;
    }
    // special:(Maybe TickTock) where TickTock is bits 2
    if s.read_bool()? {
        let _ = s.read_uint(2)?;
    }
    // code:(Maybe ^Cell) data:(Maybe ^Cell) library:(Maybe ^Cell)
    let _ = s.load_maybe_ref()?;
    let _ = s.load_maybe_ref()?;
    let _ = s.load_maybe_ref()?;
    Ok(())
}

fn validate_body_tree(
    pc: &ProofCell,
    depth: usize,
    memo: &mut std::collections::HashMap<[u8; 32], usize>,
) -> CoreResult<usize> {
    if depth > crate::ton::cell::MAX_BOC_DEPTH {
        return Err(CoreError::Protocol(
            "message body cell nesting exceeds MAX_BOC_DEPTH".to_string(),
        ));
    }
    let h = pc.hash(0);
    if let Some(&height) = memo.get(&h) {
        if depth.saturating_add(height) > crate::ton::cell::MAX_BOC_DEPTH {
            return Err(CoreError::Protocol(
                "message body cell nesting exceeds MAX_BOC_DEPTH".to_string(),
            ));
        }
        return Ok(height);
    }
    if pc.cell_type() != CellType::Ordinary {
        return Err(CoreError::Protocol(format!(
            "exotic cell {:?} inside message body is unsupported",
            pc.cell_type()
        )));
    }
    let mut height = 0usize;
    for r in pc.refs() {
        let child_h = validate_body_tree(r, depth + 1, memo)?;
        height = height.max(child_h.saturating_add(1));
    }
    memo.insert(h, height);
    Ok(height)
}

struct BocCellData<'a> {
    data: &'a [u8],
    bit_len: usize,
    refs: Vec<usize>,
}

fn push_be_var(out: &mut Vec<u8>, value: usize, n: usize) {
    for i in (0..n).rev() {
        out.push(((value >> (i * 8)) & 0xff) as u8);
    }
}

fn encode_leaf_body_boc(data: &[u8], bit_len: usize) -> Vec<u8> {
    let bits_for = |v: usize| -> usize {
        if v == 0 {
            0
        } else {
            (usize::BITS - v.leading_zeros()) as usize
        }
    };
    let total_cell_size = 2 + data.len();
    let size_bytes = 1usize;
    let offset_bytes = std::cmp::max(bits_for(total_cell_size).div_ceil(8), 1);
    let mut out = Vec::with_capacity(total_cell_size + 16);
    out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
    out.push((1u8 << 6) | (size_bytes as u8 & 0x07));
    out.push(offset_bytes as u8);
    push_be_var(&mut out, 1, size_bytes);
    push_be_var(&mut out, 1, size_bytes);
    push_be_var(&mut out, 0, size_bytes);
    push_be_var(&mut out, total_cell_size, offset_bytes);
    push_be_var(&mut out, 0, size_bytes);
    out.push(0u8); // d1: ordinary, no refs
    out.push((data.len() + bit_len / 8) as u8);
    out.extend_from_slice(data);
    let crc = crc32c_fast(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn encode_body_boc(cells: &[BocCellData<'_>]) -> Vec<u8> {
    let cells_num = cells.len();
    let bits_for = |v: usize| -> usize {
        if v == 0 {
            0
        } else {
            (usize::BITS - v.leading_zeros()) as usize
        }
    };
    let size_bytes = std::cmp::max(bits_for(cells_num).div_ceil(8), 1);
    let mut total_cell_size = 0usize;
    for c in cells {
        total_cell_size += 2 + c.data.len() + c.refs.len() * size_bytes;
    }
    let offset_bytes = std::cmp::max(bits_for(total_cell_size).div_ceil(8), 1);
    let mut out = Vec::with_capacity(total_cell_size + 64);
    out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
    out.push((1u8 << 6) | (size_bytes as u8 & 0x07)); // CRC32C on, no idx/cache
    out.push(offset_bytes as u8);
    push_be_var(&mut out, cells_num, size_bytes);
    push_be_var(&mut out, 1, size_bytes);
    push_be_var(&mut out, 0, size_bytes);
    push_be_var(&mut out, total_cell_size, offset_bytes);
    push_be_var(&mut out, 0, size_bytes);
    for c in cells {
        let d1 = c.refs.len() as u8;
        let d2 = (c.data.len() + c.bit_len / 8) as u8;
        out.push(d1);
        out.push(d2);
        out.extend_from_slice(c.data);
        for &r in &c.refs {
            push_be_var(&mut out, r, size_bytes);
        }
    }
    let crc = crc32c_fast(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Serialize an ordinary ProofCell body tree directly to canonical BOC bytes
/// without cloning it into `Cell` objects (and without re-hashing subtrees).
fn proof_body_to_boc(root: &ProofCell) -> CoreResult<Vec<u8>> {
    use std::collections::HashMap;
    let mut memo = HashMap::new();
    validate_body_tree(root, 0, &mut memo)?;
    if root.refs().is_empty() {
        return Ok(encode_leaf_body_boc(root.data(), root.bit_len()));
    }

    // Replicate `Cell::to_boc` topological ordering (BFS collect + reversed
    // DFS visit) so the emitted bytes stay identical to the previous path.
    let mut all: Vec<&ProofCell> = Vec::new();
    let mut index_by_hash: HashMap<[u8; 32], usize> = HashMap::new();
    let mut pending: Vec<&ProofCell> = vec![root];
    while !pending.is_empty() {
        let cells = std::mem::take(&mut pending);
        for cell in cells {
            let h = cell.hash(0);
            if index_by_hash.contains_key(&h) {
                continue;
            }
            if all.len() >= MAX_MESSAGE_BODY_CELLS {
                return Err(CoreError::Protocol(format!(
                    "message body exceeds maximum of {MAX_MESSAGE_BODY_CELLS} cells"
                )));
            }
            let idx = all.len();
            index_by_hash.insert(h, idx);
            for r in cell.refs() {
                pending.push(r);
            }
            all.push(cell);
        }
    }
    let total_nodes = all.len();
    let mut state: Vec<u8> = vec![0; total_nodes]; // 0 = unvisited, 1 = visiting, 2 = done
    let mut sorted: Vec<usize> = Vec::with_capacity(total_nodes);
    fn visit(
        idx: usize,
        all: &[&ProofCell],
        index_by_hash: &HashMap<[u8; 32], usize>,
        state: &mut [u8],
        sorted: &mut Vec<usize>,
    ) {
        if state[idx] != 0 {
            return;
        }
        state[idx] = 1;
        for r in all[idx].refs().iter().rev() {
            if let Some(&child) = index_by_hash.get(&r.hash(0)) {
                visit(child, all, index_by_hash, state, sorted);
            }
        }
        state[idx] = 2;
        sorted.push(idx);
    }
    for first in 0..total_nodes {
        if state[first] == 0 {
            visit(first, &all, &index_by_hash, &mut state, &mut sorted);
        }
    }
    let order: Vec<usize> = sorted.iter().rev().copied().collect();
    let mut pos_by_all_idx = vec![0usize; all.len()];
    for (pos, &idx) in order.iter().enumerate() {
        pos_by_all_idx[idx] = pos;
    }
    let mut cells: Vec<BocCellData<'_>> = Vec::with_capacity(order.len());
    for &idx in &order {
        let cell = all[idx];
        let mut refs = Vec::with_capacity(cell.refs().len());
        for r in cell.refs() {
            let child_all = index_by_hash.get(&r.hash(0)).copied().ok_or_else(|| {
                CoreError::Protocol("internal body ref missing".to_string())
            })?;
            refs.push(pos_by_all_idx[child_all]);
        }
        cells.push(BocCellData {
            data: cell.data(),
            bit_len: cell.bit_len(),
            refs,
        });
    }
    Ok(encode_body_boc(&cells))
}

fn extract_inline_body_data(cell: &ProofCell, bit_pos: usize, rem_bits: usize) -> Vec<u8> {
    if rem_bits == 0 {
        return Vec::new();
    }
    let data = cell.data();
    let out_len = rem_bits.div_ceil(8);
    let mut out = vec![0u8; out_len];
    let start_byte = bit_pos >> 3;
    let bit_off = bit_pos & 7;
    if bit_off == 0 {
        let avail = data.len().saturating_sub(start_byte);
        let copy_len = out_len.min(avail);
        out[..copy_len].copy_from_slice(&data[start_byte..start_byte + copy_len]);
    } else {
        let rshift = 8 - bit_off;
        for (i, slot) in out.iter_mut().enumerate() {
            let a = data.get(start_byte + i).copied().unwrap_or(0);
            let b = data.get(start_byte + i + 1).copied().unwrap_or(0);
            *slot = (a << bit_off) | (b >> rshift);
        }
    }
    let rem = rem_bits & 7;
    if rem != 0 {
        let mask = 0xffu8 << (8 - rem);
        out[out_len - 1] = (out[out_len - 1] & mask) | (1u8 << (7 - rem));
    }
    out
}

fn inline_body_to_boc(
    root_data: Vec<u8>,
    bit_len: usize,
    refs: &[&ProofCell],
) -> CoreResult<Vec<u8>> {
    use std::collections::HashMap;
    if refs.is_empty() {
        return Ok(encode_leaf_body_boc(&root_data, bit_len));
    }
    let mut memo = HashMap::new();
    for r in refs {
        validate_body_tree(r, 1, &mut memo)?;
    }

    // Replicate `Cell::to_boc` canonical topological ordering (BFS discovery +
    // reversed-ref DFS post-order) with synthetic root at index 0 and
    // deduplicated descendant cells at indices 1..=all_desc.len().
    let mut all_desc: Vec<&ProofCell> = Vec::new();
    let mut index_by_hash: HashMap<[u8; 32], usize> = HashMap::new();
    let mut pending: Vec<&ProofCell> = refs.to_vec();
    while !pending.is_empty() {
        let batch = std::mem::take(&mut pending);
        for cell in batch {
            let h = cell.hash(0);
            if index_by_hash.contains_key(&h) {
                continue;
            }
            // Synthetic body root counts as one cell toward the global budget.
            if all_desc.len().saturating_add(2) > MAX_MESSAGE_BODY_CELLS {
                return Err(CoreError::Protocol(format!(
                    "message body exceeds maximum of {MAX_MESSAGE_BODY_CELLS} cells"
                )));
            }
            let idx = all_desc.len() + 1;
            index_by_hash.insert(h, idx);
            for child in cell.refs() {
                pending.push(child);
            }
            all_desc.push(cell);
        }
    }

    let total_nodes = all_desc.len() + 1;
    let mut state = vec![0u8; total_nodes]; // 0 = unvisited, 1 = visiting, 2 = done
    let mut sorted: Vec<usize> = Vec::with_capacity(total_nodes);
    fn visit(
        idx: usize,
        root_refs: &[&ProofCell],
        all_desc: &[&ProofCell],
        index_by_hash: &HashMap<[u8; 32], usize>,
        state: &mut [u8],
        sorted: &mut Vec<usize>,
    ) {
        if state[idx] != 0 {
            return;
        }
        state[idx] = 1;
        if idx == 0 {
            for r in root_refs.iter().rev() {
                if let Some(&child) = index_by_hash.get(&r.hash(0)) {
                    visit(child, root_refs, all_desc, index_by_hash, state, sorted);
                }
            }
        } else {
            for r in all_desc[idx - 1].refs().iter().rev() {
                if let Some(&child) = index_by_hash.get(&r.hash(0)) {
                    visit(child, root_refs, all_desc, index_by_hash, state, sorted);
                }
            }
        }
        state[idx] = 2;
        sorted.push(idx);
    }
    for first in 0..total_nodes {
        if state[first] == 0 {
            visit(
                first,
                refs,
                &all_desc,
                &index_by_hash,
                &mut state,
                &mut sorted,
            );
        }
    }

    let order: Vec<usize> = sorted.into_iter().rev().collect();
    let mut pos_by_all_idx = vec![0usize; total_nodes];
    for (pos, &idx) in order.iter().enumerate() {
        pos_by_all_idx[idx] = pos;
    }

    let mut cells: Vec<BocCellData<'_>> = Vec::with_capacity(total_nodes);
    for &idx in &order {
        if idx == 0 {
            let mut mapped_refs = Vec::with_capacity(refs.len());
            for r in refs {
                let child_all = index_by_hash.get(&r.hash(0)).copied().ok_or_else(|| {
                    CoreError::Protocol("internal inline body ref missing".to_string())
                })?;
                mapped_refs.push(pos_by_all_idx[child_all]);
            }
            cells.push(BocCellData {
                data: &root_data,
                bit_len,
                refs: mapped_refs,
            });
        } else {
            let cell = all_desc[idx - 1];
            let mut mapped_refs = Vec::with_capacity(cell.refs().len());
            for r in cell.refs() {
                let child_all = index_by_hash.get(&r.hash(0)).copied().ok_or_else(|| {
                    CoreError::Protocol("internal inline body ref missing".to_string())
                })?;
                mapped_refs.push(pos_by_all_idx[child_all]);
            }
            cells.push(BocCellData {
                data: cell.data(),
                bit_len: cell.bit_len(),
                refs: mapped_refs,
            });
        }
    }
    Ok(encode_body_boc(&cells))
}

fn parse_message(cell: &ProofCell) -> CoreResult<ParsedTlbMessage> {
    let mut s = TlbSlice::new(cell)?;

    let first = s.read_bool()?;
    let (msg_type, bounced, src, dest, created_lt) = if !first {
        // int_msg_info$0
        let _ihr_disabled = s.read_bool()?;
        let _bounce = s.read_bool()?;
        let bounced = s.read_bool()?;
        let src = s.read_msg_address_int(false)?;
        let dest = s.read_msg_address_int(false)?;
        // value:CurrencyCollection
        s.skip_currency_collection()?;
        // extra_flags:(VarUInteger 16)
        let _extra_flags = s.read_var_uint_bounded(4, 16)?;
        // fwd_fee:Grams
        let _fwd_fee = s.read_grams()?;
        let created_lt = s.read_uint(64)? as u64;
        let _created_at = s.read_uint(32)?;
        ("int_msg", bounced, src, dest, created_lt)
    } else {
        let second = s.read_bool()?;
        if !second {
            // ext_in_msg_info$10: src:MsgAddressExt dest:MsgAddressInt
            let src = s.read_msg_address_ext()?;
            let dest = s.read_msg_address_int(true)?;
            let _import_fee = s.read_grams()?;
            ("ext_in_msg", false, src, dest, 0)
        } else {
            // ext_out_msg_info$11: src:MsgAddressInt dest:MsgAddressExt
            let src = s.read_msg_address_int(false)?;
            let dest = s.read_msg_address_ext()?;
            let created_lt = s.read_uint(64)? as u64;
            let _created_at = s.read_uint(32)?;
            ("ext_out_msg", false, src, dest, created_lt)
        }
    };

    // init:(Maybe (Either StateInit ^StateInit))
    if s.read_bool()? {
        if s.read_bool()? {
            // right$1 => ^StateInit
            let _ = s.load_ref()?;
        } else {
            // left$0 => inline StateInit
            parse_state_init_inline(&mut s)?;
        }
    }

    // body:(Either X ^X)
    let body_boc = if s.read_bool()? {
        // right$1 => ^X
        let body_cell = s.load_ref()?;
        if s.remaining_bits() != 0 || s.remaining_refs() != 0 {
            return Err(CoreError::Protocol(format!(
                "trailing data after referenced message body: {} bit(s), {} ref(s)",
                s.remaining_bits(),
                s.remaining_refs()
            )));
        }
        proof_body_to_boc(body_cell)?
    } else {
        // left$0 => inline X: remaining bits and refs form the body root cell
        let rem_bits = cell.bit_len() - s.bit_pos;
        let rem_refs = cell.refs().len() - s.ref_pos;
        if rem_bits == 0 && rem_refs == 0 {
            Vec::new()
        } else {
            let root_data = extract_inline_body_data(cell, s.bit_pos, rem_bits);
            if rem_refs == 0 {
                encode_leaf_body_boc(&root_data, rem_bits)
            } else {
                let cell_refs = cell.refs();
                let refs: Vec<&ProofCell> = cell_refs[s.ref_pos..].iter().collect();
                inline_body_to_boc(root_data, rem_bits, &refs)?
            }
        }
    };

    Ok(ParsedTlbMessage {
        msg_type,
        bounced,
        src,
        dest,
        created_lt,
        body_boc,
    })
}

// ============================================================================
// Out-message HashmapE 15 ^(Message Any)
// ============================================================================

fn read_hashmap_label(s: &mut TlbSlice<'_>, max_len: usize) -> CoreResult<(usize, u128)> {
    let first = s.read_bool()?;
    if !first {
        // hml_short$0 len:(Unary ~n) s:(bits len)
        let mut len = 0usize;
        loop {
            let one = s.read_bool()?;
            if one {
                len = len
                    .checked_add(1)
                    .ok_or_else(|| CoreError::Protocol("hashmap label length overflow".to_string()))?;
                if len > max_len {
                    return Err(CoreError::Protocol(format!(
                        "hashmap label length {len} exceeds remaining key bits {max_len}"
                    )));
                }
            } else {
                break;
            }
        }
        if len > max_len {
            return Err(CoreError::Protocol(format!(
                "hashmap label length {len} exceeds remaining key bits {max_len}"
            )));
        }
        let value = s.read_uint(len)?;
        Ok((len, value))
    } else {
        let second = s.read_bool()?;
        if !second {
            // hml_long$10 n:(#<= max_len) s:(bits len)
            let len_bits = bit_width(max_len);
            let len = if len_bits == 0 {
                0
            } else {
                s.read_uint(len_bits)? as usize
            };
            if len > max_len {
                return Err(CoreError::Protocol(format!(
                    "hashmap label length {len} exceeds remaining key bits {max_len}"
                )));
            }
            let value = s.read_uint(len)?;
            Ok((len, value))
        } else {
            // hml_same$11 v:Bit n:(#<= max_len)
            let v = s.read_bool()?;
            let len_bits = bit_width(max_len);
            let len = if len_bits == 0 {
                0
            } else {
                s.read_uint(len_bits)? as usize
            };
            if len > max_len {
                return Err(CoreError::Protocol(format!(
                    "hashmap label length {len} exceeds remaining key bits {max_len}"
                )));
            }
            let value = if v {
                if len == 0 {
                    0
                } else if len >= 128 {
                    u128::MAX
                } else {
                    (1u128 << len) - 1
                }
            } else {
                0
            };
            Ok((len, value))
        }
    }
}

fn collect_hashmap_entries(
    cell: &ProofCell,
    remaining_bits: usize,
    prefix: u16,
    entries: &mut Vec<(u16, ParsedTlbMessage)>,
) -> CoreResult<()> {
    if entries.len() >= MAX_OUT_MSGS {
        return Err(CoreError::Protocol(format!(
            "out_msgs exceeds MAX_OUT_MSGS ({MAX_OUT_MSGS})"
        )));
    }
    let mut s = TlbSlice::new(cell)?;
    let (label_len, label_val) = read_hashmap_label(&mut s, remaining_bits)?;
    let rem = remaining_bits - label_len;
    let new_prefix_u32 = ((prefix as u32) << label_len) | (label_val as u32);
    let new_prefix = u16::try_from(new_prefix_u32).map_err(|_| {
        CoreError::Protocol("hashmap key prefix exceeds 15-bit key space".to_string())
    })?;
    if rem == 0 {
        let msg_cell = s.load_ref()?;
        if s.remaining_bits() != 0 || s.remaining_refs() != 0 {
            return Err(CoreError::Protocol(
                "unexpected trailing data in out_msgs hashmap leaf".to_string(),
            ));
        }
        let msg = parse_message(msg_cell)?;
        entries.push((new_prefix, msg));
    } else {
        let left = s.load_ref()?;
        let right = s.load_ref()?;
        if s.remaining_bits() != 0 || s.remaining_refs() != 0 {
            return Err(CoreError::Protocol(
                "unexpected trailing data in out_msgs hashmap fork".to_string(),
            ));
        }
        let child_rem = rem - 1;
        let left_prefix = new_prefix << 1;
        let right_prefix = left_prefix | 1;
        collect_hashmap_entries(left, child_rem, left_prefix, entries)?;
        collect_hashmap_entries(right, child_rem, right_prefix, entries)?;
    }
    Ok(())
}

fn parse_out_msgs_hashmap_e(
    s: &mut TlbSlice<'_>,
    outmsg_cnt: u16,
) -> CoreResult<Vec<ParsedTlbMessage>> {
    if !s.read_bool()? {
        if outmsg_cnt != 0 {
            return Err(CoreError::Protocol(format!(
                "empty out_msgs hashmap conflicts with outmsg_cnt {outmsg_cnt}"
            )));
        }
        return Ok(Vec::new()); // hme_empty$0
    }
    // hme_root$1 root:^(Hashmap 15 ^(Message Any))
    let root = s.load_ref()?;
    let mut entries: Vec<(u16, ParsedTlbMessage)> =
        Vec::with_capacity((outmsg_cnt as usize).min(MAX_OUT_MSGS));
    collect_hashmap_entries(root, 15, 0, &mut entries)?;
    entries.sort_by_key(|(key, _)| *key);
    if entries.len() != usize::from(outmsg_cnt) {
        return Err(CoreError::Protocol(format!(
            "out_msgs hashmap has {} entries, expected outmsg_cnt {outmsg_cnt}",
            entries.len()
        )));
    }
    for (i, (key, _)) in entries.iter().enumerate() {
        let expected_key = u16::try_from(i)
            .map_err(|_| CoreError::Protocol("out_msgs key index overflow".to_string()))?;
        if *key != expected_key {
            return Err(CoreError::Protocol(format!(
                "out_msgs hashmap keys are not contiguous: entry {i} has key {key}"
            )));
        }
    }
    Ok(entries.into_iter().map(|(_, msg)| msg).collect())
}

// ============================================================================
// Transaction description parsing
// ============================================================================

struct DescResult {
    aborted: bool,
    compute_phase: Option<ParsedTlbComputePhase>,
    action_phase: Option<ParsedTlbActionPhase>,
}

fn skip_acc_status_change(s: &mut TlbSlice<'_>) -> CoreResult<()> {
    // acst_unchanged$0 | acst_frozen$10 | acst_deleted$11
    if s.read_bool()? {
        let _ = s.read_bool()?;
    }
    Ok(())
}

fn parse_compute_phase(s: &mut TlbSlice<'_>) -> CoreResult<ParsedTlbComputePhase> {
    let is_vm = s.read_bool()?;
    if !is_vm {
        // tr_compute_phase_skipped$0 reason:ComputeSkipReason
        let reason = s.read_uint(2)?;
        match reason {
            0..=2 => {} // cskip_no_state$00, cskip_bad_state$01, cskip_no_gas$10
            3 => {
                // cskip_suspended$110: third bit must be 0
                let third = s.read_uint(1)?;
                if third != 0 {
                    return Err(CoreError::Protocol(
                        "invalid ComputeSkipReason tag 111".to_string(),
                    ));
                }
            }
            _ => {
                return Err(CoreError::Protocol(
                    "invalid ComputeSkipReason tag".to_string(),
                ))
            }
        }
        Ok(ParsedTlbComputePhase {
            skipped: true,
            success: false,
            exit_code: None,
        })
    } else {
        // tr_compute_phase_vm$1 success:Bool msg_state_used:Bool
        // account_activated:Bool gas_fees:Grams ^[...]
        let success = s.read_bool()?;
        let _msg_state_used = s.read_bool()?;
        let _account_activated = s.read_bool()?;
        let _gas_fees = s.read_grams()?;
        let detail = s.load_ref()?;
        let mut d = TlbSlice::new(detail)?;
        let _gas_used = d.read_var_uint_bounded(3, 7)?; // VarUInteger 7
        let _gas_limit = d.read_var_uint_bounded(3, 7)?; // VarUInteger 7
        let _gas_credit = if d.read_bool()? {
            Some(d.read_var_uint_bounded(2, 3)?) // VarUInteger 3
        } else {
            None
        };
        let _mode = d.read_int(8)?;
        let exit_code = d.read_int(32)?;
        // exit_arg:(Maybe int32) vm_steps:uint32 vm_init_state_hash:bits256 vm_final_state_hash:bits256
        if d.read_bool()? {
            let _ = d.read_int(32)?;
        }
        let _vm_steps = d.read_uint(32)?;
        let _vm_init_state_hash = d.read_bits_256()?;
        let _vm_final_state_hash = d.read_bits_256()?;
        if d.remaining_bits() != 0 || d.remaining_refs() != 0 {
            return Err(CoreError::Protocol(
                "unexpected trailing data in compute phase detail cell".to_string(),
            ));
        }
        Ok(ParsedTlbComputePhase {
            skipped: false,
            success,
            exit_code: Some(exit_code),
        })
    }
}

fn parse_action_phase(cell: &ProofCell) -> CoreResult<ParsedTlbActionPhase> {
    let mut s = TlbSlice::new(cell)?;
    let raw_success = s.read_bool()?;
    let valid = s.read_bool()?;
    let no_funds = s.read_bool()?;
    skip_acc_status_change(&mut s)?;
    // total_fwd_fees:(Maybe Grams) total_action_fees:(Maybe Grams)
    if s.read_bool()? {
        let _ = s.read_grams()?;
    }
    if s.read_bool()? {
        let _ = s.read_grams()?;
    }
    let result_code = s.read_int(32)?;
    // result_arg:(Maybe int32)
    if s.read_bool()? {
        let _ = s.read_int(32)?;
    }
    let total_actions = s.read_uint(16)? as u64;
    let _spec_actions = s.read_uint(16)?;
    let skipped_actions = s.read_uint(16)? as u64;
    let _msgs_created = s.read_uint(16)?;
    let _action_list_hash = s.read_bits_256()?;
    // tot_msg_size:StorageUsedShort = cells:(VarUInteger 7) bits:(VarUInteger 7)
    let _tot_msg_cells = s.read_var_uint_bounded(3, 7)?;
    let _tot_msg_bits = s.read_var_uint_bounded(3, 7)?;
    if s.remaining_bits() != 0 || s.remaining_refs() != 0 {
        return Err(CoreError::Protocol(
            "unexpected trailing data in action phase cell".to_string(),
        ));
    }
    Ok(ParsedTlbActionPhase {
        success: raw_success && valid && !no_funds,
        result_code,
        skipped_actions,
        total_actions,
    })
}

fn parse_transaction_descr(cell: &ProofCell) -> CoreResult<DescResult> {
    let mut s = TlbSlice::new(cell)?;

    let non_ordinary = DescResult {
        aborted: true,
        compute_phase: None,
        action_phase: None,
    };

    // TransactionDescr tags:
    // trans_ord$0000, trans_storage$0001, trans_tick_tock$001,
    // trans_split_prepare$0100, trans_split_install$0101,
    // trans_merge_prepare$0110, trans_merge_install$0111
    if s.read_bool()? {
        return Err(CoreError::Protocol(
            "invalid TransactionDescr tag (leading bit 1)".to_string(),
        ));
    }
    if s.read_bool()? {
        // 01xx: split / merge variants
        let _ = s.read_uint(2)?;
        return Ok(non_ordinary);
    }
    if s.read_bool()? {
        // 001: trans_tick_tock
        return Ok(non_ordinary);
    }
    if s.read_bool()? {
        // 0001: trans_storage
        return Ok(non_ordinary);
    }
    // 0000: trans_ord

    let _credit_first = s.read_bool()?;

    // storage_ph:(Maybe TrStoragePhase)
    if s.read_bool()? {
        let _storage_fees_collected = s.read_grams()?;
        if s.read_bool()? {
            let _storage_fees_due = s.read_grams()?;
        }
        skip_acc_status_change(&mut s)?;
    }

    // credit_ph:(Maybe TrCreditPhase)
    if s.read_bool()? {
        if s.read_bool()? {
            let _due_fees_collected = s.read_grams()?;
        }
        s.skip_currency_collection()?;
    }

    let compute_phase = parse_compute_phase(&mut s)?;

    // action:(Maybe ^TrActionPhase)
    let action_phase = if s.read_bool()? {
        let action_cell = s.load_ref()?;
        Some(parse_action_phase(action_cell)?)
    } else {
        None
    };

    let aborted = s.read_bool()?;

    // bounce:(Maybe TrBouncePhase)
    if s.read_bool()? {
        if s.read_bool()? {
            // tr_phase_bounce_ok$1 msg_size:StorageUsedShort msg_fees:Grams fwd_fees:Grams
            let _cells = s.read_var_uint_bounded(3, 7)?;
            let _bits = s.read_var_uint_bounded(3, 7)?;
            let _msg_fees = s.read_grams()?;
            let _fwd_fees = s.read_grams()?;
        } else if s.read_bool()? {
            // tr_phase_bounce_nofunds$01 msg_size:StorageUsedShort req_fwd_fees:Grams
            let _cells = s.read_var_uint_bounded(3, 7)?;
            let _bits = s.read_var_uint_bounded(3, 7)?;
            let _req_fwd_fees = s.read_grams()?;
        } else {
            // tr_phase_bounce_negfunds$00
        }
    }
    // destroyed:Bool
    let _destroyed = s.read_bool()?;
    if s.remaining_bits() != 0 || s.remaining_refs() != 0 {
        return Err(CoreError::Protocol(
            "unexpected trailing data in ordinary transaction description".to_string(),
        ));
    }

    Ok(DescResult {
        aborted,
        compute_phase: Some(compute_phase),
        action_phase,
    })
}

// ============================================================================
// Transaction parsing
// ============================================================================

fn parse_account_status(s: &mut TlbSlice<'_>) -> CoreResult<&'static str> {
    match s.read_uint(2)? {
        0 => Ok("uninit"),
        1 => Ok("frozen"),
        2 => Ok("active"),
        3 => Ok("nonexist"),
        _ => Err(CoreError::Protocol(
            "invalid AccountStatus tag".to_string(),
        )),
    }
}

fn parse_transaction_proof_cell(cell: &ProofCell) -> CoreResult<ParsedTlbTransaction> {
    if cell.level() != 0 {
        return Err(CoreError::Protocol(format!(
            "transaction root cell level must be zero, got {}",
            cell.level()
        )));
    }
    let mut s = TlbSlice::new(cell)?;

    let tag = s.read_uint(4)?;
    if tag != 0b0111 {
        return Err(CoreError::Protocol(format!(
            "invalid Transaction tag {tag:#06b}, expected 0111"
        )));
    }
    let account_addr = s.read_bits_256()?;
    let lt = s.read_uint(64)? as u64;
    let prev_trans_hash = s.read_bits_256()?;
    let prev_trans_lt = s.read_uint(64)? as u64;
    let utime = s.read_uint(32)? as u64;
    let outmsg_cnt = s.read_uint(15)? as u16;
    let orig_status = parse_account_status(&mut s)?;
    let end_status = parse_account_status(&mut s)?;

    // ^[ in_msg:(Maybe ^(Message Any)) out_msgs:(HashmapE 15 ^(Message Any)) ]
    let r1_cell = s.load_ref()?;
    let mut r1 = TlbSlice::new(r1_cell)?;
    let in_msg = if r1.read_bool()? {
        let in_msg_cell = r1.load_ref()?;
        Some(parse_message(in_msg_cell)?)
    } else {
        None
    };
    let out_msgs = parse_out_msgs_hashmap_e(&mut r1, outmsg_cnt)?;
    if r1.remaining_bits() != 0 || r1.remaining_refs() != 0 {
        return Err(CoreError::Protocol(
            "unexpected trailing data in transaction r1 cell".to_string(),
        ));
    }

    // total_fees:CurrencyCollection
    s.skip_currency_collection()?;
    // state_update:^(HASH_UPDATE Account)
    let state_update = s.load_ref()?;
    if state_update.cell_type() != CellType::Ordinary
        || state_update.bit_len() != 520
        || !state_update.refs().is_empty()
        || state_update.data().first() != Some(&0x72)
    {
        return Err(CoreError::Protocol(
            "invalid state_update cell (expected HASH_UPDATE#72 with 520 bits and no refs)"
                .to_string(),
        ));
    }
    // description:^TransactionDescr
    let desc_cell = s.load_ref()?;
    let desc = parse_transaction_descr(desc_cell)?;
    if s.remaining_bits() != 0 || s.remaining_refs() != 0 {
        return Err(CoreError::Protocol(
            "unexpected trailing data in transaction root cell".to_string(),
        ));
    }

    let compute_ok = desc
        .compute_phase
        .as_ref()
        .is_some_and(|p| !p.skipped && p.success && p.exit_code == Some(0));
    let action_ok = desc.action_phase.as_ref().is_some_and(|p| {
        p.success && p.result_code == 0 && p.skipped_actions == 0
    });
    let success = !desc.aborted && compute_ok && action_ok;

    Ok(ParsedTlbTransaction {
        hash: cell.representation_hash(),
        account_addr,
        lt,
        prev_trans_hash,
        prev_trans_lt,
        utime,
        outmsg_cnt,
        orig_status,
        end_status,
        aborted: desc.aborted,
        compute_phase: desc.compute_phase,
        action_phase: desc.action_phase,
        success,
        in_msg,
        out_msgs,
    })
}

pub fn parse_transaction_boc(boc_bytes: &[u8]) -> CoreResult<ParsedTlbTransaction> {
    let mut roots = ProofCell::from_boc(boc_bytes)?;
    if roots.len() != 1 {
        return Err(CoreError::Protocol(format!(
            "expected single-root transaction BOC, got {} roots",
            roots.len()
        )));
    }
    let root = roots
        .pop()
        .ok_or_else(|| CoreError::Protocol("expected single-root transaction BOC".to_string()))?;
    parse_transaction_proof_cell(&root)
}

pub fn parse_transaction_cell(cell: &Cell) -> CoreResult<ParsedTlbTransaction> {
    let mut roots = ProofCell::from_boc(&cell.to_boc())?;
    if roots.len() != 1 {
        return Err(CoreError::Protocol(
            "expected single-root transaction cell BOC".to_string(),
        ));
    }
    let root = roots.pop().ok_or_else(|| {
        CoreError::Protocol("expected single-root transaction cell BOC".to_string())
    })?;
    parse_transaction_proof_cell(&root)
}

pub fn verify_and_parse_transaction_list(
    boc_bytes: &[u8],
    expected_account: &TonAddress,
    expected_start_lt: u64,
    expected_start_hash: &[u8; 32],
    max_count: usize,
) -> CoreResult<Vec<ParsedTlbTransaction>> {
    if !expected_account.is_basechain() {
        return Err(CoreError::Address(format!(
            "Basechain-only (wc=0) required; rejected workchain {}",
            expected_account.workchain
        )));
    }
    if boc_bytes.len() > MAX_TX_LIST_BOC_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "transaction list BOC exceeds {MAX_TX_LIST_BOC_BYTES} bytes"
        )));
    }
    if max_count == 0 || max_count > MAX_TX_LIST_COUNT {
        return Err(CoreError::InvalidInput(format!(
            "transaction list max_count {max_count} outside 1..={MAX_TX_LIST_COUNT}"
        )));
    }
    if expected_start_lt == 0 {
        return Err(CoreError::InvalidInput(
            "transaction list expected_start_lt must be nonzero".to_string(),
        ));
    }
    let roots = ProofCell::from_boc(boc_bytes)?;
    if roots.is_empty() {
        return Err(CoreError::Protocol(
            "transaction list BOC has no roots".to_string(),
        ));
    }
    if roots.len() > max_count {
        return Err(CoreError::InvalidInput(format!(
            "transaction list has {} roots, exceeding max_count {max_count}",
            roots.len()
        )));
    }

    let mut txs: Vec<ParsedTlbTransaction> = Vec::with_capacity(roots.len());
    for (i, root) in roots.iter().enumerate() {
        let tx = parse_transaction_proof_cell(root)?;
        if tx.lt == 0 || tx.prev_trans_lt >= tx.lt {
            return Err(CoreError::Protocol(format!(
                "transaction {i} has invalid lt {} / prev_trans_lt {}",
                tx.lt, tx.prev_trans_lt
            )));
        }
        if i == 0 {
            if tx.hash != *expected_start_hash {
                return Err(CoreError::Protocol(
                    "transaction list start hash mismatch".to_string(),
                ));
            }
            if tx.lt != expected_start_lt {
                return Err(CoreError::Protocol(
                    "transaction list start lt mismatch".to_string(),
                ));
            }
            if tx.account_addr != expected_account.hash {
                return Err(CoreError::Protocol(
                    "transaction 0 account_addr mismatch".to_string(),
                ));
            }
        } else {
            let prev = &txs[i - 1];
            if tx.hash != prev.prev_trans_hash {
                return Err(CoreError::Protocol(format!(
                    "transaction {i} hash does not match previous prev_trans_hash"
                )));
            }
            if tx.lt != prev.prev_trans_lt {
                return Err(CoreError::Protocol(format!(
                    "transaction {i} lt {} does not match previous prev_trans_lt {}",
                    tx.lt, prev.prev_trans_lt
                )));
            }
            if !(tx.lt < prev.lt) {
                return Err(CoreError::Protocol(format!(
                    "transaction {i} lt {} is not strictly less than previous lt {}",
                    tx.lt, prev.lt
                )));
            }
            if tx.account_addr != expected_account.hash {
                return Err(CoreError::Protocol(format!(
                    "transaction {i} account_addr mismatch"
                )));
            }
        }
        txs.push(tx);
    }
    Ok(txs)
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ton::cell::CellBuilder;

    fn test_addr(byte: u8) -> TonAddress {
        TonAddress::new(0, [byte; 32])
    }

    fn write_be_var(out: &mut Vec<u8>, value: usize, n: usize) {
        for i in (0..n).rev() {
            out.push(((value >> (i * 8)) & 0xFF) as u8);
        }
    }

    /// Build a multi-root BOC for tests (Cell::to_boc only emits a single root).
    fn boc_from_roots(roots: &[Cell]) -> Vec<u8> {
        struct Node {
            data: Vec<u8>,
            bit_len: usize,
            refs: Vec<usize>,
        }
        fn collect(cell: &Cell, nodes: &mut Vec<Node>) -> usize {
            let mut refs = Vec::with_capacity(cell.refs().len());
            for r in cell.refs() {
                refs.push(collect(r, nodes));
            }
            nodes.push(Node {
                data: cell.data().to_vec(),
                bit_len: cell.bit_len(),
                refs,
            });
            nodes.len() - 1
        }

        let mut nodes = Vec::new();
        let root_idxs: Vec<usize> = roots.iter().map(|r| collect(r, &mut nodes)).collect();
        let cells_num = nodes.len();
        let bits_for = |v: usize| -> usize {
            if v == 0 {
                0
            } else {
                (usize::BITS - v.leading_zeros()) as usize
            }
        };
        let size_bytes = std::cmp::max(bits_for(cells_num).div_ceil(8), 1);
        let mut total_cell_size = 0usize;
        for node in &nodes {
            total_cell_size += 2 + node.data.len() + node.refs.len() * size_bytes;
        }
        let offset_bytes = std::cmp::max(bits_for(total_cell_size).div_ceil(8), 1);

        let mut out = Vec::new();
        out.extend_from_slice(&0xb5ee9c72u32.to_be_bytes());
        out.push(size_bytes as u8 & 0x07); // no idx, no crc, no cache
        out.push(offset_bytes as u8);
        write_be_var(&mut out, cells_num, size_bytes);
        write_be_var(&mut out, roots.len(), size_bytes);
        write_be_var(&mut out, 0, size_bytes); // absent
        write_be_var(&mut out, total_cell_size, offset_bytes);
        for idx in &root_idxs {
            write_be_var(&mut out, *idx, size_bytes);
        }
        for node in &nodes {
            let d1 = node.refs.len() as u8;
            let d2 = (node.data.len() + node.bit_len / 8) as u8;
            out.push(d1);
            out.push(d2);
            out.extend_from_slice(&node.data);
            for r in &node.refs {
                write_be_var(&mut out, *r, size_bytes);
            }
        }
        out
    }

    fn build_simple_body_cell(payload: &[u8]) -> Cell {
        let mut b = CellBuilder::new();
        b.store_bytes(payload).unwrap();
        b.build().unwrap()
    }

    enum BodySpec {
        Inline {
            payload: Vec<u8>,
            ref_cell: Option<Cell>,
        },
        Ref(Cell),
    }

    fn build_int_msg_cell(
        bounced: bool,
        extra_currency_ref: bool,
        with_inline_init_code_data: bool,
        body: BodySpec,
    ) -> Cell {
        let src = test_addr(0x11);
        let dest = test_addr(0x22);
        let mut b = CellBuilder::new();
        b.store_bit(false).unwrap(); // int_msg_info$0
        b.store_bit(true).unwrap(); // ihr_disabled
        b.store_bit(true).unwrap(); // bounce
        b.store_bit(bounced).unwrap(); // bounced
        b.store_address(&src).unwrap();
        b.store_address(&dest).unwrap();
        // value:CurrencyCollection
        b.store_coins(1000).unwrap();
        if extra_currency_ref {
            b.store_bit(true).unwrap();
            let extra = build_simple_body_cell(&[0x01, 0x02]);
            b.store_ref(extra).unwrap();
        } else {
            b.store_bit(false).unwrap();
        }
        b.store_coins(0).unwrap(); // extra_flags:(VarUInteger 16)
        b.store_coins(7).unwrap(); // fwd_fee:Grams
        b.store_uint_u64(777, 64).unwrap(); // created_lt
        b.store_uint_u64(123_456, 32).unwrap(); // created_at

        if with_inline_init_code_data {
            b.store_bit(true).unwrap(); // init just
            b.store_bit(false).unwrap(); // left => inline StateInit
            b.store_bit(false).unwrap(); // fixed_prefix_length None
            b.store_bit(false).unwrap(); // special None
            b.store_bit(true).unwrap(); // code Some
            b.store_ref(build_simple_body_cell(&[0xAA, 0xBB])).unwrap();
            b.store_bit(true).unwrap(); // data Some
            b.store_ref(build_simple_body_cell(&[0xCC, 0xDD])).unwrap();
            b.store_bit(false).unwrap(); // library None
        } else {
            b.store_bit(false).unwrap(); // init None
        }

        match body {
            BodySpec::Ref(body_cell) => {
                b.store_bit(true).unwrap(); // right => ^X
                b.store_ref(body_cell).unwrap();
            }
            BodySpec::Inline { payload, ref_cell } => {
                b.store_bit(false).unwrap(); // left => inline X
                for byte in payload {
                    b.store_uint_u64(byte as u64, 8).unwrap();
                }
                if let Some(rc) = ref_cell {
                    b.store_ref(rc).unwrap();
                }
            }
        }
        b.build().unwrap()
    }

    fn build_ext_in_msg_cell(body_id: u8) -> Cell {
        let dest = test_addr(0x33);
        let mut b = CellBuilder::new();
        b.store_bit(true).unwrap(); // ext_in_msg_info$10
        b.store_bit(false).unwrap();
        b.store_uint_u64(0, 2).unwrap(); // src addr_none$00
        b.store_address(&dest).unwrap(); // dest addr_std
        b.store_coins(0).unwrap(); // import_fee:Grams
        b.store_bit(false).unwrap(); // init None
        b.store_bit(false).unwrap(); // body left => inline
        b.store_uint_u64(body_id as u64, 8).unwrap();
        b.build().unwrap()
    }

    fn build_compute_detail_cell(exit_code: i64) -> Cell {
        let mut d = CellBuilder::new();
        d.store_uint_u64(0, 3).unwrap(); // gas_used VarUInteger 7 len=0
        d.store_uint_u64(0, 3).unwrap(); // gas_limit VarUInteger 7 len=0
        d.store_bit(false).unwrap(); // gas_credit None
        d.store_int_i64(0, 8).unwrap(); // mode
        d.store_int_i64(exit_code, 32).unwrap(); // exit_code
        d.store_bit(false).unwrap(); // exit_arg None
        d.store_uint_u64(1, 32).unwrap(); // vm_steps
        d.store_bytes(&[0u8; 32]).unwrap(); // vm_init_state_hash
        d.store_bytes(&[0u8; 32]).unwrap(); // vm_final_state_hash
        d.build().unwrap()
    }

    fn build_action_cell(
        success: bool,
        valid: bool,
        no_funds: bool,
        result_code: i64,
        skipped_actions: u16,
    ) -> Cell {
        let mut a = CellBuilder::new();
        a.store_bit(success).unwrap();
        a.store_bit(valid).unwrap();
        a.store_bit(no_funds).unwrap();
        a.store_bit(false).unwrap(); // status_change $0
        a.store_bit(true).unwrap(); // total_fwd_fees Some
        a.store_coins(3).unwrap();
        a.store_bit(true).unwrap(); // total_action_fees Some
        a.store_coins(2).unwrap();
        a.store_int_i64(result_code, 32).unwrap();
        a.store_bit(false).unwrap(); // result_arg None
        a.store_uint_u64(2, 16).unwrap(); // tot_actions
        a.store_uint_u64(1, 16).unwrap(); // spec_actions
        a.store_uint_u64(skipped_actions as u64, 16).unwrap();
        a.store_uint_u64(2, 16).unwrap(); // msgs_created
        a.store_bytes(&[0u8; 32]).unwrap(); // action_list_hash
        a.store_uint_u64(0, 3).unwrap(); // tot_msg_size Ccs len 0
        a.store_uint_u64(0, 3).unwrap(); // tot_msg_size bits len 0
        a.build().unwrap()
    }

    enum ComputeSpec {
        Vm { success: bool, exit_code: i64 },
        Skipped { reason: &'static str },
    }

    struct ActionSpec {
        success: bool,
        valid: bool,
        no_funds: bool,
        result_code: i64,
        skipped_actions: u16,
    }

    struct DescrSpec {
        storage: bool,
        credit: bool,
        compute: ComputeSpec,
        action: Option<ActionSpec>,
        aborted: bool,
    }

    impl DescrSpec {
        fn success() -> Self {
            Self {
                storage: true,
                credit: true,
                compute: ComputeSpec::Vm {
                    success: true,
                    exit_code: 0,
                },
                action: Some(ActionSpec {
                    success: true,
                    valid: true,
                    no_funds: false,
                    result_code: 0,
                    skipped_actions: 0,
                }),
                aborted: false,
            }
        }
    }

    fn build_ordinary_descr_cell(spec: &DescrSpec) -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint_u64(0b0000, 4).unwrap();
        b.store_bit(true).unwrap(); // credit_first
        if spec.storage {
            b.store_bit(true).unwrap();
            b.store_coins(5).unwrap(); // storage_fees_collected
            b.store_bit(false).unwrap(); // storage_fees_due None
            b.store_bit(false).unwrap(); // status_change $0
        } else {
            b.store_bit(false).unwrap();
        }
        if spec.credit {
            b.store_bit(true).unwrap();
            b.store_bit(false).unwrap(); // due_fees_collected None
            b.store_coins(9).unwrap();
            b.store_bit(false).unwrap(); // credit other flag 0
        } else {
            b.store_bit(false).unwrap();
        }
        match &spec.compute {
            ComputeSpec::Vm { success, exit_code } => {
                b.store_bit(true).unwrap(); // tr_compute_phase_vm$1
                b.store_bit(*success).unwrap();
                b.store_bit(false).unwrap(); // msg_state_used
                b.store_bit(true).unwrap(); // account_activated
                b.store_coins(10).unwrap(); // gas_fees
                b.store_ref(build_compute_detail_cell(*exit_code)).unwrap();
            }
            ComputeSpec::Skipped { reason } => {
                b.store_bit(false).unwrap(); // skipped$0
                match *reason {
                    "no_state" => b.store_uint_u64(0b00, 2).unwrap(),
                    "bad_state" => b.store_uint_u64(0b01, 2).unwrap(),
                    "no_gas" => b.store_uint_u64(0b10, 2).unwrap(),
                    "suspended" => b.store_uint_u64(0b110, 3).unwrap(),
                    other => panic!("unknown skip reason {other}"),
                };
            }
        }
        if let Some(act) = &spec.action {
            b.store_bit(true).unwrap(); // Maybe ^TrActionPhase
            b.store_ref(build_action_cell(
                act.success,
                act.valid,
                act.no_funds,
                act.result_code,
                act.skipped_actions,
            ))
            .unwrap();
        } else {
            b.store_bit(false).unwrap();
        }
        b.store_bit(spec.aborted).unwrap();
        b.store_bit(false).unwrap(); // bounce None
        b.store_bit(false).unwrap(); // destroyed
        b.build().unwrap()
    }

    enum OutMsgsSpec {
        Empty,
        Root(Cell),
    }

    fn build_state_update_cell() -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint_u64(0x72, 8).unwrap(); // HASH_UPDATE#72
        b.store_bytes(&[0x5Au8; 64]).unwrap(); // old_hash + new_hash
        b.build().unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_transaction_cell(
        account: &[u8; 32],
        lt: u64,
        prev_hash: &[u8; 32],
        prev_lt: u64,
        utime: u64,
        outmsg_cnt: u16,
        orig_status: u8,
        end_status: u8,
        in_msg: Option<&Cell>,
        out_msgs: &OutMsgsSpec,
        descr_cell: &Cell,
    ) -> Cell {
        build_transaction_cell_with_state_update(
            account,
            lt,
            prev_hash,
            prev_lt,
            utime,
            outmsg_cnt,
            orig_status,
            end_status,
            in_msg,
            out_msgs,
            descr_cell,
            &build_state_update_cell(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_transaction_cell_with_state_update(
        account: &[u8; 32],
        lt: u64,
        prev_hash: &[u8; 32],
        prev_lt: u64,
        utime: u64,
        outmsg_cnt: u16,
        orig_status: u8,
        end_status: u8,
        in_msg: Option<&Cell>,
        out_msgs: &OutMsgsSpec,
        descr_cell: &Cell,
        state_update: &Cell,
    ) -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint_u64(0b0111, 4).unwrap();
        b.store_bytes(account).unwrap();
        b.store_uint_u64(lt, 64).unwrap();
        b.store_bytes(prev_hash).unwrap();
        b.store_uint_u64(prev_lt, 64).unwrap();
        b.store_uint_u64(utime, 32).unwrap();
        b.store_uint_u64(outmsg_cnt as u64, 15).unwrap();
        b.store_uint_u64(orig_status as u64, 2).unwrap();
        b.store_uint_u64(end_status as u64, 2).unwrap();

        let mut r1 = CellBuilder::new();
        if let Some(msg) = in_msg {
            r1.store_bit(true).unwrap();
            r1.store_ref(msg.clone()).unwrap();
        } else {
            r1.store_bit(false).unwrap();
        }
        match out_msgs {
            OutMsgsSpec::Empty => {
                r1.store_bit(false).unwrap();
            }
            OutMsgsSpec::Root(root) => {
                r1.store_bit(true).unwrap();
                r1.store_ref(root.clone()).unwrap();
            }
        }
        b.store_ref(r1.build().unwrap()).unwrap();

        // total_fees:CurrencyCollection
        b.store_coins(100).unwrap();
        b.store_bit(false).unwrap();
        // state_update:^(HASH_UPDATE Account)
        b.store_ref(state_update.clone()).unwrap();
        // description
        b.store_ref(descr_cell.clone()).unwrap();
        b.build().unwrap()
    }

    fn label_short(b: &mut CellBuilder, len: usize, value: u128) {
        b.store_bit(false).unwrap(); // hml_short$0
        for _ in 0..len {
            b.store_bit(true).unwrap();
        }
        b.store_bit(false).unwrap(); // unary terminator
        if len > 0 {
            b.store_uint_u128(value, len).unwrap();
        }
    }

    fn label_long(b: &mut CellBuilder, max_len: usize, len: usize, value: u128) {
        b.store_bit(true).unwrap();
        b.store_bit(false).unwrap(); // hml_long$10
        let bits = bit_width(max_len);
        if bits > 0 {
            b.store_uint_u64(len as u64, bits).unwrap();
        }
        if len > 0 {
            b.store_uint_u128(value, len).unwrap();
        }
    }

    fn label_same(b: &mut CellBuilder, max_len: usize, v: bool, len: usize) {
        b.store_bit(true).unwrap();
        b.store_bit(true).unwrap(); // hml_same$11
        b.store_bit(v).unwrap();
        let bits = bit_width(max_len);
        if bits > 0 {
            b.store_uint_u64(len as u64, bits).unwrap();
        }
    }

    fn parse_single_message_body_byte(msg: &ParsedTlbMessage) -> Option<u8> {
        let roots = Cell::from_boc(&msg.body_boc).ok()?;
        if roots.len() != 1 || roots[0].bit_len() != 8 {
            return None;
        }
        roots[0].read_uint_bits(0, 8).ok().map(|v| v.low_u64() as u8)
    }

    fn success_tx_cell(lt: u64, prev_hash: [u8; 32], prev_lt: u64) -> Cell {
        let account = [0xAB; 32];
        let descr = build_ordinary_descr_cell(&DescrSpec::success());
        build_transaction_cell(
            &account,
            lt,
            &prev_hash,
            prev_lt,
            1_000_000 + lt,
            0,
            2,
            2,
            None,
            &OutMsgsSpec::Empty,
            &descr,
        )
    }

    #[test]
    fn parses_full_ordinary_tx_int_msg_inline_and_ref_bodies() {
        let account = [0x42; 32];
        let prev_hash = [0x24; 32];
        let descr = build_ordinary_descr_cell(&DescrSpec::success());

        // Inline body with a remaining ref, plus ExtraCurrencyCollection ref and
        // inline StateInit code/data refs (exactly 4 refs in the message cell).
        let inline_ref = build_simple_body_cell(&[0x99]);
        let in_msg_inline = build_int_msg_cell(
            false,
            true,
            true,
            BodySpec::Inline {
                payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
                ref_cell: Some(inline_ref.clone()),
            },
        );
        let tx_inline_cell = build_transaction_cell(
            &account,
            5_000,
            &prev_hash,
            4_999,
            1_700_000_000,
            0,
            2,
            2,
            Some(&in_msg_inline),
            &OutMsgsSpec::Empty,
            &descr,
        );
        let tx = parse_transaction_cell(&tx_inline_cell).unwrap();
        assert_eq!(tx.hash, tx_inline_cell.hash());
        assert_eq!(tx.account_addr, account);
        assert_eq!(tx.lt, 5_000);
        assert_eq!(tx.prev_trans_hash, prev_hash);
        assert_eq!(tx.prev_trans_lt, 4_999);
        assert_eq!(tx.utime, 1_700_000_000);
        assert_eq!(tx.outmsg_cnt, 0);
        assert_eq!(tx.orig_status, "active");
        assert_eq!(tx.end_status, "active");
        assert!(!tx.aborted);
        assert_eq!(
            tx.compute_phase,
            Some(ParsedTlbComputePhase {
                skipped: false,
                success: true,
                exit_code: Some(0),
            })
        );
        assert_eq!(
            tx.action_phase,
            Some(ParsedTlbActionPhase {
                success: true,
                result_code: 0,
                skipped_actions: 0,
                total_actions: 2,
            })
        );
        assert!(tx.success);
        assert!(tx.out_msgs.is_empty());
        let in_msg = tx.in_msg.unwrap();
        assert_eq!(in_msg.msg_type, "int_msg");
        assert!(!in_msg.bounced);
        assert_eq!(in_msg.src, Some(test_addr(0x11)));
        assert_eq!(in_msg.dest, Some(test_addr(0x22)));
        assert_eq!(in_msg.created_lt, 777);
        let body_roots = Cell::from_boc(&in_msg.body_boc).unwrap();
        assert_eq!(body_roots.len(), 1);
        assert_eq!(body_roots[0].bit_len(), 32);
        assert_eq!(
            body_roots[0].read_uint_bits(0, 32).unwrap().low_u64(),
            0xDEAD_BEEF
        );
        assert_eq!(body_roots[0].refs().len(), 1);
        assert_eq!(body_roots[0].refs()[0].hash(), inline_ref.hash());

        // Reference body.
        let body_cell = build_simple_body_cell(&[0xCA, 0xFE, 0xBA, 0xBE]);
        let in_msg_ref = build_int_msg_cell(false, true, true, BodySpec::Ref(body_cell.clone()));
        let tx_ref_cell = build_transaction_cell(
            &account,
            5_001,
            &prev_hash,
            5_000,
            1_700_000_001,
            0,
            2,
            2,
            Some(&in_msg_ref),
            &OutMsgsSpec::Empty,
            &descr,
        );
        let tx_ref = parse_transaction_cell(&tx_ref_cell).unwrap();
        let msg = tx_ref.in_msg.unwrap();
        let body_roots = Cell::from_boc(&msg.body_boc).unwrap();
        assert_eq!(body_roots.len(), 1);
        assert_eq!(body_roots[0].hash(), body_cell.hash());
        assert_eq!(body_roots[0].bit_len(), 32);
        assert_eq!(
            body_roots[0].read_uint_bits(0, 32).unwrap().low_u64(),
            0xCAFE_BABE
        );
    }

    #[test]
    fn parses_inline_body_without_refs_and_empty_body() {
        let account = [0x42; 32];
        let descr = build_ordinary_descr_cell(&DescrSpec::success());
        let in_msg = build_int_msg_cell(
            false,
            false,
            false,
            BodySpec::Inline {
                payload: vec![0x12, 0x34],
                ref_cell: None,
            },
        );
        let tx_cell = build_transaction_cell(
            &account,
            10,
            &[0; 32],
            9,
            1,
            0,
            0,
            2,
            Some(&in_msg),
            &OutMsgsSpec::Empty,
            &descr,
        );
        let tx = parse_transaction_cell(&tx_cell).unwrap();
        let msg = tx.in_msg.unwrap();
        let roots = Cell::from_boc(&msg.body_boc).unwrap();
        assert_eq!(roots[0].bit_len(), 16);
        assert_eq!(roots[0].read_uint_bits(0, 16).unwrap().low_u64(), 0x1234);
        assert!(roots[0].refs().is_empty());

        let empty_in_msg = build_int_msg_cell(
            false,
            false,
            false,
            BodySpec::Inline {
                payload: vec![],
                ref_cell: None,
            },
        );
        let empty_tx_cell = build_transaction_cell(
            &account,
            11,
            &[0; 32],
            10,
            1,
            0,
            0,
            2,
            Some(&empty_in_msg),
            &OutMsgsSpec::Empty,
            &descr,
        );
        let empty_tx = parse_transaction_cell(&empty_tx_cell).unwrap();
        assert!(empty_tx.in_msg.unwrap().body_boc.is_empty());
    }

    #[test]
    fn parses_multi_entry_out_msgs_hashmap_with_all_label_types() {
        let msg0 = build_ext_in_msg_cell(0x11);
        let msg1 = build_ext_in_msg_cell(0x22);
        let msg2 = build_ext_in_msg_cell(0x33);

        // Contiguous 15-bit keys 0, 1, 2.
        // Leaf 0: hml_short label len 0 under the left fork.
        let mut b = CellBuilder::new();
        label_short(&mut b, 0, 0);
        b.store_ref(msg0.clone()).unwrap();
        let leaf0 = b.build().unwrap();

        // Leaf 1: hml_short label len 0 under the left fork.
        let mut b = CellBuilder::new();
        label_short(&mut b, 0, 0);
        b.store_ref(msg1.clone()).unwrap();
        let leaf1 = b.build().unwrap();

        // Left fork (remaining 1): hml_long label len 0.
        let mut b = CellBuilder::new();
        label_long(&mut b, 1, 0, 0);
        b.store_ref(leaf0.clone()).unwrap();
        b.store_ref(leaf1.clone()).unwrap();
        let left_fork = b.build().unwrap();

        // Right leaf (remaining 1): hml_long label len 1 value 0.
        let mut b = CellBuilder::new();
        label_long(&mut b, 1, 1, 0);
        b.store_ref(msg2.clone()).unwrap();
        let right_leaf = b.build().unwrap();

        // Root edge: hml_same v=0 len=13, then fork.
        let mut b = CellBuilder::new();
        label_same(&mut b, 15, false, 13);
        b.store_ref(left_fork.clone()).unwrap();
        b.store_ref(right_leaf.clone()).unwrap();
        let root = b.build().unwrap();

        let descr = build_ordinary_descr_cell(&DescrSpec::success());
        let account = [0x77; 32];
        let tx_cell = build_transaction_cell(
            &account,
            100,
            &[0x10; 32],
            99,
            1_700_000_000,
            3,
            2,
            2,
            None,
            &OutMsgsSpec::Root(root),
            &descr,
        );
        let tx = parse_transaction_cell(&tx_cell).unwrap();
        assert!(tx.success);
        assert_eq!(tx.outmsg_cnt, 3);
        assert_eq!(tx.out_msgs.len(), 3);
        // Keys ascending (0, 1, 2) => body ids 0x11, 0x22, 0x33.
        let ids: Vec<u8> = tx
            .out_msgs
            .iter()
            .map(|m| parse_single_message_body_byte(m).unwrap())
            .collect();
        assert_eq!(ids, vec![0x11, 0x22, 0x33]);
        for msg in &tx.out_msgs {
            assert_eq!(msg.msg_type, "ext_in_msg");
            assert!(!msg.bounced);
            assert_eq!(msg.src, None);
            assert_eq!(msg.dest, Some(test_addr(0x33)));
            assert_eq!(msg.created_lt, 0);
        }
    }

    #[test]
    fn cskip_suspended_uses_three_bits_and_preserves_action_aborted_alignment() {
        let descr_cell = build_ordinary_descr_cell(&DescrSpec {
            storage: false,
            credit: false,
            compute: ComputeSpec::Skipped {
                reason: "suspended",
            },
            action: Some(ActionSpec {
                success: true,
                valid: true,
                no_funds: false,
                result_code: 0,
                skipped_actions: 0,
            }),
            aborted: false,
        });
        let account = [0x55; 32];
        let tx_cell = build_transaction_cell(
            &account,
            500,
            &[0x44; 32],
            499,
            123,
            0,
            2,
            2,
            None,
            &OutMsgsSpec::Empty,
            &descr_cell,
        );
        let tx = parse_transaction_cell(&tx_cell).unwrap();
        assert_eq!(
            tx.compute_phase,
            Some(ParsedTlbComputePhase {
                skipped: true,
                success: false,
                exit_code: None,
            })
        );
        // If only 2 bits were consumed for `110`, these would be misaligned.
        assert!(tx.action_phase.is_some());
        let act = tx.action_phase.unwrap();
        assert!(act.success);
        assert_eq!(act.result_code, 0);
        assert_eq!(act.skipped_actions, 0);
        assert_eq!(act.total_actions, 2);
        assert!(!tx.aborted);
        assert!(!tx.success);
    }

    #[test]
    fn bounced_in_msg_and_failing_compute_or_action_mark_tx_unsuccessful() {
        let account = [0x42; 32];

        // Bounced in_msg + non-zero compute exit code.
        let mut descr_spec = DescrSpec::success();
        descr_spec.compute = ComputeSpec::Vm {
            success: true,
            exit_code: 13,
        };
        let descr_exit = build_ordinary_descr_cell(&descr_spec);
        let bounced_msg = build_int_msg_cell(
            true,
            false,
            false,
            BodySpec::Inline {
                payload: vec![0x01],
                ref_cell: None,
            },
        );
        let tx_exit_cell = build_transaction_cell(
            &account,
            20,
            &[0; 32],
            19,
            1,
            0,
            2,
            2,
            Some(&bounced_msg),
            &OutMsgsSpec::Empty,
            &descr_exit,
        );
        let tx_exit = parse_transaction_cell(&tx_exit_cell).unwrap();
        let in_msg = tx_exit.in_msg.as_ref().unwrap();
        assert_eq!(in_msg.msg_type, "int_msg");
        assert!(in_msg.bounced);
        assert_eq!(
            tx_exit.compute_phase,
            Some(ParsedTlbComputePhase {
                skipped: false,
                success: true,
                exit_code: Some(13),
            })
        );
        assert!(!tx_exit.success);

        // Non-zero action result_code.
        let mut spec = DescrSpec::success();
        spec.action = Some(ActionSpec {
            success: true,
            valid: true,
            no_funds: false,
            result_code: 9,
            skipped_actions: 0,
        });
        let descr_result = build_ordinary_descr_cell(&spec);
        let tx_result_cell = build_transaction_cell(
            &account,
            21,
            &[0; 32],
            20,
            1,
            0,
            2,
            2,
            None,
            &OutMsgsSpec::Empty,
            &descr_result,
        );
        let tx_result = parse_transaction_cell(&tx_result_cell).unwrap();
        assert_eq!(tx_result.action_phase.as_ref().unwrap().result_code, 9);
        assert!(!tx_result.success);

        // Non-zero skipped_actions.
        let mut spec = DescrSpec::success();
        spec.action = Some(ActionSpec {
            success: true,
            valid: true,
            no_funds: false,
            result_code: 0,
            skipped_actions: 1,
        });
        let descr_skipped = build_ordinary_descr_cell(&spec);
        let tx_skipped_cell = build_transaction_cell(
            &account,
            22,
            &[0; 32],
            21,
            1,
            0,
            2,
            2,
            None,
            &OutMsgsSpec::Empty,
            &descr_skipped,
        );
        let tx_skipped = parse_transaction_cell(&tx_skipped_cell).unwrap();
        assert_eq!(
            tx_skipped.action_phase.as_ref().unwrap().skipped_actions,
            1
        );
        assert!(!tx_skipped.success);

        // Aborted flag also forces success=false even with clean phases.
        let mut spec = DescrSpec::success();
        spec.aborted = true;
        let descr_aborted = build_ordinary_descr_cell(&spec);
        let tx_aborted_cell = build_transaction_cell(
            &account,
            23,
            &[0; 32],
            22,
            1,
            0,
            2,
            2,
            None,
            &OutMsgsSpec::Empty,
            &descr_aborted,
        );
        let tx_aborted = parse_transaction_cell(&tx_aborted_cell).unwrap();
        assert!(tx_aborted.aborted);
        assert!(!tx_aborted.success);
    }

    #[test]
    fn non_ordinary_descriptions_parse_as_aborted_unsuccessful() {
        let account = [0x42; 32];

        // trans_storage$0001
        let mut b = CellBuilder::new();
        b.store_uint_u64(0b0001, 4).unwrap();
        b.store_bit(false).unwrap(); // some trailing bits
        let storage_descr = b.build().unwrap();

        // trans_tick_tock$001 (3-bit tag)
        let mut b = CellBuilder::new();
        b.store_uint_u64(0b001, 3).unwrap();
        b.store_bit(true).unwrap(); // some trailing bits
        let tick_tock_descr = b.build().unwrap();

        for descr in [storage_descr, tick_tock_descr] {
            let tx_cell = build_transaction_cell(
                &account,
                30,
                &[0; 32],
                29,
                1,
                0,
                2,
                2,
                None,
                &OutMsgsSpec::Empty,
                &descr,
            );
            let tx = parse_transaction_cell(&tx_cell).unwrap();
            assert!(tx.aborted);
            assert!(!tx.success);
            assert_eq!(tx.compute_phase, None);
            assert_eq!(tx.action_phase, None);
        }
    }

    #[test]
    fn verify_and_parse_transaction_list_accepts_valid_chain_and_rejects_tampering() {
        let account = [0xAB; 32];
        let expected_account = TonAddress::new(0, account);

        let oldest = success_tx_cell(100, [0x01; 32], 90);
        let mid = success_tx_cell(200, oldest.hash(), 100);
        let newest = success_tx_cell(300, mid.hash(), 200);

        let valid_boc = boc_from_roots(&[newest.clone(), mid.clone(), oldest.clone()]);
        let parsed = verify_and_parse_transaction_list(
            &valid_boc,
            &expected_account,
            300,
            &newest.hash(),
            10,
        )
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].hash, newest.hash());
        assert_eq!(parsed[1].hash, mid.hash());
        assert_eq!(parsed[2].hash, oldest.hash());
        assert_eq!(parsed[0].lt, 300);
        assert_eq!(parsed[1].lt, 200);
        assert_eq!(parsed[2].lt, 100);
        assert!(parsed.iter().all(|tx| tx.success && tx.account_addr == account));

        // Wrong start hash.
        let mut wrong_hash = newest.hash();
        wrong_hash[0] ^= 0xFF;
        assert!(verify_and_parse_transaction_list(
            &valid_boc,
            &expected_account,
            300,
            &wrong_hash,
            10,
        )
        .is_err());

        // Wrong start lt.
        assert!(verify_and_parse_transaction_list(
            &valid_boc,
            &expected_account,
            301,
            &newest.hash(),
            10,
        )
        .is_err());

        // max_count window / roots.len() > max_count.
        assert!(verify_and_parse_transaction_list(
            &valid_boc,
            &expected_account,
            300,
            &newest.hash(),
            2,
        )
        .is_err());
        assert!(verify_and_parse_transaction_list(
            &valid_boc,
            &expected_account,
            300,
            &newest.hash(),
            0,
        )
        .is_err());
        assert!(verify_and_parse_transaction_list(
            &valid_boc,
            &expected_account,
            300,
            &newest.hash(),
            MAX_TX_LIST_COUNT + 1,
        )
        .is_err());

        // Broken prev_trans_hash link.
        let broken_newest = success_tx_cell(300, [0xEE; 32], 200);
        let broken_link_boc =
            boc_from_roots(&[broken_newest.clone(), mid.clone(), oldest.clone()]);
        assert!(verify_and_parse_transaction_list(
            &broken_link_boc,
            &expected_account,
            300,
            &broken_newest.hash(),
            10,
        )
        .is_err());

        // Non-monotonic lt (tx1.lt > tx0.lt) even though the hash/prev_lt link matches.
        let older_stream = success_tx_cell(200, [0x02; 32], 190);
        let newest_non_mono = success_tx_cell(100, older_stream.hash(), 200);
        let non_mono_boc = boc_from_roots(&[newest_non_mono.clone(), older_stream]);
        assert!(verify_and_parse_transaction_list(
            &non_mono_boc,
            &expected_account,
            100,
            &newest_non_mono.hash(),
            10,
        )
        .is_err());

        // Duplicate lt (tx1.lt == tx0.lt).
        let dup_prev = success_tx_cell(100, [0x03; 32], 90);
        let dup_newest = success_tx_cell(100, dup_prev.hash(), 100);
        let dup_boc = boc_from_roots(&[dup_newest.clone(), dup_prev]);
        assert!(verify_and_parse_transaction_list(
            &dup_boc,
            &expected_account,
            100,
            &dup_newest.hash(),
            10,
        )
        .is_err());

        // Wrong account_addr in one transaction.
        let wrong_account_newest = {
            let descr = build_ordinary_descr_cell(&DescrSpec::success());
            build_transaction_cell(
                &[0xCD; 32],
                300,
                &mid.hash(),
                200,
                1_000_300,
                0,
                2,
                2,
                None,
                &OutMsgsSpec::Empty,
                &descr,
            )
        };
        let wrong_account_boc = boc_from_roots(&[
            wrong_account_newest.clone(),
            mid.clone(),
            oldest.clone(),
        ]);
        assert!(verify_and_parse_transaction_list(
            &wrong_account_boc,
            &expected_account,
            300,
            &wrong_account_newest.hash(),
            10,
        )
        .is_err());

        // Malformed HashmapE 15: hml_long length 15 at a node with only 14
        // remaining key bits (root label len 0 -> fork -> child rem 14).
        let malformed_child = {
            let mut b = CellBuilder::new();
            label_long(&mut b, 14, 15, 0);
            // Even though the label body would follow, len > rem must reject.
            let msg = build_ext_in_msg_cell(0x44);
            b.store_ref(msg).unwrap();
            b.build().unwrap()
        };
        let good_leaf = {
            let mut b = CellBuilder::new();
            label_same(&mut b, 14, false, 14);
            b.store_ref(build_ext_in_msg_cell(0x45)).unwrap();
            b.build().unwrap()
        };
        let bad_root = {
            let mut b = CellBuilder::new();
            label_short(&mut b, 0, 0);
            b.store_ref(malformed_child).unwrap();
            b.store_ref(good_leaf).unwrap();
            b.build().unwrap()
        };
        let descr = build_ordinary_descr_cell(&DescrSpec::success());
        let bad_tx_cell = build_transaction_cell(
            &account,
            300,
            &[0; 32],
            299,
            1_000_300,
            1,
            2,
            2,
            None,
            &OutMsgsSpec::Root(bad_root),
            &descr,
        );
        assert!(parse_transaction_cell(&bad_tx_cell).is_err());
        let bad_tx_boc = boc_from_roots(std::slice::from_ref(&bad_tx_cell));
        assert!(verify_and_parse_transaction_list(
            &bad_tx_boc,
            &expected_account,
            300,
            &bad_tx_cell.hash(),
            10,
        )
        .is_err());
    }

    #[test]
    fn rejects_oversized_boc_and_invalid_message_address_underflow() {
        let account = [0xAB; 32];
        let descr = build_ordinary_descr_cell(&DescrSpec::success());
        let tx = build_transaction_cell(
            &account,
            1,
            &[0; 32],
            0,
            1,
            0,
            2,
            2,
            None,
            &OutMsgsSpec::Empty,
            &descr,
        );
        let expected_account = TonAddress::new(0, account);
        let oversized = vec![0u8; MAX_TX_LIST_BOC_BYTES + 1];
        assert!(verify_and_parse_transaction_list(
            &oversized,
            &expected_account,
            1,
            &tx.hash(),
            1,
        )
        .is_err());

        // Truncated message ref cell should error cleanly.
        let mut b = CellBuilder::new();
        b.store_uint_u64(0b0111, 4).unwrap();
        let bad_root = b.build().unwrap();
        assert!(parse_transaction_cell(&bad_root).is_err());
    }

    // ------------------------------------------------------------------
    // PoC regression tests
    // ------------------------------------------------------------------

    fn clone_cell_with_extra(cell: &Cell, extra_bits: &[bool], extra_refs: &[Cell]) -> Cell {
        let mut b = CellBuilder::new();
        for i in 0..cell.bit_len() {
            let byte = cell.data()[i / 8];
            let bit = ((byte >> (7 - (i % 8))) & 1) != 0;
            b.store_bit(bit).unwrap();
        }
        for bit in extra_bits {
            b.store_bit(*bit).unwrap();
        }
        for r in cell.refs() {
            b.store_ref(r.clone()).unwrap();
        }
        for r in extra_refs {
            b.store_ref(r.clone()).unwrap();
        }
        b.build().unwrap()
    }

    fn replace_cell_ref(cell: &Cell, index: usize, replacement: &Cell) -> Cell {
        let mut b = CellBuilder::new();
        for i in 0..cell.bit_len() {
            let byte = cell.data()[i / 8];
            let bit = ((byte >> (7 - (i % 8))) & 1) != 0;
            b.store_bit(bit).unwrap();
        }
        for (i, r) in cell.refs().iter().enumerate() {
            if i == index {
                b.store_ref(replacement.clone()).unwrap();
            } else {
                b.store_ref(r.clone()).unwrap();
            }
        }
        b.build().unwrap()
    }

    fn build_single_out_msg_leaf(msg: &Cell) -> Cell {
        let mut b = CellBuilder::new();
        label_short(&mut b, 0, 0);
        b.store_ref(msg.clone()).unwrap();
        b.build().unwrap()
    }

    #[test]
    fn outmsg_cnt_mismatches_are_rejected() {
        let descr = build_ordinary_descr_cell(&DescrSpec::success());
        let account = [0x42; 32];
        let msg = build_ext_in_msg_cell(0x11);
        let leaf = build_single_out_msg_leaf(&msg);

        // Empty hashmap with outmsg_cnt = 1.
        let tx = build_transaction_cell(
            &account,
            10,
            &[0; 32],
            9,
            1,
            1,
            2,
            2,
            None,
            &OutMsgsSpec::Empty,
            &descr,
        );
        assert!(parse_transaction_cell(&tx).is_err());

        // One entry with outmsg_cnt = 0.
        let tx = build_transaction_cell(
            &account,
            10,
            &[0; 32],
            9,
            1,
            0,
            2,
            2,
            None,
            &OutMsgsSpec::Root(leaf.clone()),
            &descr,
        );
        assert!(parse_transaction_cell(&tx).is_err());

        // One entry with outmsg_cnt = 5.
        let tx = build_transaction_cell(
            &account,
            10,
            &[0; 32],
            9,
            1,
            5,
            2,
            2,
            None,
            &OutMsgsSpec::Root(leaf.clone()),
            &descr,
        );
        assert!(parse_transaction_cell(&tx).is_err());

        // Non-contiguous keys: left key 0, right key 0x4002.
        let msg_r = build_ext_in_msg_cell(0x22);
        let mut left_tb = CellBuilder::new();
        label_same(&mut left_tb, 14, false, 14);
        left_tb.store_ref(msg.clone()).unwrap();
        let left = left_tb.build().unwrap();
        let mut right_tb = CellBuilder::new();
        label_long(&mut right_tb, 14, 14, 2);
        right_tb.store_ref(msg_r).unwrap();
        let right = right_tb.build().unwrap();
        let mut fork_tb = CellBuilder::new();
        label_short(&mut fork_tb, 0, 0);
        fork_tb.store_ref(left).unwrap();
        fork_tb.store_ref(right).unwrap();
        let fork = fork_tb.build().unwrap();
        let tx = build_transaction_cell(
            &account,
            10,
            &[0; 32],
            9,
            1,
            2,
            2,
            2,
            None,
            &OutMsgsSpec::Root(fork),
            &descr,
        );
        assert!(parse_transaction_cell(&tx).is_err());
    }

    #[test]
    fn hash_update_cell_shape_is_strictly_validated() {
        let descr = build_ordinary_descr_cell(&DescrSpec::success());
        let account = [0x42; 32];
        let build = |su: &Cell| {
            build_transaction_cell_with_state_update(
                &account,
                100,
                &[0; 32],
                99,
                1,
                0,
                2,
                2,
                None,
                &OutMsgsSpec::Empty,
                &descr,
                su,
            )
        };

        // Valid HASH_UPDATE#72 cell passes.
        assert!(parse_transaction_cell(&build(&build_state_update_cell())).is_ok());

        // Wrong tag.
        let mut b = CellBuilder::new();
        b.store_uint_u64(0x73, 8).unwrap();
        b.store_bytes(&[0x5A; 64]).unwrap();
        let bad_tag = b.build().unwrap();
        assert!(parse_transaction_cell(&build(&bad_tag)).is_err());

        // Wrong bit length (528 bits instead of 520).
        let mut b = CellBuilder::new();
        b.store_uint_u64(0x72, 8).unwrap();
        b.store_bytes(&[0x5A; 65]).unwrap();
        let bad_len = b.build().unwrap();
        assert!(parse_transaction_cell(&build(&bad_len)).is_err());

        // Extra reference.
        let mut b = CellBuilder::new();
        b.store_uint_u64(0x72, 8).unwrap();
        b.store_bytes(&[0x5A; 64]).unwrap();
        b.store_ref(build_simple_body_cell(&[0x01])).unwrap();
        let bad_ref = b.build().unwrap();
        assert!(parse_transaction_cell(&build(&bad_ref)).is_err());
    }

    fn build_compute_detail_with_lens(gas_used_len: u8, gas_credit_len: Option<u8>) -> Cell {
        let mut d = CellBuilder::new();
        d.store_uint_u64(u64::from(gas_used_len), 3).unwrap();
        for _ in 0..gas_used_len {
            d.store_uint_u64(0xAA, 8).unwrap();
        }
        d.store_uint_u64(0, 3).unwrap(); // gas_limit len 0
        match gas_credit_len {
            Some(len) => {
                d.store_bit(true).unwrap();
                d.store_uint_u64(u64::from(len), 2).unwrap();
                for _ in 0..len {
                    d.store_uint_u64(0xBB, 8).unwrap();
                }
            }
            None => {
                d.store_bit(false).unwrap();
            }
        }
        d.store_int_i64(0, 8).unwrap();
        d.store_int_i64(0, 32).unwrap();
        d.store_bit(false).unwrap();
        d.store_uint_u64(1, 32).unwrap();
        d.store_bytes(&[0u8; 32]).unwrap();
        d.store_bytes(&[0u8; 32]).unwrap();
        d.build().unwrap()
    }

    fn build_ordinary_descr_with_detail(detail: &Cell) -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint_u64(0b0000, 4).unwrap();
        b.store_bit(true).unwrap(); // credit_first
        b.store_bit(false).unwrap(); // storage None
        b.store_bit(false).unwrap(); // credit None
        b.store_bit(true).unwrap(); // compute vm
        b.store_bit(true).unwrap(); // success
        b.store_bit(false).unwrap(); // msg_state_used
        b.store_bit(true).unwrap(); // account_activated
        b.store_coins(10).unwrap(); // gas_fees
        b.store_ref(detail.clone()).unwrap();
        b.store_bit(false).unwrap(); // action None
        b.store_bit(false).unwrap(); // aborted
        b.store_bit(false).unwrap(); // bounce None
        b.store_bit(false).unwrap(); // destroyed
        b.build().unwrap()
    }

    #[test]
    fn varuint_bounds_reject_len_at_limit() {
        let account = [0x42; 32];

        // VarUInteger 7 with len == 7 (gas_used).
        let descr7 = build_ordinary_descr_with_detail(&build_compute_detail_with_lens(7, None));
        let tx7 = build_transaction_cell(
            &account, 10, &[0; 32], 9, 1, 0, 2, 2, None, &OutMsgsSpec::Empty, &descr7,
        );
        assert!(parse_transaction_cell(&tx7).is_err());

        // VarUInteger 3 with len == 3 (gas_credit).
        let descr3 = build_ordinary_descr_with_detail(&build_compute_detail_with_lens(0, Some(3)));
        let tx3 = build_transaction_cell(
            &account, 10, &[0; 32], 9, 1, 0, 2, 2, None, &OutMsgsSpec::Empty, &descr3,
        );
        assert!(parse_transaction_cell(&tx3).is_err());

        // VarUInteger 7 with len == 7 in action phase tot_msg_size.cells.
        let mut a = CellBuilder::new();
        a.store_bit(true).unwrap(); // success
        a.store_bit(true).unwrap(); // valid
        a.store_bit(false).unwrap(); // no_funds
        a.store_bit(false).unwrap(); // status_change
        a.store_bit(false).unwrap(); // total_fwd_fees None
        a.store_bit(false).unwrap(); // total_action_fees None
        a.store_int_i64(0, 32).unwrap(); // result_code
        a.store_bit(false).unwrap(); // result_arg None
        a.store_uint_u64(1, 16).unwrap(); // tot_actions
        a.store_uint_u64(0, 16).unwrap(); // spec_actions
        a.store_uint_u64(0, 16).unwrap(); // skipped_actions
        a.store_uint_u64(0, 16).unwrap(); // msgs_created
        a.store_bytes(&[0u8; 32]).unwrap(); // action_list_hash
        a.store_uint_u64(7, 3).unwrap(); // tot_msg_size.cells len == 7
        for _ in 0..7 {
            a.store_uint_u64(0, 8).unwrap();
        }
        let bad_action = a.build().unwrap();
        let mut b = CellBuilder::new();
        b.store_uint_u64(0b0000, 4).unwrap();
        b.store_bit(true).unwrap();
        b.store_bit(false).unwrap();
        b.store_bit(false).unwrap();
        b.store_bit(true).unwrap();
        b.store_bit(true).unwrap();
        b.store_bit(false).unwrap();
        b.store_bit(true).unwrap();
        b.store_coins(10).unwrap();
        b.store_ref(build_compute_detail_cell(0)).unwrap();
        b.store_bit(true).unwrap(); // action Some
        b.store_ref(bad_action).unwrap();
        b.store_bit(false).unwrap(); // aborted
        b.store_bit(false).unwrap(); // bounce None
        b.store_bit(false).unwrap(); // destroyed
        let descr_bad_action = b.build().unwrap();
        let tx_bad_action = build_transaction_cell(
            &account,
            10,
            &[0; 32],
            9,
            1,
            0,
            2,
            2,
            None,
            &OutMsgsSpec::Empty,
            &descr_bad_action,
        );
        assert!(parse_transaction_cell(&tx_bad_action).is_err());
    }

    #[test]
    fn action_phase_valid_and_no_funds_gate_success() {
        let account = [0x42; 32];
        for (valid, no_funds) in [(false, false), (true, true)] {
            let mut spec = DescrSpec::success();
            spec.action = Some(ActionSpec {
                success: true,
                valid,
                no_funds,
                result_code: 0,
                skipped_actions: 0,
            });
            let descr = build_ordinary_descr_cell(&spec);
            let tx_cell = build_transaction_cell(
                &account,
                10,
                &[0; 32],
                9,
                1,
                0,
                2,
                2,
                None,
                &OutMsgsSpec::Empty,
                &descr,
            );
            let tx = parse_transaction_cell(&tx_cell).unwrap();
            let act = tx.action_phase.unwrap();
            assert!(!act.success, "valid={valid} no_funds={no_funds}");
            assert_eq!(act.result_code, 0);
            assert_eq!(act.skipped_actions, 0);
            assert!(!tx.success, "valid={valid} no_funds={no_funds}");
        }
    }

    #[test]
    fn trailing_bits_and_refs_are_rejected_across_cells() {
        let account = [0x42; 32];
        let descr = build_ordinary_descr_cell(&DescrSpec::success());
        let tx = build_transaction_cell(
            &account,
            100,
            &[0; 32],
            99,
            1,
            0,
            2,
            2,
            None,
            &OutMsgsSpec::Empty,
            &descr,
        );
        let ext = build_simple_body_cell(&[0x01]);

        // Root cell trailing bit / ref.
        assert!(parse_transaction_cell(&clone_cell_with_extra(&tx, &[true], &[])).is_err());
        assert!(parse_transaction_cell(&clone_cell_with_extra(
            &tx,
            &[],
            std::slice::from_ref(&ext)
        ))
        .is_err());

        // r1 cell trailing bit / ref.
        let r1 = tx.refs()[0].clone();
        let r1_bits = clone_cell_with_extra(&r1, &[true], &[]);
        assert!(parse_transaction_cell(&replace_cell_ref(&tx, 0, &r1_bits)).is_err());
        let r1_ref = clone_cell_with_extra(&r1, &[], std::slice::from_ref(&ext));
        assert!(parse_transaction_cell(&replace_cell_ref(&tx, 0, &r1_ref)).is_err());

        // Description cell refs: [compute_detail, action].
        let desc_cell = tx.refs()[2].clone();
        let detail = desc_cell.refs()[0].clone();
        let action = desc_cell.refs()[1].clone();

        // Compute detail trailing bit / ref.
        let detail_bits = clone_cell_with_extra(&detail, &[true], &[]);
        let desc_bad = replace_cell_ref(&desc_cell, 0, &detail_bits);
        assert!(parse_transaction_cell(&replace_cell_ref(&tx, 2, &desc_bad)).is_err());
        let detail_ref = clone_cell_with_extra(&detail, &[], std::slice::from_ref(&ext));
        let desc_bad = replace_cell_ref(&desc_cell, 0, &detail_ref);
        assert!(parse_transaction_cell(&replace_cell_ref(&tx, 2, &desc_bad)).is_err());

        // Action phase trailing bit / ref.
        let action_bits = clone_cell_with_extra(&action, &[true], &[]);
        let desc_bad = replace_cell_ref(&desc_cell, 1, &action_bits);
        assert!(parse_transaction_cell(&replace_cell_ref(&tx, 2, &desc_bad)).is_err());
        let action_ref = clone_cell_with_extra(&action, &[], std::slice::from_ref(&ext));
        let desc_bad = replace_cell_ref(&desc_cell, 1, &action_ref);
        assert!(parse_transaction_cell(&replace_cell_ref(&tx, 2, &desc_bad)).is_err());

        // trans_ord description trailing bit / ref.
        let desc_bits = clone_cell_with_extra(&desc_cell, &[true], &[]);
        assert!(parse_transaction_cell(&replace_cell_ref(&tx, 2, &desc_bits)).is_err());
        let desc_ref = clone_cell_with_extra(&desc_cell, &[], std::slice::from_ref(&ext));
        assert!(parse_transaction_cell(&replace_cell_ref(&tx, 2, &desc_ref)).is_err());

        // out_msgs leaf trailing bit / ref.
        let msg = build_ext_in_msg_cell(0x11);
        let leaf = build_single_out_msg_leaf(&msg);
        let leaf_bits = clone_cell_with_extra(&leaf, &[true], &[]);
        let tx_leaf_bits = build_transaction_cell(
            &account,
            100,
            &[0; 32],
            99,
            1,
            1,
            2,
            2,
            None,
            &OutMsgsSpec::Root(leaf_bits),
            &descr,
        );
        assert!(parse_transaction_cell(&tx_leaf_bits).is_err());
        let leaf_ref = clone_cell_with_extra(&leaf, &[], std::slice::from_ref(&ext));
        let tx_leaf_ref = build_transaction_cell(
            &account,
            100,
            &[0; 32],
            99,
            1,
            1,
            2,
            2,
            None,
            &OutMsgsSpec::Root(leaf_ref),
            &descr,
        );
        assert!(parse_transaction_cell(&tx_leaf_ref).is_err());

        // out_msgs fork trailing bit / ref (2 contiguous keys 0 and 1).
        let leaf0 = build_single_out_msg_leaf(&build_ext_in_msg_cell(0x11));
        let leaf1 = build_single_out_msg_leaf(&build_ext_in_msg_cell(0x22));
        let mut fork_tb = CellBuilder::new();
        label_short(&mut fork_tb, 0, 0);
        fork_tb.store_ref(leaf0).unwrap();
        fork_tb.store_ref(leaf1).unwrap();
        let fork = fork_tb.build().unwrap();
        let fork_bits = clone_cell_with_extra(&fork, &[true], &[]);
        let tx_fork_bits = build_transaction_cell(
            &account,
            100,
            &[0; 32],
            99,
            1,
            2,
            2,
            2,
            None,
            &OutMsgsSpec::Root(fork_bits),
            &descr,
        );
        assert!(parse_transaction_cell(&tx_fork_bits).is_err());
        let fork_ref = clone_cell_with_extra(&fork, &[], &[ext]);
        let tx_fork_ref = build_transaction_cell(
            &account,
            100,
            &[0; 32],
            99,
            1,
            2,
            2,
            2,
            None,
            &OutMsgsSpec::Root(fork_ref),
            &descr,
        );
        assert!(parse_transaction_cell(&tx_fork_ref).is_err());
    }

    fn build_int_msg_with_src(write_src: impl FnOnce(&mut CellBuilder)) -> Cell {
        let dest = test_addr(0x22);
        let mut b = CellBuilder::new();
        b.store_bit(false).unwrap(); // int_msg_info$0
        b.store_bit(true).unwrap(); // ihr_disabled
        b.store_bit(true).unwrap(); // bounce
        b.store_bit(false).unwrap(); // bounced
        write_src(&mut b);
        b.store_address(&dest).unwrap();
        b.store_coins(1000).unwrap();
        b.store_bit(false).unwrap(); // no extra currencies
        b.store_coins(0).unwrap(); // extra_flags
        b.store_coins(7).unwrap(); // fwd_fee
        b.store_uint_u64(777, 64).unwrap(); // created_lt
        b.store_uint_u64(123_456, 32).unwrap(); // created_at
        b.store_bit(false).unwrap(); // init None
        b.store_bit(false).unwrap(); // body inline empty
        b.build().unwrap()
    }

    fn parse_message_from_cell(cell: &Cell) -> CoreResult<ParsedTlbMessage> {
        let roots = ProofCell::from_boc(&cell.to_boc())?;
        let root = roots
            .first()
            .ok_or_else(|| CoreError::Protocol("expected one message root".to_string()))?;
        parse_message(root)
    }

    #[test]
    fn message_address_validation_rejects_bad_anycast_and_ext_in_int_msg() {
        // Anycast depth 0 rejected.
        let depth0 = build_int_msg_with_src(|b| {
            b.store_uint_u64(2, 2).unwrap(); // addr_std
            b.store_bit(true).unwrap(); // anycast present
            b.store_uint_u64(0, 5).unwrap(); // depth 0
            b.store_uint_u64(0, 8).unwrap();
            b.store_bytes(&[0x11; 32]).unwrap();
        });
        assert!(parse_message_from_cell(&depth0).is_err());

        // Anycast depth 31 rejected.
        let depth31 = build_int_msg_with_src(|b| {
            b.store_uint_u64(2, 2).unwrap();
            b.store_bit(true).unwrap();
            b.store_uint_u64(31, 5).unwrap();
            for _ in 0..31 {
                b.store_bit(false).unwrap();
            }
            b.store_uint_u64(0, 8).unwrap();
            b.store_bytes(&[0x11; 32]).unwrap();
        });
        assert!(parse_message_from_cell(&depth31).is_err());

        // addr_none in int_msg_info src rejected.
        let none = build_int_msg_with_src(|b| {
            b.store_uint_u64(0, 2).unwrap();
        });
        assert!(parse_message_from_cell(&none).is_err());

        // addr_extern in int_msg_info src rejected.
        let ext = build_int_msg_with_src(|b| {
            b.store_uint_u64(1, 2).unwrap();
            b.store_uint_u64(0, 9).unwrap();
        });
        assert!(parse_message_from_cell(&ext).is_err());

        // Valid anycast depth 5 accepted.
        let depth5 = build_int_msg_with_src(|b| {
            b.store_uint_u64(2, 2).unwrap();
            b.store_bit(true).unwrap();
            b.store_uint_u64(5, 5).unwrap();
            for _ in 0..5 {
                b.store_bit(false).unwrap();
            }
            b.store_uint_u64(0, 8).unwrap();
            b.store_bytes(&[0x11; 32]).unwrap();
        });
        let parsed = parse_message_from_cell(&depth5).unwrap();
        assert_eq!(parsed.msg_type, "int_msg");
        assert_eq!(parsed.src, None);
    }

    /// BOC with a single ordinary root cell whose computed level is 1 because
    /// it references a level-1 PrunedBranch cell.
    fn boc_with_nonzero_level_tx_root() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
        out.push(0x01); // no idx, no crc, size_bytes = 1
        out.push(0x01); // offset_bytes = 1
        out.push(2); // cells_num
        out.push(1); // roots_num
        out.push(0); // absent_num
        out.push(42); // total_cell_size
        out.push(1); // root index 1

        // Node 0: PrunedBranch (mask 1), 36 data bytes, bit_len 288.
        out.push(0x28); // refs 0 | exotic 0x08 | level_mask 1 << 5
        out.push(72); // d2 = 2 * 36
        out.push(1); // PrunedBranch tag
        out.push(1); // mask 1
        out.extend_from_slice(&[0x11u8; 32]);
        out.extend_from_slice(&0u16.to_be_bytes());

        // Node 1: ordinary root with level_mask 1, ref to node 0.
        out.push(0x21); // refs 1 | level_mask 1 << 5
        out.push(2); // d2 = 2 * 1 byte
        out.push(0x70); // arbitrary bits (only level check matters)
        out.push(0); // ref index 0
        out
    }

    #[test]
    fn verify_tx_list_rejects_zero_start_lt_bad_last_root_and_nonzero_level() {
        let account = [0xAB; 32];
        let expected_account = TonAddress::new(0, account);

        // expected_start_lt == 0 rejected.
        let tx = success_tx_cell(100, [0x01; 32], 90);
        let boc = boc_from_roots(std::slice::from_ref(&tx));
        assert!(verify_and_parse_transaction_list(
            &boc,
            &expected_account,
            0,
            &tx.hash(),
            10
        )
        .is_err());

        // Last root with prev_trans_lt >= lt rejected (single root case).
        let bad_single = success_tx_cell(100, [0x01; 32], 100);
        let boc = boc_from_roots(std::slice::from_ref(&bad_single));
        assert!(verify_and_parse_transaction_list(
            &boc,
            &expected_account,
            100,
            &bad_single.hash(),
            10
        )
        .is_err());

        // Last root with prev_trans_lt > lt rejected inside a chain.
        let bad_oldest = success_tx_cell(100, [0x02; 32], 101);
        let newest = success_tx_cell(200, bad_oldest.hash(), 100);
        let boc = boc_from_roots(&[newest.clone(), bad_oldest]);
        assert!(verify_and_parse_transaction_list(
            &boc,
            &expected_account,
            200,
            &newest.hash(),
            10
        )
        .is_err());

        // Non-zero root level rejected.
        let level_boc = boc_with_nonzero_level_tx_root();
        let roots = ProofCell::from_boc(&level_boc).unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].level(), 1);
        assert!(verify_and_parse_transaction_list(
            &level_boc,
            &expected_account,
            1,
            &roots[0].hash(0),
            10
        )
        .is_err());
    }

    fn assert_all_boc_refs_forward(boc: &[u8]) {
        assert_eq!(&boc[..4], &[0xb5, 0xee, 0x9c, 0x72]);
        let flags = boc[4];
        assert_eq!(flags & 0xf8, 0x40, "unexpected BOC flags");
        let size_bytes = (flags & 0x07) as usize;
        let off_bytes = boc[5] as usize;
        let read_be = |start: usize, n: usize| -> usize {
            let mut v = 0usize;
            for &b in &boc[start..start + n] {
                v = (v << 8) | b as usize;
            }
            v
        };
        let mut pos = 6usize;
        let cells_num = read_be(pos, size_bytes);
        pos += size_bytes;
        let roots_num = read_be(pos, size_bytes);
        pos += size_bytes;
        let _absent = read_be(pos, size_bytes);
        pos += size_bytes;
        let total_size = read_be(pos, off_bytes);
        pos += off_bytes;
        pos += roots_num * size_bytes;
        let body_end = pos + total_size;
        for parent_idx in 0..cells_num {
            let d1 = boc[pos];
            let d2 = boc[pos + 1];
            pos += 2;
            let refs_count = (d1 & 0x07) as usize;
            let data_len = (d2 as usize).div_ceil(2);
            pos += data_len;
            for _ in 0..refs_count {
                let child_idx = read_be(pos, size_bytes);
                pos += size_bytes;
                assert!(
                    parent_idx < child_idx,
                    "non-canonical backward/self ref: parent {parent_idx} -> child {child_idx}"
                );
            }
        }
        assert_eq!(pos, body_end);
    }

    fn build_inline_msg_with_refs(inline_bits: &[bool], body_refs: &[Cell]) -> Cell {
        let src = test_addr(0x11);
        let dest = test_addr(0x22);
        let mut b = CellBuilder::new();
        b.store_bit(false).unwrap(); // int_msg_info$0
        b.store_bit(true).unwrap(); // ihr_disabled
        b.store_bit(true).unwrap(); // bounce
        b.store_bit(false).unwrap(); // bounced
        b.store_address(&src).unwrap();
        b.store_address(&dest).unwrap();
        b.store_coins(1000).unwrap();
        b.store_bit(false).unwrap(); // extra currencies None
        b.store_coins(0).unwrap(); // extra_flags
        b.store_coins(7).unwrap(); // fwd_fee
        b.store_uint_u64(777, 64).unwrap(); // created_lt
        b.store_uint_u64(123_456, 32).unwrap(); // created_at
        b.store_bit(false).unwrap(); // init None
        b.store_bit(false).unwrap(); // body left => inline X
        for &bit in inline_bits {
            b.store_bit(bit).unwrap();
        }
        for r in body_refs {
            b.store_ref(r.clone()).unwrap();
        }
        b.build().unwrap()
    }

    #[test]
    fn inline_body_diamond_dag_matches_canonical_cell_to_boc_and_forward_refs() {
        // Case 1: Symmetric diamond R -> (A, B), A -> C, B -> C with 0 remaining bits.
        let c = build_simple_body_cell(&[0xCC]);
        let mut ab = CellBuilder::new();
        ab.store_uint_u64(0xAA, 8).unwrap();
        ab.store_ref(c.clone()).unwrap();
        let a = ab.build().unwrap();
        let mut bb = CellBuilder::new();
        bb.store_uint_u64(0xBB, 8).unwrap();
        bb.store_ref(c.clone()).unwrap();
        let b = bb.build().unwrap();

        let expected_sym0 = {
            let mut eb = CellBuilder::new();
            eb.store_ref(a.clone()).unwrap();
            eb.store_ref(b.clone()).unwrap();
            eb.build().unwrap()
        };
        let msg_sym0 = build_inline_msg_with_refs(&[], &[a.clone(), b.clone()]);
        let roots_sym0 = ProofCell::from_boc(&msg_sym0.to_boc()).unwrap();
        let parsed_sym0 = parse_message(&roots_sym0[0]).unwrap();
        assert_all_boc_refs_forward(&parsed_sym0.body_boc);
        assert_eq!(parsed_sym0.body_boc, expected_sym0.to_boc());

        // Case 2: Symmetric diamond with 5 remaining bits starting at unaligned bit_pos % 8.
        let five_bits = [true, false, true, true, false];
        let expected_sym5 = {
            let mut eb = CellBuilder::new();
            for &bit in &five_bits {
                eb.store_bit(bit).unwrap();
            }
            eb.store_ref(a.clone()).unwrap();
            eb.store_ref(b.clone()).unwrap();
            eb.build().unwrap()
        };
        let msg_sym5 = build_inline_msg_with_refs(&five_bits, &[a, b]);
        let roots_sym5 = ProofCell::from_boc(&msg_sym5.to_boc()).unwrap();
        let parsed_sym5 = parse_message(&roots_sym5[0]).unwrap();
        assert_all_boc_refs_forward(&parsed_sym5.body_boc);
        assert_eq!(parsed_sym5.body_boc, expected_sym5.to_boc());

        // Case 3: Asymmetric diamond R -> (A2, C), A2 -> B2, B2 -> C.
        let mut b2b = CellBuilder::new();
        b2b.store_uint_u64(0x22, 8).unwrap();
        b2b.store_ref(c.clone()).unwrap();
        let b2 = b2b.build().unwrap();
        let mut a2b = CellBuilder::new();
        a2b.store_uint_u64(0x11, 8).unwrap();
        a2b.store_ref(b2).unwrap();
        let a2 = a2b.build().unwrap();

        let expected_asym = {
            let mut eb = CellBuilder::new();
            eb.store_uint_u64(0x05, 3).unwrap();
            eb.store_ref(a2.clone()).unwrap();
            eb.store_ref(c.clone()).unwrap();
            eb.build().unwrap()
        };
        let msg_asym = build_inline_msg_with_refs(&[true, false, true], &[a2, c]);
        let roots_asym = ProofCell::from_boc(&msg_asym.to_boc()).unwrap();
        let parsed_asym = parse_message(&roots_asym[0]).unwrap();
        assert_all_boc_refs_forward(&parsed_asym.body_boc);
        assert_eq!(parsed_asym.body_boc, expected_asym.to_boc());
    }

    fn build_2k_body_chain() -> Cell {
        const CHAIN_LEN: usize = 500;
        const LEAVES_PER_NODE: usize = 3;
        let mut chain: Option<Cell> = None;
        let mut leaf_idx = 0usize;
        for _ in 0..CHAIN_LEN {
            let mut b = CellBuilder::new();
            b.store_uint_u64(0x5A, 8).unwrap();
            if let Some(child) = chain.take() {
                b.store_ref(child).unwrap();
            }
            for _ in 0..LEAVES_PER_NODE {
                let leaf = CellBuilder::new()
                    .store_uint_u64(leaf_idx as u64, 16)
                    .unwrap()
                    .build()
                    .unwrap();
                b.store_ref(leaf).unwrap();
                leaf_idx += 1;
            }
            chain = Some(b.build().unwrap());
        }
        assert_eq!(leaf_idx, CHAIN_LEN * LEAVES_PER_NODE);
        chain.take().unwrap()
    }

    #[test]
    fn proof_body_to_boc_matches_cell_to_boc_for_2000_cell_body_chain() {
        let expected_root = build_2k_body_chain();
        let expected_boc = expected_root.to_boc();
        let roots = ProofCell::from_boc(&expected_boc).unwrap();
        assert_eq!(roots.len(), 1);
        let actual_boc = proof_body_to_boc(&roots[0]).unwrap();
        assert_eq!(actual_boc, expected_boc);
    }

    fn build_raw_heap_tree_boc(cells_num: usize) -> Vec<u8> {
        assert!(cells_num >= 2 && cells_num <= u16::MAX as usize);
        let size_bytes = if cells_num <= 0xFF { 1 } else { 2 };
        let mut cells: Vec<(Vec<u8>, Vec<usize>)> = Vec::with_capacity(cells_num);
        for i in 0..cells_num {
            let data = (i as u16).to_be_bytes().to_vec();
            let mut refs = Vec::new();
            for k in 1..=4usize {
                if let Some(child) = i.checked_mul(4).and_then(|x| x.checked_add(k)) {
                    if child < cells_num {
                        refs.push(child);
                    }
                }
            }
            cells.push((data, refs));
        }
        let total_cell_size: usize = cells
            .iter()
            .map(|(d, r)| 2 + d.len() + r.len() * size_bytes)
            .sum();
        let offset_bytes = if total_cell_size <= 0xFF {
            1
        } else if total_cell_size <= 0xFFFF {
            2
        } else {
            3
        };
        let mut out = Vec::new();
        out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
        out.push(size_bytes as u8 & 0x07); // no idx, no crc
        out.push(offset_bytes as u8);
        write_be_var(&mut out, cells_num, size_bytes);
        write_be_var(&mut out, 1, size_bytes);
        write_be_var(&mut out, 0, size_bytes);
        write_be_var(&mut out, total_cell_size, offset_bytes);
        write_be_var(&mut out, 0, size_bytes);
        for (data, refs) in &cells {
            out.push(refs.len() as u8);
            out.push((data.len() * 2) as u8);
            out.extend_from_slice(data);
            for &r in refs {
                write_be_var(&mut out, r, size_bytes);
            }
        }
        out
    }

    #[test]
    fn oversized_message_body_fails_fast_over_4096_cells() {
        let raw = build_raw_heap_tree_boc(MAX_MESSAGE_BODY_CELLS + 1);
        let roots = ProofCell::from_boc(&raw).unwrap();
        assert_eq!(roots.len(), 1);
        let err = proof_body_to_boc(&roots[0]).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("maximum of 4096")),
            "expected protocol overflow, got {err:?}"
        );
        let refs = [&roots[0]];
        let err = inline_body_to_boc(Vec::new(), 0, &refs).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("maximum of 4096")),
            "expected protocol overflow, got {err:?}"
        );
    }

    #[test]
    fn parse_transaction_boc_requires_single_root() {
        let tx_cell = success_tx_cell(300, [0x11; 32], 299);
        let single = tx_cell.to_boc();
        let parsed = parse_transaction_boc(&single).unwrap();
        assert_eq!(parsed.lt, 300);
        assert_eq!(parsed.hash, tx_cell.hash());
        assert!(parsed.success);
        assert!(!parsed.aborted);

        let other = success_tx_cell(400, tx_cell.hash(), 300);
        let multi = boc_from_roots(&[other, tx_cell]);
        let err = parse_transaction_boc(&multi).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("single-root")),
            "expected multi-root rejection, got {err:?}"
        );
    }

    #[test]
    fn verify_tx_list_rejects_non_basechain_expected_account() {
        let account = [0xAB; 32];
        let tx = success_tx_cell(100, [0x01; 32], 90);
        let boc = boc_from_roots(std::slice::from_ref(&tx));
        for bad_workchain in [-1i8, 1, 2, i8::MIN, i8::MAX] {
            let expected = TonAddress::new(bad_workchain, account);
            let err = verify_and_parse_transaction_list(
                &boc,
                &expected,
                100,
                &tx.hash(),
                10,
            )
            .unwrap_err();
            assert!(
                matches!(err, CoreError::Address(_)),
                "workchain {bad_workchain} should be rejected with Address error, got {err:?}"
            );
        }
        let expected = TonAddress::new(0, account);
        assert!(verify_and_parse_transaction_list(&boc, &expected, 100, &tx.hash(), 10).is_ok());
    }

    #[test]
    fn message_parser_rejects_addr_var_and_trailing_ref_body_data() {
        // Unsupported addr_var$11 is rejected instead of silently returning None.
        let addr_var = build_int_msg_with_src(|b| {
            b.store_uint_u64(3, 2).unwrap(); // addr_var$11
            b.store_bit(false).unwrap(); // anycast None
            b.store_uint_u64(0, 9).unwrap(); // addr_len
            b.store_uint_u64(0, 32).unwrap(); // workchain
        });
        let err = parse_message_from_cell(&addr_var).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(_)),
            "expected protocol rejection for addr_var$11, got {err:?}"
        );

        let build_ref_body_msg = |trailing_bits: bool, trailing_ref: bool| -> Cell {
            let src = test_addr(0x11);
            let dest = test_addr(0x22);
            let mut b = CellBuilder::new();
            b.store_bit(false).unwrap(); // int_msg_info$0
            b.store_bit(true).unwrap(); // ihr_disabled
            b.store_bit(true).unwrap(); // bounce
            b.store_bit(false).unwrap(); // bounced
            b.store_address(&src).unwrap();
            b.store_address(&dest).unwrap();
            b.store_coins(1000).unwrap();
            b.store_bit(false).unwrap(); // extra currencies
            b.store_coins(0).unwrap(); // extra_flags
            b.store_coins(7).unwrap(); // fwd_fee
            b.store_uint_u64(777, 64).unwrap(); // created_lt
            b.store_uint_u64(123_456, 32).unwrap(); // created_at
            b.store_bit(false).unwrap(); // init None
            b.store_bit(true).unwrap(); // body right => ref
            if trailing_bits {
                b.store_bit(true).unwrap(); // trailing bit after body choice
            }
            let body = CellBuilder::new()
                .store_uint_u64(0xAA, 8)
                .unwrap()
                .build()
                .unwrap();
            b.store_ref(body).unwrap();
            if trailing_ref {
                b.store_ref(Cell::new(&[], 0, Vec::new()).unwrap())
                    .unwrap();
            }
            b.build().unwrap()
        };

        assert!(parse_message_from_cell(&build_ref_body_msg(false, false)).is_ok());

        let err = parse_message_from_cell(&build_ref_body_msg(true, false)).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("trailing data after referenced message body")),
            "expected trailing-bit rejection, got {err:?}"
        );
        let err = parse_message_from_cell(&build_ref_body_msg(false, true)).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("trailing data after referenced message body")),
            "expected trailing-ref rejection, got {err:?}"
        );
    }
}
