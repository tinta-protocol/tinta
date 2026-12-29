//! Typed TON stack values and strict decoders for all 9 Aegis contract getters.

use std::collections::HashMap;

use base64::Engine;
use serde_json::Value;

use crate::address::TonAddress;
use crate::error::{CoreError, CoreResult};
use crate::ton::boc_proof::{crc32c_fast, CellType, ProofCell};
use crate::ton::cell::{Cell, CellBuilder, MAX_BOC_CELLS, MAX_BOC_DEPTH};
use crate::u256::U256;

/// Hard bounds for untrusted TVM `VmStack` TL-B encoding and decoding.
pub const MAX_VM_STACK_DEPTH: usize = 1024;
pub const MAX_VM_TUPLE_LEN: usize = 255;
pub const MAX_VM_TUPLE_NESTING: usize = 16;
pub const MAX_VM_STACK_TOTAL_ITEMS: usize = 2048;

const VM_STK_NULL: u8 = 0x00;
const VM_STK_TINYINT: u8 = 0x01;
const VM_STK_INT_PREFIX: u8 = 0x02;
const VM_STK_INT_SUBTAG: u64 = 0x00;
const VM_STK_NAN_SUBTAG: u64 = 0x7f;
const VM_STK_CELL: u8 = 0x03;
const VM_STK_SLICE: u8 = 0x04;
const VM_STK_BUILDER: u8 = 0x05;
const VM_STK_CONT: u8 = 0x06;
const VM_STK_TUPLE: u8 = 0x07;

/// Computes the canonical TVM getter method id using CRC16-XMODEM:
/// `((crc16_xmodem(name) & 0xffff) | 0x10000)`.
pub fn tvm_method_id(name: &str) -> i64 {
    let mut crc: u16 = 0;
    for &byte in name.as_bytes() {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    i64::from(crc) | 0x1_0000
}

/// Parses either an explicit signed integer TVM method id (fitting in `i64`)
/// or a non-empty printable ASCII method name (`1..=256` bytes, no whitespace
/// or control characters) and returns its canonical `i64` method id.
pub fn parse_tvm_method_id(method: &str) -> CoreResult<i64> {
    if method.is_empty() || method.len() > 256 {
        return Err(CoreError::invalid(format!(
            "TVM method length {} outside 1..=256",
            method.len()
        )));
    }
    let digits_part = method.strip_prefix('-');
    let is_explicit_int = match digits_part {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()),
        None => method.bytes().all(|b| b.is_ascii_digit()),
    };
    if is_explicit_int {
        return method
            .parse::<i64>()
            .map_err(|_| CoreError::invalid(format!("TVM method id out of i64 range: {method:?}")));
    }
    if !method.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(CoreError::invalid(format!(
            "TVM method name must be printable ASCII without whitespace: {method:?}"
        )));
    }
    Ok(tvm_method_id(method))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TonInt {
    negative: bool,
    mag: U256,
}

impl TonInt {
    pub fn zero() -> Self {
        Self {
            negative: false,
            mag: U256::ZERO,
        }
    }

    pub fn from_u64(v: u64) -> Self {
        Self {
            negative: false,
            mag: U256::from_u64(v),
        }
    }

    pub fn from_u128(v: u128) -> Self {
        Self {
            negative: false,
            mag: U256::from_u128(v),
        }
    }

    pub fn from_u256(v: U256) -> Self {
        Self {
            negative: false,
            mag: v,
        }
    }

    pub fn from_i64(v: i64) -> Self {
        if v < 0 {
            Self {
                negative: true,
                mag: U256::from_u64(v.unsigned_abs()),
            }
        } else {
            Self {
                negative: false,
                mag: U256::from_u64(v as u64),
            }
        }
    }

    pub fn from_i32(v: i32) -> Self {
        Self::from_i64(v as i64)
    }

    pub fn from_signed_parts(negative: bool, mag: U256) -> Self {
        Self {
            negative: negative && !mag.is_zero(),
            mag,
        }
    }

    pub fn magnitude(&self) -> U256 {
        self.mag
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(CoreError::Protocol("empty stack integer".to_string()));
        }
        let (negative, rest) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        if rest.is_empty() {
            return Err(CoreError::Protocol("malformed stack integer".to_string()));
        }
        let mag = if rest.starts_with("0x") || rest.starts_with("0X") {
            U256::from_hex_str(rest)?
        } else {
            match U256::from_dec_str(rest) {
                Ok(v) => v,
                Err(CoreError::Overflow(msg)) => return Err(CoreError::Overflow(msg)),
                Err(_) => {
                    return Err(CoreError::Protocol(format!(
                        "malformed stack integer {raw:?}"
                    )));
                }
            }
        };
        Ok(Self {
            negative: negative && !mag.is_zero(),
            mag,
        })
    }

    pub fn is_negative(&self) -> bool {
        self.negative
    }

    pub fn is_zero(&self) -> bool {
        self.mag.is_zero()
    }

    pub fn to_u256(&self) -> CoreResult<U256> {
        if self.negative {
            return Err(CoreError::Protocol(
                "expected unsigned stack integer, got negative".to_string(),
            ));
        }
        Ok(self.mag)
    }

    pub fn to_u128(&self) -> CoreResult<u128> {
        self.to_u256()?.to_u128()
    }

    pub fn to_u64(&self) -> CoreResult<u64> {
        self.to_u256()?.to_u64()
    }

    pub fn to_bounded_u64(&self, max: u64, label: &str) -> CoreResult<u64> {
        let v = self.to_u64()?;
        if v > max {
            return Err(CoreError::Protocol(format!(
                "{label} out of range: {v} > {max}"
            )));
        }
        Ok(v)
    }

    pub fn to_u32(&self) -> CoreResult<u32> {
        let v = self.to_bounded_u64(u32::MAX as u64, "uint32")?;
        Ok(v as u32)
    }

    pub fn to_u16(&self) -> CoreResult<u16> {
        let v = self.to_bounded_u64(u16::MAX as u64, "uint16")?;
        Ok(v as u16)
    }

    pub fn to_u8(&self) -> CoreResult<u8> {
        let v = self.to_bounded_u64(u8::MAX as u64, "uint8")?;
        Ok(v as u8)
    }

    /// Accepts native TVM booleans: `0` is false and any non-zero integer
    /// (notably TVM `-1` true) is true.
    pub fn to_bool(&self) -> CoreResult<bool> {
        Ok(!self.mag.is_zero())
    }

    pub fn to_i32(&self) -> CoreResult<i32> {
        if self.negative {
            let m = self.mag.to_u128()?;
            if m > (i32::MAX as u128) + 1 {
                return Err(CoreError::Protocol(
                    "signed stack integer does not fit in int32".to_string(),
                ));
            }
            let v = -(m as i64);
            return Ok(v as i32);
        }
        if self.mag.bit_len() <= 31 {
            return Ok(self.mag.low_u64() as i32);
        }
        // Toncenter may encode negative int32 as 256-bit two's complement.
        let limbs = self.mag.0;
        let low32 = limbs[0] as u32;
        let sign_extended = (low32 & 0x8000_0000) != 0
            && (limbs[0] >> 32) == 0xFFFF_FFFF
            && limbs[1] == u64::MAX
            && limbs[2] == u64::MAX
            && limbs[3] == u64::MAX;
        if sign_extended {
            Ok(low32 as i32)
        } else {
            Err(CoreError::Protocol(
                "signed stack integer does not fit in int32".to_string(),
            ))
        }
    }

    pub fn to_hex_string(&self) -> String {
        if self.negative {
            format!("-{}", self.mag.to_hex_string())
        } else {
            self.mag.to_hex_string()
        }
    }
}

impl std::fmt::Display for TonInt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.negative {
            write!(f, "-{}", self.mag)
        } else {
            write!(f, "{}", self.mag)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StackValue {
    Int(TonInt),
    Bool(bool),
    Null,
    Cell(Vec<u8>),
    Slice(Vec<u8>),
    Tuple(Vec<StackValue>),
}

impl StackValue {
    pub fn int(v: u128) -> Self {
        Self::Int(TonInt::from_u128(v))
    }
    pub fn int_u64(v: u64) -> Self {
        Self::Int(TonInt::from_u64(v))
    }
    pub fn int_i64(v: i64) -> Self {
        Self::Int(TonInt::from_i64(v))
    }
    pub fn bool(v: bool) -> Self {
        Self::Bool(v)
    }

    pub fn to_request_json(&self) -> Value {
        match self {
            StackValue::Int(v) => serde_json::json!(["num", v.to_string()]),
            StackValue::Bool(b) => serde_json::json!(["bool", b]),
            StackValue::Null => serde_json::json!(["null"]),
            StackValue::Cell(boc) => serde_json::json!([
                "tvm.Cell",
                base64::engine::general_purpose::STANDARD.encode(boc)
            ]),
            StackValue::Slice(boc) => serde_json::json!([
                "tvm.Slice",
                base64::engine::general_purpose::STANDARD.encode(boc)
            ]),
            StackValue::Tuple(items) => serde_json::json!([
                "tuple",
                {"elements": items.iter().map(StackValue::to_request_json).collect::<Vec<_>>()}
            ]),
        }
    }

    pub fn to_v3_request_json(&self) -> Value {
        match self {
            StackValue::Int(v) => serde_json::json!({"type": "num", "value": v.to_string()}),
            StackValue::Bool(b) => serde_json::json!({
                "type": "num",
                "value": if *b { "-1" } else { "0" }
            }),
            StackValue::Null => serde_json::json!({"type": "null"}),
            StackValue::Cell(boc) => serde_json::json!({
                "type": "cell",
                "value": base64::engine::general_purpose::STANDARD.encode(boc)
            }),
            StackValue::Slice(boc) => serde_json::json!({
                "type": "slice",
                "value": base64::engine::general_purpose::STANDARD.encode(boc)
            }),
            StackValue::Tuple(items) => serde_json::json!({
                "type": "tuple",
                "value": items.iter().map(StackValue::to_v3_request_json).collect::<Vec<_>>()
            }),
        }
    }
}

// ============================================================================
// TVM VmStack TL-B codec (block.tlb)
// ============================================================================

fn u256_twos_complement(v: U256) -> U256 {
    let mut out = [0u64; 4];
    let mut carry = 1u128;
    for (i, slot) in out.iter_mut().enumerate() {
        let sum = (!v.0[i]) as u128 + carry;
        *slot = sum as u64;
        carry = sum >> 64;
    }
    U256(out)
}

fn try_ton_int_to_i64(n: &TonInt) -> Option<i64> {
    if n.mag.is_zero() {
        return Some(0);
    }
    if n.negative {
        let max_neg_mag = U256::from_u64(1u64 << 63);
        if n.mag <= max_neg_mag {
            let mag = n.mag.low_u64();
            if mag == (1u64 << 63) {
                Some(i64::MIN)
            } else {
                Some(-(mag as i64))
            }
        } else {
            None
        }
    } else if n.mag <= U256::from_u64(i64::MAX as u64) {
        Some(n.mag.low_u64() as i64)
    } else {
        None
    }
}

fn bump_total_items(total_items: &mut usize) -> CoreResult<()> {
    *total_items = total_items
        .checked_add(1)
        .ok_or_else(|| CoreError::Protocol("TVM stack total item count overflow".to_string()))?;
    if *total_items > MAX_VM_STACK_TOTAL_ITEMS {
        return Err(CoreError::Protocol(format!(
            "TVM stack total item count exceeds maximum {MAX_VM_STACK_TOTAL_ITEMS}"
        )));
    }
    Ok(())
}

fn parse_single_ordinary_cell(boc: &[u8], label: &str) -> CoreResult<Cell> {
    let mut roots = Cell::from_boc(boc)?;
    if roots.len() != 1 {
        return Err(CoreError::invalid(format!(
            "TVM stack {label} BOC must contain exactly 1 root, got {}",
            roots.len()
        )));
    }
    roots
        .pop()
        .ok_or_else(|| CoreError::invalid(format!("TVM stack {label} BOC is empty")))
}

fn write_vm_stack_value(
    builder: &mut CellBuilder,
    value: &StackValue,
    tuple_depth: usize,
    total_items: &mut usize,
) -> CoreResult<()> {
    bump_total_items(total_items)?;
    match value {
        StackValue::Null => {
            builder.store_uint_u64(u64::from(VM_STK_NULL), 8)?;
        }
        StackValue::Bool(b) => {
            builder.store_uint_u64(u64::from(VM_STK_TINYINT), 8)?;
            builder.store_int_i64(if *b { -1 } else { 0 }, 64)?;
        }
        StackValue::Int(n) => {
            if let Some(tiny) = try_ton_int_to_i64(n) {
                builder.store_uint_u64(u64::from(VM_STK_TINYINT), 8)?;
                builder.store_int_i64(tiny, 64)?;
            } else {
                // vm_stk_int#0201_ = 0x02 (8 bits) + 0b0000000 (7 bits) = 15 bits,
                // followed by 257-bit signed big-endian two's complement integer.
                builder.store_uint_u64(u64::from(VM_STK_INT_PREFIX), 8)?;
                builder.store_uint_u64(VM_STK_INT_SUBTAG, 7)?;
                if n.negative {
                    let raw = u256_twos_complement(n.mag);
                    builder.store_bit(true)?;
                    builder.store_bytes(&raw.to_be_bytes())?;
                } else {
                    builder.store_bit(false)?;
                    builder.store_bytes(&n.mag.to_be_bytes())?;
                }
            }
        }
        StackValue::Cell(boc) => {
            let cell = parse_single_ordinary_cell(boc, "cell")?;
            builder.store_uint_u64(u64::from(VM_STK_CELL), 8)?;
            builder.store_ref(cell)?;
        }
        StackValue::Slice(boc) => {
            let cell = parse_single_ordinary_cell(boc, "slice")?;
            let end_bits = u64::try_from(cell.bit_len())
                .map_err(|_| CoreError::Protocol("slice bit_len overflow".to_string()))?;
            let end_ref = u64::try_from(cell.refs().len())
                .map_err(|_| CoreError::Protocol("slice ref count overflow".to_string()))?;
            builder.store_uint_u64(u64::from(VM_STK_SLICE), 8)?;
            builder.store_uint_u64(0, 10)?; // st_bits
            builder.store_uint_u64(end_bits, 10)?; // end_bits
            builder.store_uint_u64(0, 3)?; // st_ref
            builder.store_uint_u64(end_ref, 3)?; // end_ref
            builder.store_ref(cell)?;
        }
        StackValue::Tuple(elems) => {
            if tuple_depth >= MAX_VM_TUPLE_NESTING {
                return Err(CoreError::Protocol(format!(
                    "TVM tuple nesting exceeds maximum {MAX_VM_TUPLE_NESTING}"
                )));
            }
            if elems.len() > MAX_VM_TUPLE_LEN {
                return Err(CoreError::Protocol(format!(
                    "TVM tuple length {} exceeds maximum {MAX_VM_TUPLE_LEN}",
                    elems.len()
                )));
            }
            builder.store_uint_u64(u64::from(VM_STK_TUPLE), 8)?;
            builder.store_uint_u64(elems.len() as u64, 16)?;
            let next_depth = tuple_depth + 1;
            let encode_elem = |elem: &StackValue, total: &mut usize| -> CoreResult<Cell> {
                let mut eb = CellBuilder::new();
                write_vm_stack_value(&mut eb, elem, next_depth, total)?;
                eb.build()
            };
            match elems.len() {
                0 => {}
                1 => {
                    let c0 = encode_elem(&elems[0], total_items)?;
                    builder.store_ref(c0)?;
                }
                len => {
                    let c0 = encode_elem(&elems[0], total_items)?;
                    let c1 = encode_elem(&elems[1], total_items)?;
                    let mut head_refs = vec![c0, c1];
                    for elem in &elems[2..len] {
                        let head_cell = Cell::new(&[], 0, head_refs)?;
                        let tail_cell = encode_elem(elem, total_items)?;
                        head_refs = vec![head_cell, tail_cell];
                    }
                    for r in head_refs {
                        builder.store_ref(r)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Encodes a slice of [`StackValue`]s into a canonical TVM `VmStack` BOC
/// matching TON `block.tlb`. `items[0]` is bottom of stack and
/// `items[items.len() - 1]` is top of stack (`tos` in the root cell).
pub fn encode_vm_stack(items: &[StackValue]) -> CoreResult<Vec<u8>> {
    if items.len() > MAX_VM_STACK_DEPTH {
        return Err(CoreError::Protocol(format!(
            "TVM stack depth {} exceeds maximum {MAX_VM_STACK_DEPTH}",
            items.len()
        )));
    }
    let mut total_items = 0usize;
    let empty_cell = Cell::new(&[], 0, Vec::new())?;
    if items.is_empty() {
        let mut root = CellBuilder::new();
        root.store_uint_u64(0, 24)?;
        return Ok(root.build()?.to_boc());
    }

    let mut rest_cell = empty_cell;
    let last_idx = items.len() - 1;
    for (idx, item) in items.iter().enumerate() {
        let mut b = CellBuilder::new();
        if idx == last_idx {
            b.store_uint_u64(items.len() as u64, 24)?;
        }
        // In vm_stk_cons, `rest` is always ref 0, followed by `tos` refs.
        b.store_ref(rest_cell)?;
        write_vm_stack_value(&mut b, item, 0, &mut total_items)?;
        rest_cell = b.build()?;
        // A cons chain/tuple/cell subtree deeper than the BOC depth bound
        // would be rejected by `Cell::from_boc` / `ProofCell::from_boc`.
        if usize::from(rest_cell.depth()) > MAX_BOC_DEPTH {
            return Err(CoreError::Protocol(format!(
                "TVM stack encoded cell depth {} exceeds maximum {MAX_BOC_DEPTH}",
                rest_cell.depth()
            )));
        }
    }
    Ok(rest_cell.to_boc())
}

struct CellBitReader<'a> {
    data: &'a [u8],
    bit_len: usize,
    pos: usize,
}

impl<'a> CellBitReader<'a> {
    fn new(data: &'a [u8], bit_len: usize) -> Self {
        Self {
            data,
            bit_len,
            pos: 0,
        }
    }

    fn remaining_bits(&self) -> usize {
        self.bit_len.saturating_sub(self.pos)
    }

    fn read_bit(&mut self) -> CoreResult<bool> {
        if self.pos >= self.bit_len {
            return Err(CoreError::Protocol(
                "truncated TVM stack cell bits".to_string(),
            ));
        }
        let byte = self
            .data
            .get(self.pos / 8)
            .copied()
            .ok_or_else(|| CoreError::Protocol("TVM stack cell bit bounds error".to_string()))?;
        let bit = ((byte >> (7 - (self.pos % 8))) & 1) != 0;
        self.pos += 1;
        Ok(bit)
    }

    fn read_u64_bits(&mut self, bits: usize) -> CoreResult<u64> {
        if bits > 64 {
            return Err(CoreError::Protocol(
                "TVM stack reader width exceeds 64 bits".to_string(),
            ));
        }
        if self.remaining_bits() < bits {
            return Err(CoreError::Protocol(format!(
                "truncated TVM stack cell: needed {bits} bit(s), {} remaining",
                self.remaining_bits()
            )));
        }
        if bits == 0 {
            return Ok(0);
        }
        let mut out = 0u64;
        let mut remaining = bits;
        let bit_off = self.pos & 7;
        if bit_off != 0 {
            let take = remaining.min(8 - bit_off);
            let byte = self
                .data
                .get(self.pos >> 3)
                .copied()
                .ok_or_else(|| {
                    CoreError::Protocol("TVM stack cell bit bounds error".to_string())
                })?;
            let shift = 8 - bit_off - take;
            out = u64::from((byte >> shift) & ((1u8 << take) - 1));
            remaining -= take;
            self.pos += take;
        }
        while remaining >= 8 {
            let byte = self
                .data
                .get(self.pos >> 3)
                .copied()
                .ok_or_else(|| {
                    CoreError::Protocol("TVM stack cell bit bounds error".to_string())
                })?;
            out = (out << 8) | u64::from(byte);
            remaining -= 8;
            self.pos += 8;
        }
        if remaining > 0 {
            let byte = self
                .data
                .get(self.pos >> 3)
                .copied()
                .ok_or_else(|| {
                    CoreError::Protocol("TVM stack cell bit bounds error".to_string())
                })?;
            out = (out << remaining) | u64::from(byte >> (8 - remaining));
            self.pos += remaining;
        }
        Ok(out)
    }

    fn read_u8(&mut self) -> CoreResult<u8> {
        Ok(self.read_u64_bits(8)? as u8)
    }

    fn read_i64(&mut self) -> CoreResult<i64> {
        Ok(self.read_u64_bits(64)? as i64)
    }

    fn read_bytes_32(&mut self) -> CoreResult<[u8; 32]> {
        if self.remaining_bits() < 256 {
            return Err(CoreError::Protocol(
                "truncated TVM stack int257 payload".to_string(),
            ));
        }
        let mut out = [0u8; 32];
        if self.pos & 7 == 0 {
            let start = self.pos >> 3;
            let src = self.data.get(start..start + 32).ok_or_else(|| {
                CoreError::Protocol("TVM stack cell bit bounds error".to_string())
            })?;
            out.copy_from_slice(src);
            self.pos += 256;
        } else {
            for chunk in out.chunks_mut(8) {
                let word = self.read_u64_bits(64)?;
                chunk.copy_from_slice(&word.to_be_bytes());
            }
        }
        Ok(out)
    }

    fn ensure_exhausted(&self) -> CoreResult<()> {
        if self.pos == self.bit_len {
            Ok(())
        } else {
            Err(CoreError::Protocol(format!(
                "trailing bits in TVM stack cell: {} unread bit(s)",
                self.bit_len - self.pos
            )))
        }
    }
}

fn ensure_ordinary(cell: &ProofCell, label: &str) -> CoreResult<()> {
    if cell.cell_type() != CellType::Ordinary {
        return Err(CoreError::Protocol(format!(
            "TVM stack {label} contains exotic cell {:?}",
            cell.cell_type()
        )));
    }
    Ok(())
}

/// Validates iteratively that a `ProofCell` subtree contains only `Ordinary`
/// and `Library` cells with zero level mask, enforcing `MAX_BOC_DEPTH` and
/// `MAX_BOC_CELLS`. Returns `Ok(true)` if any cell in the subtree is `Library`.
pub(crate) fn validate_ordinary_or_library_subtree(
    root: &ProofCell,
    label: &str,
    cell_budget: &mut usize,
) -> CoreResult<bool> {
    let mut stack: Vec<(&ProofCell, usize)> = vec![(root, 0)];
    let mut has_library = false;
    while let Some((pcell, depth)) = stack.pop() {
        if depth > MAX_BOC_DEPTH {
            return Err(CoreError::Protocol(format!(
                "{label} cell depth exceeds maximum {MAX_BOC_DEPTH}"
            )));
        }
        *cell_budget = cell_budget
            .checked_add(1)
            .ok_or_else(|| CoreError::Protocol(format!("{label} cell budget overflow")))?;
        if *cell_budget > MAX_BOC_CELLS {
            return Err(CoreError::Protocol(format!(
                "{label} cell count exceeds maximum {MAX_BOC_CELLS}"
            )));
        }
        match pcell.cell_type() {
            CellType::Ordinary => {
                if pcell.level_mask().0 != 0 {
                    return Err(CoreError::Protocol(format!(
                        "{label} ordinary cell has non-zero level mask {}",
                        pcell.level_mask().0
                    )));
                }
                for child in pcell.refs().iter().rev() {
                    let next_depth = depth.checked_add(1).ok_or_else(|| {
                        CoreError::Protocol(format!("{label} cell depth overflow"))
                    })?;
                    stack.push((child, next_depth));
                }
            }
            CellType::Library => {
                if !pcell.refs().is_empty()
                    || pcell.bit_len() != 264
                    || pcell.data().len() != 33
                    || pcell.data().first().copied() != Some(0x02)
                    || pcell.level_mask().0 != 0
                {
                    return Err(CoreError::Protocol(format!(
                        "invalid {label} Library cell descriptor"
                    )));
                }
                has_library = true;
            }
            other => {
                return Err(CoreError::Protocol(format!(
                    "{label} contains exotic cell {other:?}"
                )));
            }
        }
    }
    Ok(has_library)
}

fn push_be_var(out: &mut Vec<u8>, value: usize, n: usize) {
    for i in (0..n).rev() {
        out.push(((value >> (i * 8)) & 0xff) as u8);
    }
}

/// Serializes a validated `Ordinary`/`Library`-only `ProofCell` subtree to a
/// canonical TON BOC (`has_idx=0`, `has_crc32c=1`) using iterative BFS +
/// reversed-DFS topological order matching `Cell::to_boc`.
fn encode_ordinary_or_library_boc(root: &ProofCell) -> CoreResult<Vec<u8>> {
    let mut all: Vec<&ProofCell> = Vec::new();
    let mut index_by_hash: HashMap<[u8; 32], usize> = HashMap::new();
    let mut pending: Vec<&ProofCell> = vec![root];
    while !pending.is_empty() {
        let batch = std::mem::take(&mut pending);
        for cell in batch {
            let h = cell.hash(0);
            if index_by_hash.contains_key(&h) {
                continue;
            }
            let idx = all.len();
            index_by_hash.insert(h, idx);
            for r in cell.refs() {
                pending.push(r);
            }
            all.push(cell);
        }
    }

    let mut state: Vec<u8> = vec![0; all.len()]; // 0 = unvisited, 1 = visiting, 2 = done
    let mut sorted: Vec<usize> = Vec::with_capacity(all.len());
    let mut dfs_stack: Vec<(usize, bool)> = Vec::new();
    for first in 0..all.len() {
        if state[first] != 0 {
            continue;
        }
        dfs_stack.push((first, false));
        while let Some((idx, is_exit)) = dfs_stack.pop() {
            if is_exit {
                state[idx] = 2;
                sorted.push(idx);
                continue;
            }
            match state[idx] {
                2 => continue,
                1 => {
                    return Err(CoreError::Protocol(
                        "TVM stack cell graph contains a cycle".to_string(),
                    ));
                }
                _ => {}
            }
            state[idx] = 1;
            dfs_stack.push((idx, true));
            for r in all[idx].refs() {
                let child = index_by_hash.get(&r.hash(0)).copied().ok_or_else(|| {
                    CoreError::Protocol("TVM stack cell ref missing from index".to_string())
                })?;
                if state[child] == 1 {
                    return Err(CoreError::Protocol(
                        "TVM stack cell graph contains a cycle".to_string(),
                    ));
                }
                if state[child] == 0 {
                    dfs_stack.push((child, false));
                }
            }
        }
    }

    let order: Vec<usize> = sorted.into_iter().rev().collect();
    let mut pos_by_all_idx = vec![0usize; all.len()];
    for (pos, &idx) in order.iter().enumerate() {
        pos_by_all_idx[idx] = pos;
    }

    let cells_num = order.len();
    let bits_for = |v: usize| -> usize {
        if v == 0 {
            0
        } else {
            (usize::BITS - v.leading_zeros()) as usize
        }
    };
    let size_bytes = std::cmp::max(bits_for(cells_num).div_ceil(8), 1);
    let mut total_cell_size = 0usize;
    for &idx in &order {
        let cell = all[idx];
        let ref_bytes = cell
            .refs()
            .len()
            .checked_mul(size_bytes)
            .ok_or_else(|| CoreError::Protocol("TVM stack BOC ref size overflow".to_string()))?;
        let sz = 2usize
            .checked_add(cell.data().len())
            .and_then(|v| v.checked_add(ref_bytes))
            .ok_or_else(|| CoreError::Protocol("TVM stack BOC cell size overflow".to_string()))?;
        total_cell_size = total_cell_size
            .checked_add(sz)
            .ok_or_else(|| CoreError::Protocol("TVM stack BOC total size overflow".to_string()))?;
    }
    let offset_bytes = std::cmp::max(bits_for(total_cell_size).div_ceil(8), 1);

    let root_pos = pos_by_all_idx
        .first()
        .copied()
        .ok_or_else(|| CoreError::Protocol("TVM stack BOC has no root cell".to_string()))?;

    let mut out = Vec::with_capacity(total_cell_size + 64);
    out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
    out.push((1u8 << 6) | (size_bytes as u8 & 0x07)); // has_idx=0, has_crc32c=1
    out.push(offset_bytes as u8);
    push_be_var(&mut out, cells_num, size_bytes);
    push_be_var(&mut out, 1, size_bytes);
    push_be_var(&mut out, 0, size_bytes);
    push_be_var(&mut out, total_cell_size, offset_bytes);
    push_be_var(&mut out, root_pos, size_bytes);

    for &idx in &order {
        let cell = all[idx];
        let is_library = cell.cell_type() == CellType::Library;
        let d1 = (if is_library { 0x08u8 } else { 0u8 }) | (cell.refs().len() as u8);
        let d2 = (cell.data().len() + cell.bit_len() / 8) as u8;
        out.push(d1);
        out.push(d2);
        out.extend_from_slice(cell.data());
        for r in cell.refs() {
            let child_all = index_by_hash.get(&r.hash(0)).copied().ok_or_else(|| {
                CoreError::Protocol("TVM stack BOC child ref missing".to_string())
            })?;
            push_be_var(&mut out, pos_by_all_idx[child_all], size_bytes);
        }
    }
    let crc = crc32c_fast(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Converts a `ProofCell` subtree into canonical BOC bytes, allowing
/// `CellType::Library` exotic cells (level mask 0) while rejecting all other
/// exotic cell types. Ordinary-only subtrees reuse `proof_cell_to_ordinary_cell`.
fn proof_cell_to_boc_allowing_library(
    root: &ProofCell,
    cell_budget: &mut usize,
) -> CoreResult<Vec<u8>> {
    let mut scan_budget = *cell_budget;
    let has_library = validate_ordinary_or_library_subtree(root, "TVM stack cell", &mut scan_budget)?;
    if !has_library {
        return Ok(proof_cell_to_ordinary_cell(root, cell_budget)?.to_boc());
    }
    *cell_budget = scan_budget;
    encode_ordinary_or_library_boc(root)
}

/// Converts a `ProofCell` subtree into an ordinary `Cell` iteratively,
/// failing closed on any exotic cell and enforcing global cell/depth budgets.
fn proof_cell_to_ordinary_cell(root: &ProofCell, cell_budget: &mut usize) -> CoreResult<Cell> {
    enum Frame<'a> {
        Enter(&'a ProofCell, usize),
        Exit(&'a ProofCell, usize),
    }

    let mut work: Vec<Frame<'_>> = vec![Frame::Enter(root, 0)];
    let mut results: Vec<Cell> = Vec::new();
    while let Some(frame) = work.pop() {
        match frame {
            Frame::Enter(pcell, depth) => {
                ensure_ordinary(pcell, "cell")?;
                if depth > MAX_BOC_DEPTH {
                    return Err(CoreError::Protocol(format!(
                        "TVM stack cell depth exceeds maximum {MAX_BOC_DEPTH}"
                    )));
                }
                *cell_budget = cell_budget
                    .checked_add(1)
                    .ok_or_else(|| CoreError::Protocol("TVM stack cell budget overflow".to_string()))?;
                if *cell_budget > MAX_BOC_CELLS {
                    return Err(CoreError::Protocol(format!(
                        "TVM stack cell count exceeds maximum {MAX_BOC_CELLS}"
                    )));
                }
                let refs = pcell.refs();
                work.push(Frame::Exit(pcell, refs.len()));
                for child in refs.iter().rev() {
                    work.push(Frame::Enter(child, depth + 1));
                }
            }
            Frame::Exit(pcell, ref_count) => {
                if results.len() < ref_count {
                    return Err(CoreError::Protocol(
                        "TVM stack cell conversion underflow".to_string(),
                    ));
                }
                let start = results.len() - ref_count;
                let child_refs = results.split_off(start);
                results.push(Cell::new(pcell.data(), pcell.bit_len(), child_refs)?);
            }
        }
    }
    results
        .pop()
        .ok_or_else(|| CoreError::Protocol("TVM stack cell conversion produced no cell".to_string()))
}

fn extract_slice_cell(
    pcell: &ProofCell,
    st_bits: usize,
    end_bits: usize,
    st_ref: usize,
    end_ref: usize,
    cell_budget: &mut usize,
) -> CoreResult<Cell> {
    ensure_ordinary(pcell, "slice")?;
    if st_bits > end_bits || end_bits > pcell.bit_len() {
        return Err(CoreError::Protocol(format!(
            "invalid TVM slice bit range [{st_bits}..{end_bits}] for cell bit_len {}",
            pcell.bit_len()
        )));
    }
    let all_refs = pcell.refs();
    if st_ref > end_ref || end_ref > all_refs.len() {
        return Err(CoreError::Protocol(format!(
            "invalid TVM slice ref range [{st_ref}..{end_ref}] for cell refs {}",
            all_refs.len()
        )));
    }
    let bit_len = end_bits - st_bits;
    let byte_len = bit_len.div_ceil(8);
    let src = pcell.data();
    let mut out_data = vec![0u8; byte_len];
    for i in 0..bit_len {
        let src_pos = st_bits + i;
        let src_byte = src
            .get(src_pos / 8)
            .copied()
            .ok_or_else(|| CoreError::Protocol("TVM slice bit bounds error".to_string()))?;
        let bit = (src_byte >> (7 - (src_pos % 8))) & 1;
        if bit != 0 {
            out_data[i / 8] |= 1u8 << (7 - (i % 8));
        }
    }
    let mut refs = Vec::with_capacity(end_ref - st_ref);
    for child in &all_refs[st_ref..end_ref] {
        refs.push(proof_cell_to_ordinary_cell(child, cell_budget)?);
    }
    Cell::new(&out_data, bit_len, refs)
}

fn next_ref<'a>(
    refs: &'a [ProofCell],
    ref_idx: &mut usize,
    label: &str,
) -> CoreResult<&'a ProofCell> {
    let cell = refs.get(*ref_idx).ok_or_else(|| {
        CoreError::Protocol(format!("missing ref {} in TVM stack {label}", *ref_idx))
    })?;
    *ref_idx += 1;
    Ok(cell)
}

fn decode_vm_stack_value<'a>(
    reader: &mut CellBitReader<'a>,
    refs: &'a [ProofCell],
    ref_idx: &mut usize,
    tuple_depth: usize,
    total_items: &mut usize,
    cell_budget: &mut usize,
) -> CoreResult<StackValue> {
    bump_total_items(total_items)?;
    let tag = reader.read_u8()?;
    match tag {
        VM_STK_NULL => Ok(StackValue::Null),
        VM_STK_TINYINT => Ok(StackValue::Int(TonInt::from_i64(reader.read_i64()?))),
        VM_STK_INT_PREFIX => {
            let subtag = reader.read_u64_bits(7)?;
            match subtag {
                VM_STK_INT_SUBTAG => {
                    let negative = reader.read_bit()?;
                    let raw_bytes = reader.read_bytes_32()?;
                    let raw = U256::from_be_bytes(raw_bytes);
                    if negative {
                        if raw.is_zero() {
                            return Err(CoreError::Protocol(
                                "int257 value -2^256 overflows TonInt".to_string(),
                            ));
                        }
                        Ok(StackValue::Int(TonInt::from_signed_parts(
                            true,
                            u256_twos_complement(raw),
                        )))
                    } else {
                        Ok(StackValue::Int(TonInt::from_signed_parts(false, raw)))
                    }
                }
                VM_STK_NAN_SUBTAG => {
                    let last_bit = reader.read_bit()?;
                    if last_bit {
                        Err(CoreError::Protocol("TVM stack contains NaN".to_string()))
                    } else {
                        Err(CoreError::Protocol(
                            "unsupported TVM stack tag 0x02fe".to_string(),
                        ))
                    }
                }
                other => Err(CoreError::Protocol(format!(
                    "unsupported TVM stack 0x02 subtag 0x{other:02x}"
                ))),
            }
        }
        VM_STK_CELL => {
            let cell_ref = next_ref(refs, ref_idx, "cell")?;
            let boc = proof_cell_to_boc_allowing_library(cell_ref, cell_budget)?;
            Ok(StackValue::Cell(boc))
        }
        VM_STK_SLICE => {
            let cell_ref = next_ref(refs, ref_idx, "slice")?;
            let st_bits = reader.read_u64_bits(10)? as usize;
            let end_bits = reader.read_u64_bits(10)? as usize;
            let st_ref = reader.read_u64_bits(3)? as usize;
            let end_ref = reader.read_u64_bits(3)? as usize;
            let cell = extract_slice_cell(cell_ref, st_bits, end_bits, st_ref, end_ref, cell_budget)?;
            Ok(StackValue::Slice(cell.to_boc()))
        }
        VM_STK_BUILDER => {
            let cell_ref = next_ref(refs, ref_idx, "builder")?;
            let boc = proof_cell_to_boc_allowing_library(cell_ref, cell_budget)?;
            Ok(StackValue::Cell(boc))
        }
        VM_STK_CONT => Err(CoreError::Protocol(
            "unsupported TVM continuation on stack".to_string(),
        )),
        VM_STK_TUPLE => {
            let len = reader.read_u64_bits(16)? as usize;
            if len > MAX_VM_TUPLE_LEN {
                return Err(CoreError::Protocol(format!(
                    "TVM tuple length {len} exceeds maximum {MAX_VM_TUPLE_LEN}"
                )));
            }
            if tuple_depth >= MAX_VM_TUPLE_NESTING {
                return Err(CoreError::Protocol(format!(
                    "TVM tuple nesting exceeds maximum {MAX_VM_TUPLE_NESTING}"
                )));
            }
            let mut elem_cells: Vec<&'a ProofCell> = Vec::with_capacity(len);
            match len {
                0 => {}
                1 => {
                    elem_cells.push(next_ref(refs, ref_idx, "tuple element")?);
                }
                2 => {
                    let e0 = next_ref(refs, ref_idx, "tuple head")?;
                    let e1 = next_ref(refs, ref_idx, "tuple tail")?;
                    elem_cells.push(e0);
                    elem_cells.push(e1);
                }
                _ => {
                    let mut cur = next_ref(refs, ref_idx, "tuple head")?;
                    let tail = next_ref(refs, ref_idx, "tuple tail")?;
                    elem_cells.push(tail);
                    let mut rem = len - 1;
                    while rem > 2 {
                        ensure_ordinary(cur, "tuple node")?;
                        if cur.bit_len() != 0 || cur.refs().len() != 2 {
                            return Err(CoreError::Protocol(format!(
                                "invalid TVM tuple node: {} bits, {} refs",
                                cur.bit_len(),
                                cur.refs().len()
                            )));
                        }
                        elem_cells.push(&cur.refs()[1]);
                        cur = &cur.refs()[0];
                        rem -= 1;
                    }
                    ensure_ordinary(cur, "tuple node")?;
                    if cur.bit_len() != 0 || cur.refs().len() != 2 {
                        return Err(CoreError::Protocol(format!(
                            "invalid TVM tuple base node: {} bits, {} refs",
                            cur.bit_len(),
                            cur.refs().len()
                        )));
                    }
                    elem_cells.push(&cur.refs()[1]);
                    elem_cells.push(&cur.refs()[0]);
                    elem_cells.reverse();
                }
            }
            let mut elems = Vec::with_capacity(len);
            for elem_cell in elem_cells {
                ensure_ordinary(elem_cell, "tuple element")?;
                let mut er = CellBitReader::new(elem_cell.data(), elem_cell.bit_len());
                let mut eref_idx = 0usize;
                let value = decode_vm_stack_value(
                    &mut er,
                    elem_cell.refs(),
                    &mut eref_idx,
                    tuple_depth + 1,
                    total_items,
                    cell_budget,
                )?;
                er.ensure_exhausted()?;
                if eref_idx != elem_cell.refs().len() {
                    return Err(CoreError::Protocol(format!(
                        "trailing refs in TVM tuple element: {} unread ref(s)",
                        elem_cell.refs().len() - eref_idx
                    )));
                }
                elems.push(value);
            }
            Ok(StackValue::Tuple(elems))
        }
        other => Err(CoreError::Protocol(format!(
            "unsupported TVM stack value tag 0x{other:02x}"
        ))),
    }
}

/// Decodes a canonical TVM `VmStack` BOC into `Vec<StackValue>` with
/// `out[0]` as bottom of stack and `out[depth - 1]` as top of stack
/// (matching Toncenter ordering). Rejects exotic cells, NaN, continuations,
/// `-2^256`, trailing bits/refs, and oversized/deeply-nested stacks.
pub fn decode_vm_stack(boc: &[u8]) -> CoreResult<Vec<StackValue>> {
    let roots = ProofCell::from_boc(boc)?;
    if roots.len() != 1 {
        return Err(CoreError::Protocol(format!(
            "TVM stack BOC must contain exactly 1 root, got {}",
            roots.len()
        )));
    }
    let root = &roots[0];
    ensure_ordinary(root, "root")?;
    let mut root_reader = CellBitReader::new(root.data(), root.bit_len());
    let depth = root_reader.read_u64_bits(24)? as usize;
    if depth > MAX_VM_STACK_DEPTH {
        return Err(CoreError::Protocol(format!(
            "TVM stack depth {depth} exceeds maximum {MAX_VM_STACK_DEPTH}"
        )));
    }
    if depth == 0 {
        root_reader.ensure_exhausted()?;
        if !root.refs().is_empty() {
            return Err(CoreError::Protocol(format!(
                "non-empty refs on empty TVM stack root: {}",
                root.refs().len()
            )));
        }
        return Ok(Vec::new());
    }

    let mut total_items = 0usize;
    let mut cell_budget = 0usize;
    let mut out = Vec::with_capacity(depth);
    let mut cur_cell = root;
    let mut cur_reader = root_reader;
    for step in 0..depth {
        ensure_ordinary(cur_cell, "cons")?;
        let refs = cur_cell.refs();
        let mut ref_idx = 0usize;
        let rest_cell = next_ref(refs, &mut ref_idx, "cons rest")?;
        let value = decode_vm_stack_value(
            &mut cur_reader,
            refs,
            &mut ref_idx,
            0,
            &mut total_items,
            &mut cell_budget,
        )?;
        cur_reader.ensure_exhausted()?;
        if ref_idx != refs.len() {
            return Err(CoreError::Protocol(format!(
                "trailing refs in TVM stack cons cell: {} unread ref(s)",
                refs.len() - ref_idx
            )));
        }
        out.push(value);
        if step + 1 == depth {
            ensure_ordinary(rest_cell, "nil")?;
            if rest_cell.bit_len() != 0 || !rest_cell.refs().is_empty() {
                return Err(CoreError::Protocol(format!(
                    "non-empty TVM stack nil cell: {} bits, {} refs",
                    rest_cell.bit_len(),
                    rest_cell.refs().len()
                )));
            }
        } else {
            ensure_ordinary(rest_cell, "cons")?;
            cur_cell = rest_cell;
            cur_reader = CellBitReader::new(cur_cell.data(), cur_cell.bit_len());
        }
    }
    out.reverse();
    Ok(out)
}

fn decode_boc_base64(b64: &str) -> CoreResult<Vec<u8>> {
    let trimmed = b64.trim();
    base64::engine::general_purpose::STANDARD
        .decode(trimmed.as_bytes())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed.as_bytes()))
        .map_err(|_| CoreError::Protocol("invalid base64 BOC in stack value".to_string()))
}

fn parse_boc_value(v: &Value) -> CoreResult<Vec<u8>> {
    if let Some(s) = v.as_str() {
        return decode_boc_base64(s);
    }
    if let Some(obj) = v.as_object() {
        if let Some(bytes) = obj.get("bytes").and_then(|x| x.as_str()) {
            return decode_boc_base64(bytes);
        }
    }
    Err(CoreError::Protocol(
        "cell/slice stack value missing base64 bytes".to_string(),
    ))
}

/// Maximum JSON nesting depth accepted while decoding stack entries.
const MAX_STACK_JSON_RECURSION_DEPTH: usize = 32;

fn parse_v3_stack_object(
    obj: &serde_json::Map<String, Value>,
    ty: &str,
    depth: usize,
    tuple_depth: usize,
    total_items: &mut usize,
) -> CoreResult<StackValue> {
    match ty {
        "num" | "int" => {
            let v = obj.get("value").ok_or_else(|| {
                CoreError::Protocol("num stack object missing value".to_string())
            })?;
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => {
                    return Err(CoreError::Protocol(
                        "invalid num stack object value".to_string(),
                    ))
                }
            };
            let value = TonInt::parse(&s)?;
            bump_total_items(total_items)?;
            Ok(StackValue::Int(value))
        }
        "null" => {
            bump_total_items(total_items)?;
            Ok(StackValue::Null)
        }
        "bool" => {
            let v = obj.get("value").ok_or_else(|| {
                CoreError::Protocol("bool stack object missing value".to_string())
            })?;
            let value = match v {
                Value::Bool(b) => *b,
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        i != 0
                    } else if let Some(u) = n.as_u64() {
                        u != 0
                    } else {
                        return Err(CoreError::Protocol(
                            "invalid bool stack object value".to_string(),
                        ));
                    }
                }
                Value::String(s) => TonInt::parse(s)?.to_bool()?,
                _ => {
                    return Err(CoreError::Protocol(
                        "invalid bool stack object value".to_string(),
                    ))
                }
            };
            bump_total_items(total_items)?;
            Ok(StackValue::Bool(value))
        }
        "cell" | "builder" => {
            let v = obj.get("value").ok_or_else(|| {
                CoreError::Protocol("cell stack object missing value".to_string())
            })?;
            let boc = parse_boc_value(v)?;
            bump_total_items(total_items)?;
            Ok(StackValue::Cell(boc))
        }
        "slice" => {
            let v = obj.get("value").ok_or_else(|| {
                CoreError::Protocol("slice stack object missing value".to_string())
            })?;
            let boc = parse_boc_value(v)?;
            bump_total_items(total_items)?;
            Ok(StackValue::Slice(boc))
        }
        "tuple" | "list" => {
            if tuple_depth >= MAX_VM_TUPLE_NESTING {
                return Err(CoreError::Protocol(format!(
                    "TVM tuple nesting exceeds maximum depth {MAX_VM_TUPLE_NESTING}"
                )));
            }
            let v = obj.get("value").ok_or_else(|| {
                CoreError::Protocol("tuple stack object missing value".to_string())
            })?;
            let elements = if let Some(arr) = v.as_array() {
                arr
            } else if let Some(elem_obj) = v.as_object() {
                elem_obj
                    .get("elements")
                    .and_then(Value::as_array)
                    .ok_or_else(|| CoreError::Protocol("tuple missing elements".to_string()))?
            } else {
                return Err(CoreError::Protocol(
                    "invalid tuple stack object value".to_string(),
                ));
            };
            if elements.len() > MAX_VM_TUPLE_LEN {
                return Err(CoreError::Protocol(format!(
                    "TVM tuple length {} exceeds maximum {MAX_VM_TUPLE_LEN}",
                    elements.len()
                )));
            }
            bump_total_items(total_items)?;
            let mut out = Vec::with_capacity(elements.len());
            for e in elements {
                out.push(parse_stack_json_depth(
                    e,
                    depth + 1,
                    tuple_depth + 1,
                    total_items,
                )?);
            }
            Ok(StackValue::Tuple(out))
        }
        other => Err(CoreError::Protocol(format!(
            "unsupported stack object type {other:?}"
        ))),
    }
}

/// Parses both toncenter v2 array-encoded stack entries, v3 `@type`-tagged
/// stack objects, and v3 `{"type": ..., "value": ...}` stack objects into
/// typed [`StackValue`]s.
pub fn parse_stack_json(value: &Value) -> CoreResult<StackValue> {
    let mut total_items = 0usize;
    parse_stack_json_depth(value, 0, 0, &mut total_items)
}

fn parse_stack_json_depth(
    value: &Value,
    depth: usize,
    tuple_depth: usize,
    total_items: &mut usize,
) -> CoreResult<StackValue> {
    if depth > MAX_STACK_JSON_RECURSION_DEPTH {
        return Err(CoreError::Protocol(format!(
            "stack JSON nesting exceeds maximum depth {MAX_STACK_JSON_RECURSION_DEPTH}"
        )));
    }
    if let Some(arr) = value.as_array() {
        if arr.is_empty() {
            return Err(CoreError::Protocol("empty stack entry array".to_string()));
        }
        let tag = arr[0]
            .as_str()
            .ok_or_else(|| CoreError::Protocol("stack entry tag must be a string".to_string()))?;
        let payload = arr.get(1);
        return match tag {
            "num" | "int" => {
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("num entry missing value".to_string()))?;
                let s = match v {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    _ => return Err(CoreError::Protocol("invalid num stack entry".to_string())),
                };
                let value = TonInt::parse(&s)?;
                bump_total_items(total_items)?;
                Ok(StackValue::Int(value))
            }
            "null" => {
                bump_total_items(total_items)?;
                Ok(StackValue::Null)
            }
            "bool" => {
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("bool entry missing value".to_string()))?;
                let value = if let Some(b) = v.as_bool() {
                    b
                } else if let Some(n) = v.as_i64() {
                    // TVM truthiness: 0 is false, -1 / any non-zero is true.
                    n != 0
                } else {
                    return Err(CoreError::Protocol("invalid bool stack entry".to_string()));
                };
                bump_total_items(total_items)?;
                Ok(StackValue::Bool(value))
            }
            "cell" | "builder" => {
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("cell entry missing value".to_string()))?;
                let boc = parse_boc_value(v)?;
                bump_total_items(total_items)?;
                Ok(StackValue::Cell(boc))
            }
            "slice" => {
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("slice entry missing value".to_string()))?;
                let boc = parse_boc_value(v)?;
                bump_total_items(total_items)?;
                Ok(StackValue::Slice(boc))
            }
            "tuple" | "list" => {
                if tuple_depth >= MAX_VM_TUPLE_NESTING {
                    return Err(CoreError::Protocol(format!(
                        "TVM tuple nesting exceeds maximum depth {MAX_VM_TUPLE_NESTING}"
                    )));
                }
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("tuple entry missing value".to_string()))?;
                let elements = if let Some(obj) = v.as_object() {
                    obj.get("elements")
                        .and_then(|x| x.as_array())
                        .ok_or_else(|| CoreError::Protocol("tuple missing elements".to_string()))?
                } else if let Some(a) = v.as_array() {
                    a
                } else {
                    return Err(CoreError::Protocol("invalid tuple stack entry".to_string()));
                };
                if elements.len() > MAX_VM_TUPLE_LEN {
                    return Err(CoreError::Protocol(format!(
                        "TVM tuple length {} exceeds maximum {MAX_VM_TUPLE_LEN}",
                        elements.len()
                    )));
                }
                bump_total_items(total_items)?;
                let mut out = Vec::with_capacity(elements.len());
                for e in elements {
                    out.push(parse_stack_json_depth(
                        e,
                        depth + 1,
                        tuple_depth + 1,
                        total_items,
                    )?);
                }
                Ok(StackValue::Tuple(out))
            }
            other => Err(CoreError::Protocol(format!(
                "unsupported stack entry type {other:?}"
            ))),
        };
    }
    if let Some(obj) = value.as_object() {
        let ty = obj.get("@type").and_then(|v| v.as_str()).unwrap_or("");
        if ty.is_empty() {
            if let Some(v3_ty) = obj.get("type").and_then(|v| v.as_str()) {
                return parse_v3_stack_object(obj, v3_ty, depth, tuple_depth, total_items);
            }
            return Err(CoreError::Protocol(
                "unsupported stack object missing @type/type".to_string(),
            ));
        }
        return match ty {
            "tvm.stackEntryNumber" => {
                let inner = obj.get("number").ok_or_else(|| {
                    CoreError::Protocol("stackEntryNumber missing number".to_string())
                })?;
                parse_stack_json_depth(inner, depth + 1, tuple_depth, total_items)
            }
            "tvm.numberDecimal" => {
                let s = obj.get("number").and_then(|v| v.as_str()).ok_or_else(|| {
                    CoreError::Protocol("numberDecimal missing number".to_string())
                })?;
                let value = TonInt::parse(s)?;
                bump_total_items(total_items)?;
                Ok(StackValue::Int(value))
            }
            "tvm.stackEntryCell" => {
                let inner = obj.get("cell").ok_or_else(|| {
                    CoreError::Protocol("stackEntryCell missing cell".to_string())
                })?;
                parse_stack_json_depth(inner, depth + 1, tuple_depth, total_items)
            }
            "tvm.cell" => {
                let b = obj
                    .get("bytes")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| CoreError::Protocol("tvm.cell missing bytes".to_string()))?;
                let boc = decode_boc_base64(b)?;
                bump_total_items(total_items)?;
                Ok(StackValue::Cell(boc))
            }
            "tvm.stackEntrySlice" => {
                let inner = obj.get("slice").ok_or_else(|| {
                    CoreError::Protocol("stackEntrySlice missing slice".to_string())
                })?;
                parse_stack_json_depth(inner, depth + 1, tuple_depth, total_items)
            }
            "tvm.slice" => {
                let b = obj
                    .get("bytes")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| CoreError::Protocol("tvm.slice missing bytes".to_string()))?;
                let boc = decode_boc_base64(b)?;
                bump_total_items(total_items)?;
                Ok(StackValue::Slice(boc))
            }
            "tvm.stackEntryTuple" => {
                let inner = obj.get("tuple").ok_or_else(|| {
                    CoreError::Protocol("stackEntryTuple missing tuple".to_string())
                })?;
                parse_stack_json_depth(inner, depth + 1, tuple_depth, total_items)
            }
            "tvm.stackEntryList" => {
                let inner = obj.get("list").ok_or_else(|| {
                    CoreError::Protocol("stackEntryList missing list".to_string())
                })?;
                parse_stack_json_depth(inner, depth + 1, tuple_depth, total_items)
            }
            "tvm.tuple" | "tvm.list" => {
                if tuple_depth >= MAX_VM_TUPLE_NESTING {
                    return Err(CoreError::Protocol(format!(
                        "TVM tuple nesting exceeds maximum depth {MAX_VM_TUPLE_NESTING}"
                    )));
                }
                let elements = obj
                    .get("elements")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| CoreError::Protocol("tuple missing elements".to_string()))?;
                if elements.len() > MAX_VM_TUPLE_LEN {
                    return Err(CoreError::Protocol(format!(
                        "TVM tuple length {} exceeds maximum {MAX_VM_TUPLE_LEN}",
                        elements.len()
                    )));
                }
                bump_total_items(total_items)?;
                let mut out = Vec::with_capacity(elements.len());
                for e in elements {
                    out.push(parse_stack_json_depth(
                        e,
                        depth + 1,
                        tuple_depth + 1,
                        total_items,
                    )?);
                }
                Ok(StackValue::Tuple(out))
            }
            other => Err(CoreError::Protocol(format!(
                "unsupported @type stack object {other:?}"
            ))),
        };
    }
    Err(CoreError::Protocol(
        "unsupported stack value JSON shape".to_string(),
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetMethodResult {
    pub exit_code: i64,
    pub stack: Vec<StackValue>,
    pub gas_used: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendBocResult {
    pub accepted: bool,
    pub hash: Option<String>,
}

// ============================================================================
// Decoded getter structs (1:1 with wrappers)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolState {
    pub market_id: u16,
    pub paused: bool,
    pub halted_insolvent: bool,
    pub s_total: u128,
    pub s_shares: u128,
    pub b_total: u128,
    pub b_shares: u128,
    pub r_reserve: u128,
    pub bad_debt_socialized: u128,
    pub c_total: u128,
    pub c_shares: u128,
    pub accounted_l_extra: u128,
    pub accounted_c_extra: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolOracleState {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub epoch_price_root: U256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolIrmState {
    pub last_accrual_ts: u32,
    pub r_star_wad: u128,
    pub reserve_factor_wad: u128,
    pub utilization_wad: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolCircuitBreakerState {
    pub outflow_ewma: u128,
    pub tvl_ref_ema: u128,
    pub last_cb_ts: u32,
    pub cb_gamma_wad: u128,
    pub cb_window_sec: u32,
    pub cb_beta_in_wad: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolEscrowCounts {
    pub escrow_in: u64,
    pub escrow_out: u64,
    pub escrow_liq: u64,
    pub quarantine: u64,
    pub processed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionState {
    pub initialized: bool,
    pub pool_addr: TonAddress,
    pub owner_hash: U256,
    pub sup_shares: u128,
    pub col_shares: u128,
    pub debt_shares: u128,
    pub pending_wd_col: u128,
    pub pending_wd_sup: u128,
    pub active_op_id: u64,
    pub active_op_kind: u8,
    pub active_op_deadline: u32,
}

/// Decoded `getRiskParams()` 13-tuple matching `isolated_pool.tolk`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolRiskParams {
    pub col_decimals: u8,
    pub loan_decimals: u8,
    pub col_feed_id: u16,
    pub loan_feed_id: u16,
    pub lltv_wad: u128,
    pub hf_target_wad: u128,
    pub hf_crit_wad: u128,
    pub lif_min_wad: u128,
    pub lif_max_wad: u128,
    pub epsilon_wad: u128,
    pub phi_liq_wad: u128,
    pub dust_loan_units: u128,
    pub t_lock_sec: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapState {
    pub max_supply_cap: u128,
    pub max_col_cap: u128,
    pub sunset_mode: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotStateView {
    pub next_leaf: u16,
    pub bitmap: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqState {
    pub xmss_root: U256,
    pub pk_seed: U256,
    pub xmss_height: u8,
    pub network_id: i32,
    pub tep911_backup_hash: U256,
    pub slots: [SlotStateView; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochState {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub epoch_price_root: U256,
    pub threshold: u8,
    pub signer_count: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovState {
    pub threshold: u8,
    pub signer_count: u8,
    pub delay_sec: u32,
    pub next_tx_id: u64,
}

struct StackCursor<'a> {
    items: &'a [StackValue],
    pos: usize,
    name: &'a str,
}

impl<'a> StackCursor<'a> {
    fn new(name: &'a str, items: &'a [StackValue]) -> Self {
        Self {
            items,
            pos: 0,
            name,
        }
    }
    fn next(&mut self) -> CoreResult<&'a StackValue> {
        let v = self.items.get(self.pos).ok_or_else(|| {
            CoreError::Protocol(format!(
                "TON getter {}: stack underflow at item {}",
                self.name, self.pos
            ))
        })?;
        self.pos += 1;
        Ok(v)
    }
    fn int(&mut self) -> CoreResult<&'a TonInt> {
        match self.next()? {
            StackValue::Int(v) => Ok(v),
            other => Err(CoreError::Protocol(format!(
                "TON getter {}: expected int at item {}, got {other:?}",
                self.name,
                self.pos - 1
            ))),
        }
    }
    fn bool(&mut self) -> CoreResult<bool> {
        match self.next()? {
            StackValue::Bool(b) => Ok(*b),
            StackValue::Int(v) => v.to_bool(),
            other => Err(CoreError::Protocol(format!(
                "TON getter {}: expected bool at item {}, got {other:?}",
                self.name,
                self.pos - 1
            ))),
        }
    }
    fn u8(&mut self) -> CoreResult<u8> {
        self.int()?.to_u8()
    }
    fn u16(&mut self) -> CoreResult<u16> {
        self.int()?.to_u16()
    }
    fn u32(&mut self) -> CoreResult<u32> {
        self.int()?.to_u32()
    }
    fn u64(&mut self) -> CoreResult<u64> {
        self.int()?.to_u64()
    }
    fn u128(&mut self) -> CoreResult<u128> {
        self.int()?.to_u128()
    }
    fn u256(&mut self) -> CoreResult<U256> {
        self.int()?.to_u256()
    }
    fn i32(&mut self) -> CoreResult<i32> {
        self.int()?.to_i32()
    }
    fn address(&mut self) -> CoreResult<TonAddress> {
        let v = self.next()?;
        let boc = match v {
            StackValue::Slice(b) | StackValue::Cell(b) => b,
            other => {
                return Err(CoreError::Protocol(format!(
                    "TON getter {}: expected address slice at item {}, got {other:?}",
                    self.name,
                    self.pos - 1
                )))
            }
        };
        let roots = Cell::from_boc(boc)?;
        if roots.len() != 1 {
            return Err(CoreError::Protocol(format!(
                "TON getter {}: address BOC must contain exactly 1 root, got {}",
                self.name,
                roots.len()
            )));
        }
        let cell = roots.first().ok_or_else(|| {
            CoreError::Protocol(format!("TON getter {}: empty address cell", self.name))
        })?;
        cell.parse_basechain_address_slice()
    }
    fn finish(self) -> CoreResult<()> {
        if self.pos != self.items.len() {
            return Err(CoreError::Protocol(format!(
                "TON getter {}: unexpected trailing stack items ({})",
                self.name,
                self.items.len() - self.pos
            )));
        }
        Ok(())
    }
}

pub fn decode_pool_state(stack: &[StackValue]) -> CoreResult<PoolState> {
    let mut r = StackCursor::new("getPoolState", stack);
    let state = PoolState {
        market_id: r.u16()?,
        paused: r.bool()?,
        halted_insolvent: r.bool()?,
        s_total: r.u128()?,
        s_shares: r.u128()?,
        b_total: r.u128()?,
        b_shares: r.u128()?,
        r_reserve: r.u128()?,
        bad_debt_socialized: r.u128()?,
        c_total: r.u128()?,
        c_shares: r.u128()?,
        accounted_l_extra: r.u128()?,
        accounted_c_extra: r.u128()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_oracle_state(stack: &[StackValue]) -> CoreResult<PoolOracleState> {
    let mut r = StackCursor::new("getOracleState", stack);
    let state = PoolOracleState {
        epoch_id: r.u64()?,
        epoch_ts: r.u32()?,
        epoch_price_root: r.u256()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_irm_state(stack: &[StackValue]) -> CoreResult<PoolIrmState> {
    let mut r = StackCursor::new("getIrmState", stack);
    let state = PoolIrmState {
        last_accrual_ts: r.u32()?,
        r_star_wad: r.u128()?,
        reserve_factor_wad: r.u128()?,
        utilization_wad: r.u128()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_circuit_breaker_state(stack: &[StackValue]) -> CoreResult<PoolCircuitBreakerState> {
    let mut r = StackCursor::new("getCircuitBreakerState", stack);
    let state = PoolCircuitBreakerState {
        outflow_ewma: r.u128()?,
        tvl_ref_ema: r.u128()?,
        last_cb_ts: r.u32()?,
        cb_gamma_wad: r.u128()?,
        cb_window_sec: r.u32()?,
        cb_beta_in_wad: r.u128()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_escrow_counts(stack: &[StackValue]) -> CoreResult<PoolEscrowCounts> {
    let mut r = StackCursor::new("getEscrowCounts", stack);
    let state = PoolEscrowCounts {
        escrow_in: r.u64()?,
        escrow_out: r.u64()?,
        escrow_liq: r.u64()?,
        quarantine: r.u64()?,
        processed: r.u64()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_position_state(stack: &[StackValue]) -> CoreResult<PositionState> {
    let mut r = StackCursor::new("getPositionState", stack);
    let state = PositionState {
        initialized: r.bool()?,
        pool_addr: r.address()?,
        owner_hash: r.u256()?,
        sup_shares: r.u128()?,
        col_shares: r.u128()?,
        debt_shares: r.u128()?,
        pending_wd_col: r.u128()?,
        pending_wd_sup: r.u128()?,
        active_op_id: r.u64()?,
        active_op_kind: r.u8()?,
        active_op_deadline: r.u32()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_risk_params(stack: &[StackValue]) -> CoreResult<PoolRiskParams> {
    let mut r = StackCursor::new("getRiskParams", stack);
    let params = PoolRiskParams {
        col_decimals: r.u8()?,
        loan_decimals: r.u8()?,
        col_feed_id: r.u16()?,
        loan_feed_id: r.u16()?,
        lltv_wad: r.u128()?,
        hf_target_wad: r.u128()?,
        hf_crit_wad: r.u128()?,
        lif_min_wad: r.u128()?,
        lif_max_wad: r.u128()?,
        epsilon_wad: r.u128()?,
        phi_liq_wad: r.u128()?,
        dust_loan_units: r.u128()?,
        t_lock_sec: r.u32()?,
    };
    r.finish()?;
    Ok(params)
}

pub fn decode_cap_state(stack: &[StackValue]) -> CoreResult<CapState> {
    let mut r = StackCursor::new("getCapState", stack);
    let state = CapState {
        max_supply_cap: r.u128()?,
        max_col_cap: r.u128()?,
        sunset_mode: r.bool()?,
    };
    r.finish()?;
    Ok(state)
}

/// Decodes `getRefundBalances(ownerHash) -> (refundL, refundC)`.
pub fn decode_refund_balances(stack: &[StackValue]) -> CoreResult<(u128, u128)> {
    let mut r = StackCursor::new("getRefundBalances", stack);
    let refund_l = r.u128()?;
    let refund_c = r.u128()?;
    r.finish()?;
    Ok((refund_l, refund_c))
}

pub fn decode_pq_state(stack: &[StackValue]) -> CoreResult<PqState> {
    let mut r = StackCursor::new("getPqState", stack);
    let xmss_root = r.u256()?;
    let pk_seed = r.u256()?;
    let xmss_height = r.u8()?;
    let network_id = r.i32()?;
    let tep911_backup_hash = r.u256()?;
    let mut slots = [SlotStateView {
        next_leaf: 0,
        bitmap: 0,
    }; 4];
    for slot in slots.iter_mut() {
        slot.next_leaf = r.u16()?;
        slot.bitmap = r.u64()?;
    }
    r.finish()?;
    Ok(PqState {
        xmss_root,
        pk_seed,
        xmss_height,
        network_id,
        tep911_backup_hash,
        slots,
    })
}

pub fn decode_epoch_state(stack: &[StackValue]) -> CoreResult<EpochState> {
    let mut r = StackCursor::new("getEpochState", stack);
    let state = EpochState {
        epoch_id: r.u64()?,
        epoch_ts: r.u32()?,
        epoch_price_root: r.u256()?,
        threshold: r.u8()?,
        signer_count: r.u8()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_gov_state(stack: &[StackValue]) -> CoreResult<GovState> {
    let mut r = StackCursor::new("getGovState", stack);
    let state = GovState {
        threshold: r.u8()?,
        signer_count: r.u8()?,
        delay_sec: r.u32()?,
        next_tx_id: r.u64()?,
    };
    r.finish()?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::TonAddress;
    use crate::ton::cell::CellBuilder;

    fn address_slice_boc(addr: &TonAddress) -> Vec<u8> {
        CellBuilder::new()
            .store_address(addr)
            .unwrap()
            .build()
            .unwrap()
            .to_boc()
    }

    #[test]
    fn ton_int_parses_decimal_hex_negative_and_two_complement() {
        assert_eq!(TonInt::parse("0x10").unwrap().to_u64().unwrap(), 16);
        assert_eq!(
            TonInt::parse("123456789012345678901234567890")
                .unwrap()
                .to_u128()
                .unwrap(),
            123456789012345678901234567890
        );
        assert_eq!(TonInt::parse("-0x2").unwrap().to_i32().unwrap(), -2);
        assert_eq!(TonInt::parse("-239").unwrap().to_i32().unwrap(), -239);
        let two_comp = format!("0x{}", "f".repeat(62) + "11"); // -239 as int256
        assert_eq!(TonInt::parse(&two_comp).unwrap().to_i32().unwrap(), -239);
        assert!(TonInt::parse("-1").unwrap().to_u128().is_err());
        assert!(TonInt::parse("0x1ffffffff").unwrap().to_u32().is_err());
        assert!(TonInt::parse("abc").is_err());

        let neg_zero = TonInt::parse("-0").unwrap();
        assert!(!neg_zero.is_negative());
        assert!(neg_zero.is_zero());
        assert_eq!(neg_zero, TonInt::zero());
        let neg_zero_hex = TonInt::parse("-0x0").unwrap();
        assert!(!neg_zero_hex.is_negative());
        assert!(neg_zero_hex.is_zero());
        assert_eq!(neg_zero_hex, TonInt::zero());
    }

    #[test]
    fn decodes_all_nine_getters_with_strict_trailing_check() {
        let pool_stack = vec![
            StackValue::int(0),
            StackValue::bool(false),
            StackValue::bool(false),
            StackValue::int(1_000),
            StackValue::int(2_000),
            StackValue::int(300),
            StackValue::int(400),
            StackValue::int(50),
            StackValue::int(0),
            StackValue::int(5_000),
            StackValue::int(6_000),
            StackValue::int(70),
            StackValue::int(80),
        ];
        let pool = decode_pool_state(&pool_stack).unwrap();
        assert_eq!(pool.market_id, 0);
        assert_eq!(pool.s_total, 1_000);
        assert_eq!(pool.c_shares, 6_000);
        assert_eq!(pool.accounted_c_extra, 80);
        assert!(decode_pool_state(&pool_stack[..12]).is_err());
        let mut trailing = pool_stack.clone();
        trailing.push(StackValue::int(1));
        assert!(decode_pool_state(&trailing).is_err());

        let oracle = decode_oracle_state(&[
            StackValue::int_u64(1042),
            StackValue::int(1_700_000_000),
            StackValue::Int(TonInt::from_u256(U256::from_u64(0xabc))),
        ])
        .unwrap();
        assert_eq!(oracle.epoch_id, 1042);
        assert_eq!(oracle.epoch_price_root, U256::from_u64(0xabc));

        let irm = decode_irm_state(&[
            StackValue::int(1_700_000_000),
            StackValue::int(50_000_000_000_000_000),
            StackValue::int(100_000_000_000_000_000),
            StackValue::int(740_000_000_000_000_000),
        ])
        .unwrap();
        assert_eq!(irm.last_accrual_ts, 1_700_000_000);
        assert_eq!(irm.utilization_wad, 740_000_000_000_000_000);

        let cb = decode_circuit_breaker_state(&[
            StackValue::int(1),
            StackValue::int(2),
            StackValue::int(3),
            StackValue::int(4),
            StackValue::int(3600),
            StackValue::int(5),
        ])
        .unwrap();
        assert_eq!(cb.cb_window_sec, 3600);

        let esc = decode_escrow_counts(&[
            StackValue::int(1),
            StackValue::int(2),
            StackValue::int(3),
            StackValue::int(4),
            StackValue::int(5),
        ])
        .unwrap();
        assert_eq!(esc.quarantine, 4);
        assert_eq!(esc.processed, 5);

        let owner_addr =
            TonAddress::parse_basechain("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c")
                .unwrap();
        let pos = decode_position_state(&[
            StackValue::bool(true),
            StackValue::Slice(address_slice_boc(&owner_addr)),
            StackValue::Int(TonInt::from_u256(U256::from_u64(0x1234))),
            StackValue::int(1),
            StackValue::int(2),
            StackValue::int(3),
            StackValue::int(4),
            StackValue::int(5),
            StackValue::int_u64(6),
            StackValue::int(3),
            StackValue::int(1_700_000_100),
        ])
        .unwrap();
        assert!(pos.initialized);
        assert_eq!(pos.pool_addr, owner_addr);
        assert_eq!(pos.pending_wd_col, 4);
        assert_eq!(pos.active_op_kind, 3);

        let pq = decode_pq_state(&[
            StackValue::Int(TonInt::from_u256(U256::from_u64(1))),
            StackValue::Int(TonInt::from_u256(U256::from_u64(2))),
            StackValue::int(12),
            StackValue::int_i64(-239),
            StackValue::Int(TonInt::from_u256(U256::from_u64(3))),
            StackValue::int(14),
            StackValue::Int(TonInt::from_u256(U256::from_u64(0xff))),
            StackValue::int(3),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
        ])
        .unwrap();
        assert_eq!(pq.xmss_height, 12);
        assert_eq!(pq.network_id, -239);
        assert_eq!(pq.slots[0].next_leaf, 14);
        assert_eq!(pq.slots[0].bitmap, 0xff);
        assert_eq!(pq.slots[3].bitmap, 0);

        let epoch = decode_epoch_state(&[
            StackValue::int_u64(1042),
            StackValue::int(1_700_000_000),
            StackValue::Int(TonInt::from_u256(U256::from_u64(9))),
            StackValue::int(3),
            StackValue::int(5),
        ])
        .unwrap();
        assert_eq!(epoch.threshold, 3);
        assert_eq!(epoch.signer_count, 5);

        let gov = decode_gov_state(&[
            StackValue::int(3),
            StackValue::int(5),
            StackValue::int(86400),
            StackValue::int_u64(17),
        ])
        .unwrap();
        assert_eq!(gov.delay_sec, 86400);
        assert_eq!(gov.next_tx_id, 17);
    }

    #[test]
    fn ton_int_bool_accepts_authentic_tvm_minus_one_and_nonzero() {
        assert!(!TonInt::parse("0").unwrap().to_bool().unwrap());
        assert!(TonInt::parse("-1").unwrap().to_bool().unwrap());
        assert!(TonInt::parse("1").unwrap().to_bool().unwrap());
        assert!(TonInt::parse("42").unwrap().to_bool().unwrap());
        assert!(TonInt::parse("-2").unwrap().to_bool().unwrap());
        // StackCursor::bool goes through TonInt::to_bool for raw TVM int stacks.
        let pos = decode_position_state(&[
            StackValue::Int(TonInt::parse("-1").unwrap()),
            StackValue::Slice(address_slice_boc(&TonAddress::zero())),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int_u64(0),
            StackValue::int(0),
            StackValue::int(0),
        ])
        .unwrap();
        assert!(pos.initialized);
        let mut pool_stack = vec![
            StackValue::int(0),
            StackValue::Int(TonInt::parse("-1").unwrap()),
            StackValue::Int(TonInt::parse("-1").unwrap()),
        ];
        for _ in 0..10 {
            pool_stack.push(StackValue::int(0));
        }
        let pool = decode_pool_state(&pool_stack).unwrap();
        assert!(pool.paused);
        assert!(pool.halted_insolvent);
        let cap = decode_cap_state(&[
            StackValue::int(10),
            StackValue::int(20),
            StackValue::Int(TonInt::parse("-1").unwrap()),
        ])
        .unwrap();
        assert_eq!(cap.max_supply_cap, 10);
        assert_eq!(cap.max_col_cap, 20);
        assert!(cap.sunset_mode);
    }

    #[test]
    fn rejects_masterchain_address_and_bad_bounds() {
        let mc = TonAddress::new(-1, [0u8; 32]);
        let boc = CellBuilder::new()
            .store_address(&mc)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let mut stack = vec![StackValue::bool(true), StackValue::Slice(boc)];
        for _ in 0..9 {
            stack.push(StackValue::int(0));
        }
        assert!(decode_position_state(&stack).is_err());
        // marketId > u16 max rejected
        let mut pool_stack = vec![StackValue::int(70_000)];
        for _ in 0..12 {
            pool_stack.push(StackValue::int(0));
        }
        assert!(decode_pool_state(&pool_stack).is_err());
    }

    #[test]
    fn parses_toncenter_v2_and_v3_stack_json() {
        let v2 = serde_json::json!([["num", "0x10"], ["num", "-0x2"], ["null"], ["bool", true]]);
        let arr = v2.as_array().unwrap();
        assert_eq!(parse_stack_json(&arr[0]).unwrap(), StackValue::int(16));
        assert_eq!(
            parse_stack_json(&arr[1]).unwrap(),
            StackValue::Int(TonInt::parse("-2").unwrap())
        );
        assert_eq!(parse_stack_json(&arr[2]).unwrap(), StackValue::Null);
        assert_eq!(parse_stack_json(&arr[3]).unwrap(), StackValue::Bool(true));

        let empty_cell = CellBuilder::new().build().unwrap();
        let b64 = empty_cell.to_boc_base64();
        let v2_slice = serde_json::json!(["slice", {"bytes": b64}]);
        assert_eq!(
            parse_stack_json(&v2_slice).unwrap(),
            StackValue::Slice(empty_cell.to_boc())
        );
        let v3 = serde_json::json!({
            "@type": "tvm.stackEntryNumber",
            "number": {"@type": "tvm.numberDecimal", "number": "12345"}
        });
        assert_eq!(parse_stack_json(&v3).unwrap(), StackValue::int(12_345));
        let v3_slice = serde_json::json!({
            "@type": "tvm.stackEntrySlice",
            "slice": {"@type": "tvm.slice", "bytes": b64}
        });
        assert_eq!(
            parse_stack_json(&v3_slice).unwrap(),
            StackValue::Slice(empty_cell.to_boc())
        );
    }

    #[test]
    fn parses_toncenter_v3_run_get_method_typed_stack_fixture() {
        let cell = CellBuilder::new()
            .store_uint_u64(0xdead_beef, 32)
            .unwrap()
            .build()
            .unwrap();
        let b64 = cell.to_boc_base64();
        let max_hex = format!("0x{}", "ff".repeat(32));
        let fixture = serde_json::json!({
            "ok": true,
            "result": {
                "exit_code": 0,
                "stack": [
                    {"type": "num", "value": "12345678901234567890"},
                    {"type": "num", "value": "-0xef"},
                    {"type": "int", "value": "-0x3"},
                    {"type": "num", "value": -7},
                    {"type": "num", "value": max_hex},
                    {"type": "null"},
                    {"type": "bool", "value": true},
                    {"type": "bool", "value": false},
                    {"type": "bool", "value": -1},
                    {"type": "bool", "value": 0},
                    {"type": "cell", "value": b64},
                    {"type": "builder", "value": {"bytes": b64}},
                    {"type": "slice", "value": b64},
                    {"type": "tuple", "value": [
                        {"type": "num", "value": "1"},
                        {"type": "list", "value": {"elements": [
                            {"type": "num", "value": "-0x2"},
                            {"type": "null"}
                        ]}}
                    ]},
                    {"type": "list", "value": [
                        {"type": "num", "value": "9"}
                    ]}
                ]
            }
        });
        let stack = fixture["result"]["stack"].as_array().unwrap();
        assert_eq!(stack.len(), 15);
        assert_eq!(
            parse_stack_json(&stack[0]).unwrap(),
            StackValue::Int(TonInt::parse("12345678901234567890").unwrap())
        );
        let neg_ef = parse_stack_json(&stack[1]).unwrap();
        assert_eq!(neg_ef, StackValue::Int(TonInt::parse("-0xef").unwrap()));
        assert_eq!(neg_ef, StackValue::Int(TonInt::from_i64(-239)));
        let neg_3 = parse_stack_json(&stack[2]).unwrap();
        assert_eq!(neg_3, StackValue::Int(TonInt::from_i64(-3)));
        assert_eq!(
            parse_stack_json(&stack[3]).unwrap(),
            StackValue::Int(TonInt::from_i64(-7))
        );
        match parse_stack_json(&stack[4]).unwrap() {
            StackValue::Int(v) => {
                assert!(!v.is_negative());
                assert_eq!(v.to_u256().unwrap(), U256::MAX);
            }
            other => panic!("expected 256-bit unsigned int, got {other:?}"),
        }
        assert_eq!(parse_stack_json(&stack[5]).unwrap(), StackValue::Null);
        assert_eq!(parse_stack_json(&stack[6]).unwrap(), StackValue::Bool(true));
        assert_eq!(parse_stack_json(&stack[7]).unwrap(), StackValue::Bool(false));
        assert_eq!(parse_stack_json(&stack[8]).unwrap(), StackValue::Bool(true));
        assert_eq!(parse_stack_json(&stack[9]).unwrap(), StackValue::Bool(false));
        assert_eq!(
            parse_stack_json(&stack[10]).unwrap(),
            StackValue::Cell(cell.to_boc())
        );
        assert_eq!(
            parse_stack_json(&stack[11]).unwrap(),
            StackValue::Cell(cell.to_boc())
        );
        assert_eq!(
            parse_stack_json(&stack[12]).unwrap(),
            StackValue::Slice(cell.to_boc())
        );
        assert_eq!(
            parse_stack_json(&stack[13]).unwrap(),
            StackValue::Tuple(vec![
                StackValue::int(1),
                StackValue::Tuple(vec![
                    StackValue::Int(TonInt::from_i64(-2)),
                    StackValue::Null,
                ]),
            ])
        );
        assert_eq!(
            parse_stack_json(&stack[14]).unwrap(),
            StackValue::Tuple(vec![StackValue::int(9)])
        );
    }

    #[test]
    fn v3_stack_json_rejects_excessive_nesting_depth() {
        let mut nested = serde_json::json!({"type": "num", "value": "1"});
        for _ in 0..(MAX_STACK_JSON_RECURSION_DEPTH + 4) {
            nested = serde_json::json!({"type": "tuple", "value": [nested]});
        }
        let err = parse_stack_json(&nested).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("nesting exceeds maximum depth")),
            "expected depth-cap rejection, got {err:?}"
        );
        let mut legacy = serde_json::json!({"@type": "tvm.numberDecimal", "number": "1"});
        for _ in 0..(MAX_STACK_JSON_RECURSION_DEPTH + 4) {
            legacy = serde_json::json!({"@type": "tvm.tuple", "elements": [legacy]});
        }
        assert!(matches!(
            parse_stack_json(&legacy),
            Err(CoreError::Protocol(_))
        ));
    }

    #[test]
    fn ton_int_parse_handles_100k_leading_zeros_fast() {
        let input = format!("{}123", "0".repeat(100_000));
        let start = std::time::Instant::now();
        let parsed = TonInt::parse(&input).unwrap();
        assert_eq!(parsed.to_u64().unwrap(), 123);
        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "TonInt::parse with 100k leading zeros took too long: {:?}",
            start.elapsed()
        );
        assert!(TonInt::parse("abc").is_err());
        let mut too_long = "0".repeat(100_000);
        too_long.push_str(&"9".repeat(79));
        assert!(matches!(
            TonInt::parse(&too_long),
            Err(CoreError::Overflow(_))
        ));
    }

    #[test]
    fn stack_json_enforces_tuple_length_nesting_and_total_item_bounds() {
        // v2 array tuple length > MAX_VM_TUPLE_LEN rejected before allocation.
        let v2_elems: Vec<Value> = (0..=MAX_VM_TUPLE_LEN)
            .map(|_| serde_json::json!(["null"]))
            .collect();
        let v2_tuple = serde_json::json!(["tuple", {"elements": v2_elems}]);
        let err = parse_stack_json(&v2_tuple).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("exceeds maximum")),
            "expected tuple length rejection, got {err:?}"
        );

        // v3 tuple object length > MAX_VM_TUPLE_LEN rejected before allocation.
        let v3_elems: Vec<Value> = (0..=MAX_VM_TUPLE_LEN)
            .map(|_| serde_json::json!({"type": "null"}))
            .collect();
        let v3_tuple = serde_json::json!({"type": "tuple", "value": v3_elems});
        assert!(matches!(
            parse_stack_json(&v3_tuple),
            Err(CoreError::Protocol(_))
        ));

        // MAX_VM_TUPLE_NESTING levels accepted; one more rejected.
        let mut nested = serde_json::json!({"type": "num", "value": "1"});
        for _ in 0..MAX_VM_TUPLE_NESTING {
            nested = serde_json::json!({"type": "tuple", "value": [nested]});
        }
        assert!(parse_stack_json(&nested).is_ok());
        let too_nested = serde_json::json!({"type": "tuple", "value": [nested]});
        let err = parse_stack_json(&too_nested).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("nesting exceeds maximum depth")),
            "expected tuple nesting rejection, got {err:?}"
        );

        // Total items across nested tuples capped at MAX_VM_STACK_TOTAL_ITEMS:
        // 1 outer tuple + 8 inner tuples + 8*255 null leaves = 2049 > 2048.
        let inner = serde_json::json!({
            "type": "tuple",
            "value": vec![serde_json::json!({"type": "null"}); MAX_VM_TUPLE_LEN]
        });
        let too_many = serde_json::json!({
            "type": "tuple",
            "value": vec![inner; 8]
        });
        let err = parse_stack_json(&too_many).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("total item count exceeds maximum")),
            "expected total item count rejection, got {err:?}"
        );
    }

    #[test]
    fn encode_vm_stack_rejects_boc_depth_over_max() {
        // 512 cons cells fit exactly within MAX_BOC_DEPTH.
        let at_limit = vec![StackValue::Null; MAX_BOC_DEPTH];
        let boc = encode_vm_stack(&at_limit).unwrap();
        assert_eq!(decode_vm_stack(&boc).unwrap().len(), MAX_BOC_DEPTH);

        // 513 cons cells would produce a BOC deeper than MAX_BOC_DEPTH.
        let over_limit = vec![StackValue::Null; MAX_BOC_DEPTH + 1];
        assert!(matches!(
            encode_vm_stack(&over_limit),
            Err(CoreError::Protocol(_))
        ));

        // An embedded cell at MAX_BOC_DEPTH itself gains one cons edge when
        // encoded and must be rejected rather than yielding an undecodable BOC.
        let mut deep = Cell::new(&[], 0, Vec::new()).unwrap();
        for _ in 0..MAX_BOC_DEPTH {
            deep = Cell::new(&[], 0, vec![deep]).unwrap();
        }
        assert_eq!(usize::from(deep.depth()), MAX_BOC_DEPTH);
        let deep_boc = deep.to_boc();
        assert!(matches!(
            encode_vm_stack(&[StackValue::Cell(deep_boc)]),
            Err(CoreError::Protocol(_))
        ));
    }

    fn build_raw_exotic_pruned_boc() -> Vec<u8> {
        // Minimal valid PrunedBranch cell (level_mask=1, 288 bits, 0 refs).
        let mut data = vec![1u8, 1u8];
        data.extend_from_slice(&[0xaa; 32]);
        data.extend_from_slice(&0u16.to_be_bytes());
        let d1 = 0x08u8 | (1u8 << 5); // exotic=1, level_mask=1, refs=0
        let d2 = (data.len() + 288 / 8) as u8;
        let total = 2 + data.len();
        let mut out = Vec::new();
        out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
        out.push(0x41); // crc32c=1, size_bytes=1
        out.push(0x01); // offset_bytes=1
        out.push(1); // cells=1
        out.push(1); // roots=1
        out.push(0); // absent=0
        out.push(total as u8);
        out.push(0); // root=0
        out.push(d1);
        out.push(d2);
        out.extend_from_slice(&data);
        let crc = crate::ton::cell::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    #[test]
    fn tvm_method_id_and_parse_vectors() {
        assert_eq!(tvm_method_id("seqno"), 85_143);
        assert_eq!(tvm_method_id("get_wallet_data"), 97_026);
        assert_eq!(tvm_method_id("get_wallet_address"), 103_289);
        assert_eq!(tvm_method_id("get_jetton_data"), 106_029);
        assert_eq!(tvm_method_id("getPoolState"), 113_738);
        assert_eq!(tvm_method_id("getPqState"), 109_167);

        assert_eq!(parse_tvm_method_id("seqno").unwrap(), 85_143);
        assert_eq!(parse_tvm_method_id("0").unwrap(), 0);
        assert_eq!(parse_tvm_method_id("85143").unwrap(), 85_143);
        assert_eq!(parse_tvm_method_id("-1").unwrap(), -1);
        assert_eq!(
            parse_tvm_method_id(&i64::MIN.to_string()).unwrap(),
            i64::MIN
        );
        assert_eq!(
            parse_tvm_method_id(&i64::MAX.to_string()).unwrap(),
            i64::MAX
        );

        assert!(parse_tvm_method_id("").is_err());
        assert!(parse_tvm_method_id(&"a".repeat(257)).is_err());
        assert!(parse_tvm_method_id("get pool").is_err());
        assert!(parse_tvm_method_id("seqno\n").is_err());
        assert!(parse_tvm_method_id("seqno\t").is_err());
        assert!(parse_tvm_method_id("9223372036854775808").is_err());
        assert!(parse_tvm_method_id("-9223372036854775809").is_err());
        assert!(parse_tvm_method_id("café").is_err());
    }

    #[test]
    fn ton_int_signed_parts_normalizes_zero() {
        let z = TonInt::from_signed_parts(true, U256::ZERO);
        assert!(!z.is_negative());
        assert!(z.is_zero());
        assert_eq!(z.magnitude(), U256::ZERO);

        let neg = TonInt::from_signed_parts(true, U256::MAX);
        assert!(neg.is_negative());
        assert_eq!(neg.magnitude(), U256::MAX);
    }

    #[test]
    fn vm_stack_roundtrip_all_variants_and_boundaries() {
        // Empty stack.
        let empty_boc = encode_vm_stack(&[]).unwrap();
        assert_eq!(decode_vm_stack(&empty_boc).unwrap(), Vec::<StackValue>::new());

        let addr = TonAddress::parse_basechain("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c")
            .unwrap();
        let addr_boc = address_slice_boc(&addr);
        let sample_cell = CellBuilder::new()
            .store_uint_u64(0xdead_beef, 32)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let i64_min_minus_1 =
            TonInt::from_signed_parts(true, U256::from_u64(1u64 << 63).checked_add(U256::ONE).unwrap());
        let i64_max_plus_1 =
            TonInt::from_signed_parts(false, U256::from_u64(i64::MAX as u64).checked_add(U256::ONE).unwrap());
        let max_pos = TonInt::from_u256(U256::MAX);
        let max_neg = TonInt::from_signed_parts(true, U256::MAX);

        let stack = vec![
            StackValue::Null,
            StackValue::Bool(false),
            StackValue::Bool(true),
            StackValue::int_i64(0),
            StackValue::int_i64(i64::MIN),
            StackValue::int_i64(i64::MAX),
            StackValue::Int(i64_min_minus_1),
            StackValue::Int(i64_max_plus_1),
            StackValue::Int(max_pos),
            StackValue::Int(max_neg),
            StackValue::Cell(sample_cell.clone()),
            StackValue::Slice(addr_boc.clone()),
            StackValue::Tuple(vec![]),
            StackValue::Tuple(vec![StackValue::int_i64(1)]),
            StackValue::Tuple(vec![StackValue::int_i64(1), StackValue::int_i64(2)]),
            StackValue::Tuple(vec![
                StackValue::int_i64(1),
                StackValue::Null,
                StackValue::Slice(addr_boc.clone()),
            ]),
            StackValue::Tuple(vec![
                StackValue::int_i64(10),
                StackValue::Tuple(vec![
                    StackValue::int_i64(20),
                    StackValue::int_i64(30),
                ]),
                StackValue::int_i64(40),
                StackValue::Cell(sample_cell.clone()),
                StackValue::int_i64(-99),
            ]),
        ];

        let boc = encode_vm_stack(&stack).unwrap();
        let decoded = decode_vm_stack(&boc).unwrap();

        let expected = vec![
            StackValue::Null,
            StackValue::int_i64(0),
            StackValue::int_i64(-1),
            StackValue::int_i64(0),
            StackValue::int_i64(i64::MIN),
            StackValue::int_i64(i64::MAX),
            stack[6].clone(),
            stack[7].clone(),
            stack[8].clone(),
            stack[9].clone(),
            StackValue::Cell(sample_cell.clone()),
            StackValue::Slice(addr_boc.clone()),
            StackValue::Tuple(vec![]),
            StackValue::Tuple(vec![StackValue::int_i64(1)]),
            StackValue::Tuple(vec![StackValue::int_i64(1), StackValue::int_i64(2)]),
            StackValue::Tuple(vec![
                StackValue::int_i64(1),
                StackValue::Null,
                StackValue::Slice(addr_boc),
            ]),
            stack[16].clone(),
        ];
        assert_eq!(decoded, expected);

        // Verify exact byte alignment for vm_stk_int encoding: 0x02, 0x00/0x01, 32 bytes.
        let neg_one_max_boc = encode_vm_stack(&[StackValue::Int(TonInt::from_signed_parts(true, U256::MAX))]).unwrap();
        let parsed_root = Cell::from_boc(&neg_one_max_boc).unwrap();
        let mut br = CellBitReader::new(parsed_root[0].data(), parsed_root[0].bit_len());
        assert_eq!(br.read_u64_bits(24).unwrap(), 1);
        assert_eq!(br.read_u8().unwrap(), 0x02);
        assert_eq!(br.read_u64_bits(7).unwrap(), 0x00);
        assert!(br.read_bit().unwrap());
        let mut expected_bytes = [0u8; 32];
        expected_bytes[31] = 1;
        assert_eq!(br.read_bytes_32().unwrap(), expected_bytes);
        br.ensure_exhausted().unwrap();
    }

    #[test]
    fn vm_stack_decodes_unaligned_slice_and_builder() {
        let r0 = CellBuilder::new().store_uint_u64(0x11, 8).unwrap().build().unwrap();
        let r1 = CellBuilder::new().store_uint_u64(0x22, 8).unwrap().build().unwrap();
        let r2 = CellBuilder::new().store_uint_u64(0x33, 8).unwrap().build().unwrap();
        let r3 = CellBuilder::new().store_uint_u64(0x44, 8).unwrap().build().unwrap();

        let addr = TonAddress::parse_basechain("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c")
            .unwrap();
        let mut sb = CellBuilder::new();
        sb.store_uint_u64(0b101, 3).unwrap();
        sb.store_address(&addr).unwrap();
        sb.store_uint_u64(0b11, 2).unwrap();
        sb.store_ref(r0).unwrap();
        sb.store_ref(r1.clone()).unwrap();
        sb.store_ref(r2.clone()).unwrap();
        sb.store_ref(r3).unwrap();
        let backing = sb.build().unwrap();

        let nil = Cell::new(&[], 0, Vec::new()).unwrap();
        let mut b = CellBuilder::new();
        b.store_uint_u64(2, 24).unwrap();
        b.store_ref(
            CellBuilder::new()
                .store_ref(nil)
                .unwrap()
                .store_uint_u64(u64::from(VM_STK_BUILDER), 8)
                .unwrap()
                .store_ref(r1.clone())
                .unwrap()
                .build()
                .unwrap(),
        )
        .unwrap();
        b.store_uint_u64(u64::from(VM_STK_SLICE), 8).unwrap();
        b.store_uint_u64(3, 10).unwrap(); // st_bits = 3
        b.store_uint_u64(270, 10).unwrap(); // end_bits = 3 + 267
        b.store_uint_u64(1, 3).unwrap(); // st_ref = 1
        b.store_uint_u64(3, 3).unwrap(); // end_ref = 3 (refs r1, r2)
        b.store_ref(backing).unwrap();
        let boc = b.build().unwrap().to_boc();

        let decoded = decode_vm_stack(&boc).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], StackValue::Cell(r1.to_boc()));
        match &decoded[1] {
            StackValue::Slice(slice_boc) => {
                let slice_cell = Cell::from_boc(slice_boc).unwrap().pop().unwrap();
                assert_eq!(slice_cell.bit_len(), 267);
                assert_eq!(slice_cell.parse_basechain_address_slice().unwrap(), addr);
                assert_eq!(slice_cell.refs().len(), 2);
                assert_eq!(slice_cell.refs()[0], r1);
                assert_eq!(slice_cell.refs()[1], r2);
            }
            other => panic!("expected slice, got {other:?}"),
        }
    }

    #[test]
    fn vm_stack_rejects_nan_cont_minus_2_256_exotic_trailing_and_bounds() {
        let nil = Cell::new(&[], 0, Vec::new()).unwrap();

        // -2^256 overflows TonInt.
        let neg_2_256 = CellBuilder::new()
            .store_uint_u64(1, 24)
            .unwrap()
            .store_ref(nil.clone())
            .unwrap()
            .store_uint_u64(0x02, 8)
            .unwrap()
            .store_uint_u64(0x00, 7)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .store_bytes(&[0u8; 32])
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        assert!(matches!(decode_vm_stack(&neg_2_256), Err(CoreError::Protocol(_))));

        // vm_stk_nan#02ff rejected.
        let nan_boc = CellBuilder::new()
            .store_uint_u64(1, 24)
            .unwrap()
            .store_ref(nil.clone())
            .unwrap()
            .store_uint_u64(0x02, 8)
            .unwrap()
            .store_uint_u64(0xff, 8)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        assert!(matches!(decode_vm_stack(&nan_boc), Err(CoreError::Protocol(_))));

        // vm_stk_cont#06 rejected.
        let cont_boc = CellBuilder::new()
            .store_uint_u64(1, 24)
            .unwrap()
            .store_ref(nil.clone())
            .unwrap()
            .store_uint_u64(u64::from(VM_STK_CONT), 8)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        assert!(matches!(decode_vm_stack(&cont_boc), Err(CoreError::Protocol(_))));

        // Exotic pruned branch cell rejected.
        let exotic_boc = build_raw_exotic_pruned_boc();
        assert!(matches!(decode_vm_stack(&exotic_boc), Err(CoreError::Protocol(_))));

        // Trailing bit on empty stack rejected.
        let trailing_empty = CellBuilder::new()
            .store_uint_u64(0, 24)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        assert!(matches!(decode_vm_stack(&trailing_empty), Err(CoreError::Protocol(_))));

        // Non-empty nil cell rejected.
        let bad_nil = CellBuilder::new().store_bit(false).unwrap().build().unwrap();
        let bad_nil_stack = CellBuilder::new()
            .store_uint_u64(1, 24)
            .unwrap()
            .store_ref(bad_nil)
            .unwrap()
            .store_uint_u64(u64::from(VM_STK_NULL), 8)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        assert!(matches!(decode_vm_stack(&bad_nil_stack), Err(CoreError::Protocol(_))));

        // Depth > MAX_VM_STACK_DEPTH rejected.
        let too_deep = vec![StackValue::Null; MAX_VM_STACK_DEPTH + 1];
        assert!(encode_vm_stack(&too_deep).is_err());

        // Tuple len > MAX_VM_TUPLE_LEN rejected.
        let huge_tuple = vec![StackValue::Tuple(vec![StackValue::Null; MAX_VM_TUPLE_LEN + 1])];
        assert!(encode_vm_stack(&huge_tuple).is_err());

        // Tuple nesting > MAX_VM_TUPLE_NESTING rejected.
        let mut nested = StackValue::int_i64(1);
        for _ in 0..(MAX_VM_TUPLE_NESTING + 1) {
            nested = StackValue::Tuple(vec![nested]);
        }
        assert!(encode_vm_stack(&[nested]).is_err());

        // Total items > MAX_VM_STACK_TOTAL_ITEMS rejected.
        let many_tuples: Vec<StackValue> = (0..10)
            .map(|_| StackValue::Tuple(vec![StackValue::Null; 210]))
            .collect();
        assert!(encode_vm_stack(&many_tuples).is_err());

        // Out-of-bounds slice end_bits rejected.
        let bad_slice = CellBuilder::new()
            .store_uint_u64(1, 24)
            .unwrap()
            .store_ref(nil)
            .unwrap()
            .store_uint_u64(u64::from(VM_STK_SLICE), 8)
            .unwrap()
            .store_uint_u64(0, 10)
            .unwrap()
            .store_uint_u64(1, 10)
            .unwrap()
            .store_uint_u64(0, 3)
            .unwrap()
            .store_uint_u64(0, 3)
            .unwrap()
            .store_ref(Cell::new(&[], 0, Vec::new()).unwrap())
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        assert!(matches!(decode_vm_stack(&bad_slice), Err(CoreError::Protocol(_))));
    }

    #[test]
    fn vm_stack_aegis_and_tep74_getter_roundtrip_and_json_encoding() {
        let addr = TonAddress::parse_basechain("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c")
            .unwrap();
        let addr_boc = address_slice_boc(&addr);
        let pool_stack = vec![
            StackValue::int(0),
            StackValue::int_i64(0),
            StackValue::int_i64(0),
            StackValue::int(1_000),
            StackValue::int(2_000),
            StackValue::int(300),
            StackValue::int(400),
            StackValue::int(50),
            StackValue::int(0),
            StackValue::int(5_000),
            StackValue::int(6_000),
            StackValue::int(70),
            StackValue::int(80),
        ];
        let pool_boc = encode_vm_stack(&pool_stack).unwrap();
        let decoded_pool = decode_pool_state(&decode_vm_stack(&pool_boc).unwrap()).unwrap();
        assert_eq!(decoded_pool.s_total, 1_000);
        assert_eq!(decoded_pool.c_shares, 6_000);

        let tep74_wallet_stack = vec![
            StackValue::int(123_456),
            StackValue::Slice(addr_boc.clone()),
            StackValue::Slice(addr_boc.clone()),
            StackValue::Cell(addr_boc.clone()),
        ];
        let decoded_wallet = decode_vm_stack(&encode_vm_stack(&tep74_wallet_stack).unwrap()).unwrap();
        assert_eq!(decoded_wallet, tep74_wallet_stack);

        let b64 = base64::engine::general_purpose::STANDARD.encode(&addr_boc);
        assert_eq!(
            StackValue::Cell(addr_boc.clone()).to_request_json(),
            serde_json::json!(["tvm.Cell", b64])
        );
        assert_eq!(
            StackValue::Slice(addr_boc.clone()).to_request_json(),
            serde_json::json!(["tvm.Slice", b64])
        );
        assert_eq!(
            StackValue::Cell(addr_boc.clone()).to_v3_request_json(),
            serde_json::json!({"type": "cell", "value": b64})
        );
        assert_eq!(
            StackValue::Slice(addr_boc).to_v3_request_json(),
            serde_json::json!({"type": "slice", "value": b64})
        );
        assert_eq!(
            StackValue::Bool(true).to_v3_request_json(),
            serde_json::json!({"type": "num", "value": "-1"})
        );
        assert_eq!(
            StackValue::Null.to_v3_request_json(),
            serde_json::json!({"type": "null"})
        );
    }

    fn build_raw_boc_with_roots(
        cells: &[(u8, u8, &[u8], &[usize])],
        roots: &[usize],
    ) -> Vec<u8> {
        let size_bytes = 1usize;
        let mut total_cell_size = 0usize;
        for &(_, _, data, refs) in cells {
            total_cell_size += 2 + data.len() + refs.len() * size_bytes;
        }
        let offset_bytes = if total_cell_size <= u8::MAX as usize { 1 } else { 2 };
        let mut out = Vec::new();
        out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
        out.push(0x41); // crc32c=1, size_bytes=1
        out.push(offset_bytes as u8);
        out.push(cells.len() as u8);
        out.push(roots.len() as u8);
        out.push(0); // absent
        push_be_var(&mut out, total_cell_size, offset_bytes);
        for &root in roots {
            out.push(root as u8);
        }
        for &(d1, d2, data, refs) in cells {
            out.push(d1);
            out.push(d2);
            out.extend_from_slice(data);
            for &r in refs {
                out.push(r as u8);
            }
        }
        let crc = crc32c_fast(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    fn build_raw_boc(cells: &[(u8, u8, &[u8], &[usize])]) -> Vec<u8> {
        build_raw_boc_with_roots(cells, &[0])
    }

    #[test]
    fn multi_root_boc_rejected_by_stack_decoders() {
        let multi_root_boc = build_raw_boc_with_roots(
            &[(0x00, 0x00, &[], &[]), (0x00, 0x00, &[], &[])],
            &[0, 1],
        );

        // Address slice decoder enforces a single root.
        let err = decode_position_state(&[
            StackValue::bool(true),
            StackValue::Slice(multi_root_boc.clone()),
        ])
        .unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("exactly 1 root")),
            "expected multi-root rejection, got {err:?}"
        );

        // Full VM stack decoder also enforces a single root.
        let err = decode_vm_stack(&multi_root_boc).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("exactly 1 root")),
            "expected multi-root rejection, got {err:?}"
        );
    }

    fn make_library_data(fill: u8) -> Vec<u8> {
        let mut data = Vec::with_capacity(33);
        data.push(0x02);
        data.extend_from_slice(&[fill; 32]);
        data
    }

    fn make_single_item_vm_stack_header(depth: u32, tag: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(4);
        out.extend_from_slice(&depth.to_be_bytes()[1..4]);
        out.push(tag);
        out
    }

    #[test]
    fn vm_stack_allows_library_in_cell_and_builder_preserving_hash0() {
        let lib_data = make_library_data(0x5a);
        let lib_boc = build_raw_boc(&[(0x08, 66, &lib_data, &[])]);
        let lib_proof = ProofCell::from_boc(&lib_boc).unwrap().pop().unwrap();
        let expected_lib_hash = lib_proof.hash(0);

        // 1. vm_stk_cell with a Library root cell.
        let cell_hdr = make_single_item_vm_stack_header(1, VM_STK_CELL);
        let stack_lib_cell = build_raw_boc(&[
            (0x02, 8, &cell_hdr, &[1, 2]),
            (0x00, 0, &[], &[]),
            (0x08, 66, &lib_data, &[]),
        ]);
        let decoded = decode_vm_stack(&stack_lib_cell).unwrap();
        assert_eq!(decoded.len(), 1);
        match &decoded[0] {
            StackValue::Cell(boc) => {
                let parsed = ProofCell::from_boc(boc).unwrap();
                assert_eq!(parsed.len(), 1);
                assert_eq!(parsed[0].cell_type(), CellType::Library);
                assert_eq!(parsed[0].hash(0), expected_lib_hash);
            }
            other => panic!("expected StackValue::Cell, got {other:?}"),
        }

        // 2. vm_stk_cell with an Ordinary root referencing a Library child (and shared DAG).
        let ordinary_parent_boc = build_raw_boc(&[
            (0x02, 2, &[0xab], &[1, 2]),
            (0x01, 2, &[0xcd], &[2]),
            (0x08, 66, &lib_data, &[]),
        ]);
        let expected_parent = ProofCell::from_boc(&ordinary_parent_boc).unwrap().pop().unwrap();
        let stack_ordinary_with_lib = build_raw_boc(&[
            (0x02, 8, &cell_hdr, &[1, 2]),
            (0x00, 0, &[], &[]),
            (0x02, 2, &[0xab], &[3, 4]),
            (0x01, 2, &[0xcd], &[4]),
            (0x08, 66, &lib_data, &[]),
        ]);
        let decoded_parent = decode_vm_stack(&stack_ordinary_with_lib).unwrap();
        assert_eq!(decoded_parent.len(), 1);
        match &decoded_parent[0] {
            StackValue::Cell(boc) => {
                assert_eq!(boc, &ordinary_parent_boc);
                let parsed = ProofCell::from_boc(boc).unwrap();
                assert_eq!(parsed.len(), 1);
                assert_eq!(parsed[0].cell_type(), CellType::Ordinary);
                assert_eq!(parsed[0].hash(0), expected_parent.hash(0));
                assert_eq!(parsed[0].refs().len(), 2);
                assert_eq!(parsed[0].refs()[0].refs()[0].cell_type(), CellType::Library);
                assert_eq!(parsed[0].refs()[0].refs()[0].hash(0), expected_lib_hash);
                assert_eq!(parsed[0].refs()[1].cell_type(), CellType::Library);
                assert_eq!(parsed[0].refs()[1].hash(0), expected_lib_hash);
            }
            other => panic!("expected StackValue::Cell, got {other:?}"),
        }

        // 3. vm_stk_builder with a Library root cell.
        let builder_hdr = make_single_item_vm_stack_header(1, VM_STK_BUILDER);
        let stack_lib_builder = build_raw_boc(&[
            (0x02, 8, &builder_hdr, &[1, 2]),
            (0x00, 0, &[], &[]),
            (0x08, 66, &lib_data, &[]),
        ]);
        let decoded_builder = decode_vm_stack(&stack_lib_builder).unwrap();
        assert_eq!(decoded_builder.len(), 1);
        match &decoded_builder[0] {
            StackValue::Cell(boc) => {
                let parsed = ProofCell::from_boc(boc).unwrap();
                assert_eq!(parsed[0].cell_type(), CellType::Library);
                assert_eq!(parsed[0].hash(0), expected_lib_hash);
            }
            other => panic!("expected StackValue::Cell, got {other:?}"),
        }
    }

    #[test]
    fn vm_stack_rejects_other_exotic_in_cell_and_library_in_slice_or_cons() {
        let cell_hdr = make_single_item_vm_stack_header(1, VM_STK_CELL);
        let lib_data = make_library_data(0x77);

        // PrunedBranch inside vm_stk_cell rejected.
        let mut pruned_data = vec![1u8, 1u8];
        pruned_data.extend_from_slice(&[0xaa; 32]);
        pruned_data.extend_from_slice(&0u16.to_be_bytes());
        let stack_pruned = build_raw_boc(&[
            (0x02, 8, &cell_hdr, &[1, 2]),
            (0x00, 0, &[], &[]),
            (0x08 | (1u8 << 5), 72, &pruned_data, &[]),
        ]);
        assert!(matches!(decode_vm_stack(&stack_pruned), Err(CoreError::Protocol(_))));

        // Ordinary referencing PrunedBranch inside vm_stk_cell rejected.
        let stack_ordinary_pruned = build_raw_boc(&[
            (0x02, 8, &cell_hdr, &[1, 2]),
            (0x00, 0, &[], &[]),
            (0x01 | (1u8 << 5), 2, &[0x12], &[3]),
            (0x08 | (1u8 << 5), 72, &pruned_data, &[]),
        ]);
        assert!(matches!(
            decode_vm_stack(&stack_ordinary_pruned),
            Err(CoreError::Protocol(_))
        ));

        // MerkleProof inside vm_stk_cell rejected.
        let child_a = CellBuilder::new().store_uint_u64(0x11, 8).unwrap().build().unwrap();
        let child_b = CellBuilder::new().store_uint_u64(0x22, 8).unwrap().build().unwrap();
        let mut mp_data = Vec::with_capacity(35);
        mp_data.push(0x03);
        mp_data.extend_from_slice(&child_a.hash());
        mp_data.extend_from_slice(&child_a.depth().to_be_bytes());
        let stack_merkle_proof = build_raw_boc(&[
            (0x02, 8, &cell_hdr, &[1, 2]),
            (0x00, 0, &[], &[]),
            (0x08 | 0x01, 70, &mp_data, &[3]),
            (0x00, 2, child_a.data(), &[]),
        ]);
        assert!(matches!(
            decode_vm_stack(&stack_merkle_proof),
            Err(CoreError::Protocol(_))
        ));

        // MerkleUpdate inside vm_stk_cell rejected.
        let mut mu_data = Vec::with_capacity(69);
        mu_data.push(0x04);
        mu_data.extend_from_slice(&child_a.hash());
        mu_data.extend_from_slice(&child_b.hash());
        mu_data.extend_from_slice(&child_a.depth().to_be_bytes());
        mu_data.extend_from_slice(&child_b.depth().to_be_bytes());
        let stack_merkle_update = build_raw_boc(&[
            (0x02, 8, &cell_hdr, &[1, 2]),
            (0x00, 0, &[], &[]),
            (0x08 | 0x02, 138, &mu_data, &[3, 4]),
            (0x00, 2, child_a.data(), &[]),
            (0x00, 2, child_b.data(), &[]),
        ]);
        assert!(matches!(
            decode_vm_stack(&stack_merkle_update),
            Err(CoreError::Protocol(_))
        ));

        // Library on vm_stk_slice rejected.
        let slice_b = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(1, 24).unwrap();
            b.store_uint_u64(u64::from(VM_STK_SLICE), 8).unwrap();
            b.store_uint_u64(0, 10).unwrap();
            b.store_uint_u64(264, 10).unwrap();
            b.store_uint_u64(0, 3).unwrap();
            b.store_uint_u64(0, 3).unwrap();
            b.build().unwrap()
        };
        let slice_d2 = (slice_b.data().len() + slice_b.bit_len() / 8) as u8;
        let stack_lib_slice = build_raw_boc(&[
            (0x02, slice_d2, slice_b.data(), &[1, 2]),
            (0x00, 0, &[], &[]),
            (0x08, 66, &lib_data, &[]),
        ]);
        assert!(matches!(
            decode_vm_stack(&stack_lib_slice),
            Err(CoreError::Protocol(_))
        ));

        // Library child under vm_stk_slice rejected.
        let slice_ref_b = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(1, 24).unwrap();
            b.store_uint_u64(u64::from(VM_STK_SLICE), 8).unwrap();
            b.store_uint_u64(0, 10).unwrap();
            b.store_uint_u64(8, 10).unwrap();
            b.store_uint_u64(0, 3).unwrap();
            b.store_uint_u64(1, 3).unwrap();
            b.build().unwrap()
        };
        let slice_ref_d2 = (slice_ref_b.data().len() + slice_ref_b.bit_len() / 8) as u8;
        let stack_lib_slice_child = build_raw_boc(&[
            (0x02, slice_ref_d2, slice_ref_b.data(), &[1, 2]),
            (0x00, 0, &[], &[]),
            (0x01, 2, &[0x99], &[3]),
            (0x08, 66, &lib_data, &[]),
        ]);
        assert!(matches!(
            decode_vm_stack(&stack_lib_slice_child),
            Err(CoreError::Protocol(_))
        ));

        // Library on vm_stk_cons structural rest ref rejected.
        let null_hdr = make_single_item_vm_stack_header(1, VM_STK_NULL);
        let stack_lib_cons = build_raw_boc(&[
            (0x01, 8, &null_hdr, &[1]),
            (0x08, 66, &lib_data, &[]),
        ]);
        assert!(matches!(
            decode_vm_stack(&stack_lib_cons),
            Err(CoreError::Protocol(_))
        ));
    }

    #[test]
    fn decodes_get_risk_params_13_tuple_strictly() {
        let valid = vec![
            StackValue::int(9),
            StackValue::int(6),
            StackValue::int(0),
            StackValue::int(1),
            StackValue::int(760_000_000_000_000_000),
            StackValue::int(1_060_000_000_000_000_000),
            StackValue::int(1_000_000_000_000_000_000),
            StackValue::int(1_050_000_000_000_000_000),
            StackValue::int(3_000_000_000_000_000_000),
            StackValue::int(1_000_000_000_000_000),
            StackValue::int(50_000_000_000_000_000),
            StackValue::int(10_000),
            StackValue::int(86_400),
        ];
        let params = decode_risk_params(&valid).unwrap();
        assert_eq!(params.col_decimals, 9);
        assert_eq!(params.loan_decimals, 6);
        assert_eq!(params.col_feed_id, 0);
        assert_eq!(params.loan_feed_id, 1);
        assert_eq!(params.lltv_wad, 760_000_000_000_000_000);
        assert_eq!(params.hf_target_wad, 1_060_000_000_000_000_000);
        assert_eq!(params.hf_crit_wad, 1_000_000_000_000_000_000);
        assert_eq!(params.lif_min_wad, 1_050_000_000_000_000_000);
        assert_eq!(params.lif_max_wad, 3_000_000_000_000_000_000);
        assert_eq!(params.epsilon_wad, 1_000_000_000_000_000);
        assert_eq!(params.phi_liq_wad, 50_000_000_000_000_000);
        assert_eq!(params.dust_loan_units, 10_000);
        assert_eq!(params.t_lock_sec, 86_400);

        // Wrong tuple length / trailing items rejected.
        assert!(decode_risk_params(&valid[..12]).is_err());
        let mut trailing = valid.clone();
        trailing.push(StackValue::int(1));
        assert!(decode_risk_params(&trailing).is_err());

        // Overflowing field widths rejected.
        let mut bad_u8 = valid.clone();
        bad_u8[0] = StackValue::int(256);
        assert!(decode_risk_params(&bad_u8).is_err());
        let mut bad_u16 = valid.clone();
        bad_u16[2] = StackValue::int(u16::MAX as u128 + 1);
        assert!(decode_risk_params(&bad_u16).is_err());
        let mut bad_u128 = valid.clone();
        bad_u128[4] = StackValue::Int(TonInt::parse(
            "340282366920938463463374607431768211456",
        ).unwrap());
        assert!(decode_risk_params(&bad_u128).is_err());
        let mut bad_u32 = valid;
        bad_u32[12] = StackValue::int(u32::MAX as u128 + 1);
        assert!(decode_risk_params(&bad_u32).is_err());
    }
}
