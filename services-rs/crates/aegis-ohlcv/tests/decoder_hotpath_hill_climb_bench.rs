//! Frozen hill-climbing benchmark + guardrail harness for the TLB swap
//! decoder hot path (`decode_swap_tlb_transaction` in `decoder.rs`).
//!
//! Run explicitly with:
//!   RUSTFLAGS="-D warnings" cargo test --release --locked --manifest-path services-rs/Cargo.toml \
//!     -p aegis-ohlcv --test decoder_hotpath_hill_climb_bench -- --ignored --test-threads=1 --nocapture
//!
//! The single entry point is `#[ignore]` so normal offline CI does not run the
//! benchmark. This file is FROZEN at Exp #0; do not edit it during the
//! hill-climbing loop.

#![allow(dead_code)]

use std::collections::HashMap;
use std::hint::black_box;
use std::time::Instant;

use aegis_core::ton::boc_proof::ProofCell;
use aegis_core::ton::cell::{crc32c, CellBuilder};
use aegis_core::ton::tlb_tx::{
    verify_and_parse_transaction_list, ParsedTlbActionPhase, ParsedTlbComputePhase,
    ParsedTlbMessage, ParsedTlbTransaction,
};
use aegis_core::TonAddress;
use aegis_ohlcv::decoder::{
    decode_swap_tlb_transaction, DecodeError, DecodedSwap, OP_STONFI_PAYMENT_REQUEST_V1,
    OP_STONFI_PAY_TO_V2, OP_STONFI_SWAP_V1, OP_STONFI_SWAP_V2, STONFI_SUCCESS_EXIT_CODE,
};
use aegis_ohlcv::pools::{pool_by_market_id, OhlcvPoolConfig, RouterVersion};

// ============================================================================
// Benchmark configuration
// ============================================================================

/// Iteration count calibrated so one measured repeat is ~175 ms and the full
/// 2 warmup + 7 measured run finishes in ~1-2 s.
const ITERS: usize = 4096;
const WARMUPS: usize = 2;
const REPEATS: usize = 7;

/// Expected per-iteration outcome counts (verified from real return values).
const EXPECTED_SWAPS: usize = 9;
const EXPECTED_REJECTED: usize = 3;
const EXPECTED_NON_SUCCESS_EXIT_CODE: usize = 3;
const EXPECTED_IGNORED_NOT_SWAP: usize = 4;
const EXPECTED_MALFORMED: usize = 6;

/// Batch layout in the parsed transaction list (plans order 0..16):
/// 0..8 = STON.fi v2 swaps/refunds, 10..14 = v1 swaps/refund,
/// 8,9,14,15 = non-swap transactions.
const V2_INDICES: [usize; 8] = [0, 1, 2, 3, 4, 5, 6, 7];
const V1_INDICES: [usize; 4] = [10, 11, 12, 13];
const NON_SWAP_INDICES: [usize; 4] = [8, 9, 14, 15];
const TOTAL_RESULTS: usize = 22;

/// Canonical SHA-256 golden digests pinned at Exp #0 (after two identical
/// Exp #0 runs). The harness is frozen once these are pinned.
const EXPECTED_DIGEST_V1_TLB: &str =
    "b27879daa32f55645acd13ecc8f9268bf8fff0378eb5e8fa407a125b92d42a69";
const EXPECTED_DIGEST_V2_TLB: &str =
    "3f497e9459925d3f358f97b4339b13e3706ff7d4e600a442532f56cde8443a7d";
const EXPECTED_DIGEST_REJECT_TRACE: &str =
    "7b5ac8ec1d603b6de1585708adbd56a53db5eb976241427923a973e3e053536f";

// ============================================================================
// Deterministic test-local SHA-256 (no external dependencies)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = self.h[0];
        let mut b = self.h[1];
        let mut c = self.h[2];
        let mut d = self.h[3];
        let mut e = self.h[4];
        let mut f = self.h[5];
        let mut g = self.h[6];
        let mut h = self.h[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0u8]);
        }
        let mut len_block = [0u8; 8];
        len_block.copy_from_slice(&bit_len.to_be_bytes());
        self.update(&len_block);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn assert_sha256_vectors() {
    let mut h = Sha256State::new();
    h.update(b"abc");
    assert_eq!(
        hex::encode(h.finalize()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let mut h = Sha256State::new();
    h.update(b"a");
    h.update(b"bc");
    assert_eq!(
        hex::encode(h.finalize()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

// ============================================================================
// Canonical digest serialization
// ============================================================================

struct DigestWriter {
    hasher: Sha256State,
}

impl DigestWriter {
    fn new(domain: &str) -> Self {
        let mut writer = Self {
            hasher: Sha256State::new(),
        };
        writer.str(domain);
        writer
    }

    fn u8(&mut self, value: u8) {
        self.hasher.update(&[value]);
    }

    fn bool(&mut self, value: bool) {
        self.u8(u8::from(value));
    }

    fn u32_le(&mut self, value: u32) {
        self.hasher.update(&value.to_le_bytes());
    }

    fn u64_le(&mut self, value: u64) {
        self.hasher.update(&value.to_le_bytes());
    }

    fn u128_le(&mut self, value: u128) {
        self.hasher.update(&value.to_le_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        self.u32_le(value.len() as u32);
        self.hasher.update(value);
    }

    fn str(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    fn error(&mut self, err: &DecodeError) {
        let tag: u8 = match err {
            DecodeError::NotSwap => 0,
            DecodeError::MissingBody => 1,
            DecodeError::InvalidBodyHex => 2,
            DecodeError::InvalidBoc(_) => 3,
            DecodeError::MalformedBody(_) => 4,
            DecodeError::MissingInMsg => 5,
            DecodeError::FailedTransaction => 6,
            DecodeError::Aborted => 7,
            DecodeError::Bounced => 8,
            DecodeError::ComputePhaseFailed => 9,
            DecodeError::ActionPhaseFailed => 10,
            DecodeError::MissingPaymentOut => 11,
            DecodeError::MultiplePaymentOuts => 12,
            DecodeError::NonSuccessExitCode { .. } => 13,
            DecodeError::ZeroAmount => 14,
            DecodeError::AmbiguousDirection => 15,
            DecodeError::DirectionMismatch => 16,
            DecodeError::BelowMinOut { .. } => 17,
            DecodeError::Dust => 18,
            DecodeError::NonFinitePrice => 19,
            DecodeError::InvalidHash => 20,
            DecodeError::InvalidTime => 21,
            DecodeError::MarketMismatch => 22,
            DecodeError::Overflow => 23,
        };
        self.u8(tag);
        self.str(err.code());
        match err {
            DecodeError::InvalidBoc(msg) => self.str(msg),
            DecodeError::MalformedBody(msg) => self.str(msg),
            DecodeError::NonSuccessExitCode { exit_code } => self.u32_le(*exit_code),
            DecodeError::BelowMinOut { min_out, output } => {
                self.u128_le(*min_out);
                self.u128_le(*output);
            }
            _ => {}
        }
    }

    fn result(&mut self, result: &Result<DecodedSwap, DecodeError>) {
        match result {
            Ok(swap) => {
                self.u8(1);
                self.u8(swap.market_id);
                self.u64_le(swap.lt);
                self.str(&swap.tx_hash);
                self.u64_le(swap.utime);
                self.u128_le(swap.base_units);
                self.u128_le(swap.quote_units);
                self.u64_le(swap.price.to_bits());
                self.u64_le(swap.volume_quote.to_bits());
                self.bool(swap.is_buy);
            }
            Err(err) => {
                self.u8(0);
                self.error(err);
            }
        }
    }

    fn finish(self) -> [u8; 32] {
        self.hasher.finalize()
    }
}

fn digest_results(domain: &str, results: &[Result<DecodedSwap, DecodeError>]) -> [u8; 32] {
    let mut writer = DigestWriter::new(domain);
    writer.u32_le(results.len() as u32);
    for result in results {
        writer.result(result);
    }
    writer.finish()
}

struct Digests {
    v1: String,
    v2: String,
    reject: String,
}

fn compute_digests(results: &[Result<DecodedSwap, DecodeError>]) -> Digests {
    // Layout: 0..8 = v2 group, 8..12 = v1 group, 12..16 = non-swap batch,
    // 16..22 = malformed cases.
    assert_eq!(results.len(), TOTAL_RESULTS);
    Digests {
        v1: hex::encode(digest_results("DEC_V1_TLB", &results[8..12])),
        v2: hex::encode(digest_results("DEC_V2_TLB", &results[0..8])),
        reject: hex::encode(digest_results("DEC_REJECT_TRACE", &results[12..22])),
    }
}

fn assert_pinned_digests(tag: &str, digests: &Digests) {
    println!(
        "DIGESTS {tag}: DEC_V1_TLB={} DEC_V2_TLB={} DEC_REJECT_TRACE={}",
        digests.v1, digests.v2, digests.reject
    );
    assert_eq!(
        digests.v1, EXPECTED_DIGEST_V1_TLB,
        "DEC_V1_TLB golden digest mismatch"
    );
    assert_eq!(
        digests.v2, EXPECTED_DIGEST_V2_TLB,
        "DEC_V2_TLB golden digest mismatch"
    );
    assert_eq!(
        digests.reject, EXPECTED_DIGEST_REJECT_TRACE,
        "DEC_REJECT_TRACE golden digest mismatch"
    );
}

fn assert_same_digests(actual: &Digests, expected: &Digests) {
    assert_eq!(actual.v1, expected.v1, "DEC_V1_TLB last-output mismatch");
    assert_eq!(actual.v2, expected.v2, "DEC_V2_TLB last-output mismatch");
    assert_eq!(
        actual.reject, expected.reject,
        "DEC_REJECT_TRACE last-output mismatch"
    );
}

// ============================================================================
// Deterministic TL-B cell / BOC fixture builder (mirrors Stage C fixtures)
// ============================================================================

#[derive(Clone)]
struct Tb {
    data: Vec<u8>,
    bit_len: usize,
}

impl Tb {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            bit_len: 0,
        }
    }

    fn store_bit(&mut self, bit: bool) {
        assert!(self.bit_len < 1023, "cell exceeds 1023 bits in fixture builder");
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
        assert!(bits <= 128);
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
        let bytes_needed = if amount == 0 {
            0
        } else {
            (128 - amount.leading_zeros() as usize).div_ceil(8)
        };
        assert!(bytes_needed <= 15);
        self.store_uint(bytes_needed as u128, 4);
        if bytes_needed > 0 {
            self.store_uint(amount, bytes_needed * 8);
        }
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

    fn store_address(&mut self, address: &TonAddress) {
        self.store_uint(2, 2);
        self.store_bit(false);
        self.store_uint(address.workchain as u8 as u128, 8);
        self.store_bytes(&address.hash);
    }

    fn store_tb(&mut self, other: &Tb) {
        for i in 0..other.bit_len {
            let byte = other.data[i / 8];
            self.store_bit(((byte >> (7 - (i % 8))) & 1) != 0);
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
        assert!(d2 <= 0xff);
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

fn bit_width(n: usize) -> usize {
    if n == 0 {
        0
    } else {
        (usize::BITS - n.leading_zeros()) as usize
    }
}

fn push_be(out: &mut Vec<u8>, value: usize, bytes: usize) {
    for i in (0..bytes).rev() {
        out.push(((value >> (i * 8)) & 0xff) as u8);
    }
}

fn encode_boc(nodes: &[RawNode], roots: &[usize], has_crc: bool, has_idx: bool) -> Vec<u8> {
    assert!(!nodes.is_empty());
    assert!(!roots.is_empty());
    let size_bytes = if nodes.len() <= 0xff {
        1
    } else if nodes.len() <= 0xffff {
        2
    } else if nodes.len() <= 0xff_ffff {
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
        let crc = crc32c(&out);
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

    fn add_ordinary(&mut self, tb: Tb, refs: &[usize]) -> usize {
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

    fn add_raw_exotic(
        &mut self,
        level_mask: u8,
        data: Vec<u8>,
        bit_len: usize,
        refs: &[usize],
    ) -> usize {
        self.push(RawNode {
            level_mask,
            exotic: true,
            has_hashes: false,
            data,
            bit_len,
            refs: refs.to_vec(),
        })
    }

    fn add_library(&mut self, hash: [u8; 32]) -> usize {
        let mut data = vec![2u8];
        data.extend_from_slice(&hash);
        self.add_raw_exotic(0, data, 264, &[])
    }

    fn info(&self, idx: usize) -> ([u8; 32], u16, u8) {
        let boc = encode_subgraph(&self.nodes, &[idx], false);
        let roots = ProofCell::from_boc(&boc).expect("fixture graph should parse");
        let cell = &roots[0];
        (cell.hash(0), cell.depth(0), cell.level_mask().0)
    }
}

// ============================================================================
// Stage C transaction batch fixture (9 swaps, 3 refunds, 4 non-swaps)
// ============================================================================

const V2_REFUND_EXIT_CODE: u32 = 0x3960_3190;
const V1_REFUND_EXIT_CODE: u32 = 0x5ffe_1295;

fn tiny_addr(byte: u8) -> TonAddress {
    TonAddress::new(0, [byte; 32])
}

#[derive(Clone, Debug)]
enum TxPlan {
    V2Swap {
        market_id: u8,
        left_amount: u128,
        right_amount: u128,
        amount0_out: u128,
        amount1_out: u128,
        min_out: u128,
    },
    V2Refund {
        market_id: u8,
        left_amount: u128,
        right_amount: u128,
        amount0_out: u128,
        amount1_out: u128,
        min_out: u128,
    },
    V2NonSwap {
        market_id: u8,
    },
    V1Swap {
        jetton_amount: u128,
        amount0_out: u128,
        amount1_out: u128,
        min_out: u128,
    },
    V1Refund {
        jetton_amount: u128,
        amount0_out: u128,
        amount1_out: u128,
        min_out: u128,
    },
    V1NonSwap,
}

impl TxPlan {
    fn market_id(&self) -> u8 {
        match self {
            TxPlan::V2Swap { market_id, .. }
            | TxPlan::V2Refund { market_id, .. }
            | TxPlan::V2NonSwap { market_id } => *market_id,
            TxPlan::V1Swap { .. } | TxPlan::V1Refund { .. } | TxPlan::V1NonSwap => 4,
        }
    }
}

fn v2_swap_body(
    g: &mut Graph,
    query_id: u64,
    left_amount: u128,
    right_amount: u128,
    min_out: u128,
) -> (Tb, Vec<usize>) {
    let receiver = tiny_addr(0x22);
    let mut sw = Tb::new();
    sw.store_grams(min_out);
    sw.store_address(&receiver);
    sw.store_grams(100);
    sw.store_bit(false);
    sw.store_grams(0);
    sw.store_bit(false);
    sw.store_uint(0, 16);
    sw.store_address(&receiver);
    let swap_body = g.add_ordinary(sw, &[]);

    let mut dex = Tb::new();
    dex.store_uint(0, 32);
    dex.store_address(&tiny_addr(0x11));
    dex.store_address(&tiny_addr(0x12));
    dex.store_address(&tiny_addr(0x13));
    dex.store_u64(1_700_000_100, 64);
    let dex_idx = g.add_ordinary(dex, &[swap_body]);

    let mut root = Tb::new();
    root.store_uint(OP_STONFI_SWAP_V2 as u128, 32);
    root.store_u64(query_id, 64);
    root.store_address(&tiny_addr(0x21));
    root.store_grams(left_amount);
    root.store_grams(right_amount);
    (root, vec![dex_idx])
}

fn v2_pay_to_body(
    g: &mut Graph,
    query_id: u64,
    exit_code: u32,
    amount0_out: u128,
    amount1_out: u128,
) -> (Tb, Vec<usize>) {
    let mut info = Tb::new();
    info.store_grams(0);
    info.store_grams(amount0_out);
    info.store_address(&tiny_addr(0x31));
    info.store_grams(amount1_out);
    info.store_address(&tiny_addr(0x32));
    let info_idx = g.add_ordinary(info, &[]);

    let mut root = Tb::new();
    root.store_uint(OP_STONFI_PAY_TO_V2 as u128, 32);
    root.store_u64(query_id, 64);
    root.store_address(&tiny_addr(0x41));
    root.store_address(&tiny_addr(0x42));
    root.store_address(&tiny_addr(0x43));
    root.store_uint(exit_code as u128, 32);
    root.store_bit(false);
    (root, vec![info_idx])
}

fn v1_swap_body(query_id: u64, jetton_amount: u128, min_out: u128) -> (Tb, Vec<usize>) {
    let mut root = Tb::new();
    root.store_uint(OP_STONFI_SWAP_V1 as u128, 32);
    root.store_u64(query_id, 64);
    root.store_address(&tiny_addr(0x21));
    root.store_address(&tiny_addr(0x22));
    root.store_grams(jetton_amount);
    root.store_grams(min_out);
    root.store_bit(false);
    (root, Vec::new())
}

fn v1_payment_body(
    g: &mut Graph,
    query_id: u64,
    exit_code: u32,
    is_right: bool,
    amount0_out: u128,
    amount1_out: u128,
) -> (Tb, Vec<usize>) {
    let mut value = Tb::new();
    value.store_grams(amount0_out);
    value.store_address(&tiny_addr(0x51));
    value.store_grams(amount1_out);
    value.store_address(&tiny_addr(0x52));
    let value_idx = g.add_ordinary(value, &[]);

    let mut root = Tb::new();
    root.store_uint(OP_STONFI_PAYMENT_REQUEST_V1 as u128, 32);
    root.store_u64(query_id, 64);
    root.store_address(&tiny_addr(0x53));
    root.store_uint(exit_code as u128, 32);
    root.store_bit(is_right);
    (root, vec![value_idx])
}

fn dummy_body(op: u32, seed: u8) -> (Tb, Vec<usize>) {
    let mut tb = Tb::new();
    tb.store_uint(op as u128, 32);
    tb.store_bytes(&[seed; 8]);
    (tb, Vec::new())
}

#[allow(clippy::too_many_arguments)]
fn build_msg_node(
    g: &mut Graph,
    src: &TonAddress,
    dest: &TonAddress,
    bounced: bool,
    extra_currency: bool,
    inline_state_init_library: bool,
    body_bits: Tb,
    body_refs: Vec<usize>,
    body_by_ref: bool,
) -> usize {
    let mut refs: Vec<usize> = Vec::new();
    if extra_currency {
        let extra = g.add_ordinary(
            {
                let mut tb = Tb::new();
                tb.store_bytes(&[0x91, 0x92]);
                tb
            },
            &[],
        );
        refs.push(extra);
    }
    if inline_state_init_library {
        let lib = g.add_library([0x42; 32]);
        let data = g.add_ordinary(
            {
                let mut tb = Tb::new();
                tb.store_bytes(&[0x24; 16]);
                tb
            },
            &[],
        );
        refs.push(lib);
        refs.push(data);
    }
    let mut tb = Tb::new();
    tb.store_bit(false);
    tb.store_bit(true);
    tb.store_bit(true);
    tb.store_bit(bounced);
    tb.store_address(src);
    tb.store_address(dest);
    tb.store_grams(1000);
    tb.store_bit(extra_currency);
    tb.store_grams(0);
    tb.store_grams(7);
    tb.store_u64(777, 64);
    tb.store_u64(1_700_000_000, 32);
    if inline_state_init_library {
        tb.store_bit(true);
        tb.store_bit(false);
        tb.store_bit(false);
        tb.store_bit(true);
        tb.store_bit(true);
        tb.store_bit(false);
        tb.store_bit(true);
        tb.store_bit(true);
        tb.store_bit(false);
    } else {
        tb.store_bit(false);
    }
    tb.store_bit(body_by_ref);
    if body_by_ref {
        let body_cell = g.add_ordinary(body_bits, &body_refs);
        refs.push(body_cell);
    } else {
        tb.store_tb(&body_bits);
        refs.extend(body_refs);
    }
    assert!(refs.len() <= 4, "message cell refs {} > 4", refs.len());
    g.add_ordinary(tb, &refs)
}

fn build_out_msgs_hashmap(g: &mut Graph, msgs: &[usize; 8]) -> usize {
    let mut leaves = [0usize; 8];
    for (i, &msg) in msgs.iter().enumerate() {
        let mut tb = Tb::new();
        match i % 3 {
            0 => {
                tb.store_bit(false);
                tb.store_bit(false);
            }
            1 => {
                tb.store_bit(true);
                tb.store_bit(false);
            }
            _ => {
                tb.store_bit(true);
                tb.store_bit(true);
                tb.store_bit(false);
            }
        }
        leaves[i] = g.add_ordinary(tb, &[msg]);
    }
    let mut level3 = [0usize; 4];
    for j in 0..4 {
        let mut tb = Tb::new();
        match j % 3 {
            0 => {
                tb.store_bit(false);
                tb.store_bit(false);
            }
            1 => {
                tb.store_bit(true);
                tb.store_bit(false);
                tb.store_uint(0, bit_width(1));
            }
            _ => {
                tb.store_bit(true);
                tb.store_bit(true);
                tb.store_bit(false);
                tb.store_uint(0, bit_width(1));
            }
        }
        level3[j] = g.add_ordinary(tb, &[leaves[2 * j], leaves[2 * j + 1]]);
    }
    let mut left2 = Tb::new();
    left2.store_bit(false);
    left2.store_bit(false);
    let left_fork = g.add_ordinary(left2, &[level3[0], level3[1]]);
    let mut right2 = Tb::new();
    right2.store_bit(true);
    right2.store_bit(false);
    right2.store_uint(0, bit_width(2));
    let right_fork = g.add_ordinary(right2, &[level3[2], level3[3]]);
    let mut root = Tb::new();
    root.store_bit(true);
    root.store_bit(true);
    root.store_bit(false);
    root.store_uint(12, bit_width(15));
    g.add_ordinary(root, &[left_fork, right_fork])
}

fn build_compute_detail_cell(g: &mut Graph) -> usize {
    let mut d = Tb::new();
    d.store_var_uint(0, 3);
    d.store_var_uint(0, 3);
    d.store_bit(false);
    d.store_u64(0, 8);
    d.store_u64(0, 32);
    d.store_bit(false);
    d.store_u64(1, 32);
    d.store_bytes(&[0u8; 32]);
    d.store_bytes(&[0u8; 32]);
    g.add_ordinary(d, &[])
}

fn build_action_cell(g: &mut Graph) -> usize {
    let mut a = Tb::new();
    a.store_bit(true);
    a.store_bit(true);
    a.store_bit(false);
    a.store_bit(false);
    a.store_bit(true);
    a.store_grams(3);
    a.store_bit(true);
    a.store_grams(2);
    a.store_u64(0, 32);
    a.store_bit(false);
    a.store_u64(8, 16);
    a.store_u64(1, 16);
    a.store_u64(0, 16);
    a.store_u64(8, 16);
    a.store_bytes(&[0u8; 32]);
    a.store_var_uint(0, 3);
    a.store_var_uint(0, 3);
    g.add_ordinary(a, &[])
}

fn build_descr_cell(g: &mut Graph, detail_idx: usize, action_idx: usize) -> usize {
    let mut b = Tb::new();
    b.store_uint(0b0000, 4);
    b.store_bit(true);
    b.store_bit(true);
    b.store_grams(5);
    b.store_bit(false);
    b.store_bit(false);
    b.store_bit(true);
    b.store_bit(false);
    b.store_grams(9);
    b.store_bit(false);
    b.store_bit(true);
    b.store_bit(true);
    b.store_bit(false);
    b.store_bit(true);
    b.store_grams(10);
    b.store_bit(true);
    b.store_bit(false);
    b.store_bit(false);
    b.store_bit(false);
    g.add_ordinary(b, &[detail_idx, action_idx])
}

fn build_state_update_cell(g: &mut Graph) -> usize {
    let mut b = Tb::new();
    b.store_uint(0x72, 8);
    b.store_bytes(&[0x5a; 64]);
    g.add_ordinary(b, &[])
}

fn build_out_message_for_plan(
    g: &mut Graph,
    plan: &TxPlan,
    tx_index: usize,
    key: usize,
    query_id: u64,
    payout_key: Option<usize>,
) -> usize {
    let body_by_ref = (key % 2 == 1) || (Some(key) == payout_key);
    let extra_currency = key.is_multiple_of(3);
    let (body_bits, body_refs) = if Some(key) == payout_key {
        match plan {
            TxPlan::V2Swap {
                amount0_out,
                amount1_out,
                ..
            } => v2_pay_to_body(
                g,
                query_id,
                STONFI_SUCCESS_EXIT_CODE,
                *amount0_out,
                *amount1_out,
            ),
            TxPlan::V2Refund {
                amount0_out,
                amount1_out,
                ..
            } => v2_pay_to_body(
                g,
                query_id,
                V2_REFUND_EXIT_CODE,
                *amount0_out,
                *amount1_out,
            ),
            TxPlan::V1Swap {
                amount0_out,
                amount1_out,
                ..
            } => {
                let is_right = *amount0_out > 0;
                v1_payment_body(
                    g,
                    query_id,
                    STONFI_SUCCESS_EXIT_CODE,
                    is_right,
                    *amount0_out,
                    *amount1_out,
                )
            }
            TxPlan::V1Refund {
                amount0_out,
                amount1_out,
                ..
            } => {
                let is_right = *amount0_out > 0;
                v1_payment_body(
                    g,
                    query_id,
                    V1_REFUND_EXIT_CODE,
                    is_right,
                    *amount0_out,
                    *amount1_out,
                )
            }
            _ => dummy_body(0x2222_2222, (tx_index + key) as u8),
        }
    } else {
        dummy_body(0x2222_2222, (tx_index * 8 + key) as u8)
    };
    build_msg_node(
        g,
        &tiny_addr(0x22),
        &tiny_addr(0x33),
        false,
        extra_currency,
        false,
        body_bits,
        body_refs,
        body_by_ref,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_tx_cell_for_plan(
    g: &mut Graph,
    plan: &TxPlan,
    account_hash: [u8; 32],
    lt: u64,
    prev_lt: u64,
    prev_hash: [u8; 32],
    utime: u64,
    tx_index: usize,
) -> usize {
    let query_id = 0x1000u64 + tx_index as u64;
    let has_payout = matches!(
        plan,
        TxPlan::V2Swap { .. }
            | TxPlan::V2Refund { .. }
            | TxPlan::V1Swap { .. }
            | TxPlan::V1Refund { .. }
    );
    let payout_key = if has_payout {
        Some(tx_index % 8)
    } else {
        None
    };
    let mut msgs = [0usize; 8];
    for (key, slot) in msgs.iter_mut().enumerate() {
        *slot = build_out_message_for_plan(g, plan, tx_index, key, query_id, payout_key);
    }
    let out_root = build_out_msgs_hashmap(g, &msgs);

    let (in_body_bits, in_body_refs) = match plan {
        TxPlan::V2Swap {
            left_amount,
            right_amount,
            min_out,
            ..
        }
        | TxPlan::V2Refund {
            left_amount,
            right_amount,
            min_out,
            ..
        } => v2_swap_body(g, query_id, *left_amount, *right_amount, *min_out),
        TxPlan::V1Swap {
            jetton_amount,
            min_out,
            ..
        }
        | TxPlan::V1Refund {
            jetton_amount,
            min_out,
            ..
        } => v1_swap_body(query_id, *jetton_amount, *min_out),
        TxPlan::V2NonSwap { .. } | TxPlan::V1NonSwap => {
            dummy_body(0x5555_5555, tx_index as u8)
        }
    };
    let in_body_by_ref = matches!(
        plan,
        TxPlan::V2Swap { .. }
            | TxPlan::V2Refund { .. }
            | TxPlan::V1Swap { .. }
            | TxPlan::V1Refund { .. }
    ) || (tx_index % 2 == 1);
    let in_msg = build_msg_node(
        g,
        &tiny_addr(0x11),
        &tiny_addr(0x22),
        false,
        true,
        true,
        in_body_bits,
        in_body_refs,
        in_body_by_ref,
    );

    let mut r1_tb = Tb::new();
    r1_tb.store_bit(true);
    r1_tb.store_bit(true);
    let r1 = g.add_ordinary(r1_tb, &[in_msg, out_root]);

    let detail = build_compute_detail_cell(g);
    let action = build_action_cell(g);
    let descr = build_descr_cell(g, detail, action);
    let state_update = build_state_update_cell(g);

    let fee_extra = tx_index % 2 == 1;
    let fee_extra_ref = if fee_extra {
        Some(g.add_ordinary(
            {
                let mut tb = Tb::new();
                tb.store_bytes(&[0x66, 0x77]);
                tb
            },
            &[],
        ))
    } else {
        None
    };

    let mut tb = Tb::new();
    tb.store_uint(0b0111, 4);
    tb.store_bytes(&account_hash);
    tb.store_u64(lt, 64);
    tb.store_bytes(&prev_hash);
    tb.store_u64(prev_lt, 64);
    tb.store_u64(utime, 32);
    tb.store_uint(8, 15);
    tb.store_uint(2, 2);
    tb.store_uint(2, 2);
    tb.store_grams(100);
    tb.store_bit(fee_extra);
    let mut refs = vec![r1];
    if let Some(extra) = fee_extra_ref {
        refs.push(extra);
    }
    refs.push(state_update);
    refs.push(descr);
    g.add_ordinary(tb, &refs)
}

struct TxBatchFixture {
    boc: Vec<u8>,
    account: TonAddress,
    start_lt: u64,
    start_hash: [u8; 32],
    markets: Vec<OhlcvPoolConfig>,
}

fn build_tx_batch_fixture() -> TxBatchFixture {
    let plans: Vec<TxPlan> = vec![
        TxPlan::V2Swap {
            market_id: 0,
            left_amount: 1_000_000,
            right_amount: 0,
            amount0_out: 0,
            amount1_out: 2_500_000_000,
            min_out: 2_000_000_000,
        },
        TxPlan::V2Swap {
            market_id: 0,
            left_amount: 0,
            right_amount: 1_500_000_000,
            amount0_out: 600_000,
            amount1_out: 0,
            min_out: 500_000,
        },
        TxPlan::V2Swap {
            market_id: 3,
            left_amount: 0,
            right_amount: 2_000_000,
            amount0_out: 4_000_000_000,
            amount1_out: 0,
            min_out: 3_000_000_000,
        },
        TxPlan::V2Swap {
            market_id: 3,
            left_amount: 3_000_000_000,
            right_amount: 0,
            amount0_out: 0,
            amount1_out: 1_500_000,
            min_out: 1_000_000,
        },
        TxPlan::V2Swap {
            market_id: 0,
            left_amount: 2_000_000,
            right_amount: 0,
            amount0_out: 0,
            amount1_out: 5_000_000_000,
            min_out: 4_000_000_000,
        },
        TxPlan::V2Swap {
            market_id: 3,
            left_amount: 2_000_000_000,
            right_amount: 0,
            amount0_out: 0,
            amount1_out: 1_000_000,
            min_out: 800_000,
        },
        TxPlan::V2Refund {
            market_id: 0,
            left_amount: 1_000_000,
            right_amount: 0,
            amount0_out: 0,
            amount1_out: 2_500_000_000,
            min_out: 2_000_000_000,
        },
        TxPlan::V2Refund {
            market_id: 3,
            left_amount: 0,
            right_amount: 1_000_000,
            amount0_out: 2_000_000_000,
            amount1_out: 0,
            min_out: 1_500_000_000,
        },
        TxPlan::V2NonSwap { market_id: 0 },
        TxPlan::V2NonSwap { market_id: 3 },
        TxPlan::V1Swap {
            jetton_amount: 3_000_000_000,
            amount0_out: 2_000_000_000,
            amount1_out: 0,
            min_out: 1_500_000_000,
        },
        TxPlan::V1Swap {
            jetton_amount: 4_000_000_000,
            amount0_out: 0,
            amount1_out: 5_000_000_000,
            min_out: 4_000_000_000,
        },
        TxPlan::V1Swap {
            jetton_amount: 1_000_000_000,
            amount0_out: 600_000_000,
            amount1_out: 0,
            min_out: 500_000_000,
        },
        TxPlan::V1Refund {
            jetton_amount: 2_000_000_000,
            amount0_out: 1_200_000_000,
            amount1_out: 0,
            min_out: 1_000_000_000,
        },
        TxPlan::V1NonSwap,
        TxPlan::V1NonSwap,
    ];
    let account_hash = [0x77u8; 32];
    let mut g = Graph::new();
    let mut root_indices = [0usize; 16];
    let mut hashes = vec![[0u8; 32]; 16];
    let mut lts = [0u64; 16];
    let mut next_hash = [0xaau8; 32];
    let mut next_lt = 1_900_000u64;
    for i in (0..16usize).rev() {
        let lt = 2_000_000u64 - (i as u64) * 1_000;
        let utime = 1_700_000_000u64 + i as u64;
        let idx = build_tx_cell_for_plan(
            &mut g,
            &plans[i],
            account_hash,
            lt,
            next_lt,
            next_hash,
            utime,
            i,
        );
        let hash = g.info(idx).0;
        root_indices[i] = idx;
        hashes[i] = hash;
        lts[i] = lt;
        next_hash = hash;
        next_lt = lt;
    }
    let roots_newest_first: Vec<usize> = (0..16).map(|i| root_indices[i]).collect();
    let boc = encode_subgraph(&g.nodes, &roots_newest_first, true);
    let markets = plans
        .iter()
        .map(|plan| pool_by_market_id(plan.market_id()).expect("canonical market"))
        .collect();
    TxBatchFixture {
        boc,
        account: TonAddress::new(0, account_hash),
        start_lt: lts[0],
        start_hash: hashes[0],
        markets,
    }
}

// ============================================================================
// Malformed / truncated body fixtures (6 deterministic cases)
// ============================================================================

fn decoded_tlb_tx(
    hash: [u8; 32],
    lt: u64,
    utime: u64,
    in_body: Vec<u8>,
    out_bodies: Vec<Vec<u8>>,
) -> ParsedTlbTransaction {
    ParsedTlbTransaction {
        hash,
        account_addr: [0xAB; 32],
        lt,
        prev_trans_hash: [0xCD; 32],
        prev_trans_lt: lt.saturating_sub(1),
        utime,
        outmsg_cnt: out_bodies.len() as u16,
        orig_status: "active",
        end_status: "active",
        aborted: false,
        compute_phase: Some(ParsedTlbComputePhase {
            skipped: false,
            success: true,
            exit_code: Some(0),
        }),
        action_phase: Some(ParsedTlbActionPhase {
            success: true,
            result_code: 0,
            skipped_actions: 0,
            total_actions: out_bodies.len() as u64,
        }),
        success: true,
        in_msg: Some(ParsedTlbMessage {
            msg_type: "int_msg",
            bounced: false,
            src: None,
            dest: None,
            created_lt: 1,
            body_boc: in_body,
        }),
        out_msgs: out_bodies
            .into_iter()
            .enumerate()
            .map(|(i, body_boc)| ParsedTlbMessage {
                msg_type: "int_msg",
                bounced: false,
                src: None,
                dest: None,
                created_lt: 2 + i as u64,
                body_boc,
            })
            .collect(),
    }
}

struct MalformedCase {
    market: OhlcvPoolConfig,
    tx: ParsedTlbTransaction,
    expected_code: &'static str,
}

fn build_malformed_cases() -> Vec<MalformedCase> {
    let market0 = pool_by_market_id(0).expect("canonical market 0");
    let market4 = pool_by_market_id(4).expect("canonical market 4");

    let short_root = CellBuilder::new()
        .store_uint_u64(0, 8)
        .expect("fixture short root")
        .build()
        .expect("fixture short root build")
        .to_boc();

    let v2_op_only = CellBuilder::new()
        .store_uint_u64(OP_STONFI_SWAP_V2 as u64, 32)
        .expect("fixture v2 op")
        .build()
        .expect("fixture v2 op build")
        .to_boc();

    let v2_missing_dex_ref = {
        let mut b = CellBuilder::new();
        b.store_uint_u64(OP_STONFI_SWAP_V2 as u64, 32)
            .expect("fixture v2 root");
        b.store_uint_u64(77, 64).expect("fixture v2 root");
        b.store_uint_u64(0, 2).expect("fixture v2 root");
        b.store_coins(1_000_000).expect("fixture v2 root");
        b.store_coins(0).expect("fixture v2 root");
        b.build().expect("fixture v2 root build").to_boc()
    };

    let v1_op_only = CellBuilder::new()
        .store_uint_u64(OP_STONFI_SWAP_V1 as u64, 32)
        .expect("fixture v1 op")
        .build()
        .expect("fixture v1 op build")
        .to_boc();

    vec![
        MalformedCase {
            market: market0.clone(),
            tx: decoded_tlb_tx([0x61; 32], 101, 1_700_000_000, Vec::new(), vec![]),
            expected_code: "missing_body",
        },
        MalformedCase {
            market: market0.clone(),
            tx: decoded_tlb_tx(
                [0x62; 32],
                102,
                1_700_000_000,
                vec![0xde, 0xad],
                vec![],
            ),
            expected_code: "invalid_boc",
        },
        MalformedCase {
            market: market0.clone(),
            tx: decoded_tlb_tx([0x63; 32], 103, 1_700_000_000, short_root, vec![]),
            expected_code: "malformed_body",
        },
        MalformedCase {
            market: market0.clone(),
            tx: decoded_tlb_tx([0x64; 32], 104, 1_700_000_000, v2_op_only, vec![]),
            expected_code: "malformed_body",
        },
        MalformedCase {
            market: market0,
            tx: decoded_tlb_tx(
                [0x65; 32],
                105,
                1_700_000_000,
                v2_missing_dex_ref,
                vec![],
            ),
            expected_code: "malformed_body",
        },
        MalformedCase {
            market: market4,
            tx: decoded_tlb_tx([0x66; 32], 106, 1_700_000_000, v1_op_only, vec![]),
            expected_code: "malformed_body",
        },
    ]
}

// ============================================================================
// Fixture assembly / parsing (untimed)
// ============================================================================

struct BenchFixture {
    markets: Vec<OhlcvPoolConfig>,
    txs: Vec<ParsedTlbTransaction>,
    malformed: Vec<MalformedCase>,
}

fn build_fixture() -> BenchFixture {
    let batch = build_tx_batch_fixture();
    assert_eq!(batch.markets.len(), 16);
    let txs = verify_and_parse_transaction_list(
        &batch.boc,
        &batch.account,
        batch.start_lt,
        &batch.start_hash,
        16,
    )
    .expect("fixture transaction list must verify and parse");
    assert_eq!(txs.len(), 16);
    assert_eq!(txs[0].lt, batch.start_lt);
    for &idx in &V2_INDICES {
        assert_eq!(batch.markets[idx].router_version, RouterVersion::V2);
    }
    for &idx in &V1_INDICES {
        assert_eq!(batch.markets[idx].router_version, RouterVersion::V1);
    }
    let malformed = build_malformed_cases();
    assert_eq!(malformed.len(), 6);
    BenchFixture {
        markets: batch.markets,
        txs,
        malformed,
    }
}

// ============================================================================
// Counters, checksums, and result accounting
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counters {
    swaps: usize,
    rejected: usize,
    non_success_exit_code: usize,
    ignored_not_swap: usize,
    malformed: usize,
}

impl Counters {
    fn add(&mut self, other: Counters) {
        self.swaps += other.swaps;
        self.rejected += other.rejected;
        self.non_success_exit_code += other.non_success_exit_code;
        self.ignored_not_swap += other.ignored_not_swap;
        self.malformed += other.malformed;
    }

    fn assert_per_iter(&self) {
        assert_eq!(self.swaps, EXPECTED_SWAPS, "swap count mismatch");
        assert_eq!(self.rejected, EXPECTED_REJECTED, "rejected count mismatch");
        assert_eq!(
            self.non_success_exit_code, EXPECTED_NON_SUCCESS_EXIT_CODE,
            "non-success exit code count mismatch"
        );
        assert_eq!(
            self.ignored_not_swap, EXPECTED_IGNORED_NOT_SWAP,
            "ignored non-swap count mismatch"
        );
        assert_eq!(self.malformed, EXPECTED_MALFORMED, "malformed count mismatch");
    }

    fn assert_scaled(&self, iters: usize) {
        assert_eq!(self.swaps, EXPECTED_SWAPS * iters, "swap count mismatch");
        assert_eq!(
            self.rejected,
            EXPECTED_REJECTED * iters,
            "rejected count mismatch"
        );
        assert_eq!(
            self.non_success_exit_code,
            EXPECTED_NON_SUCCESS_EXIT_CODE * iters,
            "non-success exit code count mismatch"
        );
        assert_eq!(
            self.ignored_not_swap,
            EXPECTED_IGNORED_NOT_SWAP * iters,
            "ignored non-swap count mismatch"
        );
        assert_eq!(
            self.malformed,
            EXPECTED_MALFORMED * iters,
            "malformed count mismatch"
        );
    }
}

fn swap_checksum(mut acc: u64, swap: &DecodedSwap) -> u64 {
    acc = acc.rotate_left(7).wrapping_add(swap.market_id as u64);
    acc = acc.rotate_left(7).wrapping_add(swap.lt);
    for &b in swap.tx_hash.as_bytes() {
        acc = acc.rotate_left(5).wrapping_add(b as u64);
    }
    acc = acc.rotate_left(7).wrapping_add(swap.utime);
    acc = acc
        .rotate_left(7)
        .wrapping_add(swap.base_units as u64)
        .wrapping_add((swap.base_units >> 64) as u64);
    acc = acc
        .rotate_left(7)
        .wrapping_add(swap.quote_units as u64)
        .wrapping_add((swap.quote_units >> 64) as u64);
    acc = acc.rotate_left(7).wrapping_add(swap.price.to_bits());
    acc = acc
        .rotate_left(7)
        .wrapping_add(swap.volume_quote.to_bits());
    acc.rotate_left(7).wrapping_add(u64::from(swap.is_buy))
}

fn error_checksum(mut acc: u64, err: &DecodeError) -> u64 {
    for &b in err.code().as_bytes() {
        acc = acc.rotate_left(7).wrapping_add(b as u64);
    }
    match err {
        DecodeError::NonSuccessExitCode { exit_code } => {
            acc.rotate_left(7).wrapping_add(*exit_code as u64)
        }
        DecodeError::BelowMinOut { min_out, output } => acc
            .rotate_left(7)
            .wrapping_add(*min_out as u64)
            .wrapping_add(*output as u64),
        _ => acc,
    }
}

fn account_batch_result(
    counters: &mut Counters,
    chk: &mut u64,
    result: &Result<DecodedSwap, DecodeError>,
) {
    match result {
        Ok(swap) => {
            counters.swaps += 1;
            *chk = swap_checksum(*chk, swap);
        }
        Err(err) if matches!(err, DecodeError::NotSwap) => {
            counters.ignored_not_swap += 1;
            *chk = error_checksum(*chk, err);
        }
        Err(err) => {
            counters.rejected += 1;
            if err.code() == "non_success_exit_code" {
                counters.non_success_exit_code += 1;
            }
            *chk = error_checksum(*chk, err);
        }
    }
}

fn account_malformed_result(
    counters: &mut Counters,
    chk: &mut u64,
    result: &Result<DecodedSwap, DecodeError>,
    expected_code: &str,
) {
    match result {
        Err(err) if err.code() == expected_code => {
            counters.malformed += 1;
            *chk = error_checksum(*chk, err);
        }
        other => panic!("malformed case expected error code {expected_code:?}, got {other:?}"),
    }
}

fn verify_iteration_results(
    results: &[Result<DecodedSwap, DecodeError>],
) -> (Counters, u64) {
    assert_eq!(results.len(), TOTAL_RESULTS);
    let mut counters = Counters::default();
    let mut chk = 0u64;
    for result in &results[0..8] {
        account_batch_result(&mut counters, &mut chk, result);
    }
    for result in &results[8..12] {
        account_batch_result(&mut counters, &mut chk, result);
    }
    for result in &results[12..16] {
        account_batch_result(&mut counters, &mut chk, result);
    }
    for (j, result) in results[16..22].iter().enumerate() {
        let expected_code = [
            "missing_body",
            "invalid_boc",
            "malformed_body",
            "malformed_body",
            "malformed_body",
            "malformed_body",
        ][j];
        account_malformed_result(&mut counters, &mut chk, result, expected_code);
    }
    (counters, chk)
}

// ============================================================================
// Guard pass (untimed) + timed measurement
// ============================================================================

fn run_guard_pass(
    fixture: &BenchFixture,
) -> (Vec<Result<DecodedSwap, DecodeError>>, Counters, u64) {
    let mut results = Vec::with_capacity(TOTAL_RESULTS);
    for &idx in &V2_INDICES {
        results.push(decode_swap_tlb_transaction(
            &fixture.markets[idx],
            &fixture.txs[idx],
        ));
    }
    for &idx in &V1_INDICES {
        results.push(decode_swap_tlb_transaction(
            &fixture.markets[idx],
            &fixture.txs[idx],
        ));
    }
    for &idx in &NON_SWAP_INDICES {
        results.push(decode_swap_tlb_transaction(
            &fixture.markets[idx],
            &fixture.txs[idx],
        ));
    }
    for m in &fixture.malformed {
        results.push(decode_swap_tlb_transaction(&m.market, &m.tx));
    }
    let (counters, chk) = verify_iteration_results(&results);
    counters.assert_per_iter();
    (results, counters, chk)
}

#[derive(Clone, Copy, Debug)]
struct TimedMeasurement {
    total_ns: u128,
    v1_ns: u128,
    v2_ns: u128,
    non_swap_reject_ns: u128,
}

fn measure_repeat(
    fixture: &BenchFixture,
    per_iter_checksum: u64,
    guard_digests: &Digests,
) -> TimedMeasurement {
    let mut total_ns = 0u128;
    let mut v1_ns = 0u128;
    let mut v2_ns = 0u128;
    let mut non_swap_reject_ns = 0u128;
    let mut observed_checksum = 0u64;
    let mut repeat_counters = Counters::default();
    let mut last_results: Vec<Result<DecodedSwap, DecodeError>> =
        Vec::with_capacity(TOTAL_RESULTS);

    for _ in 0..ITERS {
        let t_total = Instant::now();
        last_results.clear();
        let mut iter_counters = Counters::default();
        let mut iter_checksum = 0u64;

        let t = Instant::now();
        for &idx in &V2_INDICES {
            let market = black_box(&fixture.markets[idx]);
            let tx = black_box(&fixture.txs[idx]);
            let result = black_box(decode_swap_tlb_transaction(market, tx));
            account_batch_result(&mut iter_counters, &mut iter_checksum, &result);
            last_results.push(result);
        }
        v2_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for &idx in &V1_INDICES {
            let market = black_box(&fixture.markets[idx]);
            let tx = black_box(&fixture.txs[idx]);
            let result = black_box(decode_swap_tlb_transaction(market, tx));
            account_batch_result(&mut iter_counters, &mut iter_checksum, &result);
            last_results.push(result);
        }
        v1_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for &idx in &NON_SWAP_INDICES {
            let market = black_box(&fixture.markets[idx]);
            let tx = black_box(&fixture.txs[idx]);
            let result = black_box(decode_swap_tlb_transaction(market, tx));
            account_batch_result(&mut iter_counters, &mut iter_checksum, &result);
            last_results.push(result);
        }
        for m in &fixture.malformed {
            let market = black_box(&m.market);
            let tx = black_box(&m.tx);
            let result = black_box(decode_swap_tlb_transaction(market, tx));
            account_malformed_result(
                &mut iter_counters,
                &mut iter_checksum,
                &result,
                m.expected_code,
            );
            last_results.push(result);
        }
        non_swap_reject_ns += t.elapsed().as_nanos();

        total_ns += t_total.elapsed().as_nanos();
        repeat_counters.add(iter_counters);
        observed_checksum = observed_checksum.wrapping_add(iter_checksum);
    }

    repeat_counters.assert_scaled(ITERS);
    assert_eq!(
        observed_checksum,
        per_iter_checksum.wrapping_mul(ITERS as u64),
        "per-iteration checksum mismatch"
    );

    // Verify the last iteration's black_box output directly.
    let last = black_box(&last_results);
    assert_eq!(last.len(), TOTAL_RESULTS);
    let (last_counters, last_checksum) = verify_iteration_results(last);
    last_counters.assert_per_iter();
    assert_eq!(last_checksum, per_iter_checksum, "last output checksum mismatch");
    let last_digests = compute_digests(last);
    assert_same_digests(&last_digests, guard_digests);
    assert_pinned_digests("LAST_OUTPUT", &last_digests);

    TimedMeasurement {
        total_ns,
        v1_ns,
        v2_ns,
        non_swap_reject_ns,
    }
}

struct UsStats {
    median: f64,
    min: f64,
    max: f64,
    spread_pct: f64,
}

fn stats_us(vals: &[u128]) -> UsStats {
    let mut us: Vec<f64> = vals.iter().map(|&ns| ns as f64 / 1000.0).collect();
    us.sort_by(|a, b| a.partial_cmp(b).expect("finite timing values"));
    let min = us[0];
    let max = *us.last().expect("non-empty stats");
    let median = us[us.len() / 2];
    let spread_pct = if median > 0.0 {
        (max - min) / median * 100.0
    } else {
        0.0
    };
    UsStats {
        median,
        min,
        max,
        spread_pct,
    }
}

fn print_summary(label: &str, stats: &UsStats) {
    println!(
        "SUMMARY {label}: median={:.3} min={:.3} max={:.3} spread_pct={:.2}",
        stats.median, stats.min, stats.max, stats.spread_pct
    );
}

// ============================================================================
// Frozen benchmark entry point
// ============================================================================

#[test]
#[ignore]
fn decoder_hotpath_hill_climb_bench() {
    assert_sha256_vectors();

    let fixture = build_fixture();

    // Untimed guardrail pass: verify counters, checksum, and pinned digests.
    let (guard_results, guard_counters, per_iter_checksum) = run_guard_pass(&fixture);
    let guard_digests = compute_digests(&guard_results);
    println!(
        "GUARDRAIL counters: swaps={} rejected={} non_success_exit_code={} ignored_not_swap={} malformed={}",
        guard_counters.swaps,
        guard_counters.rejected,
        guard_counters.non_success_exit_code,
        guard_counters.ignored_not_swap,
        guard_counters.malformed
    );
    assert_pinned_digests("GUARDRAIL", &guard_digests);
    drop(guard_results);

    println!("CONFIG: iters={ITERS} warmups={WARMUPS} repeats={REPEATS}");

    for w in 0..WARMUPS {
        let m = measure_repeat(&fixture, per_iter_checksum, &guard_digests);
        println!(
            "WARMUP {}: total_us={:.3} v1_us={:.3} v2_us={:.3} non_swap_reject_us={:.3}",
            w + 1,
            m.total_ns as f64 / 1000.0,
            m.v1_ns as f64 / 1000.0,
            m.v2_ns as f64 / 1000.0,
            m.non_swap_reject_ns as f64 / 1000.0
        );
    }

    let mut repeats: Vec<TimedMeasurement> = Vec::with_capacity(REPEATS);
    for r in 0..REPEATS {
        let m = measure_repeat(&fixture, per_iter_checksum, &guard_digests);
        println!(
            "REPEAT {}: total_us={:.3} v1_us={:.3} v2_us={:.3} non_swap_reject_us={:.3}",
            r + 1,
            m.total_ns as f64 / 1000.0,
            m.v1_ns as f64 / 1000.0,
            m.v2_ns as f64 / 1000.0,
            m.non_swap_reject_ns as f64 / 1000.0
        );
        repeats.push(m);
    }

    let total_stats = stats_us(&repeats.iter().map(|m| m.total_ns).collect::<Vec<_>>());
    let v1_stats = stats_us(&repeats.iter().map(|m| m.v1_ns).collect::<Vec<_>>());
    let v2_stats = stats_us(&repeats.iter().map(|m| m.v2_ns).collect::<Vec<_>>());
    let non_swap_stats = stats_us(
        &repeats
            .iter()
            .map(|m| m.non_swap_reject_ns)
            .collect::<Vec<_>>(),
    );

    println!();
    println!("=== DECODER HILL-CLIMB BENCHMARK (frozen harness) ===");
    print_summary("total_us", &total_stats);
    print_summary("v1_us", &v1_stats);
    print_summary("v2_us", &v2_stats);
    print_summary("non_swap_reject_us", &non_swap_stats);
    println!(
        "GOLDEN_DIGESTS: DEC_V1_TLB={} DEC_V2_TLB={} DEC_REJECT_TRACE={}",
        guard_digests.v1, guard_digests.v2, guard_digests.reject
    );
    println!("=== END DECODER HILL-CLIMB BENCHMARK ===");
}
