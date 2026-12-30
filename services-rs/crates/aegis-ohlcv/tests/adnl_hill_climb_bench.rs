//! Frozen hill-climbing benchmark + guardrail harness for the Level 2 Direct
//! ADNL LiteClient hot path (Stage A transport, Stage B BOC/Merkle proof
//! verification, Stage C transaction-list parsing + swap decoding).
//!
//! Run explicitly with:
//!   RUSTFLAGS="-D warnings" cargo test --release --manifest-path services-rs/Cargo.toml \
//!     -p aegis-ohlcv --test adnl_hill_climb_bench -- --ignored --nocapture
//!
//! EVERY test function in this file is `#[ignore]` so normal offline CI does
//! not execute the benchmark. This file is FROZEN after Exp #0; do not edit it
//! during the hill-climbing loop.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aegis_core::ton::adnl::{validate_ed25519_pubkey, AdnlTcpConnection};
use aegis_core::ton::boc_proof::{
    verify_and_extract_account_state, AccountStatusKind, ProofCell, VerifiedAccountState,
};
use aegis_core::ton::cell::{crc32c, Cell, CellBuilder};
use aegis_core::ton::tl::{
    self, encode_get_account_state, encode_get_time, encode_get_transactions, AccountId,
    AccountStateRaw, BlockIdExt, TlReader, TlWriter,
};
use aegis_core::ton::tlb_tx::verify_and_parse_transaction_list;
use aegis_core::{CoreError, CoreResult, TonAddress};
use aegis_ohlcv::decoder::{decode_swap_transaction, DecodeError, DecodedSwap, RawTonTransaction};
use aegis_ohlcv::pools::{pool_by_market_id, OhlcvPoolConfig};
use aegis_ohlcv::{tlb_tx_to_raw, IngestOutcome, OhlcvAggregator, Timeframe};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

// ============================================================================
// Deterministic test-local cryptography (for the loopback ADNL mock server)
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
        // `update` above adds padding bytes to total_len, which is harmless
        // because we captured bit_len before padding.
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

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256State::new();
    h.update(data);
    h.finalize()
}

struct Sha256Hasher(Sha256State);
impl Sha256Hasher {
    fn new() -> Self {
        Self(Sha256State::new())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self) -> [u8; 32] {
        self.0.finalize()
    }
}

// --- AES-256 (encryption only; CTR mode for the test mock server) ----------

struct AesTables {
    sbox: [u8; 256],
    te0: [u32; 256],
    te1: [u32; 256],
    te2: [u32; 256],
    te3: [u32; 256],
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut r = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if exp & 1 != 0 {
            r = gf_mul(r, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    r
}

fn aes_tables() -> &'static AesTables {
    static TABLES: OnceLock<AesTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut sbox = [0u8; 256];
        for (x, slot) in sbox.iter_mut().enumerate() {
            let inv = gf_inv(x as u8);
            let s = inv
                ^ inv.rotate_left(1)
                ^ inv.rotate_left(2)
                ^ inv.rotate_left(3)
                ^ inv.rotate_left(4)
                ^ 0x63;
            *slot = s;
        }
        let mut te0 = [0u32; 256];
        for x in 0..256usize {
            let s = sbox[x];
            let s2 = gf_mul(s, 2) as u32;
            let s3 = gf_mul(s, 3) as u32;
            te0[x] = (s2 << 24) | ((s as u32) << 16) | ((s as u32) << 8) | s3;
        }
        let mut te1 = [0u32; 256];
        let mut te2 = [0u32; 256];
        let mut te3 = [0u32; 256];
        for x in 0..256usize {
            te1[x] = te0[x].rotate_right(8);
            te2[x] = te0[x].rotate_right(16);
            te3[x] = te0[x].rotate_right(24);
        }
        AesTables {
            sbox,
            te0,
            te1,
            te2,
            te3,
        }
    })
}

struct Aes256Ctr {
    rk: [u32; 60],
    counter: [u8; 16],
    keystream: [u8; 16],
    ks_pos: usize,
}

impl Aes256Ctr {
    fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        let sbox = &aes_tables().sbox;
        let mut rk = [0u32; 60];
        for i in 0..8 {
            rk[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        const RCON: [u32; 8] = [0, 0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000];
        let sub_word = |w: u32| -> u32 {
            ((sbox[(w >> 24) as usize & 0xff] as u32) << 24)
                | ((sbox[(w >> 16) as usize & 0xff] as u32) << 16)
                | ((sbox[(w >> 8) as usize & 0xff] as u32) << 8)
                | (sbox[w as usize & 0xff] as u32)
        };
        for i in 8..60 {
            let mut temp = rk[i - 1];
            if i % 8 == 0 {
                temp = sub_word(temp.rotate_left(8)) ^ RCON[i / 8];
            } else if i % 8 == 4 {
                temp = sub_word(temp);
            }
            rk[i] = rk[i - 8] ^ temp;
        }
        Self {
            rk,
            counter: *iv,
            keystream: [0u8; 16],
            ks_pos: 16,
        }
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let t = aes_tables();
        let mut s0 = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) ^ self.rk[0];
        let mut s1 = u32::from_be_bytes([input[4], input[5], input[6], input[7]]) ^ self.rk[1];
        let mut s2 = u32::from_be_bytes([input[8], input[9], input[10], input[11]]) ^ self.rk[2];
        let mut s3 = u32::from_be_bytes([input[12], input[13], input[14], input[15]]) ^ self.rk[3];
        for r in 1..14usize {
            let t0 = t.te0[(s0 >> 24) as usize]
                ^ t.te1[((s1 >> 16) & 0xff) as usize]
                ^ t.te2[((s2 >> 8) & 0xff) as usize]
                ^ t.te3[(s3 & 0xff) as usize]
                ^ self.rk[4 * r];
            let t1 = t.te0[(s1 >> 24) as usize]
                ^ t.te1[((s2 >> 16) & 0xff) as usize]
                ^ t.te2[((s3 >> 8) & 0xff) as usize]
                ^ t.te3[(s0 & 0xff) as usize]
                ^ self.rk[4 * r + 1];
            let t2 = t.te0[(s2 >> 24) as usize]
                ^ t.te1[((s3 >> 16) & 0xff) as usize]
                ^ t.te2[((s0 >> 8) & 0xff) as usize]
                ^ t.te3[(s1 & 0xff) as usize]
                ^ self.rk[4 * r + 2];
            let t3 = t.te0[(s3 >> 24) as usize]
                ^ t.te1[((s0 >> 16) & 0xff) as usize]
                ^ t.te2[((s1 >> 8) & 0xff) as usize]
                ^ t.te3[(s2 & 0xff) as usize]
                ^ self.rk[4 * r + 3];
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }
        let sb = &t.sbox;
        let o0 = (((sb[(s0 >> 24) as usize] as u32) << 24)
            | ((sb[((s1 >> 16) & 0xff) as usize] as u32) << 16)
            | ((sb[((s2 >> 8) & 0xff) as usize] as u32) << 8)
            | (sb[(s3 & 0xff) as usize] as u32))
            ^ self.rk[56];
        let o1 = (((sb[(s1 >> 24) as usize] as u32) << 24)
            | ((sb[((s2 >> 16) & 0xff) as usize] as u32) << 16)
            | ((sb[((s3 >> 8) & 0xff) as usize] as u32) << 8)
            | (sb[(s0 & 0xff) as usize] as u32))
            ^ self.rk[57];
        let o2 = (((sb[(s2 >> 24) as usize] as u32) << 24)
            | ((sb[((s3 >> 16) & 0xff) as usize] as u32) << 16)
            | ((sb[((s0 >> 8) & 0xff) as usize] as u32) << 8)
            | (sb[(s1 & 0xff) as usize] as u32))
            ^ self.rk[58];
        let o3 = (((sb[(s3 >> 24) as usize] as u32) << 24)
            | ((sb[((s0 >> 16) & 0xff) as usize] as u32) << 16)
            | ((sb[((s1 >> 8) & 0xff) as usize] as u32) << 8)
            | (sb[(s2 & 0xff) as usize] as u32))
            ^ self.rk[59];
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&o0.to_be_bytes());
        out[4..8].copy_from_slice(&o1.to_be_bytes());
        out[8..12].copy_from_slice(&o2.to_be_bytes());
        out[12..16].copy_from_slice(&o3.to_be_bytes());
        out
    }

    fn next_block(&mut self) {
        let c = self.counter;
        self.keystream = self.encrypt_block(&c);
        self.ks_pos = 0;
        for i in (0..16).rev() {
            self.counter[i] = self.counter[i].wrapping_add(1);
            if self.counter[i] != 0 {
                break;
            }
        }
    }

    fn apply_keystream(&mut self, buf: &mut [u8]) {
        for b in buf {
            if self.ks_pos == 16 {
                self.next_block();
            }
            *b ^= self.keystream[self.ks_pos];
            self.ks_pos += 1;
        }
    }
}

fn assert_test_crypto_vectors() {
    let abc = sha256(b"abc");
    assert_eq!(
        hex::encode(abc),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let mut h = Sha256Hasher::new();
    h.update(b"a");
    h.update(b"bc");
    assert_eq!(h.finalize(), abc);

    let key = hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        .unwrap();
    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&key);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(
        &hex::decode("000102030405060708090a0b0c0d0e0f").unwrap(),
    );
    let ctr = Aes256Ctr::new(&key_arr, &iv);
    let mut block = [0u8; 16];
    block.copy_from_slice(
        &hex::decode("00112233445566778899aabbccddeeff").unwrap(),
    );
    let out = ctr.encrypt_block(&block);
    assert_eq!(
        hex::encode(out),
        "8ea2b7ca516745bfeafc49904b496089"
    );

    // Streaming CTR must match one-shot application across partial boundaries.
    let mut one = Aes256Ctr::new(&key_arr, &iv);
    let mut a = [0u8; 37];
    for (i, b) in a.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut b_buf = a;
    one.apply_keystream(&mut a);
    let mut two = Aes256Ctr::new(&key_arr, &iv);
    two.apply_keystream(&mut b_buf[..5]);
    two.apply_keystream(&mut b_buf[5..21]);
    two.apply_keystream(&mut b_buf[21..]);
    assert_eq!(a, b_buf);
}

// ============================================================================
// Deterministic TL-B cell / BOC fixture builder (mirrors the format exactly)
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

    fn add_raw_ordinary(&mut self, data: Vec<u8>, bit_len: usize, refs: &[usize]) -> usize {
        let mut mask = 0u8;
        for &r in refs {
            mask |= self.nodes[r].level_mask;
        }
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
        self.add_raw_exotic(mask, data, bit_len, &[])
    }

    fn info(&self, idx: usize) -> ([u8; 32], u16, u8) {
        let boc = encode_subgraph(&self.nodes, &[idx], false);
        let roots = ProofCell::from_boc(&boc).expect("fixture graph should parse");
        let cell = &roots[0];
        (cell.hash(0), cell.depth(0), cell.level_mask().0)
    }

    fn add_merkle_proof(&mut self, child: usize) -> usize {
        let (child_hash, child_depth, child_mask) = self.info(child);
        let mut data = vec![3u8];
        data.extend_from_slice(&child_hash);
        data.extend_from_slice(&child_depth.to_be_bytes());
        assert_eq!(data.len(), 35);
        self.add_raw_exotic(child_mask >> 1, data, 280, &[child])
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
        self.add_raw_exotic((old_mask | new_mask) >> 1, data, 552, &[old, new])
    }

    fn add_compact_merkle_update(
        &mut self,
        old: usize,
        new_ref: usize,
        tag: u8,
        new_hash: [u8; 32],
        old_depth: u16,
        new_depth: u16,
    ) -> usize {
        let (old_hash, _, _) = self.info(old);
        let mut data = vec![tag];
        data.extend_from_slice(&old_hash);
        data.extend_from_slice(&new_hash);
        data.extend_from_slice(&old_depth.to_be_bytes());
        data.extend_from_slice(&new_depth.to_be_bytes());
        assert_eq!(data.len(), 69);
        let mut tb = Tb::new();
        tb.store_bytes(&data);
        self.add_ordinary(tb, &[old, new_ref])
    }

    fn root_boc_crc(&self, roots: &[usize]) -> Vec<u8> {
        encode_subgraph(&self.nodes, roots, true)
    }
}

// ============================================================================
// Stage B fixtures: synthetic but structurally complete AccountState proofs
// ============================================================================

const BASE_ACCOUNT_HASH: [u8; 32] = [0xa5; 32];
const BASE_BALANCE_NANO: u128 = 1_500_000_000;
const BASE_LAST_TRANS_LT: u64 = 4_242;
const BASE_LAST_TRANS_HASH: [u8; 32] = [0x33; 32];

const DEEP_GOLDEN_HASH: &str =
    "d011cfc321a4121d370d0ecbcc72f4bfd47c0e67d7878dbc8e49965719d83bca";
const DAG_GOLDEN_HASH: &str =
    "d7b3de6fdad10e94b2dbd663b903b001d5140844298b2701220b8f91c5e9839a";

#[derive(Clone)]
struct BaseCfg {
    account_hash: [u8; 32],
    account_cell_addr: Option<TonAddress>,
    balance: u128,
    depth_balance_grams: Option<u128>,
    last_trans_lt: u64,
    last_trans_hash: [u8; 32],
    account_storage_last_lt: Option<u64>,
    pruned_spoof: bool,
    multi_level: bool,
}

impl Default for BaseCfg {
    fn default() -> Self {
        Self {
            account_hash: BASE_ACCOUNT_HASH,
            account_cell_addr: None,
            balance: BASE_BALANCE_NANO,
            depth_balance_grams: None,
            last_trans_lt: BASE_LAST_TRANS_LT,
            last_trans_hash: BASE_LAST_TRANS_HASH,
            account_storage_last_lt: None,
            pruned_spoof: false,
            multi_level: true,
        }
    }
}

struct BaseFixture {
    mc_block: BlockIdExt,
    raw: AccountStateRaw,
    account: TonAddress,
    expected: Option<VerifiedAccountState>,
}

fn key_bit(key: &[u8; 32], pos: usize) -> bool {
    ((key[pos / 8] >> (7 - (pos % 8))) & 1) != 0
}

fn write_hm_label(
    tb: &mut Tb,
    kind: u8,
    max_len: usize,
    key: &[u8; 32],
    key_pos: usize,
    label_len: usize,
    same_v: bool,
) {
    match kind {
        0 => {
            // hml_short$0 len:(Unary ~n) s:(n * Bit)
            tb.store_bit(false);
            for _ in 0..label_len {
                tb.store_bit(true);
            }
            tb.store_bit(false);
        }
        1 => {
            // hml_long$10 n:(#<= max_len) s:(n * Bit)
            tb.store_bit(true);
            tb.store_bit(false);
            let bits = bit_width(max_len);
            if bits > 0 {
                tb.store_uint(label_len as u128, bits);
            }
        }
        _ => {
            // hml_same$11 v:Bit n:(#<= max_len)
            tb.store_bit(true);
            tb.store_bit(true);
            tb.store_bit(same_v);
            let bits = bit_width(max_len);
            if bits > 0 {
                tb.store_uint(label_len as u128, bits);
            }
        }
    }
    if kind != 2 {
        for i in 0..label_len {
            tb.store_bit(key_bit(key, key_pos + i));
        }
    }
}

fn add_account_cell(
    g: &mut Graph,
    addr: &TonAddress,
    storage_last_lt: u64,
    balance: u128,
) -> usize {
    let extra_dict = g.add_ordinary(
        {
            let mut tb = Tb::new();
            tb.store_bytes(&[0x01, 0x02, 0x03, 0x04]);
            tb
        },
        &[],
    );
    let code = g.add_ordinary(
        {
            let mut tb = Tb::new();
            tb.store_bytes(&[0xaa; 24]);
            tb
        },
        &[],
    );
    let data = g.add_ordinary(
        {
            let mut tb = Tb::new();
            tb.store_bytes(&[0xcc; 16]);
            tb
        },
        &[],
    );
    let mut tb = Tb::new();
    tb.store_bit(true); // account$1
    tb.store_address(addr);
    tb.store_var_uint(1, 3); // StorageUsed cells
    tb.store_var_uint(0, 3); // StorageUsed bits
    tb.store_uint(0b001, 3); // storage_extra_info$001
    tb.store_bytes(&[0x5a; 32]); // dict_hash
    tb.store_u64(1_700_000_000, 32); // last_paid
    tb.store_bit(false); // due_payment None
    tb.store_u64(storage_last_lt, 64);
    tb.store_grams(balance);
    tb.store_bit(true); // extra currencies present
    tb.store_bit(true); // account_active$1
    // inline StateInit: split_depth None, special TickTock Some, code Some,
    // data Some, library None.
    tb.store_bit(false);
    tb.store_bit(true);
    tb.store_bit(true);
    tb.store_bit(false);
    tb.store_bit(true); // code
    tb.store_bit(true); // data
    tb.store_bit(false); // library
    g.add_ordinary(tb, &[extra_dict, code, data])
}

#[allow(clippy::too_many_arguments)]
fn build_leaf(
    g: &mut Graph,
    key: &[u8; 32],
    key_pos: usize,
    label_len: usize,
    account_ref: usize,
    depth_balance_grams: u128,
    last_trans_hash: [u8; 32],
    last_trans_lt: u64,
    leaf_extra: Option<usize>,
) -> usize {
    let max_len = 256 - key_pos;
    let mut tb = Tb::new();
    write_hm_label(&mut tb, 1, max_len, key, key_pos, label_len, false);
    tb.store_uint(0, 5); // split_depth
    tb.store_grams(depth_balance_grams);
    if let Some(extra) = leaf_extra {
        tb.store_bit(true);
        tb.store_bytes(&last_trans_hash);
        tb.store_u64(last_trans_lt, 64);
        g.add_ordinary(tb, &[extra, account_ref])
    } else {
        tb.store_bit(false);
        tb.store_bytes(&last_trans_hash);
        tb.store_u64(last_trans_lt, 64);
        g.add_ordinary(tb, &[account_ref])
    }
}

#[allow(clippy::too_many_arguments)]
fn build_fork(
    g: &mut Graph,
    label_kind: u8,
    label_key: &[u8; 32],
    max_len: usize,
    left: usize,
    right: usize,
    extra: Option<usize>,
    extra_grams: u128,
) -> usize {
    let mut tb = Tb::new();
    // Label length 0 consumes no key bits.
    write_hm_label(&mut tb, label_kind, max_len, label_key, 0, 0, false);
    tb.store_uint(0, 5); // split_depth
    tb.store_grams(extra_grams);
    if let Some(extra_ref) = extra {
        tb.store_bit(true);
        g.add_ordinary(tb, &[left, right, extra_ref])
    } else {
        tb.store_bit(false);
        g.add_ordinary(tb, &[left, right])
    }
}

fn build_accounts_cell(g: &mut Graph, root: usize, total_grams: u128) -> usize {
    let mut tb = Tb::new();
    tb.store_bit(true); // hme_root$1 present
    tb.store_uint(0, 5); // wrapper DepthBalanceInfo split_depth
    tb.store_grams(total_grams);
    tb.store_bit(false); // wrapper other_present
    g.add_ordinary(tb, &[root])
}

fn build_shard_state_node(
    g: &mut Graph,
    accounts_idx: usize,
    workchain: i32,
    custom_extra: Option<usize>,
    global_id: i32,
    seq_no: u32,
) -> usize {
    let out_msg = g.add_ordinary(Tb::new(), &[]);
    let extra_ref = g.add_ordinary(Tb::new(), &[]);
    let custom = custom_extra.is_some();
    let mut refs = vec![out_msg, accounts_idx, extra_ref];
    if let Some(extra) = custom_extra {
        refs.push(extra);
    }
    let mut tb = Tb::new();
    tb.store_uint(0x9023_afe2, 32);
    tb.store_uint(global_id as u32 as u128, 32);
    tb.store_uint(0, 2); // ShardIdent tag
    tb.store_uint(0, 6); // shard_pfx_bits
    tb.store_uint(workchain as u32 as u128, 32);
    tb.store_uint(0, 64); // shard_prefix
    tb.store_u32_or_u64(seq_no as u64, 32);
    tb.store_u32_or_u64(100, 32); // vert_seq_no
    tb.store_u32_or_u64(1_700_000_000, 32); // gen_utime
    tb.store_u32_or_u64(0, 64); // gen_lt
    tb.store_u32_or_u64(0, 32); // min_ref_mc_seqno
    tb.store_bit(false); // before_split
    tb.store_bit(custom);
    g.add_ordinary(tb, &refs)
}

trait TbExt {
    fn store_u32_or_u64(&mut self, value: u64, bits: usize);
}
impl TbExt for Tb {
    fn store_u32_or_u64(&mut self, value: u64, bits: usize) {
        self.store_u64(value, bits);
    }
}

fn build_block_node(g: &mut Graph, state_update_idx: usize, global_id: i32) -> usize {
    let d1 = g.add_ordinary(Tb::new(), &[]);
    let d2 = g.add_ordinary(Tb::new(), &[]);
    let d3 = g.add_ordinary(Tb::new(), &[]);
    let mut tb = Tb::new();
    tb.store_uint(0x11ef_55aa, 32);
    tb.store_uint(global_id as u32 as u128, 32);
    g.add_ordinary(tb, &[d1, d2, state_update_idx, d3])
}

fn build_mc_state_extra(g: &mut Graph, target_shard_seqno: u32, target_root_hash: [u8; 32]) -> usize {
    // ShardHashes: Hashmap 32 key (workchain 0) -> ^BinTree leaf
    let mut bt_tb = Tb::new();
    bt_tb.store_bit(false); // bt_leaf$0
    bt_tb.store_uint(0x0b, 4); // ShardDescr tag
    bt_tb.store_u64(target_shard_seqno as u64, 32);
    bt_tb.store_u64(0, 32); // reg_mc_seqno
    bt_tb.store_u64(0, 64); // start_lt
    bt_tb.store_u64(0, 64); // end_lt
    bt_tb.store_bytes(&target_root_hash);
    bt_tb.store_bytes(&[0xef; 32]); // file_hash
    let bt_leaf = g.add_ordinary(bt_tb, &[]);

    let mut hm_tb = Tb::new();
    let wc_key = 0i32.to_be_bytes();
    // hml_long len 32 label = four zero bytes.
    hm_tb.store_bit(true);
    hm_tb.store_bit(false);
    hm_tb.store_uint(32, bit_width(32));
    hm_tb.store_bytes(&wc_key);
    let hm_leaf = g.add_ordinary(hm_tb, &[bt_leaf]);

    let mut extra_tb = Tb::new();
    extra_tb.store_uint(0xcc26, 16);
    extra_tb.store_bit(true); // ShardHashes present
    g.add_ordinary(extra_tb, &[hm_leaf])
}

fn build_basechain_fixture(cfg: &BaseCfg) -> BaseFixture {
    let account = TonAddress::new(0, cfg.account_hash);
    let cell_account = cfg.account_cell_addr.unwrap_or(account);
    let storage_last_lt = cfg
        .account_storage_last_lt
        .unwrap_or(cfg.last_trans_lt + 5);
    let mut g = Graph::new();
    let account_idx = add_account_cell(&mut g, &cell_account, storage_last_lt, cfg.balance);
    let raw_state = encode_subgraph(&g.nodes, &[account_idx], true);

    let accounts_idx = if cfg.pruned_spoof {
        g.add_pruned(1, &[[0x11; 32]], &[3])
    } else if cfg.multi_level {
        let extra1 = g.add_ordinary(
            {
                let mut tb = Tb::new();
                tb.store_bytes(&[0x71, 0x01]);
                tb
            },
            &[],
        );
        let extra2 = g.add_ordinary(
            {
                let mut tb = Tb::new();
                tb.store_bytes(&[0x72, 0x02]);
                tb
            },
            &[],
        );
        let extra_leaf = g.add_ordinary(
            {
                let mut tb = Tb::new();
                tb.store_bytes(&[0x73, 0x03]);
                tb
            },
            &[],
        );
        let depth_grams = cfg.depth_balance_grams.unwrap_or(cfg.balance);

        let k2 = [0x3cu8; 32];
        let k3 = [0x5au8; 32];
        let k4 = [0xe1u8; 32];

        let target_leaf = build_leaf(
            &mut g,
            &cfg.account_hash,
            2,
            254,
            account_idx,
            depth_grams,
            cfg.last_trans_hash,
            cfg.last_trans_lt,
            Some(extra_leaf),
        );
        let acct2 = g.add_ordinary(
            {
                let mut tb = Tb::new();
                tb.store_bytes(&[0x02; 8]);
                tb
            },
            &[],
        );
        let acct3 = g.add_ordinary(
            {
                let mut tb = Tb::new();
                tb.store_bytes(&[0x03; 8]);
                tb
            },
            &[],
        );
        let acct4 = g.add_ordinary(
            {
                let mut tb = Tb::new();
                tb.store_bytes(&[0x04; 8]);
                tb
            },
            &[],
        );
        let leaf2 = build_leaf(&mut g, &k2, 2, 254, acct2, 100, [0x21; 32], 10, None);
        let leaf3 = build_leaf(&mut g, &k3, 2, 254, acct3, 200, [0x22; 32], 20, None);
        let leaf4 = build_leaf(&mut g, &k4, 2, 254, acct4, 300, [0x23; 32], 30, None);

        let left_fork = build_fork(
            &mut g,
            1,
            &k2,
            255,
            leaf2,
            leaf3,
            None,
            300,
        );
        let right_fork = build_fork(
            &mut g,
            0,
            &cfg.account_hash,
            255,
            target_leaf,
            leaf4,
            Some(extra2),
            depth_grams + 300,
        );
        let root_fork = build_fork(
            &mut g,
            0,
            &cfg.account_hash,
            256,
            left_fork,
            right_fork,
            Some(extra1),
            600 + depth_grams,
        );
        build_accounts_cell(&mut g, root_fork, 600 + depth_grams)
    } else {
        let depth_grams = cfg.depth_balance_grams.unwrap_or(cfg.balance);
        let leaf = build_leaf(
            &mut g,
            &cfg.account_hash,
            0,
            256,
            account_idx,
            depth_grams,
            cfg.last_trans_hash,
            cfg.last_trans_lt,
            None,
        );
        build_accounts_cell(&mut g, leaf, depth_grams)
    };

    let shard_seqno = 777u32;
    // We need the target block hash inside McStateExtra; build target state/block first.
    let target_state_idx = build_shard_state_node(
        &mut g,
        accounts_idx,
        0,
        None,
        0,
        shard_seqno,
    );
    let old_state_idx = g.add_ordinary(Tb::new(), &[]);
    let update_idx = g.add_merkle_update(old_state_idx, target_state_idx);
    let target_block_idx = build_block_node(&mut g, update_idx, 0);
    let target_block_hash = g.info(target_block_idx).0;

    let mc_extra = build_mc_state_extra(&mut g, shard_seqno, target_block_hash);
    let mc_accounts_dummy = g.add_ordinary(Tb::new(), &[]);
    let mc_state_idx = build_shard_state_node(
        &mut g,
        mc_accounts_dummy,
        -1,
        Some(mc_extra),
        0,
        1000,
    );
    let mc_old_state = g.add_ordinary(Tb::new(), &[]);
    let mc_update_idx = g.add_merkle_update(mc_old_state, mc_state_idx);
    let mc_block_idx = build_block_node(&mut g, mc_update_idx, 0);
    let mc_block_hash = g.info(mc_block_idx).0;

    let mp_mc_block = g.add_merkle_proof(mc_block_idx);
    let mp_mc_state = g.add_merkle_proof(mc_state_idx);
    let shard_proof = encode_subgraph(&g.nodes, &[mp_mc_block, mp_mc_state], true);

    let mp_block = g.add_merkle_proof(target_block_idx);
    let mp_state = g.add_merkle_proof(target_state_idx);
    let proof = encode_subgraph(&g.nodes, &[mp_block, mp_state], true);

    let mc_block = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: 1000,
        root_hash: mc_block_hash,
        file_hash: [0xcd; 32],
    };
    let shardblk = BlockIdExt {
        workchain: 0,
        shard: i64::MIN,
        seqno: shard_seqno as i32,
        root_hash: target_block_hash,
        file_hash: [0xef; 32],
    };
    let expected = if cfg.pruned_spoof {
        None
    } else {
        Some(VerifiedAccountState::Present {
            last_trans_lt: cfg.last_trans_lt,
            last_trans_hash: cfg.last_trans_hash,
            balance_nano: cfg.balance,
            status: AccountStatusKind::Active,
        })
    };
    BaseFixture {
        mc_block: mc_block.clone(),
        raw: AccountStateRaw {
            id: mc_block,
            shardblk,
            shard_proof,
            proof,
            state: if cfg.pruned_spoof {
                Vec::new()
            } else {
                raw_state
            },
        },
        account,
        expected,
    }
}

fn build_gv19_fixture() -> BaseFixture {
    let account = TonAddress::new(-1, [0xa5; 32]);
    let balance = 2_500_000_000u128;
    let last_trans_lt = 10_000u64;
    let last_trans_hash = [0x44u8; 32];
    let mut g = Graph::new();
    let account_idx = add_account_cell(&mut g, &account, last_trans_lt + 5, balance);
    let raw_state = encode_subgraph(&g.nodes, &[account_idx], true);

    let leaf = build_leaf(
        &mut g,
        &account.hash,
        0,
        256,
        account_idx,
        balance,
        last_trans_hash,
        last_trans_lt,
        None,
    );
    let accounts_idx = build_accounts_cell(&mut g, leaf, balance);
    let state_idx = build_shard_state_node(&mut g, accounts_idx, -1, None, 0, 1000);
    let (state_hash, state_depth, _) = g.info(state_idx);
    let mp_state = g.add_merkle_proof(state_idx);
    let old_state = g.add_ordinary(Tb::new(), &[]);
    let (_, old_depth, _) = g.info(old_state);
    let compact_idx = g.add_compact_merkle_update(
        old_state,
        mp_state,
        0x04,
        state_hash,
        old_depth,
        state_depth,
    );
    let block_idx = build_block_node(&mut g, compact_idx, 0);
    let block_hash = g.info(block_idx).0;
    let mp_block = g.add_merkle_proof(block_idx);
    let proof = encode_subgraph(&g.nodes, &[mp_block, mp_state], true);
    let mc_block = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: 1000,
        root_hash: block_hash,
        file_hash: [0xcd; 32],
    };
    BaseFixture {
        mc_block: mc_block.clone(),
        raw: AccountStateRaw {
            id: mc_block.clone(),
            shardblk: mc_block,
            shard_proof: Vec::new(),
            proof,
            state: raw_state,
        },
        account,
        expected: Some(VerifiedAccountState::Present {
            last_trans_lt,
            last_trans_hash,
            balance_nano: balance,
            status: AccountStatusKind::Active,
        }),
    }
}

// ============================================================================
// Deep-chain & shared-DAG BOC fixtures + independent reference hashing
// ============================================================================

struct BocFixture {
    boc: Vec<u8>,
    golden_hash: [u8; 32],
    depth: u16,
}

fn reference_root_hash(nodes: &[RawNode], root: usize) -> ([u8; 32], u16) {
    let mut memo: HashMap<usize, ([u8; 32], u16)> = HashMap::new();
    fn eval(nodes: &[RawNode], idx: usize, memo: &mut HashMap<usize, ([u8; 32], u16)>) -> ([u8; 32], u16) {
        if let Some(v) = memo.get(&idx) {
            return *v;
        }
        let node = &nodes[idx];
        let mut child_info = Vec::with_capacity(node.refs.len());
        for &r in &node.refs {
            child_info.push(eval(nodes, r, memo));
        }
        let d1 = node.d1();
        let d2 = node.d2();
        let mut hasher = Sha256Hasher::new();
        hasher.update(&[d1, d2]);
        hasher.update(&node.data);
        for (_, depth) in &child_info {
            hasher.update(&depth.to_be_bytes());
        }
        for (hash, _) in &child_info {
            hasher.update(hash);
        }
        let hash = hasher.finalize();
        let depth = if child_info.is_empty() {
            0
        } else {
            child_info.iter().map(|(_, d)| *d).max().unwrap_or(0) + 1
        };
        memo.insert(idx, (hash, depth));
        (hash, depth)
    }
    eval(nodes, root, &mut memo)
}

fn hex32(s: &str) -> [u8; 32] {
    let bytes = hex::decode(s).expect("valid 32-byte hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn build_deep_128_boc() -> BocFixture {
    let mut nodes = Vec::with_capacity(129);
    for i in 0..129usize {
        let refs = if i < 128 { vec![i + 1] } else { Vec::new() };
        nodes.push(RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: (i as u32).to_be_bytes().to_vec(),
            bit_len: 32,
            refs,
        });
    }
    let boc = encode_boc(&nodes, &[0], true, false);
    let (hash, depth) = reference_root_hash(&nodes, 0);
    assert_eq!(hash, hex32(DEEP_GOLDEN_HASH));
    assert_eq!(depth, 128);
    BocFixture {
        boc,
        golden_hash: hex32(DEEP_GOLDEN_HASH),
        depth,
    }
}

fn build_shared_dag_boc() -> BocFixture {
    let mut nodes = Vec::with_capacity(9);
    nodes.push(RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: vec![0x11; 8],
        bit_len: 64,
        refs: Vec::new(),
    });
    for i in 1..9usize {
        nodes.push(RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: (i as u32).to_be_bytes().to_vec(),
            bit_len: 32,
            refs: vec![i - 1, i - 1],
        });
    }
    let boc = encode_boc(&nodes, &[8], true, false);
    let (hash, depth) = reference_root_hash(&nodes, 8);
    assert_eq!(hash, hex32(DAG_GOLDEN_HASH));
    assert_eq!(depth, 8);
    BocFixture {
        boc,
        golden_hash: hex32(DAG_GOLDEN_HASH),
        depth,
    }
}

// ============================================================================
// Stage C fixtures: realistic 16-tx STON.fi v1 + v2 batch
// ============================================================================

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

const STONFI_SUCCESS_EXIT_CODE: u32 = 0xc643_70e5;
const V2_REFUND_EXIT_CODE: u32 = 0x3960_3190;
const V1_REFUND_EXIT_CODE: u32 = 0x5ffe_1295;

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
    sw.store_bit(false); // custom_payload None
    sw.store_grams(0); // refund_fwd_gas
    sw.store_bit(false); // refund_payload None
    sw.store_uint(0, 16); // ref_fee
    sw.store_address(&receiver);
    let swap_body = g.add_ordinary(sw, &[]);

    let mut dex = Tb::new();
    dex.store_uint(0, 32); // transferred_op
    dex.store_address(&tiny_addr(0x11));
    dex.store_address(&tiny_addr(0x12));
    dex.store_address(&tiny_addr(0x13));
    dex.store_u64(1_700_000_100, 64); // tx_deadline
    let dex_idx = g.add_ordinary(dex, &[swap_body]);

    let mut root = Tb::new();
    root.store_uint(0x6664_de2a, 32);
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
    info.store_grams(0); // fwd_ton_amount
    info.store_grams(amount0_out);
    info.store_address(&tiny_addr(0x31));
    info.store_grams(amount1_out);
    info.store_address(&tiny_addr(0x32));
    let info_idx = g.add_ordinary(info, &[]);

    let mut root = Tb::new();
    root.store_uint(0x657b_54f5, 32);
    root.store_u64(query_id, 64);
    root.store_address(&tiny_addr(0x41));
    root.store_address(&tiny_addr(0x42));
    root.store_address(&tiny_addr(0x43));
    root.store_uint(exit_code as u128, 32);
    root.store_bit(false); // custom_payload None
    (root, vec![info_idx])
}

fn v1_swap_body(
    query_id: u64,
    jetton_amount: u128,
    min_out: u128,
) -> (Tb, Vec<usize>) {
    let mut root = Tb::new();
    root.store_uint(0x2593_8561, 32);
    root.store_u64(query_id, 64);
    root.store_address(&tiny_addr(0x21));
    root.store_address(&tiny_addr(0x22));
    root.store_grams(jetton_amount);
    root.store_grams(min_out);
    root.store_bit(false); // has_ref_address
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
    root.store_uint(0xf93b_b43f, 32);
    root.store_u64(query_id, 64);
    root.store_address(&tiny_addr(0x53)); // owner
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
    tb.store_bit(false); // int_msg_info$0
    tb.store_bit(true); // ihr_disabled
    tb.store_bit(true); // bounce
    tb.store_bit(bounced);
    tb.store_address(src);
    tb.store_address(dest);
    tb.store_grams(1000);
    tb.store_bit(extra_currency);
    tb.store_grams(0); // extra_flags VarUInteger 16
    tb.store_grams(7); // fwd_fee
    tb.store_u64(777, 64); // created_lt
    tb.store_u64(1_700_000_000, 32); // created_at
    if inline_state_init_library {
        tb.store_bit(true); // init:(Maybe ...)
        tb.store_bit(false); // left = inline StateInit
        tb.store_bit(false); // split_depth None
        tb.store_bit(true); // special Some TickTock
        tb.store_bit(true);
        tb.store_bit(false);
        tb.store_bit(true); // code Some (Library exotic cell)
        tb.store_bit(true); // data Some
        tb.store_bit(false); // library None
    } else {
        tb.store_bit(false); // init None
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
                // hml_short len 0
                tb.store_bit(false);
                tb.store_bit(false);
            }
            1 => {
                // hml_long len 0, max_len = 0
                tb.store_bit(true);
                tb.store_bit(false);
            }
            _ => {
                // hml_same v=0 len 0, max_len = 0
                tb.store_bit(true);
                tb.store_bit(true);
                tb.store_bit(false);
            }
        }
        leaves[i] = g.add_ordinary(tb, &[msg]);
    }
    // Level 3 forks (remaining_bits = 1) covering keys 0..1, 2..3, 4..5, 6..7.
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
    // Level 2 forks (remaining_bits = 2): left hml_short, right hml_long.
    let mut left2 = Tb::new();
    left2.store_bit(false);
    left2.store_bit(false);
    let left_fork = g.add_ordinary(left2, &[level3[0], level3[1]]);
    let mut right2 = Tb::new();
    right2.store_bit(true);
    right2.store_bit(false);
    right2.store_uint(0, bit_width(2));
    let right_fork = g.add_ordinary(right2, &[level3[2], level3[3]]);
    // Root edge: hml_same v=0 len=12 over a 15-bit key space.
    let mut root = Tb::new();
    root.store_bit(true);
    root.store_bit(true);
    root.store_bit(false);
    root.store_uint(12, bit_width(15));
    g.add_ordinary(root, &[left_fork, right_fork])
}

fn build_compute_detail_cell(g: &mut Graph) -> usize {
    let mut d = Tb::new();
    d.store_var_uint(0, 3); // gas_used VarUInteger 7
    d.store_var_uint(0, 3); // gas_limit VarUInteger 7
    d.store_bit(false); // gas_credit None
    d.store_u64(0, 8); // mode
    d.store_u64(0, 32); // exit_code
    d.store_bit(false); // exit_arg None
    d.store_u64(1, 32); // vm_steps
    d.store_bytes(&[0u8; 32]); // vm_init_state_hash
    d.store_bytes(&[0u8; 32]); // vm_final_state_hash
    g.add_ordinary(d, &[])
}

fn build_action_cell(g: &mut Graph) -> usize {
    let mut a = Tb::new();
    a.store_bit(true); // raw_success
    a.store_bit(true); // valid
    a.store_bit(false); // no_funds
    a.store_bit(false); // acst_unchanged$0
    a.store_bit(true);
    a.store_grams(3); // total_fwd_fees
    a.store_bit(true);
    a.store_grams(2); // total_action_fees
    a.store_u64(0, 32); // result_code
    a.store_bit(false); // result_arg None
    a.store_u64(8, 16); // total_actions
    a.store_u64(1, 16); // spec_actions
    a.store_u64(0, 16); // skipped_actions
    a.store_u64(8, 16); // msgs_created
    a.store_bytes(&[0u8; 32]); // action_list_hash
    a.store_var_uint(0, 3); // tot_msg_cells VarUInteger 7
    a.store_var_uint(0, 3); // tot_msg_bits VarUInteger 7
    g.add_ordinary(a, &[])
}

fn build_descr_cell(g: &mut Graph, detail_idx: usize, action_idx: usize) -> usize {
    let mut b = Tb::new();
    b.store_uint(0b0000, 4); // trans_ord$0000
    b.store_bit(true); // credit_first
    b.store_bit(true); // storage_ph Some
    b.store_grams(5);
    b.store_bit(false); // storage_fees_due None
    b.store_bit(false); // acst_unchanged$0
    b.store_bit(true); // credit_ph Some
    b.store_bit(false); // due_fees_collected None
    b.store_grams(9);
    b.store_bit(false); // credit other present = false
    b.store_bit(true); // tr_compute_phase_vm$1
    b.store_bit(true); // success
    b.store_bit(false); // msg_state_used
    b.store_bit(true); // account_activated
    b.store_grams(10); // gas_fees
    b.store_bit(true); // action Maybe
    b.store_bit(false); // aborted
    b.store_bit(false); // bounce Maybe None
    b.store_bit(false); // destroyed
    g.add_ordinary(b, &[detail_idx, action_idx])
}

fn build_state_update_cell(g: &mut Graph) -> usize {
    let mut b = Tb::new();
    b.store_uint(0x72, 8); // HASH_UPDATE#72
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
    r1_tb.store_bit(true); // in_msg Some
    r1_tb.store_bit(true); // out_msgs HashmapE root present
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
    tb.store_uint(8, 15); // outmsg_cnt
    tb.store_uint(2, 2); // orig_status active
    tb.store_uint(2, 2); // end_status active
    tb.store_grams(100); // total_fees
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
    expected_swaps: Vec<DecodedSwap>,
    expected_rejected: usize,
    expected_ignored: usize,
    expected_reasons: BTreeMap<String, usize>,
}

fn expected_swap_for_plan(
    plan: &TxPlan,
    tx_hash: [u8; 32],
    lt: u64,
    utime: u64,
) -> DecodedSwap {
    let market = pool_by_market_id(plan.market_id()).expect("canonical market");
    let (base_units, quote_units, is_buy) = match plan {
        TxPlan::V2Swap {
            left_amount,
            right_amount,
            amount0_out,
            amount1_out,
            ..
        } => {
            if *left_amount > 0 {
                if market.token0_is_base {
                    (*left_amount, *amount1_out, false)
                } else {
                    (*amount1_out, *left_amount, true)
                }
            } else if market.token0_is_base {
                (*amount0_out, *right_amount, true)
            } else {
                (*right_amount, *amount0_out, false)
            }
        }
        TxPlan::V1Swap {
            jetton_amount,
            amount0_out,
            amount1_out,
            ..
        } => {
            if *amount0_out > 0 {
                (*amount0_out, *jetton_amount, true)
            } else {
                (*jetton_amount, *amount1_out, false)
            }
        }
        _ => unreachable!("expected_swap_for_plan called for non-swap"),
    };
    let base_human = market.base_units_to_f64(base_units);
    let quote_human = market.quote_units_to_f64(quote_units);
    DecodedSwap {
        market_id: market.market_id,
        lt,
        tx_hash: hex::encode(tx_hash),
        utime,
        base_units,
        quote_units,
        price: quote_human / base_human,
        volume_quote: quote_human,
        is_buy,
    }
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
    let mut markets = Vec::with_capacity(16);
    let mut expected_swaps = Vec::new();
    let mut expected_rejected = 0usize;
    let mut expected_ignored = 0usize;
    let mut expected_reasons: BTreeMap<String, usize> = BTreeMap::new();
    for (i, plan) in plans.iter().enumerate() {
        markets.push(pool_by_market_id(plan.market_id()).expect("canonical market"));
        match plan {
            TxPlan::V2Swap { .. } | TxPlan::V1Swap { .. } => {
                expected_swaps.push(expected_swap_for_plan(
                    plan,
                    hashes[i],
                    lts[i],
                    1_700_000_000u64 + i as u64,
                ));
            }
            TxPlan::V2Refund { .. } | TxPlan::V1Refund { .. } => {
                expected_rejected += 1;
                *expected_reasons
                    .entry("non_success_exit_code".to_string())
                    .or_insert(0) += 1;
            }
            TxPlan::V2NonSwap { .. } | TxPlan::V1NonSwap => {
                expected_ignored += 1;
            }
        }
    }
    TxBatchFixture {
        boc,
        account: TonAddress::new(0, account_hash),
        start_lt: lts[0],
        start_hash: hashes[0],
        markets,
        expected_swaps,
        expected_rejected,
        expected_ignored,
        expected_reasons,
    }
}

// ============================================================================
// Stage A: deterministic loopback ADNL mock server + transport fixture
// ============================================================================

const TAMPER_SENTINEL: u32 = 0x7a7a_7a7a;
const MOCK_ADNL_MIN_BODY: usize = 64;
const MOCK_ADNL_MAX_FRAME: usize = 4 * 1024 * 1024;
const MOCK_SERVER_PUBKEY_HEX: &str =
    "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
const MOCK_SERVER_SCALAR_HEX: &str =
    "95e7595fc89e52fdfddce9c6a43d74dbf6047025ee0462d2d172e8b6a2841dae";

fn mock_server_pubkey() -> [u8; 32] {
    hex32(MOCK_SERVER_PUBKEY_HEX)
}

fn mock_server_scalar() -> [u8; 32] {
    hex32(MOCK_SERVER_SCALAR_HEX)
}

fn pattern_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn write_block_id_ext(w: &mut TlWriter, id: &BlockIdExt) {
    w.write_i32(id.workchain);
    w.write_i64(id.shard);
    w.write_i32(id.seqno);
    w.write_int256(id.root_hash);
    w.write_int256(id.file_hash);
}

fn make_tx_list_response(blob_len: usize, seed: u64, target_len: usize) -> Vec<u8> {
    let blob = pattern_bytes(seed, blob_len);
    let mut w = TlWriter::with_capacity(target_len + 64);
    w.write_u32(tl::TL_LITESERVER_TRANSACTION_LIST);
    w.write_u32(1);
    write_block_id_ext(
        &mut w,
        &BlockIdExt {
            workchain: -1,
            shard: i64::MIN,
            seqno: 1234,
            root_hash: [0x11; 32],
            file_hash: [0x22; 32],
        },
    );
    w.write_bytes(&blob).expect("mock tx list response");
    let out = w.into_bytes();
    assert_eq!(out.len(), target_len, "mock tx list target size");
    out
}

fn make_account_state_response() -> Vec<u8> {
    let mut w = TlWriter::with_capacity(66_000);
    w.write_u32(tl::TL_LITESERVER_ACCOUNT_STATE);
    let id = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: 1234,
        root_hash: [0x11; 32],
        file_hash: [0x22; 32],
    };
    write_block_id_ext(&mut w, &id);
    let shardblk = BlockIdExt {
        seqno: 1235,
        ..id
    };
    write_block_id_ext(&mut w, &shardblk);
    let shard_proof = pattern_bytes(0x51, 900);
    let proof = pattern_bytes(0x52, 4096);
    let state = pattern_bytes(0x53, 60_364);
    w.write_bytes(&shard_proof).expect("mock shard proof");
    w.write_bytes(&proof).expect("mock proof");
    w.write_bytes(&state).expect("mock state");
    let out = w.into_bytes();
    assert_eq!(out.len(), 65_536, "mock account state target size");
    out
}

struct StageAFixture {
    time_req: Vec<u8>,
    time_resp: Vec<u8>,
    tx16k_req: Vec<u8>,
    tx16k_resp: Vec<u8>,
    acct64k_req: Vec<u8>,
    acct64k_resp: Vec<u8>,
    heavy256k_req: Vec<u8>,
    heavy256k_resp: Vec<u8>,
    tamper_req: Vec<u8>,
    tamper_resp: Vec<u8>,
    responses: Arc<HashMap<Vec<u8>, Vec<u8>>>,
}

fn build_stage_a_fixture() -> StageAFixture {
    let time_req = encode_get_time();
    let time_resp = {
        let mut w = TlWriter::with_capacity(8);
        w.write_u32(tl::TL_LITESERVER_CURRENT_TIME);
        w.write_i32(1_700_000_123);
        w.into_bytes()
    };
    assert_eq!(time_resp.len(), 8);

    let account_id = AccountId {
        workchain: 0,
        id: [0x77; 32],
    };
    let tx16k_req = encode_get_transactions(16, &account_id, 125_506_694_000_061, [0x44; 32]);
    let tx16k_resp = make_tx_list_response(16_292, 0xa1, 16_384);

    let mc_id = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: 1234,
        root_hash: [0x11; 32],
        file_hash: [0x22; 32],
    };
    let acct64k_req = encode_get_account_state(&mc_id, &account_id);
    let acct64k_resp = make_account_state_response();

    let heavy256k_req = encode_get_transactions(15, &account_id, 22_000_000_000_000, [0x55; 32]);
    let heavy256k_resp = make_tx_list_response(262_052, 0xa2, 262_144);

    let tamper_req = {
        let mut w = TlWriter::new();
        w.write_u32(TAMPER_SENTINEL);
        w.write_u32(0xdead_beef);
        w.into_bytes()
    };
    let tamper_resp = time_resp.clone();

    let mut map = HashMap::new();
    map.insert(time_req.clone(), time_resp.clone());
    map.insert(tx16k_req.clone(), tx16k_resp.clone());
    map.insert(acct64k_req.clone(), acct64k_resp.clone());
    map.insert(heavy256k_req.clone(), heavy256k_resp.clone());
    StageAFixture {
        time_req,
        time_resp,
        tx16k_req,
        tx16k_resp,
        acct64k_req,
        acct64k_resp,
        heavy256k_req,
        heavy256k_resp,
        tamper_req,
        tamper_resp,
        responses: Arc::new(map),
    }
}

async fn tcp_read_exact(stream: &TcpStream, buf: &mut [u8]) -> std::io::Result<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        stream.readable().await?;
        match stream.try_read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "mock TCP EOF",
                ))
            }
            Ok(n) => offset += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn tcp_write_all(stream: &TcpStream, buf: &[u8]) -> std::io::Result<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        stream.writable().await?;
        match stream.try_write(&buf[offset..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "mock TCP write zero",
                ))
            }
            Ok(n) => offset += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn build_mock_frame(payload: &[u8], corrupt_checksum: bool) -> Vec<u8> {
    let body_len = 32 + payload.len() + 32;
    let mut frame = Vec::with_capacity(4 + body_len);
    frame.extend_from_slice(&(body_len as u32).to_le_bytes());
    frame.extend_from_slice(&[0u8; 32]); // deterministic nonce
    frame.extend_from_slice(payload);
    let mut checksum = sha256(&frame[4..]);
    if corrupt_checksum {
        checksum[0] ^= 1;
    }
    frame.extend_from_slice(&checksum);
    frame
}

async fn mock_send_encrypted_frame(
    stream: &TcpStream,
    cipher: &mut Aes256Ctr,
    payload: &[u8],
    corrupt_checksum: bool,
) -> std::io::Result<()> {
    let mut frame = build_mock_frame(payload, corrupt_checksum);
    cipher.apply_keystream(&mut frame);
    tcp_write_all(stream, &frame).await
}

fn mock_adnl_answer(query_id: [u8; 32], answer: &[u8]) -> Vec<u8> {
    let mut w = TlWriter::with_capacity(answer.len() + 64);
    w.write_u32(tl::TL_ADNL_MESSAGE_ANSWER);
    w.write_int256(query_id);
    w.write_bytes(answer).expect("mock ADNL answer");
    w.into_bytes()
}

async fn handle_mock_connection(
    stream: TcpStream,
    responses: Arc<HashMap<Vec<u8>, Vec<u8>>>,
    tamper_resp: Arc<Vec<u8>>,
) -> CoreResult<()> {
    stream
        .set_nodelay(true)
        .map_err(|e| CoreError::Io(format!("mock set_nodelay: {e}")))?;
    let mut hs = [0u8; 256];
    tcp_read_exact(&stream, &mut hs)
        .await
        .map_err(|e| CoreError::Io(format!("mock handshake read: {e}")))?;
    let mut client_pub = [0u8; 32];
    client_pub.copy_from_slice(&hs[32..64]);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hs[64..96]);
    let mut enc_params = [0u8; 160];
    enc_params.copy_from_slice(&hs[96..256]);
    let client_mont = validate_ed25519_pubkey(&client_pub)?;
    let shared = client_mont
        .mul_clamped(mock_server_scalar())
        .to_bytes();
    let mut hs_key = [0u8; 32];
    hs_key[..16].copy_from_slice(&shared[..16]);
    hs_key[16..].copy_from_slice(&digest[16..32]);
    let mut hs_iv = [0u8; 16];
    hs_iv[..4].copy_from_slice(&digest[..4]);
    hs_iv[4..].copy_from_slice(&shared[20..32]);
    let mut hs_cipher = Aes256Ctr::new(&hs_key, &hs_iv);
    hs_cipher.apply_keystream(&mut enc_params);
    if sha256(&enc_params) != digest {
        return Err(CoreError::Protocol(
            "mock: handshake parameter digest mismatch".into(),
        ));
    }
    let mut server_tx = Aes256Ctr::new(
        enc_params[0..32].try_into().unwrap(),
        enc_params[64..80].try_into().unwrap(),
    );
    let mut server_rx = Aes256Ctr::new(
        enc_params[32..64].try_into().unwrap(),
        enc_params[80..96].try_into().unwrap(),
    );
    // Server sends the encrypted empty keepalive confirmation frame.
    mock_send_encrypted_frame(&stream, &mut server_tx, &[], false)
        .await
        .map_err(|e| CoreError::Io(format!("mock keepalive write: {e}")))?;

    loop {
        let mut len_raw = [0u8; 4];
        if tcp_read_exact(&stream, &mut len_raw).await.is_err() {
            return Ok(());
        }
        server_rx.apply_keystream(&mut len_raw);
        let len_u32 = u32::from_le_bytes(len_raw);
        if len_u32 < MOCK_ADNL_MIN_BODY as u32 || len_u32 > MOCK_ADNL_MAX_FRAME as u32 {
            return Err(CoreError::Protocol(format!(
                "mock: invalid frame length {len_u32}"
            )));
        }
        let len = len_u32 as usize;
        let mut body = vec![0u8; len];
        if tcp_read_exact(&stream, &mut body).await.is_err() {
            return Ok(());
        }
        server_rx.apply_keystream(&mut body);
        let digest = sha256(&body[..len - 32]);
        if digest != body[len - 32..] {
            return Err(CoreError::Protocol(
                "mock: client frame checksum mismatch".into(),
            ));
        }
        let payload = &body[32..len - 32];
        if payload.is_empty() {
            continue;
        }
        let mut r = TlReader::new(payload);
        let ctor = r.read_u32()?;
        match ctor {
            tl::TL_ADNL_MESSAGE_QUERY => {
                let query_id = r.read_int256()?;
                let query = r.read_bytes()?;
                r.ensure_consumed()?;
                let mut lr = TlReader::new(&query);
                if lr.read_u32()? != tl::TL_LITESERVER_QUERY {
                    return Err(CoreError::Protocol(
                        "mock: expected liteServer.query wrapper".into(),
                    ));
                }
                let data = lr.read_bytes()?;
                lr.ensure_consumed()?;
                let sentinel = if data.len() >= 4 {
                    u32::from_le_bytes([data[0], data[1], data[2], data[3]])
                } else {
                    0
                };
                let (resp, corrupt) = if sentinel == TAMPER_SENTINEL {
                    (tamper_resp.as_slice(), true)
                } else if let Some(resp) = responses.get(&data) {
                    (resp.as_slice(), false)
                } else {
                    return Err(CoreError::Protocol(format!(
                        "mock: unknown liteserver request ({} bytes)",
                        data.len()
                    )));
                };
                let answer = mock_adnl_answer(query_id, resp);
                mock_send_encrypted_frame(&stream, &mut server_tx, &answer, corrupt)
                    .await
                    .map_err(|e| CoreError::Io(format!("mock answer write: {e}")))?;
            }
            other => {
                return Err(CoreError::Protocol(format!(
                    "mock: unexpected ADNL constructor 0x{other:08x}"
                )))
            }
        }
    }
}

struct MockAdnlServer {
    addr: SocketAddr,
    pubkey: [u8; 32],
    accept_task: JoinHandle<()>,
}

impl MockAdnlServer {
    async fn start(fixture: &StageAFixture) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind loopback mock ADNL listener");
        let addr = listener.local_addr().expect("mock listener addr");
        let responses = Arc::clone(&fixture.responses);
        let tamper_resp = Arc::new(fixture.tamper_resp.clone());
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let responses = Arc::clone(&responses);
                let tamper_resp = Arc::clone(&tamper_resp);
                tokio::spawn(async move {
                    let _ = handle_mock_connection(stream, responses, tamper_resp).await;
                });
            }
        });
        Self {
            addr,
            pubkey: mock_server_pubkey(),
            accept_task,
        }
    }
}

impl Drop for MockAdnlServer {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

async fn mock_connect(server: &MockAdnlServer) -> AdnlTcpConnection {
    AdnlTcpConnection::connect(
        server.addr,
        server.pubkey,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .expect("connect mock ADNL server")
}

// ============================================================================
// Adversarial fixtures & mandatory guardrails
// ============================================================================

fn build_simple_tx_no_msgs(
    g: &mut Graph,
    account_hash: [u8; 32],
    lt: u64,
    prev_hash: [u8; 32],
    prev_lt: u64,
    utime: u64,
    outmsg_cnt: u16,
) -> usize {
    let mut r1 = Tb::new();
    r1.store_bit(false); // in_msg None
    r1.store_bit(false); // out_msgs HashmapE empty
    let r1_idx = g.add_ordinary(r1, &[]);
    let detail = build_compute_detail_cell(g);
    let action = build_action_cell(g);
    let descr = build_descr_cell(g, detail, action);
    let state_update = build_state_update_cell(g);
    let mut tb = Tb::new();
    tb.store_uint(0b0111, 4);
    tb.store_bytes(&account_hash);
    tb.store_u64(lt, 64);
    tb.store_bytes(&prev_hash);
    tb.store_u64(prev_lt, 64);
    tb.store_u64(utime, 32);
    tb.store_uint(outmsg_cnt as u128, 15);
    tb.store_uint(2, 2);
    tb.store_uint(2, 2);
    tb.store_grams(100);
    tb.store_bit(false);
    g.add_ordinary(tb, &[r1_idx, state_update, descr])
}

struct TwoTxAdversarial {
    boc: Vec<u8>,
    account: TonAddress,
    start_lt: u64,
    start_hash: [u8; 32],
}

fn build_broken_chain_fixture() -> TwoTxAdversarial {
    let account_hash = [0x99u8; 32];
    let mut g = Graph::new();
    let tx1 = build_simple_tx_no_msgs(
        &mut g,
        account_hash,
        90,
        [0xbb; 32],
        50,
        1_700_000_001,
        0,
    );
    let _hash1 = g.info(tx1).0;
    // Wrong prev_trans_hash => broken hash chain.
    let tx0 = build_simple_tx_no_msgs(
        &mut g,
        account_hash,
        100,
        [0xcc; 32],
        90,
        1_700_000_000,
        0,
    );
    let hash0 = g.info(tx0).0;
    let boc = encode_subgraph(&g.nodes, &[tx0, tx1], true);
    TwoTxAdversarial {
        boc,
        account: TonAddress::new(0, account_hash),
        start_lt: 100,
        start_hash: hash0,
    }
}

fn build_non_monotonic_lt_fixture() -> TwoTxAdversarial {
    let account_hash = [0x98u8; 32];
    let mut g = Graph::new();
    // tx1 has prev_trans_lt (95) >= lt (90): non-monotonic logical time.
    let tx1 = build_simple_tx_no_msgs(
        &mut g,
        account_hash,
        90,
        [0xbb; 32],
        95,
        1_700_000_001,
        0,
    );
    let hash1 = g.info(tx1).0;
    let tx0 = build_simple_tx_no_msgs(
        &mut g,
        account_hash,
        100,
        hash1,
        90,
        1_700_000_000,
        0,
    );
    let hash0 = g.info(tx0).0;
    let boc = encode_subgraph(&g.nodes, &[tx0, tx1], true);
    TwoTxAdversarial {
        boc,
        account: TonAddress::new(0, account_hash),
        start_lt: 100,
        start_hash: hash0,
    }
}

fn build_outmsg_cnt_mismatch_fixture() -> TwoTxAdversarial {
    let account_hash = [0x97u8; 32];
    let mut g = Graph::new();
    let tx0 = build_simple_tx_no_msgs(
        &mut g,
        account_hash,
        100,
        [0xaa; 32],
        90,
        1_700_000_000,
        1, // outmsg_cnt 1 but HashmapE is empty
    );
    let hash0 = g.info(tx0).0;
    let boc = encode_subgraph(&g.nodes, &[tx0], true);
    TwoTxAdversarial {
        boc,
        account: TonAddress::new(0, account_hash),
        start_lt: 100,
        start_hash: hash0,
    }
}

struct AdversarialFixtures {
    dag_bomb_boc: Vec<u8>,
    cyclic_boc: Vec<u8>,
    deep_over_boc: Vec<u8>,
    tampered_merkle_boc: Vec<u8>,
    pruned_spoof: BaseFixture,
    tampered_addr: BaseFixture,
    tampered_balance: BaseFixture,
    tampered_last_lt: BaseFixture,
    broken_chain: TwoTxAdversarial,
    non_monotonic: TwoTxAdversarial,
    outmsg_mismatch: TwoTxAdversarial,
    noncanonical_pubkey: [u8; 32],
}

fn build_adversarial_fixtures() -> AdversarialFixtures {
    // 4-ref exponential DAG bomb: 9 raw cells, expanded tree > MAX_BOC_CELLS.
    let mut dag_nodes = Vec::new();
    for i in 0..9usize {
        let refs = if i < 8 { vec![i + 1; 4] } else { Vec::new() };
        dag_nodes.push(RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: Vec::new(),
            bit_len: 0,
            refs,
        });
    }
    let dag_bomb_boc = encode_boc(&dag_nodes, &[0], true, false);

    // Two-node cycle.
    let cyclic_nodes = vec![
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
    let cyclic_boc = encode_boc(&cyclic_nodes, &[0], true, false);

    // 514-cell chain => 513 edges > MAX_BOC_DEPTH 512.
    let mut deep_nodes = Vec::new();
    for i in 0..=513usize {
        let refs = if i < 513 { vec![i + 1] } else { Vec::new() };
        deep_nodes.push(RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: Vec::new(),
            bit_len: 0,
            refs,
        });
    }
    let deep_over_boc = encode_boc(&deep_nodes, &[0], true, false);

    // MerkleProof descriptor with tampered virtual child hash.
    let mut g = Graph::new();
    let leaf = g.add_ordinary(
        {
            let mut tb = Tb::new();
            tb.store_bytes(&[0x12, 0x34]);
            tb
        },
        &[],
    );
    let mut mp_data = vec![3u8];
    mp_data.extend_from_slice(&[0xee; 32]);
    mp_data.extend_from_slice(&0u16.to_be_bytes());
    let mp = g.add_raw_exotic(0, mp_data, 280, &[leaf]);
    let tampered_merkle_boc = encode_subgraph(&g.nodes, &[mp], true);

    let pruned_spoof = build_basechain_fixture(&BaseCfg {
        pruned_spoof: true,
        multi_level: false,
        ..BaseCfg::default()
    });
    let tampered_addr = build_basechain_fixture(&BaseCfg {
        account_cell_addr: Some(TonAddress::new(0, [0xa6; 32])),
        ..BaseCfg::default()
    });
    let tampered_balance = build_basechain_fixture(&BaseCfg {
        depth_balance_grams: Some(BASE_BALANCE_NANO + 1),
        ..BaseCfg::default()
    });
    let tampered_last_lt = build_basechain_fixture(&BaseCfg {
        account_storage_last_lt: Some(BASE_LAST_TRANS_LT),
        ..BaseCfg::default()
    });

    let mut noncanonical_pubkey = [0xffu8; 32];
    noncanonical_pubkey[0] = 0xf0;
    noncanonical_pubkey[31] = 0x7f;

    AdversarialFixtures {
        dag_bomb_boc,
        cyclic_boc,
        deep_over_boc,
        tampered_merkle_boc,
        pruned_spoof,
        tampered_addr,
        tampered_balance,
        tampered_last_lt,
        broken_chain: build_broken_chain_fixture(),
        non_monotonic: build_non_monotonic_lt_fixture(),
        outmsg_mismatch: build_outmsg_cnt_mismatch_fixture(),
        noncanonical_pubkey,
    }
}

fn assert_stage_c_golden(tx_fixture: &TxBatchFixture) {
    let parsed = verify_and_parse_transaction_list(
        &tx_fixture.boc,
        &tx_fixture.account,
        tx_fixture.start_lt,
        &tx_fixture.start_hash,
        16,
    )
    .expect("golden tx batch must verify");
    assert_eq!(parsed.len(), 16);
    let mut swaps = Vec::new();
    let mut rejected = 0usize;
    let mut ignored = 0usize;
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for (i, tx) in parsed.iter().enumerate() {
        let raw: RawTonTransaction = tlb_tx_to_raw(tx);
        match decode_swap_transaction(&tx_fixture.markets[i], &raw) {
            Ok(swap) => swaps.push(swap),
            Err(DecodeError::NotSwap) => ignored += 1,
            Err(err) => {
                rejected += 1;
                *reasons.entry(err.code().to_string()).or_insert(0) += 1;
            }
        }
    }
    assert_eq!(swaps.len(), tx_fixture.expected_swaps.len());
    for (actual, expected) in swaps.iter().zip(&tx_fixture.expected_swaps) {
        assert_eq!(actual.market_id, expected.market_id);
        assert_eq!(actual.lt, expected.lt);
        assert_eq!(actual.tx_hash, expected.tx_hash);
        assert_eq!(actual.utime, expected.utime);
        assert_eq!(actual.base_units, expected.base_units);
        assert_eq!(actual.quote_units, expected.quote_units);
        assert_eq!(actual.price.to_bits(), expected.price.to_bits());
        assert_eq!(
            actual.volume_quote.to_bits(),
            expected.volume_quote.to_bits()
        );
        assert_eq!(actual.is_buy, expected.is_buy);
    }
    assert_eq!(rejected, tx_fixture.expected_rejected);
    assert_eq!(ignored, tx_fixture.expected_ignored);
    assert_eq!(reasons, tx_fixture.expected_reasons);
}

fn run_non_regression_sanity() -> (f64, f64) {
    // Cell::from_boc tiny roundtrip.
    let child = CellBuilder::new()
        .store_bytes(&[0xab; 32])
        .unwrap()
        .build()
        .unwrap();
    let child_hash = child.hash();
    let mut builder = CellBuilder::new();
    builder.store_bytes(b"non-regression-cell-payload").unwrap();
    builder.store_bit(true).unwrap();
    builder.store_ref(child).unwrap();
    let cell = builder.build().unwrap();
    let cell_boc = cell.to_boc();
    let t = Instant::now();
    for _ in 0..100 {
        let roots = Cell::from_boc(&cell_boc).expect("Cell::from_boc sanity");
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].hash(), cell.hash());
        assert_eq!(roots[0].bit_len(), cell.bit_len());
        assert_eq!(roots[0].refs().len(), 1);
        assert_eq!(roots[0].refs()[0].hash(), child_hash);
    }
    let cell_us = t.elapsed().as_secs_f64() * 1e6;
    assert!(cell_us < 50_000.0, "Cell::from_boc sanity too slow: {cell_us} us");

    // OhlcvAggregator ingest + rollup sanity.
    let market = pool_by_market_id(0).expect("market 0");
    let mut aggregator = OhlcvAggregator::new(market);
    let t = Instant::now();
    for i in 0..100u64 {
        let swap = DecodedSwap {
            market_id: 0,
            lt: 10_000 + i,
            tx_hash: format!("{:064x}", 0x1234u64 + i),
            utime: 1_700_000_000 + i,
            base_units: 2_500_000_000 + i as u128,
            quote_units: 1_000_000 + i as u128,
            price: 0.4 + i as f64 * 0.0001,
            volume_quote: 1.0 + i as f64 * 0.0001,
            is_buy: i % 2 == 0,
        };
        let out = aggregator.ingest_swap(&swap).expect("ingest swap sanity");
        assert_eq!(out, IngestOutcome::Inserted);
    }
    let candles = aggregator.candles(Timeframe::M1);
    assert!(!candles.is_empty());
    let total_trades: u64 = candles.iter().map(|c| c.trade_count).sum();
    assert_eq!(total_trades, 100);
    let agg_us = t.elapsed().as_secs_f64() * 1e6;
    assert!(agg_us < 100_000.0, "OhlcvAggregator sanity too slow: {agg_us} us");
    (cell_us, agg_us)
}

#[allow(clippy::too_many_arguments)]
async fn run_guardrails(
    server: &MockAdnlServer,
    stage_a: &StageAFixture,
    base: &BaseFixture,
    gv19: &BaseFixture,
    deep: &BocFixture,
    dag: &BocFixture,
    tx_fixture: &TxBatchFixture,
    adv: &AdversarialFixtures,
) -> (usize, f64) {
    // --- Golden Stage A: exact decrypted payload bytes across all categories.
    {
        let conn = Arc::new(mock_connect(server).await);
        for (req, expected) in [
            (&stage_a.time_req, &stage_a.time_resp),
            (&stage_a.tx16k_req, &stage_a.tx16k_resp),
            (&stage_a.acct64k_req, &stage_a.acct64k_resp),
            (&stage_a.heavy256k_req, &stage_a.heavy256k_resp),
        ] {
            let got = conn
                .query_lite(req, Duration::from_secs(5))
                .await
                .expect("golden Stage A query");
            assert_eq!(got, *expected, "Stage A decrypted payload mismatch");
        }
        let mut handles = Vec::with_capacity(32);
        for _ in 0..32 {
            let c = Arc::clone(&conn);
            let req = stage_a.time_req.clone();
            let expected = stage_a.time_resp.clone();
            handles.push(tokio::spawn(async move {
                let got = c
                    .query_lite(&req, Duration::from_secs(5))
                    .await
                    .expect("golden Stage A multiplexed query");
                assert_eq!(got, expected, "Stage A multiplexed payload mismatch");
            }));
        }
        for h in handles {
            h.await.expect("Stage A multiplexed task");
        }
        assert_eq!(stage_a.tx16k_resp.len(), 16_384);
        assert_eq!(stage_a.acct64k_resp.len(), 65_536);
        assert_eq!(stage_a.heavy256k_resp.len(), 262_144);
        conn.close();
    }

    // --- Golden Stage B: exact VerifiedAccountState fields + BOC root hashes.
    {
        let got_base =
            verify_and_extract_account_state(&base.mc_block, &base.raw, &base.account)
                .expect("golden basechain proof");
        assert_eq!(Some(&got_base), base.expected.as_ref());
        match &got_base {
            VerifiedAccountState::Present {
                last_trans_lt,
                last_trans_hash,
                balance_nano,
                status,
            } => {
                assert_eq!(*last_trans_lt, BASE_LAST_TRANS_LT);
                assert_eq!(*last_trans_hash, BASE_LAST_TRANS_HASH);
                assert_eq!(*balance_nano, BASE_BALANCE_NANO);
                assert_eq!(*status, AccountStatusKind::Active);
            }
            VerifiedAccountState::Absent => panic!("basechain proof unexpectedly absent"),
        }
        let got_gv19 =
            verify_and_extract_account_state(&gv19.mc_block, &gv19.raw, &gv19.account)
                .expect("golden GV19 proof");
        assert_eq!(Some(&got_gv19), gv19.expected.as_ref());
        match gv19.expected.as_ref() {
            Some(VerifiedAccountState::Present {
                last_trans_lt,
                last_trans_hash,
                balance_nano,
                status,
            }) => match &got_gv19 {
                VerifiedAccountState::Present {
                    last_trans_lt: lt,
                    last_trans_hash: hash,
                    balance_nano: bal,
                    status: st,
                } => {
                    assert_eq!(lt, last_trans_lt);
                    assert_eq!(hash, last_trans_hash);
                    assert_eq!(bal, balance_nano);
                    assert_eq!(st, status);
                }
                VerifiedAccountState::Absent => panic!("GV19 proof unexpectedly absent"),
            },
            _ => panic!("GV19 fixture expected Present"),
        }

        let deep_roots = ProofCell::from_boc(&deep.boc).expect("deep BOC");
        assert_eq!(deep_roots.len(), 1);
        assert_eq!(deep_roots[0].representation_hash(), deep.golden_hash);
        assert_eq!(deep_roots[0].hash(0), deep.golden_hash);
        assert_eq!(deep_roots[0].depth(0), 128);
        let dag_roots = ProofCell::from_boc(&dag.boc).expect("shared DAG BOC");
        assert_eq!(dag_roots.len(), 1);
        assert_eq!(dag_roots[0].representation_hash(), dag.golden_hash);
        assert_eq!(dag_roots[0].hash(0), dag.golden_hash);
        assert_eq!(dag_roots[0].depth(0), 8);
    }

    // --- Golden Stage C: bit-exact DecodedSwap + rejection breakdown.
    assert_stage_c_golden(tx_fixture);

    // --- Adversarial edge cases (all rejected with Err, each < 1 ms).
    let mut adv_count = 0usize;
    let mut adv_max_us = 0.0f64;
    let check = |label: &str, is_rejected: bool, dt: Duration| {
        assert!(is_rejected, "adversarial case {label} was not rejected");
        assert!(
            dt < Duration::from_millis(1),
            "adversarial case {label} took {:?} (>= 1 ms)",
            dt
        );
        let us = dt.as_secs_f64() * 1e6;
        println!("ADVERSARIAL {label}: rejected in {us:.1} us");
        let _ = us;
    };
    macro_rules! reject_case {
        ($label:expr, $expr:expr) => {{
            let t = Instant::now();
            let rejected = ($expr).is_err();
            let dt = t.elapsed();
            check($label, rejected, dt);
            adv_count += 1;
            let us = dt.as_secs_f64() * 1e6;
            if us > adv_max_us {
                adv_max_us = us;
            }
        }};
    }
    reject_case!("4_ref_dag_bomb_boc", ProofCell::from_boc(&adv.dag_bomb_boc));
    reject_case!("cyclic_boc", ProofCell::from_boc(&adv.cyclic_boc));
    reject_case!("depth_gt_512_boc", ProofCell::from_boc(&adv.deep_over_boc));
    reject_case!(
        "tampered_merkle_proof_hash",
        ProofCell::from_boc(&adv.tampered_merkle_boc)
    );
    reject_case!(
        "pruned_branch_absence_spoof",
        verify_and_extract_account_state(
            &adv.pruned_spoof.mc_block,
            &adv.pruned_spoof.raw,
            &adv.pruned_spoof.account
        )
    );
    reject_case!(
        "tampered_account_addr",
        verify_and_extract_account_state(
            &adv.tampered_addr.mc_block,
            &adv.tampered_addr.raw,
            &adv.tampered_addr.account
        )
    );
    reject_case!(
        "tampered_account_balance",
        verify_and_extract_account_state(
            &adv.tampered_balance.mc_block,
            &adv.tampered_balance.raw,
            &adv.tampered_balance.account
        )
    );
    reject_case!(
        "tampered_account_last_trans_lt",
        verify_and_extract_account_state(
            &adv.tampered_last_lt.mc_block,
            &adv.tampered_last_lt.raw,
            &adv.tampered_last_lt.account
        )
    );
    reject_case!(
        "broken_tx_hash_chain",
        verify_and_parse_transaction_list(
            &adv.broken_chain.boc,
            &adv.broken_chain.account,
            adv.broken_chain.start_lt,
            &adv.broken_chain.start_hash,
            2
        )
    );
    reject_case!(
        "non_monotonic_lt",
        verify_and_parse_transaction_list(
            &adv.non_monotonic.boc,
            &adv.non_monotonic.account,
            adv.non_monotonic.start_lt,
            &adv.non_monotonic.start_hash,
            2
        )
    );
    reject_case!(
        "outmsg_cnt_mismatch",
        verify_and_parse_transaction_list(
            &adv.outmsg_mismatch.boc,
            &adv.outmsg_mismatch.account,
            adv.outmsg_mismatch.start_lt,
            &adv.outmsg_mismatch.start_hash,
            1
        )
    );
    reject_case!(
        "noncanonical_y_p_plus_3_pubkey",
        validate_ed25519_pubkey(&adv.noncanonical_pubkey)
    );

    // Tampered ADNL SHA-256 checksum over a live established connection.
    {
        let conn = mock_connect(server).await;
        let t = Instant::now();
        let result = conn
            .query_lite(&stage_a.tamper_req, Duration::from_secs(5))
            .await;
        let dt = t.elapsed();
        let rejected = result.is_err();
        check("tampered_adnl_sha256_checksum", rejected, dt);
        assert!(conn.is_closed(), "tampered ADNL frame must close connection");
        adv_count += 1;
        let us = dt.as_secs_f64() * 1e6;
        if us > adv_max_us {
            adv_max_us = us;
        }
        conn.close();
    }

    let (cell_us, agg_us) = run_non_regression_sanity();
    println!(
        "NON_REGRESSION sanity: Cell::from_boc x100={cell_us:.1} us PASS; OhlcvAggregator x100={agg_us:.1} us PASS"
    );
    println!("GUARDRAILS: golden_stage_a=PASS golden_stage_b=PASS golden_stage_c=PASS");
    println!(
        "ADVERSARIAL: {adv_count}/{adv_count} rejected with Err, all <1 ms (max={adv_max_us:.1} us)"
    );
    (adv_count, adv_max_us)
}

// ============================================================================
// Benchmark measurement
// ============================================================================

const STAGE_B_ITERS: usize = 200;
const STAGE_C_ITERS: usize = 200;

#[derive(Default, Clone, Copy)]
struct StageASub {
    gettime_100_ns: u128,
    tx16k_20_ns: u128,
    acct64k_5_ns: u128,
    heavy256k_2_ns: u128,
    mux32_ns: u128,
}

#[derive(Default, Clone, Copy)]
struct StageBSub {
    base_verify_ns: u128,
    gv19_verify_ns: u128,
    deep_ns: u128,
    dag_ns: u128,
    from_boc_base_probe_ns: u128,
}

#[derive(Default, Clone, Copy)]
struct StageCSub {
    verify_parse_ns: u128,
    to_raw_ns: u128,
    decode_ns: u128,
}

struct Measurement {
    total_ns: u128,
    stage_a_ns: u128,
    stage_b_ns: u128,
    stage_c_ns: u128,
    a: StageASub,
    b: StageBSub,
    c: StageCSub,
}

async fn checked_query(conn: &AdnlTcpConnection, req: &[u8], expected: &[u8]) {
    let got = conn
        .query_lite(req, Duration::from_secs(5))
        .await
        .expect("ADNL query");
    assert_eq!(got.as_slice(), expected, "ADNL response mismatch");
}

async fn measure_stage_a(server: &MockAdnlServer, fixture: &StageAFixture) -> (u128, StageASub) {
    let conn = Arc::new(mock_connect(server).await);
    let mut sub = StageASub::default();

    let t = Instant::now();
    for _ in 0..100 {
        checked_query(&conn, &fixture.time_req, &fixture.time_resp).await;
    }
    sub.gettime_100_ns = t.elapsed().as_nanos();

    let t = Instant::now();
    for _ in 0..20 {
        checked_query(&conn, &fixture.tx16k_req, &fixture.tx16k_resp).await;
    }
    sub.tx16k_20_ns = t.elapsed().as_nanos();

    let t = Instant::now();
    for _ in 0..5 {
        checked_query(&conn, &fixture.acct64k_req, &fixture.acct64k_resp).await;
    }
    sub.acct64k_5_ns = t.elapsed().as_nanos();

    let t = Instant::now();
    for _ in 0..2 {
        checked_query(&conn, &fixture.heavy256k_req, &fixture.heavy256k_resp).await;
    }
    sub.heavy256k_2_ns = t.elapsed().as_nanos();

    let t = Instant::now();
    let mut handles = Vec::with_capacity(32);
    for _ in 0..32 {
        let c = Arc::clone(&conn);
        let req = fixture.time_req.clone();
        let expected = fixture.time_resp.clone();
        handles.push(tokio::spawn(async move {
            let got = c
                .query_lite(&req, Duration::from_secs(5))
                .await
                .expect("multiplexed ADNL query");
            assert_eq!(got, expected, "multiplexed ADNL response mismatch");
        }));
    }
    for h in handles {
        h.await.expect("multiplexed query task");
    }
    sub.mux32_ns = t.elapsed().as_nanos();

    conn.close();
    let total = sub.gettime_100_ns
        + sub.tx16k_20_ns
        + sub.acct64k_5_ns
        + sub.heavy256k_2_ns
        + sub.mux32_ns;
    (total, sub)
}

fn expected_state_checksum(state: &VerifiedAccountState) -> u64 {
    match state {
        VerifiedAccountState::Present {
            last_trans_lt,
            last_trans_hash,
            balance_nano,
            ..
        } => (*balance_nano as u64)
            .wrapping_add(*last_trans_lt)
            .wrapping_add(u64::from_le_bytes(
                last_trans_hash[..8].try_into().unwrap(),
            )),
        VerifiedAccountState::Absent => 0,
    }
}

fn measure_stage_b(
    base: &BaseFixture,
    gv19: &BaseFixture,
    deep: &BocFixture,
    dag: &BocFixture,
) -> (u128, StageBSub) {
    let mut sub = StageBSub::default();
    let t_stage = Instant::now();
    let mut chk: u64 = 0;
    for _ in 0..STAGE_B_ITERS {
        let t = Instant::now();
        let got_base =
            verify_and_extract_account_state(&base.mc_block, &base.raw, &base.account)
                .expect("base verify");
        sub.base_verify_ns += t.elapsed().as_nanos();
        chk = chk.wrapping_add(expected_state_checksum(&got_base));

        let t = Instant::now();
        let got_gv19 =
            verify_and_extract_account_state(&gv19.mc_block, &gv19.raw, &gv19.account)
                .expect("gv19 verify");
        sub.gv19_verify_ns += t.elapsed().as_nanos();
        chk = chk.wrapping_add(expected_state_checksum(&got_gv19));

        let t = Instant::now();
        let deep_roots = ProofCell::from_boc(&deep.boc).expect("deep BOC");
        let deep_hash = deep_roots[0].representation_hash();
        let deep_depth = deep_roots[0].depth(0);
        sub.deep_ns += t.elapsed().as_nanos();
        chk = chk
            .wrapping_add(u64::from_le_bytes(deep_hash[..8].try_into().unwrap()))
            .wrapping_add(deep_depth as u64);

        let t = Instant::now();
        let dag_roots = ProofCell::from_boc(&dag.boc).expect("shared DAG BOC");
        let dag_hash = dag_roots[0].representation_hash();
        let dag_depth = dag_roots[0].depth(0);
        sub.dag_ns += t.elapsed().as_nanos();
        chk = chk
            .wrapping_add(u64::from_le_bytes(dag_hash[..8].try_into().unwrap()))
            .wrapping_add(dag_depth as u64);
    }
    let stage_b_ns = t_stage.elapsed().as_nanos();
    let per_iter = expected_state_checksum(base.expected.as_ref().unwrap())
        .wrapping_add(expected_state_checksum(gv19.expected.as_ref().unwrap()))
        .wrapping_add(u64::from_le_bytes(deep.golden_hash[..8].try_into().unwrap()))
        .wrapping_add(deep.depth as u64)
        .wrapping_add(u64::from_le_bytes(dag.golden_hash[..8].try_into().unwrap()))
        .wrapping_add(dag.depth as u64);
    assert_eq!(chk, per_iter.wrapping_mul(STAGE_B_ITERS as u64));

    // Standalone ProofCell::from_boc probe on basechain proof BOCs (parse +
    // CRC + graph validation + expansion/hash), not included in stage_b_ns.
    let t = Instant::now();
    let mut probe_chk: u64 = 0;
    for _ in 0..STAGE_B_ITERS {
        let shard_proof =
            ProofCell::from_boc(&base.raw.shard_proof).expect("probe shard_proof");
        let proof = ProofCell::from_boc(&base.raw.proof).expect("probe proof");
        let state = ProofCell::from_boc(&base.raw.state).expect("probe state");
        assert_eq!(shard_proof.len(), 2);
        assert_eq!(proof.len(), 2);
        assert_eq!(state.len(), 1);
        probe_chk = probe_chk
            .wrapping_add(shard_proof[0].depth(0) as u64)
            .wrapping_add(proof[0].depth(0) as u64)
            .wrapping_add(state[0].depth(0) as u64);
    }
    sub.from_boc_base_probe_ns = t.elapsed().as_nanos();
    assert!(probe_chk > 0);
    (stage_b_ns, sub)
}

fn measure_stage_c(tx_fixture: &TxBatchFixture) -> (u128, StageCSub) {
    let mut sub = StageCSub::default();
    let t_stage = Instant::now();
    let mut total_swaps = 0usize;
    let mut total_rejected = 0usize;
    let mut total_ignored = 0usize;
    let mut total_reason = 0usize;
    let mut swap_chk: u64 = 0;
    for _ in 0..STAGE_C_ITERS {
        let t = Instant::now();
        let txs = verify_and_parse_transaction_list(
            &tx_fixture.boc,
            &tx_fixture.account,
            tx_fixture.start_lt,
            &tx_fixture.start_hash,
            16,
        )
        .expect("tx list verify");
        sub.verify_parse_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        let raws: Vec<RawTonTransaction> = txs.iter().map(tlb_tx_to_raw).collect();
        sub.to_raw_ns += t.elapsed().as_nanos();

        let t = Instant::now();
        for (i, raw) in raws.iter().enumerate() {
            match decode_swap_transaction(&tx_fixture.markets[i], raw) {
                Ok(swap) => {
                    total_swaps += 1;
                    swap_chk = swap_chk
                        .wrapping_add(swap.price.to_bits())
                        .wrapping_add(swap.volume_quote.to_bits())
                        .wrapping_add(swap.lt)
                        .wrapping_add(swap.base_units as u64)
                        .wrapping_add(swap.quote_units as u64)
                        .wrapping_add(u64::from(swap.is_buy));
                }
                Err(DecodeError::NotSwap) => total_ignored += 1,
                Err(err) => {
                    total_rejected += 1;
                    if err.code() == "non_success_exit_code" {
                        total_reason += 1;
                    }
                }
            }
        }
        sub.decode_ns += t.elapsed().as_nanos();
    }
    let stage_c_ns = t_stage.elapsed().as_nanos();
    let expected_swap_chk = tx_fixture
        .expected_swaps
        .iter()
        .fold(0u64, |acc, swap| {
            acc.wrapping_add(swap.price.to_bits())
                .wrapping_add(swap.volume_quote.to_bits())
                .wrapping_add(swap.lt)
                .wrapping_add(swap.base_units as u64)
                .wrapping_add(swap.quote_units as u64)
                .wrapping_add(u64::from(swap.is_buy))
        });
    assert_eq!(
        total_swaps,
        STAGE_C_ITERS * tx_fixture.expected_swaps.len()
    );
    assert_eq!(
        total_rejected,
        STAGE_C_ITERS * tx_fixture.expected_rejected
    );
    assert_eq!(
        total_ignored,
        STAGE_C_ITERS * tx_fixture.expected_ignored
    );
    assert_eq!(
        total_reason,
        STAGE_C_ITERS
            * tx_fixture
                .expected_reasons
                .get("non_success_exit_code")
                .copied()
                .unwrap_or(0)
    );
    assert_eq!(swap_chk, expected_swap_chk.wrapping_mul(STAGE_C_ITERS as u64));
    (stage_c_ns, sub)
}

async fn measure_once(
    server: &MockAdnlServer,
    stage_a_fixture: &StageAFixture,
    base: &BaseFixture,
    gv19: &BaseFixture,
    deep: &BocFixture,
    dag: &BocFixture,
    tx_fixture: &TxBatchFixture,
) -> Measurement {
    let (stage_a_ns, a) = measure_stage_a(server, stage_a_fixture).await;
    let (stage_b_ns, b) = measure_stage_b(base, gv19, deep, dag);
    let (stage_c_ns, c) = measure_stage_c(tx_fixture);
    Measurement {
        total_ns: stage_a_ns + stage_b_ns + stage_c_ns,
        stage_a_ns,
        stage_b_ns,
        stage_c_ns,
        a,
        b,
        c,
    }
}

async fn measure_cold_handshake(server: &MockAdnlServer) -> (f64, f64, f64) {
    let mut samples_us = Vec::with_capacity(5);
    for _ in 0..5 {
        let t = Instant::now();
        let conn = mock_connect(server).await;
        let dt = t.elapsed();
        conn.close();
        drop(conn);
        samples_us.push(dt.as_secs_f64() * 1e6);
    }
    let mut sorted = samples_us.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = sorted[sorted.len() / 2];
    let min = sorted[0];
    let max = *sorted.last().unwrap();
    (median, min, max)
}

struct UsStats {
    median: f64,
    min: f64,
    max: f64,
    spread_pct: f64,
}

fn stats_us(vals: &[u128]) -> UsStats {
    let mut us: Vec<f64> = vals.iter().map(|&ns| ns as f64 / 1000.0).collect();
    us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let min = us[0];
    let max = *us.last().unwrap();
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

fn pct(part: f64, total: f64) -> f64 {
    if total > 0.0 {
        part / total * 100.0
    } else {
        0.0
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hill_climb_adnl_hot_path_bench() {
    assert_test_crypto_vectors();

    let stage_a_fixture = build_stage_a_fixture();
    let server = MockAdnlServer::start(&stage_a_fixture).await;
    let base = build_basechain_fixture(&BaseCfg::default());
    let gv19 = build_gv19_fixture();
    let deep = build_deep_128_boc();
    let dag = build_shared_dag_boc();
    let tx_fixture = build_tx_batch_fixture();
    let adv = build_adversarial_fixtures();

    let (adv_count, adv_max_us) = run_guardrails(
        &server,
        &stage_a_fixture,
        &base,
        &gv19,
        &deep,
        &dag,
        &tx_fixture,
        &adv,
    )
    .await;
    let (cold_median, cold_min, cold_max) = measure_cold_handshake(&server).await;

    let mut warmups = Vec::new();
    for w in 0..2 {
        let m = measure_once(
            &server,
            &stage_a_fixture,
            &base,
            &gv19,
            &deep,
            &dag,
            &tx_fixture,
        )
        .await;
        println!(
            "WARMUP {}: total_us={:.1} stage_a={:.1} stage_b={:.1} stage_c={:.1}",
            w + 1,
            m.total_ns as f64 / 1000.0,
            m.stage_a_ns as f64 / 1000.0,
            m.stage_b_ns as f64 / 1000.0,
            m.stage_c_ns as f64 / 1000.0
        );
        warmups.push(m);
    }

    let mut repeats = Vec::with_capacity(5);
    for r in 0..5 {
        let m = measure_once(
            &server,
            &stage_a_fixture,
            &base,
            &gv19,
            &deep,
            &dag,
            &tx_fixture,
        )
        .await;
        println!(
            "REPEAT {}: total_us={:.1} stage_a={:.1} stage_b={:.1} stage_c={:.1}",
            r + 1,
            m.total_ns as f64 / 1000.0,
            m.stage_a_ns as f64 / 1000.0,
            m.stage_b_ns as f64 / 1000.0,
            m.stage_c_ns as f64 / 1000.0
        );
        repeats.push(m);
    }
    drop(warmups);

    let total_stats = stats_us(&repeats.iter().map(|m| m.total_ns).collect::<Vec<_>>());
    let a_stats = stats_us(&repeats.iter().map(|m| m.stage_a_ns).collect::<Vec<_>>());
    let b_stats = stats_us(&repeats.iter().map(|m| m.stage_b_ns).collect::<Vec<_>>());
    let c_stats = stats_us(&repeats.iter().map(|m| m.stage_c_ns).collect::<Vec<_>>());
    let total_median = total_stats.median;

    let sub_a = |f: fn(&StageASub) -> u128| {
        stats_us(
            &repeats
                .iter()
                .map(|m| f(&m.a))
                .collect::<Vec<_>>(),
        )
    };
    let sub_b = |f: fn(&StageBSub) -> u128| {
        stats_us(
            &repeats
                .iter()
                .map(|m| f(&m.b))
                .collect::<Vec<_>>(),
        )
    };
    let sub_c = |f: fn(&StageCSub) -> u128| {
        stats_us(
            &repeats
                .iter()
                .map(|m| f(&m.c))
                .collect::<Vec<_>>(),
        )
    };

    let a_gettime = sub_a(|s| s.gettime_100_ns);
    let a_tx16k = sub_a(|s| s.tx16k_20_ns);
    let a_acct64k = sub_a(|s| s.acct64k_5_ns);
    let a_heavy = sub_a(|s| s.heavy256k_2_ns);
    let a_mux = sub_a(|s| s.mux32_ns);

    let b_base_verify = sub_b(|s| s.base_verify_ns);
    let b_gv19_verify = sub_b(|s| s.gv19_verify_ns);
    let b_deep = sub_b(|s| s.deep_ns);
    let b_dag = sub_b(|s| s.dag_ns);
    let b_probe = sub_b(|s| s.from_boc_base_probe_ns);

    let c_verify = sub_c(|s| s.verify_parse_ns);
    let c_toraw = sub_c(|s| s.to_raw_ns);
    let c_decode = sub_c(|s| s.decode_ns);

    println!();
    println!("=== ADNL HILL-CLIMB BENCHMARK (frozen harness) ===");
    println!("GUARDRAILS: PASS (golden_stage_a/b/c exact, adversarial {adv_count}/{adv_count} rejected, max={adv_max_us:.1} us, sanitizer PASS)");
    println!(
        "SUMMARY total_us: median={:.1} min={:.1} max={:.1} spread_pct={:.2}",
        total_stats.median, total_stats.min, total_stats.max, total_stats.spread_pct
    );
    println!(
        "SUMMARY stages median_us: stage_a={:.1} ({:.1}%) stage_b={:.1} ({:.1}%) stage_c={:.1} ({:.1}%)",
        a_stats.median,
        pct(a_stats.median, total_median),
        b_stats.median,
        pct(b_stats.median, total_median),
        c_stats.median,
        pct(c_stats.median, total_median)
    );
    println!(
        "SUB stage_a median_us (% of total_us): gettime_100={:.1} ({:.1}%) tx16k_20={:.1} ({:.1}%) acct64k_5={:.1} ({:.1}%) heavy256k_2={:.1} ({:.1}%) mux32={:.1} ({:.1}%)",
        a_gettime.median,
        pct(a_gettime.median, total_median),
        a_tx16k.median,
        pct(a_tx16k.median, total_median),
        a_acct64k.median,
        pct(a_acct64k.median, total_median),
        a_heavy.median,
        pct(a_heavy.median, total_median),
        a_mux.median,
        pct(a_mux.median, total_median)
    );
    let verify_full = b_base_verify.median + b_gv19_verify.median;
    let deep_dag = b_deep.median + b_dag.median;
    println!(
        "SUB stage_b median_us (% of total_us): verify_full={:.1} ({:.1}%) from_boc_base_probe={:.1} ({:.1}%) deep_dag_from_boc={:.1} ({:.1}%) [base_verify={:.1} gv19_verify={:.1} deep128={:.1} shared_dag={:.1}]",
        verify_full,
        pct(verify_full, total_median),
        b_probe.median,
        pct(b_probe.median, total_median),
        deep_dag,
        pct(deep_dag, total_median),
        b_base_verify.median,
        b_gv19_verify.median,
        b_deep.median,
        b_dag.median
    );
    println!(
        "SUB stage_c median_us (% of total_us): verify_parse_tx_list={:.1} ({:.1}%) tlb_tx_to_raw={:.1} ({:.1}%) decode_swap={:.1} ({:.1}%)",
        c_verify.median,
        pct(c_verify.median, total_median),
        c_toraw.median,
        pct(c_toraw.median, total_median),
        c_decode.median,
        pct(c_decode.median, total_median)
    );
    println!(
        "TELEMETRY cold_handshake_us: median={:.1} min={:.1} max={:.1}",
        cold_median, cold_min, cold_max
    );
    println!("=== END ADNL HILL-CLIMB BENCHMARK ===");

    drop(server);
}
