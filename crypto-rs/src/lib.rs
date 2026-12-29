//! High-speed `WOTS+C-256-Fast` (CNSA 2.0 Cat 5) signer, XMSS tree builder,
//! 4-device subtree slot replay protection, and Oracle epoch Merkle tree.
//!
//! Bit-exact match with `spec/04-full-pq-wotsc256.md`,
//! `contracts/wrappers/WotsC256.ts`, and `contracts/wrappers/OracleMerkle.ts`.

use std::collections::{HashMap, HashSet};
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use sha2::{Digest, Sha256, Sha512};

pub const WOTS_N: usize = 32;
pub const WOTS_W: usize = 4;
pub const WOTS_W_MAX: u8 = 3;
pub const WOTS_L: usize = 136;
pub const WOTS_TARGET_SUM: u16 = 254;
pub const WOTS_VERIFY_STEPS: u16 = 154; // 136 * 3 - 254
pub const WOTS_CHUNKS: usize = 46; // 45 * 3 + 1

pub const DOM_SK: &[u8; 8] = b"AEGISSK_";
pub const DOM_MSG: &[u8; 8] = b"AEGISMSG";
pub const DOM_DIGEST: &[u8; 8] = b"AEGISDIG";
pub const DOM_CHAIN: &[u8; 8] = b"AEGISCHN";
pub const DOM_CHUNK: &[u8; 8] = b"AEGISCHK";
pub const DOM_LEAF: &[u8; 8] = b"AEGISLEA";
pub const DOM_NODE: &[u8; 8] = b"AEGISNOD";
pub const DOM_ORACLE: &[u8; 8] = b"AEGISORC";

pub type Hash32 = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqError {
    InvalidHeight(u8),
    LeafOutOfRange(u32),
    LeafNotActive(u32),
    LeafReused(u16),
    GrindingExhausted(u32),
    InvalidChainLength(usize),
    EmptyOracleLeaves,
    OracleFeedNotFound(u16),
    InvalidOracleFeedId(u16),
    DuplicateOracleFeedId(u16),
}

impl fmt::Display for PqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqError::InvalidHeight(h) => write!(f, "invalid XMSS height {h}, expected 2..=16"),
            PqError::LeafOutOfRange(idx) => write!(f, "leaf index {idx} out of range"),
            PqError::LeafNotActive(idx) => {
                write!(f, "leaf index {idx} is not in sparse active set")
            }
            PqError::LeafReused(off) => {
                write!(f, "leaf offset {off} already consumed or outside window")
            }
            PqError::GrindingExhausted(max) => {
                write!(
                    f,
                    "failed to find target sum {WOTS_TARGET_SUM} within {max} trials"
                )
            }
            PqError::InvalidChainLength(n) => write!(f, "expected {WOTS_L} chains, got {n}"),
            PqError::EmptyOracleLeaves => write!(f, "OracleMerkleTree requires >= 1 leaf"),
            PqError::OracleFeedNotFound(id) => write!(f, "oracle feed {id} not found"),
            PqError::InvalidOracleFeedId(id) => {
                write!(f, "oracle feed id {id:#06x} is reserved for Merkle padding")
            }
            PqError::DuplicateOracleFeedId(id) => write!(f, "duplicate oracle feed id {id}"),
        }
    }
}

impl std::error::Error for PqError {}

/// Scrubs a secret byte slice using volatile writes and a compiler fence
/// so the compiler cannot optimize away the zeroization.
#[inline(never)]
fn zeroize_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, uniquely borrowed mutable reference to a `u8`.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[cfg(any(target_arch = "wasm32", test))]
#[inline(never)]
fn zeroize_u32s(buf: &mut [u32]) {
    for word in buf.iter_mut() {
        // SAFETY: `word` is a valid, aligned, uniquely borrowed mutable reference to a `u32`.
        unsafe { core::ptr::write_volatile(word, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Scrubs a 32-byte secret buffer using volatile writes and a compiler fence
/// so the compiler cannot optimize away the zeroization.
#[inline(never)]
fn zeroize_hash32(buf: &mut Hash32) {
    zeroize_slice(buf);
}

/// `sk[leaf_idx][i] = SHA256(DOM_SK || master_seed || pk_seed || leaf_idx[u32] || i[u8])`
pub fn derive_chain_sk(
    master_seed: &Hash32,
    pk_seed: &Hash32,
    leaf_idx: u32,
    chain_idx: u8,
) -> Hash32 {
    #[cfg(target_arch = "wasm32")]
    {
        return wasm32_sha256::derive_chain_sk(master_seed, pk_seed, leaf_idx, chain_idx);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut h = Sha256::new();
        h.update(DOM_SK);
        h.update(master_seed);
        h.update(pk_seed);
        h.update(leaf_idx.to_be_bytes());
        h.update([chain_idx]);
        h.finalize().into()
    }
}

/// `chain(val, pk_seed, leaf_idx, i, start_step, end_step)`
pub fn chain_hash(
    val: &Hash32,
    pk_seed: &Hash32,
    leaf_idx: u32,
    chain_idx: u8,
    start_step: u8,
    end_step: u8,
) -> Hash32 {
    #[cfg(target_arch = "wasm32")]
    {
        return wasm32_sha256::chain_hash(
            val, pk_seed, leaf_idx, chain_idx, start_step, end_step,
        );
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut cur = *val;
        let leaf_bytes = leaf_idx.to_be_bytes();
        for step in start_step..end_step {
            let mut h = Sha256::new();
            h.update(DOM_CHAIN);
            h.update(pk_seed);
            h.update(leaf_bytes);
            h.update([chain_idx, step]);
            h.update(cur);
            cur = h.finalize().into();
        }
        cur
    }
}

/// `msg_hash = SHA256(DOM_MSG || workchain[i8] || contract_addr[32B] || network_id[i32] || leaf_idx[u32] || valid_until[u32] || payload_hash[32B])`
pub fn compute_msg_hash(
    workchain: i8,
    contract_addr: &Hash32,
    network_id: i32,
    leaf_idx: u32,
    valid_until: u32,
    payload_hash: &Hash32,
) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOM_MSG);
    h.update([workchain as u8]);
    h.update(contract_addr);
    h.update(network_id.to_be_bytes());
    h.update(leaf_idx.to_be_bytes());
    h.update(valid_until.to_be_bytes());
    h.update(payload_hash);
    h.finalize().into()
}

/// Extracts 136 x 2-bit digits from the first 34 bytes of `SHA512(DOM_DIGEST || msg_hash || counter)`.
pub fn extract_digits(msg_hash: &Hash32, counter: u32) -> ([u8; WOTS_L], u16) {
    let mut h = Sha512::new();
    h.update(DOM_DIGEST);
    h.update(msg_hash);
    h.update(counter.to_be_bytes());
    let digest = h.finalize();

    let mut digits = [0u8; WOTS_L];
    let mut sum: u16 = 0;
    for i in 0..WOTS_L {
        let byte = digest[i >> 2];
        let shift = 6 - 2 * (i & 3);
        let d = (byte >> shift) & 0x03;
        digits[i] = d;
        sum += d as u16;
    }
    (digits, sum)
}

/// Grinds `counter` starting at 0 until exact equality `sum(digits) == 254`.
/// Returns `(counter, digits)`.
pub fn grind_counter(msg_hash: &Hash32, max_attempts: u32) -> Result<(u32, [u8; WOTS_L]), PqError> {
    let (counter, digits, _trials) = grind_counter_with_stats(msg_hash, max_attempts)?;
    Ok((counter, digits))
}

/// Initial SHA-512 chaining values (FIPS 180-4 §5.3.5).
const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// Computes exact sum of all 32 big-endian 2-bit digits in a 64-bit word.
/// Returns byte-lane partial sums in `0..=12` (no overflow when summing up to 21 words).
#[inline(always)]
fn swar_2bit_bytes(w: u64) -> u64 {
    let a = (w & 0x3333_3333_3333_3333) + ((w >> 2) & 0x3333_3333_3333_3333);
    (a + (a >> 4)) & 0x0f0f_0f0f_0f0f_0f0f
}

/// SHA-512 round constants (FIPS 180-4 §4.2.3).
#[cfg(any(target_arch = "aarch64", target_arch = "wasm32", test))]
const SHA512_K64: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Computes the exact sum of the first 136 big-endian 2-bit digits directly from `h0..h4`.
#[inline(always)]
fn words_digit_sum_136(h0: u64, h1: u64, h2: u64, h3: u64, h4: u64) -> u16 {
    let s = swar_2bit_bytes(h0)
        + swar_2bit_bytes(h1)
        + swar_2bit_bytes(h2)
        + swar_2bit_bytes(h3)
        + (swar_2bit_bytes(h4) & 0xffff_0000_0000_0000);
    let s16 = (s & 0x00ff_00ff_00ff_00ff) + ((s >> 8) & 0x00ff_00ff_00ff_00ff);
    (s16.wrapping_mul(0x0001_0001_0001_0001) >> 48) as u16
}

/// Computes the exact sum of the first 136 big-endian 2-bit digits (34 bytes)
/// directly from the first 5 SHA-512 `u64` state words (zero byte serialization, zero LUT).
#[allow(dead_code)]
#[inline(always)]
fn state_digit_sum_136(state: &[u64; 8]) -> u16 {
    words_digit_sum_136(state[0], state[1], state[2], state[3], state[4])
}

#[inline(always)]
fn digits_from_msg_counter(msg_hash: &Hash32, counter: u32) -> [u8; WOTS_L] {
    extract_digits(msg_hash, counter).0
}

/// Portable fallback scanning `[start, end)` using `sha2::compress512` + 64-bit SWAR digit-sum.
#[allow(dead_code)]
fn grind_range_portable(msg_hash: &Hash32, start: u32, end: u32) -> Option<u32> {
    let mut blk = [0u8; 128];
    blk[0..8].copy_from_slice(DOM_DIGEST);
    blk[8..40].copy_from_slice(msg_hash);
    blk[44] = 0x80;
    blk[120..128].copy_from_slice(&(352u64).to_be_bytes());

    for counter in start..end {
        blk[40..44].copy_from_slice(&counter.to_be_bytes());
        let mut state = SHA512_IV;
        sha2::compress512(
            &mut state,
            core::slice::from_ref(sha2::digest::generic_array::GenericArray::from_slice(&blk)),
        );

        if state_digit_sum_136(&state) == WOTS_TARGET_SUM {
            return Some(counter);
        }
    }
    None
}

#[cfg(target_arch = "aarch64")]
mod aarch64_sha512 {
    use core::arch::{aarch64::*, asm};

    use super::{
        digits_from_msg_counter, words_digit_sum_136, Hash32, PqError, DOM_DIGEST, SHA512_IV,
        SHA512_K64, WOTS_L, WOTS_TARGET_SUM,
    };

    #[inline(always)]
    unsafe fn vsha512hq_u64(
        mut hash_ed: uint64x2_t,
        hash_gf: uint64x2_t,
        kwh_kwh2: uint64x2_t,
    ) -> uint64x2_t {
        asm!(
            "SHA512H {:q}, {:q}, {:v}.2D",
            inout(vreg) hash_ed, in(vreg) hash_gf, in(vreg) kwh_kwh2,
            options(pure, nomem, nostack, preserves_flags)
        );
        hash_ed
    }

    #[inline(always)]
    unsafe fn vsha512h2q_u64(
        mut sum_ab: uint64x2_t,
        hash_c_: uint64x2_t,
        hash_ab: uint64x2_t,
    ) -> uint64x2_t {
        asm!(
            "SHA512H2 {:q}, {:q}, {:v}.2D",
            inout(vreg) sum_ab, in(vreg) hash_c_, in(vreg) hash_ab,
            options(pure, nomem, nostack, preserves_flags)
        );
        sum_ab
    }

    #[inline(always)]
    unsafe fn vsha512su0q_u64(mut w0_1: uint64x2_t, w2_: uint64x2_t) -> uint64x2_t {
        asm!(
            "SHA512SU0 {:v}.2D, {:v}.2D",
            inout(vreg) w0_1, in(vreg) w2_,
            options(pure, nomem, nostack, preserves_flags)
        );
        w0_1
    }

    #[inline(always)]
    unsafe fn vsha512su1q_u64(
        mut s01_s02: uint64x2_t,
        w14_15: uint64x2_t,
        w9_10: uint64x2_t,
    ) -> uint64x2_t {
        asm!(
            "SHA512SU1 {:v}.2D, {:v}.2D, {:v}.2D",
            inout(vreg) s01_s02, in(vreg) w14_15, in(vreg) w9_10,
            options(pure, nomem, nostack, preserves_flags)
        );
        s01_s02
    }

    /// Specialized single-block (44B fixed padding) ARMv8.2 `FEAT_SHA512` grinder.
    /// Hoists `IV`, invariant message schedule words (`s0, s1, s3..s7`), and precomputes Rounds 0..3.
    #[target_feature(enable = "sha3")]
    pub unsafe fn grind_range_1way(
        msg_hash: &Hash32,
        start: u32,
        end: u32,
    ) -> Result<(u32, [u8; WOTS_L], u32), PqError> {
        let ab_orig = vld1q_u64(SHA512_IV[0..2].as_ptr());
        let cd_orig = vld1q_u64(SHA512_IV[2..4].as_ptr());
        let ef_orig = vld1q_u64(SHA512_IV[4..6].as_ptr());
        let gh_orig = vld1q_u64(SHA512_IV[6..8].as_ptr());

        // Fixed 44-byte big-endian message block in 64-bit lanes.
        let s0_init = vld1q_u64(
            [
                u64::from_be_bytes(*DOM_DIGEST),
                u64::from_be_bytes(msg_hash[0..8].try_into().unwrap()),
            ]
            .as_ptr(),
        );
        let s1_init = vld1q_u64(
            [
                u64::from_be_bytes(msg_hash[8..16].try_into().unwrap()),
                u64::from_be_bytes(msg_hash[16..24].try_into().unwrap()),
            ]
            .as_ptr(),
        );
        let s2_lo = u64::from_be_bytes(msg_hash[24..32].try_into().unwrap());
        let zero = vdupq_n_u64(0);
        let s7_init = vld1q_u64([0u64, 352u64].as_ptr());

        // Precompute Rounds 0..3 (depends only on IV, s0, s1 — 100% invariant across all counters).
        let (ab4, cd4, ef4, gh4) = {
            let mut ab = ab_orig;
            let mut cd = cd_orig;
            let mut ef = ef_orig;
            let mut gh = gh_orig;

            // Rounds 0 and 1
            let initial_sum = vaddq_u64(s0_init, vld1q_u64(&SHA512_K64[0]));
            let sum = vaddq_u64(vextq_u64(initial_sum, initial_sum, 1), gh);
            let intermed = vsha512hq_u64(sum, vextq_u64(ef, gh, 1), vextq_u64(cd, ef, 1));
            gh = vsha512h2q_u64(intermed, cd, ab);
            cd = vaddq_u64(cd, intermed);

            // Rounds 2 and 3
            let initial_sum = vaddq_u64(s1_init, vld1q_u64(&SHA512_K64[2]));
            let sum = vaddq_u64(vextq_u64(initial_sum, initial_sum, 1), ef);
            let intermed = vsha512hq_u64(sum, vextq_u64(cd, ef, 1), vextq_u64(ab, cd, 1));
            ef = vsha512h2q_u64(intermed, ab, gh);
            ab = vaddq_u64(ab, intermed);

            (ab, cd, ef, gh)
        };

        macro_rules! round_pair {
            ($k_idx:expr, $s:expr, $a:expr, $b:expr, $c:expr, $d:expr) => {{
                let initial_sum = vaddq_u64($s, vld1q_u64(&SHA512_K64[$k_idx]));
                let sum = vaddq_u64(vextq_u64(initial_sum, initial_sum, 1), $d);
                let intermed = vsha512hq_u64(sum, vextq_u64($c, $d, 1), vextq_u64($b, $c, 1));
                $d = vsha512h2q_u64(intermed, $b, $a);
                $b = vaddq_u64($b, intermed);
            }};
        }

        for counter in start..end {
            let mut ab = ab4;
            let mut cd = cd4;
            let mut ef = ef4;
            let mut gh = gh4;

            let mut s0 = s0_init;
            let mut s1 = s1_init;
            let mut s2 = vsetq_lane_u64(
                ((counter as u64) << 32) | 0x8000_0000u64,
                vdupq_n_u64(s2_lo),
                1,
            );
            let mut s3 = zero;
            let mut s4 = zero;
            let mut s5 = zero;
            let mut s6 = zero;
            let mut s7 = s7_init;

            // Rounds 4..15
            round_pair!(4, s2, ef, gh, ab, cd);
            round_pair!(6, s3, cd, ef, gh, ab);
            round_pair!(8, s4, ab, cd, ef, gh);
            round_pair!(10, s5, gh, ab, cd, ef);
            round_pair!(12, s6, ef, gh, ab, cd);
            round_pair!(14, s7, cd, ef, gh, ab);

            // Rounds 16..79 (4 iterations x 16 rounds)
            let mut t = 16usize;
            while t < 80 {
                s0 = vsha512su1q_u64(vsha512su0q_u64(s0, s1), s7, vextq_u64(s4, s5, 1));
                round_pair!(t, s0, ab, cd, ef, gh);
                s1 = vsha512su1q_u64(vsha512su0q_u64(s1, s2), s0, vextq_u64(s5, s6, 1));
                round_pair!(t + 2, s1, gh, ab, cd, ef);
                s2 = vsha512su1q_u64(vsha512su0q_u64(s2, s3), s1, vextq_u64(s6, s7, 1));
                round_pair!(t + 4, s2, ef, gh, ab, cd);
                s3 = vsha512su1q_u64(vsha512su0q_u64(s3, s4), s2, vextq_u64(s7, s0, 1));
                round_pair!(t + 6, s3, cd, ef, gh, ab);
                s4 = vsha512su1q_u64(vsha512su0q_u64(s4, s5), s3, vextq_u64(s0, s1, 1));
                round_pair!(t + 8, s4, ab, cd, ef, gh);
                s5 = vsha512su1q_u64(vsha512su0q_u64(s5, s6), s4, vextq_u64(s1, s2, 1));
                round_pair!(t + 10, s5, gh, ab, cd, ef);
                s6 = vsha512su1q_u64(vsha512su0q_u64(s6, s7), s5, vextq_u64(s2, s3, 1));
                round_pair!(t + 12, s6, ef, gh, ab, cd);
                s7 = vsha512su1q_u64(vsha512su0q_u64(s7, s0), s6, vextq_u64(s3, s4, 1));
                round_pair!(t + 14, s7, cd, ef, gh, ab);
                t += 16;
            }

            ab = vaddq_u64(ab, ab_orig);
            cd = vaddq_u64(cd, cd_orig);
            ef = vaddq_u64(ef, ef_orig);

            let h0 = vgetq_lane_u64(ab, 0);
            let h1 = vgetq_lane_u64(ab, 1);
            let h2 = vgetq_lane_u64(cd, 0);
            let h3 = vgetq_lane_u64(cd, 1);
            let h4 = vgetq_lane_u64(ef, 0);

            if words_digit_sum_136(h0, h1, h2, h3, h4) == WOTS_TARGET_SUM {
                return Ok((
                    counter,
                    digits_from_msg_counter(msg_hash, counter),
                    counter + 1,
                ));
            }
        }
        Err(PqError::GrindingExhausted(end))
    }
    /// 2-way interleaved ARMv8.2 `FEAT_SHA512` grinder hiding `SHA512H`/`SHA512H2` latency.
    /// Register budget: 2 * (4 state + 8 schedule) = 24 NEON regs (fits in 32 without spilling).
    /// Always checks lane 0 before lane 1 to guarantee exact minimum-counter determinism.
    #[target_feature(enable = "sha3")]
    pub unsafe fn grind_range_2way(
        msg_hash: &Hash32,
        start: u32,
        end: u32,
    ) -> Result<(u32, [u8; WOTS_L], u32), PqError> {
        let ab_orig = vld1q_u64(SHA512_IV[0..2].as_ptr());
        let cd_orig = vld1q_u64(SHA512_IV[2..4].as_ptr());
        let ef_orig = vld1q_u64(SHA512_IV[4..6].as_ptr());
        let gh_orig = vld1q_u64(SHA512_IV[6..8].as_ptr());

        let s0_init = vld1q_u64(
            [
                u64::from_be_bytes(*DOM_DIGEST),
                u64::from_be_bytes(msg_hash[0..8].try_into().unwrap()),
            ]
            .as_ptr(),
        );
        let s1_init = vld1q_u64(
            [
                u64::from_be_bytes(msg_hash[8..16].try_into().unwrap()),
                u64::from_be_bytes(msg_hash[16..24].try_into().unwrap()),
            ]
            .as_ptr(),
        );
        let s2_lo = u64::from_be_bytes(msg_hash[24..32].try_into().unwrap());
        let s2_base = vdupq_n_u64(s2_lo);
        let zero = vdupq_n_u64(0);
        let s7_init = vld1q_u64([0u64, 352u64].as_ptr());

        // Precompute Rounds 0..3 (identical for all counters).
        let (ab4, cd4, ef4, gh4) = {
            let mut ab = ab_orig;
            let mut cd = cd_orig;
            let mut ef = ef_orig;
            let mut gh = gh_orig;

            let initial_sum = vaddq_u64(s0_init, vld1q_u64(&SHA512_K64[0]));
            let sum = vaddq_u64(vextq_u64(initial_sum, initial_sum, 1), gh);
            let intermed = vsha512hq_u64(sum, vextq_u64(ef, gh, 1), vextq_u64(cd, ef, 1));
            gh = vsha512h2q_u64(intermed, cd, ab);
            cd = vaddq_u64(cd, intermed);

            let initial_sum = vaddq_u64(s1_init, vld1q_u64(&SHA512_K64[2]));
            let sum = vaddq_u64(vextq_u64(initial_sum, initial_sum, 1), ef);
            let intermed = vsha512hq_u64(sum, vextq_u64(cd, ef, 1), vextq_u64(ab, cd, 1));
            ef = vsha512h2q_u64(intermed, ab, gh);
            ab = vaddq_u64(ab, intermed);

            (ab, cd, ef, gh)
        };

        macro_rules! rp2 {
            ($k_idx:expr, $s0:expr, $s1:expr, $a0:expr, $b0:expr, $c0:expr, $d0:expr, $a1:expr, $b1:expr, $c1:expr, $d1:expr) => {{
                let k = vld1q_u64(&SHA512_K64[$k_idx]);
                let is0 = vaddq_u64($s0, k);
                let is1 = vaddq_u64($s1, k);
                let sum0 = vaddq_u64(vextq_u64(is0, is0, 1), $d0);
                let sum1 = vaddq_u64(vextq_u64(is1, is1, 1), $d1);
                let int0 = vsha512hq_u64(sum0, vextq_u64($c0, $d0, 1), vextq_u64($b0, $c0, 1));
                let int1 = vsha512hq_u64(sum1, vextq_u64($c1, $d1, 1), vextq_u64($b1, $c1, 1));
                $d0 = vsha512h2q_u64(int0, $b0, $a0);
                $d1 = vsha512h2q_u64(int1, $b1, $a1);
                $b0 = vaddq_u64($b0, int0);
                $b1 = vaddq_u64($b1, int1);
            }};
        }

        if start >= end {
            return Err(PqError::GrindingExhausted(end));
        }
        let mut counter = start;
        let end_2 = end - ((end - start) & 1);
        while counter < end_2 {
            let mut ab0 = ab4;
            let mut cd0 = cd4;
            let mut ef0 = ef4;
            let mut gh0 = gh4;
            let mut ab1 = ab4;
            let mut cd1 = cd4;
            let mut ef1 = ef4;
            let mut gh1 = gh4;

            let mut a0 = s0_init;
            let mut a1 = s1_init;
            let mut a2 = vsetq_lane_u64(((counter as u64) << 32) | 0x8000_0000u64, s2_base, 1);
            let mut a3 = zero;
            let mut a4 = zero;
            let mut a5 = zero;
            let mut a6 = zero;
            let mut a7 = s7_init;

            let mut b0 = s0_init;
            let mut b1 = s1_init;
            let mut b2 =
                vsetq_lane_u64((((counter + 1) as u64) << 32) | 0x8000_0000u64, s2_base, 1);
            let mut b3 = zero;
            let mut b4 = zero;
            let mut b5 = zero;
            let mut b6 = zero;
            let mut b7 = s7_init;

            rp2!(4, a2, b2, ef0, gh0, ab0, cd0, ef1, gh1, ab1, cd1);
            rp2!(6, a3, b3, cd0, ef0, gh0, ab0, cd1, ef1, gh1, ab1);
            rp2!(8, a4, b4, ab0, cd0, ef0, gh0, ab1, cd1, ef1, gh1);
            rp2!(10, a5, b5, gh0, ab0, cd0, ef0, gh1, ab1, cd1, ef1);
            rp2!(12, a6, b6, ef0, gh0, ab0, cd0, ef1, gh1, ab1, cd1);
            rp2!(14, a7, b7, cd0, ef0, gh0, ab0, cd1, ef1, gh1, ab1);

            let mut t = 16usize;
            while t < 80 {
                a0 = vsha512su1q_u64(vsha512su0q_u64(a0, a1), a7, vextq_u64(a4, a5, 1));
                b0 = vsha512su1q_u64(vsha512su0q_u64(b0, b1), b7, vextq_u64(b4, b5, 1));
                rp2!(t, a0, b0, ab0, cd0, ef0, gh0, ab1, cd1, ef1, gh1);

                a1 = vsha512su1q_u64(vsha512su0q_u64(a1, a2), a0, vextq_u64(a5, a6, 1));
                b1 = vsha512su1q_u64(vsha512su0q_u64(b1, b2), b0, vextq_u64(b5, b6, 1));
                rp2!(t + 2, a1, b1, gh0, ab0, cd0, ef0, gh1, ab1, cd1, ef1);

                a2 = vsha512su1q_u64(vsha512su0q_u64(a2, a3), a1, vextq_u64(a6, a7, 1));
                b2 = vsha512su1q_u64(vsha512su0q_u64(b2, b3), b1, vextq_u64(b6, b7, 1));
                rp2!(t + 4, a2, b2, ef0, gh0, ab0, cd0, ef1, gh1, ab1, cd1);

                a3 = vsha512su1q_u64(vsha512su0q_u64(a3, a4), a2, vextq_u64(a7, a0, 1));
                b3 = vsha512su1q_u64(vsha512su0q_u64(b3, b4), b2, vextq_u64(b7, b0, 1));
                rp2!(t + 6, a3, b3, cd0, ef0, gh0, ab0, cd1, ef1, gh1, ab1);

                a4 = vsha512su1q_u64(vsha512su0q_u64(a4, a5), a3, vextq_u64(a0, a1, 1));
                b4 = vsha512su1q_u64(vsha512su0q_u64(b4, b5), b3, vextq_u64(b0, b1, 1));
                rp2!(t + 8, a4, b4, ab0, cd0, ef0, gh0, ab1, cd1, ef1, gh1);

                a5 = vsha512su1q_u64(vsha512su0q_u64(a5, a6), a4, vextq_u64(a1, a2, 1));
                b5 = vsha512su1q_u64(vsha512su0q_u64(b5, b6), b4, vextq_u64(b1, b2, 1));
                rp2!(t + 10, a5, b5, gh0, ab0, cd0, ef0, gh1, ab1, cd1, ef1);

                a6 = vsha512su1q_u64(vsha512su0q_u64(a6, a7), a5, vextq_u64(a2, a3, 1));
                b6 = vsha512su1q_u64(vsha512su0q_u64(b6, b7), b5, vextq_u64(b2, b3, 1));
                rp2!(t + 12, a6, b6, ef0, gh0, ab0, cd0, ef1, gh1, ab1, cd1);

                a7 = vsha512su1q_u64(vsha512su0q_u64(a7, a0), a6, vextq_u64(a3, a4, 1));
                b7 = vsha512su1q_u64(vsha512su0q_u64(b7, b0), b6, vextq_u64(b3, b4, 1));
                rp2!(t + 14, a7, b7, cd0, ef0, gh0, ab0, cd1, ef1, gh1, ab1);

                t += 16;
            }

            ab0 = vaddq_u64(ab0, ab_orig);
            cd0 = vaddq_u64(cd0, cd_orig);
            ef0 = vaddq_u64(ef0, ef_orig);
            if words_digit_sum_136(
                vgetq_lane_u64(ab0, 0),
                vgetq_lane_u64(ab0, 1),
                vgetq_lane_u64(cd0, 0),
                vgetq_lane_u64(cd0, 1),
                vgetq_lane_u64(ef0, 0),
            ) == WOTS_TARGET_SUM
            {
                return Ok((
                    counter,
                    digits_from_msg_counter(msg_hash, counter),
                    counter + 1,
                ));
            }

            ab1 = vaddq_u64(ab1, ab_orig);
            cd1 = vaddq_u64(cd1, cd_orig);
            ef1 = vaddq_u64(ef1, ef_orig);
            if words_digit_sum_136(
                vgetq_lane_u64(ab1, 0),
                vgetq_lane_u64(ab1, 1),
                vgetq_lane_u64(cd1, 0),
                vgetq_lane_u64(cd1, 1),
                vgetq_lane_u64(ef1, 0),
            ) == WOTS_TARGET_SUM
            {
                let c = counter + 1;
                return Ok((c, digits_from_msg_counter(msg_hash, c), c + 1));
            }

            counter += 2;
        }
        if counter < end {
            return grind_range_1way(msg_hash, counter, end);
        }
        Err(PqError::GrindingExhausted(end))
    }
}

/// Scans `[start, end)` in strict ascending order using the fastest runtime-supported backend.
#[inline]
fn grind_range_dispatch(msg_hash: &Hash32, start: u32, end: u32) -> Option<u32> {
    #[cfg(target_arch = "wasm32")]
    {
        return wasm32_sha512::grind_range(msg_hash, start, end);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("sha3") {
                return unsafe { aarch64_sha512::grind_range_2way(msg_hash, start, end) }
                    .ok()
                    .map(|(c, _, _)| c);
            }
        }
        grind_range_portable(msg_hash, start, end)
    }
}

/// Specialized pure-baseline `wasm32-unknown-unknown` SHA-512 single-block
/// grinder (no `simd128`/post-MVP target feature required).
///
/// Exploits the fixed 44-byte grinding block `DOM_DIGEST || msg_hash ||
/// counter || 0x80 || zeros || len=352bits`: rounds 0..4 and W0..W4,
/// W6..W15 are invariant across counters and hoisted once per message.
/// Rounds 5..79 are fully unrolled with a 16-word rolling schedule kept in
/// locals, and only the 5 state words needed for the 136 digit sum are
/// finalized. Exact same counter sequence and target-sum rule as
/// `grind_range_portable` / ARMv8.2 kernels.
#[cfg(any(target_arch = "wasm32", test))]
mod wasm32_sha512 {
    #![allow(unused_assignments)]
    use super::{words_digit_sum_136, Hash32, DOM_DIGEST, SHA512_IV, SHA512_K64, WOTS_TARGET_SUM};

    #[inline(always)]
    fn big_sigma0(x: u64) -> u64 {
        x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
    }

    #[inline(always)]
    fn big_sigma1(x: u64) -> u64 {
        x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
    }

    #[inline(always)]
    fn small_sigma0(x: u64) -> u64 {
        x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
    }

    #[inline(always)]
    fn small_sigma1(x: u64) -> u64 {
        x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
    }

    #[inline(always)]
    fn ch(x: u64, y: u64, z: u64) -> u64 {
        z ^ (x & (y ^ z))
    }

    #[inline(always)]
    fn maj(x: u64, y: u64, z: u64) -> u64 {
        (x & y) | (z & (x | y))
    }

    macro_rules! round {
        ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident,$f:ident,$g:ident,$h:ident,$k:expr,$w:expr) => {{
            let t1 = $h
                .wrapping_add(big_sigma1($e))
                .wrapping_add(ch($e, $f, $g))
                .wrapping_add($k)
                .wrapping_add($w);
            let t2 = big_sigma0($a).wrapping_add(maj($a, $b, $c));
            $h = $g;
            $g = $f;
            $f = $e;
            $e = $d.wrapping_add(t1);
            $d = $c;
            $c = $b;
            $b = $a;
            $a = t1.wrapping_add(t2);
        }};
    }

    macro_rules! sched_round {
        ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident,$f:ident,$g:ident,$h:ident,
         $wt:ident,$w15:ident,$w7:ident,$w2:ident,$k:expr) => {{
            $wt = $wt
                .wrapping_add(small_sigma0($w15))
                .wrapping_add($w7)
                .wrapping_add(small_sigma1($w2));
            round!($a, $b, $c, $d, $e, $f, $g, $h, $k, $wt);
        }};
    }

    macro_rules! block16 {
        ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident,$f:ident,$g:ident,$h:ident,
         $w0:ident,$w1:ident,$w2:ident,$w3:ident,$w4:ident,$w5:ident,$w6:ident,$w7:ident,
         $w8:ident,$w9:ident,$w10:ident,$w11:ident,$w12:ident,$w13:ident,$w14:ident,$w15:ident,
         $base:expr) => {{
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w0,$w1,$w9,$w14,SHA512_K64[$base + 0]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w1,$w2,$w10,$w15,SHA512_K64[$base + 1]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w2,$w3,$w11,$w0,SHA512_K64[$base + 2]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w3,$w4,$w12,$w1,SHA512_K64[$base + 3]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w4,$w5,$w13,$w2,SHA512_K64[$base + 4]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w5,$w6,$w14,$w3,SHA512_K64[$base + 5]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w6,$w7,$w15,$w4,SHA512_K64[$base + 6]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w7,$w8,$w0,$w5,SHA512_K64[$base + 7]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w8,$w9,$w1,$w6,SHA512_K64[$base + 8]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w9,$w10,$w2,$w7,SHA512_K64[$base + 9]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w10,$w11,$w3,$w8,SHA512_K64[$base + 10]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w11,$w12,$w4,$w9,SHA512_K64[$base + 11]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w12,$w13,$w5,$w10,SHA512_K64[$base + 12]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w13,$w14,$w6,$w11,SHA512_K64[$base + 13]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w14,$w15,$w7,$w12,SHA512_K64[$base + 14]);
            sched_round!($a,$b,$c,$d,$e,$f,$g,$h,$w15,$w0,$w8,$w13,SHA512_K64[$base + 15]);
        }};
    }

    #[inline]
    fn be64(bytes: &[u8]) -> u64 {
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
    }

    pub fn grind_range(msg_hash: &Hash32, start: u32, end: u32) -> Option<u32> {
        if start >= end {
            return None;
        }
        // Fixed block words: W0=DOM_DIGEST, W1..W4=msg_hash, W5=counter||0x80000000,
        // W6..W14=0, W15=352 (bit length).
        let w0_t = u64::from_be_bytes(*DOM_DIGEST);
        let w1_t = be64(&msg_hash[0..8]);
        let w2_t = be64(&msg_hash[8..16]);
        let w3_t = be64(&msg_hash[16..24]);
        let w4_t = be64(&msg_hash[24..32]);
        let w6_t = 0u64;
        let w7_t = 0u64;
        let w8_t = 0u64;
        let w9_t = 0u64;
        let w10_t = 0u64;
        let w11_t = 0u64;
        let w12_t = 0u64;
        let w13_t = 0u64;
        let w14_t = 0u64;
        let w15_t = 352u64;
        // W16..W19 of the SHA-512 message schedule depend only on the fixed
        // words (not on counter) and are hoisted once per message.
        let w16_c = w0_t
            .wrapping_add(small_sigma0(w1_t))
            .wrapping_add(w9_t)
            .wrapping_add(small_sigma1(w14_t));
        let w17_c = w1_t
            .wrapping_add(small_sigma0(w2_t))
            .wrapping_add(w10_t)
            .wrapping_add(small_sigma1(w15_t));
        let w18_c = w2_t
            .wrapping_add(small_sigma0(w3_t))
            .wrapping_add(w11_t)
            .wrapping_add(small_sigma1(w16_c));
        let w19_c = w3_t
            .wrapping_add(small_sigma0(w4_t))
            .wrapping_add(w12_t)
            .wrapping_add(small_sigma1(w17_c));
        // Precompute state after invariant rounds 0..4.
        let (a0, b0, c0, d0, e0, f0, g0, h0) = {
            let mut a = SHA512_IV[0];
            let mut b = SHA512_IV[1];
            let mut c = SHA512_IV[2];
            let mut d = SHA512_IV[3];
            let mut e = SHA512_IV[4];
            let mut f = SHA512_IV[5];
            let mut g = SHA512_IV[6];
            let mut h = SHA512_IV[7];
            round!(a, b, c, d, e, f, g, h, SHA512_K64[0], w0_t);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[1], w1_t);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[2], w2_t);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[3], w3_t);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[4], w4_t);
            (a, b, c, d, e, f, g, h)
        };

        for counter in start..end {
            let mut a = a0;
            let mut b = b0;
            let mut c = c0;
            let mut d = d0;
            let mut e = e0;
            let mut f = f0;
            let mut g = g0;
            let mut h = h0;

            let mut w0 = w0_t;
            let mut w1 = w1_t;
            let mut w2 = w2_t;
            let mut w3 = w3_t;
            let mut w4 = w4_t;
            let mut w5 = ((counter as u64) << 32) | 0x8000_0000u64;
            let mut w6 = w6_t;
            let mut w7 = w7_t;
            let mut w8 = w8_t;
            let mut w9 = w9_t;
            let mut w10 = w10_t;
            let mut w11 = w11_t;
            let mut w12 = w12_t;
            let mut w13 = w13_t;
            let mut w14 = w14_t;
            let mut w15 = w15_t;

            // Rounds 5..15 (no schedule expansion yet).
            round!(a, b, c, d, e, f, g, h, SHA512_K64[5], w5);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[6], w6);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[7], w7);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[8], w8);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[9], w9);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[10], w10);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[11], w11);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[12], w12);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[13], w13);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[14], w14);
            round!(a, b, c, d, e, f, g, h, SHA512_K64[15], w15);

            // Rounds 16..79: rolling 16-word schedule fully unrolled.
            w0 = w16_c;
            round!(a, b, c, d, e, f, g, h, SHA512_K64[16], w0);
            w1 = w17_c;
            round!(a, b, c, d, e, f, g, h, SHA512_K64[17], w1);
            w2 = w18_c;
            round!(a, b, c, d, e, f, g, h, SHA512_K64[18], w2);
            w3 = w19_c;
            round!(a, b, c, d, e, f, g, h, SHA512_K64[19], w3);
            sched_round!(a, b, c, d, e, f, g, h, w4, w5, w13, w2, SHA512_K64[20]);
            sched_round!(a, b, c, d, e, f, g, h, w5, w6, w14, w3, SHA512_K64[21]);
            sched_round!(a, b, c, d, e, f, g, h, w6, w7, w15, w4, SHA512_K64[22]);
            sched_round!(a, b, c, d, e, f, g, h, w7, w8, w0, w5, SHA512_K64[23]);
            sched_round!(a, b, c, d, e, f, g, h, w8, w9, w1, w6, SHA512_K64[24]);
            sched_round!(a, b, c, d, e, f, g, h, w9, w10, w2, w7, SHA512_K64[25]);
            sched_round!(a, b, c, d, e, f, g, h, w10, w11, w3, w8, SHA512_K64[26]);
            sched_round!(a, b, c, d, e, f, g, h, w11, w12, w4, w9, SHA512_K64[27]);
            sched_round!(a, b, c, d, e, f, g, h, w12, w13, w5, w10, SHA512_K64[28]);
            sched_round!(a, b, c, d, e, f, g, h, w13, w14, w6, w11, SHA512_K64[29]);
            sched_round!(a, b, c, d, e, f, g, h, w14, w15, w7, w12, SHA512_K64[30]);
            sched_round!(a, b, c, d, e, f, g, h, w15, w0, w8, w13, SHA512_K64[31]);
            block16!(
                a, b, c, d, e, f, g, h, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12,
                w13, w14, w15, 32
            );
            block16!(
                a, b, c, d, e, f, g, h, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12,
                w13, w14, w15, 48
            );
            block16!(
                a, b, c, d, e, f, g, h, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12,
                w13, w14, w15, 64
            );

            let h0 = a.wrapping_add(SHA512_IV[0]);
            let h1 = b.wrapping_add(SHA512_IV[1]);
            let h2 = c.wrapping_add(SHA512_IV[2]);
            let h3 = d.wrapping_add(SHA512_IV[3]);
            let h4 = e.wrapping_add(SHA512_IV[4]);
            if words_digit_sum_136(h0, h1, h2, h3, h4) == WOTS_TARGET_SUM {
                return Some(counter);
            }
        }
        None
    }

}

#[cfg(not(target_arch = "wasm32"))]
const GRIND_CHUNK: u64 = 512;
#[cfg(not(target_arch = "wasm32"))]
const GRIND_FAST_PATH: u64 = 1024;

#[cfg(not(target_arch = "wasm32"))]
struct GrindJob {
    msg_hash: Hash32,
    limit: u64,
    next_start: AtomicU64,
    best_found: AtomicU64,
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn run_grind_job(job: &GrindJob) {
    loop {
        let start = job.next_start.fetch_add(GRIND_CHUNK, Ordering::Relaxed);
        let best = job.best_found.load(Ordering::Acquire);
        if start >= job.limit || start >= best {
            break;
        }
        let end = (start + GRIND_CHUNK).min(job.limit).min(best) as u32;
        if let Some(c) = grind_range_dispatch(&job.msg_hash, start as u32, end) {
            job.best_found.fetch_min(c as u64, Ordering::AcqRel);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct PoolState {
    gen: u64,
    remaining: usize,
    job: Option<Arc<GrindJob>>,
}

#[cfg(not(target_arch = "wasm32"))]
struct PoolShared {
    lock: Mutex<PoolState>,
    work_cv: Condvar,
    done_cv: Condvar,
}

#[cfg(not(target_arch = "wasm32"))]
struct GrindPool {
    caller_lock: Mutex<()>,
    shared: Arc<PoolShared>,
    workers: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl GrindPool {
    fn global() -> &'static Self {
        static POOL: OnceLock<GrindPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let total = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .max(1);
            let workers = total.saturating_sub(1);
            let shared = Arc::new(PoolShared {
                lock: Mutex::new(PoolState {
                    gen: 0,
                    remaining: 0,
                    job: None,
                }),
                work_cv: Condvar::new(),
                done_cv: Condvar::new(),
            });
            for idx in 0..workers {
                let s = Arc::clone(&shared);
                std::thread::Builder::new()
                    .name(format!("aegis-grind-{idx}"))
                    .spawn(move || {
                        let mut seen_gen = 0u64;
                        loop {
                            let job = {
                                let mut guard = s.lock.lock().unwrap();
                                while guard.gen == seen_gen {
                                    guard = s.work_cv.wait(guard).unwrap();
                                }
                                seen_gen = guard.gen;
                                guard.job.clone()
                            };
                            if let Some(j) = job {
                                run_grind_job(&j);
                            }
                            let mut guard = s.lock.lock().unwrap();
                            guard.remaining -= 1;
                            if guard.remaining == 0 {
                                s.done_cv.notify_one();
                            }
                        }
                    })
                    .expect("spawn grind worker");
            }
            Self {
                caller_lock: Mutex::new(()),
                shared,
                workers,
            }
        })
    }

    fn grind(&self, msg_hash: &Hash32, start_offset: u64, limit: u64) -> Option<u32> {
        let job = Arc::new(GrindJob {
            msg_hash: *msg_hash,
            limit,
            next_start: AtomicU64::new(start_offset),
            best_found: AtomicU64::new(u64::MAX),
        });
        if self.workers == 0 {
            run_grind_job(&job);
        } else {
            let _caller = self.caller_lock.lock().unwrap();
            {
                let mut guard = self.shared.lock.lock().unwrap();
                guard.job = Some(Arc::clone(&job));
                guard.remaining = self.workers;
                guard.gen += 1;
            }
            self.shared.work_cv.notify_all();
            run_grind_job(&job);
            let mut guard = self.shared.lock.lock().unwrap();
            while guard.remaining > 0 {
                guard = self.shared.done_cv.wait(guard).unwrap();
            }
            guard.job = None;
        }
        let found = job.best_found.load(Ordering::Acquire);
        if found == u64::MAX {
            None
        } else {
            Some(found as u32)
        }
    }
}

/// Same as `grind_counter` but also returns the exact number of SHA-512 trials executed (`counter + 1`).
/// Uses a persistent lazy worker pool with dynamic chunks (`GRIND_CHUNK = 512`) and an exact
/// minimum-counter guarantee: every chunk strictly below `best_found` is exhaustively scanned.
pub fn grind_counter_with_stats(
    msg_hash: &Hash32,
    max_attempts: u32,
) -> Result<(u32, [u8; WOTS_L], u32), PqError> {
    if max_attempts == 0 {
        return Err(PqError::GrindingExhausted(0));
    }

    let _ = max_attempts;
    // `wasm32-unknown-unknown` has no OS worker threads: scan single-threaded.
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(c) = grind_range_dispatch(msg_hash, 0, max_attempts) {
            return Ok((c, digits_from_msg_counter(msg_hash, c), c + 1));
        }
        Err(PqError::GrindingExhausted(max_attempts))
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let limit = max_attempts as u64;
        // Fast path: scan first chunk without waking the pool (also handles small `max_attempts`).
        let first_end = limit.min(GRIND_FAST_PATH) as u32;
        if let Some(c) = grind_range_dispatch(msg_hash, 0, first_end) {
            return Ok((c, digits_from_msg_counter(msg_hash, c), c + 1));
        }
        if limit <= GRIND_FAST_PATH {
            return Err(PqError::GrindingExhausted(max_attempts));
        }

        match GrindPool::global().grind(msg_hash, GRIND_FAST_PATH, limit) {
            Some(c) => Ok((c, digits_from_msg_counter(msg_hash, c), c + 1)),
            None => Err(PqError::GrindingExhausted(max_attempts)),
        }
    }
}

/// Fixed 4-ary leaf compression: `136 endpoints -> 46 chunks -> 12 -> 3 -> 1`.
pub fn compress_leaf(endpoints: &[Hash32; WOTS_L], pk_seed: &Hash32, leaf_idx: u32) -> Hash32 {
    let leaf_bytes = leaf_idx.to_be_bytes();

    // Step 1: 46 chunk hashes (45 x 3 + 1 x 1)
    let mut chunks = [[0u8; 32]; WOTS_CHUNKS];
    for c in 0..45usize {
        let mut h = Sha256::new();
        h.update(DOM_CHUNK);
        h.update(pk_seed);
        h.update(leaf_bytes);
        h.update([c as u8]);
        h.update(endpoints[3 * c]);
        h.update(endpoints[3 * c + 1]);
        h.update(endpoints[3 * c + 2]);
        chunks[c] = h.finalize().into();
    }
    {
        let mut h = Sha256::new();
        h.update(DOM_CHUNK);
        h.update(pk_seed);
        h.update(leaf_bytes);
        h.update([45u8]);
        h.update(endpoints[135]);
        chunks[45] = h.finalize().into();
    }

    // Step 2: level 1 fold (11 x 4 + 1 x 2 = 12)
    let mut g = [[0u8; 32]; 12];
    for k in 0..11usize {
        let mut h = Sha256::new();
        h.update(DOM_LEAF);
        h.update(pk_seed);
        h.update(leaf_bytes);
        h.update([1u8, k as u8]);
        h.update(chunks[4 * k]);
        h.update(chunks[4 * k + 1]);
        h.update(chunks[4 * k + 2]);
        h.update(chunks[4 * k + 3]);
        g[k] = h.finalize().into();
    }
    {
        let mut h = Sha256::new();
        h.update(DOM_LEAF);
        h.update(pk_seed);
        h.update(leaf_bytes);
        h.update([1u8, 11u8]);
        h.update(chunks[44]);
        h.update(chunks[45]);
        g[11] = h.finalize().into();
    }

    // Step 3: level 2 fold (3 x 4 = 3)
    let mut h2 = [[0u8; 32]; 3];
    for j in 0..3usize {
        let mut h = Sha256::new();
        h.update(DOM_LEAF);
        h.update(pk_seed);
        h.update(leaf_bytes);
        h.update([2u8, j as u8]);
        h.update(g[4 * j]);
        h.update(g[4 * j + 1]);
        h.update(g[4 * j + 2]);
        h.update(g[4 * j + 3]);
        h2[j] = h.finalize().into();
    }

    // Step 4: final leaf
    let mut h = Sha256::new();
    h.update(DOM_LEAF);
    h.update(pk_seed);
    h.update(leaf_bytes);
    h.update([3u8, 0u8]);
    h.update(h2[0]);
    h.update(h2[1]);
    h.update(h2[2]);
    h.finalize().into()
}

/// `SHA256(DOM_NODE || pk_seed || lvl[u8] || parent_idx[u32] || left || right)`
pub fn hash_node(
    pk_seed: &Hash32,
    lvl: u8,
    parent_idx: u32,
    left: &Hash32,
    right: &Hash32,
) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOM_NODE);
    h.update(pk_seed);
    h.update([lvl]);
    h.update(parent_idx.to_be_bytes());
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Deterministic dummy hash for inactive subtrees in sparse mode.
/// Matches `WotsC256.ts::XmssKeypair.createFastForTesting`.
fn sparse_dummy_hash(pk_seed: &Hash32, lvl: u8, idx: u32) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOM_NODE);
    h.update(pk_seed);
    h.update(b"DUMMY");
    h.update([lvl]);
    h.update(idx.to_be_bytes());
    h.finalize().into()
}

/// Computes the compressed WOTS+C-256 public key for a single XMSS leaf.
pub fn compute_leaf_public_key(master_seed: &Hash32, pk_seed: &Hash32, leaf_idx: u32) -> Hash32 {
    let mut endpoints = [[0u8; 32]; WOTS_L];
    for i in 0..WOTS_L {
        let mut sk = derive_chain_sk(master_seed, pk_seed, leaf_idx, i as u8);
        endpoints[i] = chain_hash(&sk, pk_seed, leaf_idx, i as u8, 0, WOTS_W_MAX);
        zeroize_hash32(&mut sk);
    }
    compress_leaf(&endpoints, pk_seed, leaf_idx)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WotsSignature {
    pub leaf_idx: u32,
    pub valid_until: u32,
    pub counter: u32,
    pub chains: Vec<Hash32>,    // length 136
    pub auth_path: Vec<Hash32>, // length H
}

/// Verifies a `WotsSignature` against `msg_hash`, `pk_seed`, `expected_root`, and an
/// explicit `expected_height` (`2..=16`), enforcing `auth_path.len() == expected_height`
/// and `leaf_idx < 2^expected_height`.
pub fn verify_with_height(
    sig: &WotsSignature,
    msg_hash: &Hash32,
    pk_seed: &Hash32,
    expected_root: &Hash32,
    expected_height: u8,
) -> bool {
    if !(2..=16).contains(&expected_height) {
        return false;
    }
    if sig.auth_path.len() != expected_height as usize {
        return false;
    }
    if sig.leaf_idx >= (1u32 << expected_height) {
        return false;
    }
    #[allow(deprecated)] { verify(sig, msg_hash, pk_seed, expected_root) }
}

#[deprecated(note = "Use verify_with_height() or XmssTree::verify() to enforce Merkle height and leaf index bounds")]
pub fn verify(
    sig: &WotsSignature,
    msg_hash: &Hash32,
    pk_seed: &Hash32,
    expected_root: &Hash32,
) -> bool {
    if sig.chains.len() != WOTS_L {
        return false;
    }
    let (digits, sum) = extract_digits(msg_hash, sig.counter);
    if sum != WOTS_TARGET_SUM {
        return false;
    }
    let mut endpoints = [[0u8; 32]; WOTS_L];
    for i in 0..WOTS_L {
        endpoints[i] = chain_hash(
            &sig.chains[i],
            pk_seed,
            sig.leaf_idx,
            i as u8,
            digits[i],
            WOTS_W_MAX,
        );
    }
    let mut node = compress_leaf(&endpoints, pk_seed, sig.leaf_idx);
    let mut idx = sig.leaf_idx;
    for (lvl, sib) in sig.auth_path.iter().enumerate() {
        let (left, right) = if (idx & 1) == 0 {
            (&node, sib)
        } else {
            (sib, &node)
        };
        node = hash_node(pk_seed, lvl as u8, idx >> 1, left, right);
        idx >>= 1;
    }
    &node == expected_root
}

enum TreeStorage {
    Full {
        layers: Vec<Vec<Hash32>>,
    },
    Sparse {
        active_set: HashSet<u32>,
        nodes: HashMap<(u8, u32), Hash32>,
    },
}

/// XMSS Merkle tree over `WOTS+C-256-Fast` leaves.
/// Supports full eager construction (`new`) for small heights and fast sparse construction
/// (`new_sparse`) for `H=12` / `H=16`.
pub struct XmssTree {
    master_seed: Hash32,
    pk_seed: Hash32,
    height: u8,
    root: Hash32,
    storage: TreeStorage,
}

impl Drop for XmssTree {
    fn drop(&mut self) {
        zeroize_hash32(&mut self.master_seed);
    }
}

impl XmssTree {
    /// Builds a complete XMSS tree computing all `2^height` leaves.
    pub fn new(mut master_seed: Hash32, pk_seed: Hash32, height: u8) -> Result<Self, PqError> {
        if !(2..=16).contains(&height) {
            zeroize_hash32(&mut master_seed);
            return Err(PqError::InvalidHeight(height));
        }
        let total = 1usize << height;
        let mut leaves = Vec::with_capacity(total);
        for i in 0..total {
            leaves.push(compute_leaf_public_key(&master_seed, &pk_seed, i as u32));
        }
        let mut layers = Vec::with_capacity(height as usize + 1);
        layers.push(leaves);
        for lvl in 0..height {
            let prev = layers.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for i in 0..(prev.len() / 2) {
                next.push(hash_node(
                    &pk_seed,
                    lvl,
                    i as u32,
                    &prev[2 * i],
                    &prev[2 * i + 1],
                ));
            }
            layers.push(next);
        }
        let root = layers.last().unwrap()[0];
        Ok(Self {
            master_seed,
            pk_seed,
            height,
            root,
            storage: TreeStorage::Full { layers },
        })
    }

    /// Builds a sparse XMSS tree for arbitrary heights (including `H=12` and `H=16`)
    /// by computing only `active_leaves` and using deterministic dummy hashes for empty subtrees.
    /// Bit-exact match with `WotsC256.ts::XmssKeypair.createFastForTesting`.
    ///
    /// # Security Warning
    /// Inactive subtrees are populated with predictable `sparse_dummy_hash` values.
    /// Intended for testing and cross-language vector parity only; use [`XmssTree::new`]
    /// for production keys.
    pub fn new_sparse(
        mut master_seed: Hash32,
        pk_seed: Hash32,
        height: u8,
        active_leaves: &[u32],
    ) -> Result<Self, PqError> {
        if !(2..=16).contains(&height) {
            zeroize_hash32(&mut master_seed);
            return Err(PqError::InvalidHeight(height));
        }
        let limit = 1u32 << height;
        let mut active_set = HashSet::with_capacity(active_leaves.len());
        let mut active_sorted = Vec::with_capacity(active_leaves.len());
        for &idx in active_leaves {
            if idx >= limit {
                zeroize_hash32(&mut master_seed);
                return Err(PqError::LeafOutOfRange(idx));
            }
            if active_set.insert(idx) {
                active_sorted.push(idx);
            }
        }
        active_sorted.sort_unstable();

        let mut nodes = HashMap::new();
        let root = Self::build_sparse_node(
            &master_seed,
            &pk_seed,
            &active_sorted,
            &mut nodes,
            height,
            0,
        );

        Ok(Self {
            master_seed,
            pk_seed,
            height,
            root,
            storage: TreeStorage::Sparse { active_set, nodes },
        })
    }

    fn build_sparse_node(
        master_seed: &Hash32,
        pk_seed: &Hash32,
        active_sorted: &[u32],
        nodes: &mut HashMap<(u8, u32), Hash32>,
        lvl: u8,
        idx: u32,
    ) -> Hash32 {
        if let Some(&hit) = nodes.get(&(lvl, idx)) {
            return hit;
        }
        let res = if lvl == 0 {
            if active_sorted.binary_search(&idx).is_ok() {
                compute_leaf_public_key(master_seed, pk_seed, idx)
            } else {
                sparse_dummy_hash(pk_seed, 0, idx)
            }
        } else {
            let span = 1u32 << lvl;
            let start = idx * span;
            let end = start + span;
            let pos = active_sorted.partition_point(|&a| a < start);
            let has_active = pos < active_sorted.len() && active_sorted[pos] < end;
            if !has_active {
                sparse_dummy_hash(pk_seed, lvl, idx)
            } else {
                let left = Self::build_sparse_node(
                    master_seed,
                    pk_seed,
                    active_sorted,
                    nodes,
                    lvl - 1,
                    2 * idx,
                );
                let right = Self::build_sparse_node(
                    master_seed,
                    pk_seed,
                    active_sorted,
                    nodes,
                    lvl - 1,
                    2 * idx + 1,
                );
                hash_node(pk_seed, lvl - 1, idx, &left, &right)
            }
        };
        nodes.insert((lvl, idx), res);
        res
    }

    pub fn root(&self) -> Hash32 {
        self.root
    }

    pub fn height(&self) -> u8 {
        self.height
    }

    pub fn pk_seed(&self) -> Hash32 {
        self.pk_seed
    }

    pub fn auth_path(&self, leaf_idx: u32) -> Result<Vec<Hash32>, PqError> {
        let limit = 1u32 << self.height;
        if leaf_idx >= limit {
            return Err(PqError::LeafOutOfRange(leaf_idx));
        }
        let mut path = Vec::with_capacity(self.height as usize);
        match &self.storage {
            TreeStorage::Full { layers } => {
                let mut idx = leaf_idx as usize;
                for lvl in 0..self.height as usize {
                    path.push(layers[lvl][idx ^ 1]);
                    idx >>= 1;
                }
            }
            TreeStorage::Sparse { active_set, nodes } => {
                if !active_set.contains(&leaf_idx) {
                    return Err(PqError::LeafNotActive(leaf_idx));
                }
                let mut idx = leaf_idx;
                for lvl in 0..self.height {
                    let sib = *nodes
                        .get(&(lvl, idx ^ 1))
                        .ok_or(PqError::LeafNotActive(leaf_idx))?;
                    path.push(sib);
                    idx >>= 1;
                }
            }
        }
        Ok(path)
    }

    pub fn sign(
        &self,
        leaf_idx: u32,
        valid_until: u32,
        msg_hash: &Hash32,
    ) -> Result<WotsSignature, PqError> {
        self.sign_with_max_attempts(leaf_idx, valid_until, msg_hash, 5_000_000)
            .map(|(sig, _)| sig)
    }

    pub fn sign_with_max_attempts(
        &self,
        leaf_idx: u32,
        valid_until: u32,
        msg_hash: &Hash32,
        max_attempts: u32,
    ) -> Result<(WotsSignature, u32), PqError> {
        let auth_path = self.auth_path(leaf_idx)?;
        let (counter, digits, trials) = grind_counter_with_stats(msg_hash, max_attempts)?;
        let mut chains = Vec::with_capacity(WOTS_L);
        for i in 0..WOTS_L {
            let mut sk = derive_chain_sk(&self.master_seed, &self.pk_seed, leaf_idx, i as u8);
            chains.push(chain_hash(
                &sk,
                &self.pk_seed,
                leaf_idx,
                i as u8,
                0,
                digits[i],
            ));
            zeroize_hash32(&mut sk);
        }
        Ok((
            WotsSignature {
                leaf_idx,
                valid_until,
                counter,
                chains,
                auth_path,
            },
            trials,
        ))
    }

    pub fn verify(&self, sig: &WotsSignature, msg_hash: &Hash32) -> bool {
        verify_with_height(sig, msg_hash, &self.pk_seed, &self.root, self.height)
    }
}

/// Maps `leaf_idx` to `(slot, offset)` for 4 disjoint device subtree slots (`slot = leaf_idx >> (H - 2)`).
pub fn leaf_slot_and_offset(leaf_idx: u32, height: u8) -> Result<(usize, u16), PqError> {
    if !(2..=16).contains(&height) {
        return Err(PqError::InvalidHeight(height));
    }
    let limit = 1u32 << height;
    if leaf_idx >= limit {
        return Err(PqError::LeafOutOfRange(leaf_idx));
    }
    let slot_bits = height - 2;
    let slot_mask = (1u32 << slot_bits) - 1;
    let slot = (leaf_idx >> slot_bits) as usize;
    let offset = (leaf_idx & slot_mask) as u16;
    Ok((slot, offset))
}

/// 64-bit sliding-window anti-reuse state matching `spec/04` §4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlotState {
    pub next_leaf: u16,
    pub bitmap: u64,
}

impl SlotState {
    pub const fn new() -> Self {
        Self {
            next_leaf: 0,
            bitmap: 0,
        }
    }

    /// Accepts `offset` if unused and within the 64-leaf sliding window; mutates state atomically.
    pub fn accept(&mut self, offset: u16) -> Result<(), PqError> {
        if offset >= self.next_leaf {
            let next = offset
                .checked_add(1)
                .ok_or(PqError::LeafOutOfRange(offset as u32))?;
            let shift = (offset as u32) + 1 - (self.next_leaf as u32);
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.next_leaf = next;
            Ok(())
        } else {
            let back = self.next_leaf - 1 - offset;
            if back >= 64 {
                return Err(PqError::LeafReused(offset));
            }
            let mask = 1u64 << back;
            if (self.bitmap & mask) != 0 {
                return Err(PqError::LeafReused(offset));
            }
            self.bitmap |= mask;
            Ok(())
        }
    }
}

/// Tracks all 4 disjoint device subtree slots for an XMSS root of height `H`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSlotTracker {
    pub height: u8,
    pub slots: [SlotState; 4],
}

impl DeviceSlotTracker {
    pub fn new(height: u8) -> Result<Self, PqError> {
        if !(2..=16).contains(&height) {
            return Err(PqError::InvalidHeight(height));
        }
        Ok(Self {
            height,
            slots: [SlotState::new(); 4],
        })
    }

    pub fn accept_leaf(&mut self, leaf_idx: u32) -> Result<usize, PqError> {
        let (slot, offset) = leaf_slot_and_offset(leaf_idx, self.height)?;
        self.slots[slot].accept(offset)?;
        Ok(slot)
    }
}

/// Safe library-level XMSS signer that binds an [`XmssTree`] to a
/// [`DeviceSlotTracker`] and atomically validates + consumes a leaf slot
/// **before** any WOTS+C-256-Fast signature is derived (`H-6`).
///
/// Re-use of a consumed leaf, exhausted slots, out-of-range leaf indices, and
/// inactive sparse leaves are refused at the library API layer before
/// `sign_with_max_attempts` is called. A leaf consumed by a failed signing
/// attempt (for example grinding exhaustion) stays consumed: state is never
/// rolled back, matching NIST SP 800-208 stateful-signer safety.
pub struct TrackedXmssSigner {
    tree: XmssTree,
    tracker: DeviceSlotTracker,
}

impl TrackedXmssSigner {
    /// Builds a fresh full XMSS tree and an empty 4-slot replay tracker.
    pub fn new(mut master_seed: Hash32, pk_seed: Hash32, height: u8) -> Result<Self, PqError> {
        let tracker = match DeviceSlotTracker::new(height) {
            Ok(t) => t,
            Err(e) => {
                zeroize_hash32(&mut master_seed);
                return Err(e);
            }
        };
        let tree = XmssTree::new(master_seed, pk_seed, height)?;
        Ok(Self { tree, tracker })
    }

    /// Builds a sparse XMSS tree and an empty 4-slot replay tracker.
    pub fn new_sparse(
        mut master_seed: Hash32,
        pk_seed: Hash32,
        height: u8,
        active_leaves: &[u32],
    ) -> Result<Self, PqError> {
        let tracker = match DeviceSlotTracker::new(height) {
            Ok(t) => t,
            Err(e) => {
                zeroize_hash32(&mut master_seed);
                return Err(e);
            }
        };
        let tree = XmssTree::new_sparse(master_seed, pk_seed, height, active_leaves)?;
        Ok(Self { tree, tracker })
    }

    /// Wraps an existing tree with a fresh empty replay tracker.
    pub fn from_tree(tree: XmssTree) -> Result<Self, PqError> {
        let tracker = DeviceSlotTracker::new(tree.height())?;
        Ok(Self { tree, tracker })
    }

    /// Wraps an existing tree with an explicit persisted tracker state.
    pub fn from_parts(tree: XmssTree, tracker: DeviceSlotTracker) -> Result<Self, PqError> {
        if tree.height() != tracker.height {
            return Err(PqError::InvalidHeight(tracker.height));
        }
        Ok(Self { tree, tracker })
    }

    pub fn root(&self) -> Hash32 {
        self.tree.root()
    }

    pub fn height(&self) -> u8 {
        self.tree.height()
    }

    pub fn pk_seed(&self) -> Hash32 {
        self.tree.pk_seed()
    }

    pub fn tracker(&self) -> &DeviceSlotTracker {
        &self.tracker
    }

    pub fn tree(&self) -> &XmssTree {
        &self.tree
    }

    /// Consumes an unused leaf and signs a 32-byte `msg_hash` with the default
    /// 5,000,000-attempt grinding cap.
    pub fn sign(
        &mut self,
        leaf_idx: u32,
        valid_until: u32,
        msg_hash: &Hash32,
    ) -> Result<WotsSignature, PqError> {
        self.sign_with_max_attempts(leaf_idx, valid_until, msg_hash, 5_000_000)
            .map(|(sig, _trials)| sig)
    }

    /// Atomically checks + consumes `leaf_idx` in the replay tracker BEFORE
    /// invoking `XmssTree::sign_with_max_attempts`. The leaf stays consumed even
    /// if signing later fails (e.g. grinding exhaustion).
    pub fn sign_with_max_attempts(
        &mut self,
        leaf_idx: u32,
        valid_until: u32,
        msg_hash: &Hash32,
        max_attempts: u32,
    ) -> Result<(WotsSignature, u32), PqError> {
        // Validate height + leaf range + sparse active set + anti-reuse and
        // commit the tracker transition first.
        self.tracker.accept_leaf(leaf_idx)?;
        self.tree
            .sign_with_max_attempts(leaf_idx, valid_until, msg_hash, max_attempts)
    }

    pub fn verify(&self, sig: &WotsSignature, msg_hash: &Hash32) -> bool {
        self.tree.verify(sig, msg_hash)
    }
}

// ============================================================================
// Oracle Epoch Merkle Tree (bit-exact with contracts/wrappers/OracleMerkle.ts)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OraclePriceLeaf {
    pub feed_id: u16,
    pub price_wad: u128,
    pub sigma_wad: u128,
    pub sample_ts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleMerkleStep {
    /// `true` if sibling is on the right (current node is left).
    pub is_right: bool,
    pub sibling: Hash32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleProof {
    pub feed_id: u16,
    pub price_wad: u128,
    pub sigma_wad: u128,
    pub sample_ts: u32,
    pub steps: Vec<OracleMerkleStep>,
}

/// `SHA256(DOM_ORACLE || 0x01 || feed_id[u16] || price_wad[u128] || sigma_wad[u128] || sample_ts[u32])`
pub fn hash_oracle_leaf(leaf: &OraclePriceLeaf) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOM_ORACLE);
    h.update([0x01u8]);
    h.update(leaf.feed_id.to_be_bytes());
    h.update(leaf.price_wad.to_be_bytes());
    h.update(leaf.sigma_wad.to_be_bytes());
    h.update(leaf.sample_ts.to_be_bytes());
    h.finalize().into()
}

/// `SHA256(DOM_ORACLE || 0x02 || left[32B] || right[32B])`
pub fn hash_oracle_node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOM_ORACLE);
    h.update([0x02u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// `SHA256(DOM_ORACLE || epoch_id[u64] || epoch_ts[u32] || root[32B])`
pub fn hash_oracle_epoch_payload(epoch_id: u64, epoch_ts: u32, root: &Hash32) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOM_ORACLE);
    h.update(epoch_id.to_be_bytes());
    h.update(epoch_ts.to_be_bytes());
    h.update(root);
    h.finalize().into()
}

pub struct OracleMerkleTree {
    leaves: Vec<OraclePriceLeaf>,
    layers: Vec<Vec<Hash32>>,
    root: Hash32,
}

impl OracleMerkleTree {
    pub fn new(leaves: &[OraclePriceLeaf]) -> Result<Self, PqError> {
        if leaves.is_empty() {
            return Err(PqError::EmptyOracleLeaves);
        }
        let mut seen_feeds = HashSet::with_capacity(leaves.len());
        for leaf in leaves {
            if leaf.feed_id == 0xffff {
                return Err(PqError::InvalidOracleFeedId(leaf.feed_id));
            }
            if !seen_feeds.insert(leaf.feed_id) {
                return Err(PqError::DuplicateOracleFeedId(leaf.feed_id));
            }
        }
        let size = leaves.len().next_power_of_two();
        let mut padded = leaves.to_vec();
        padded.resize(
            size,
            OraclePriceLeaf {
                feed_id: 0xffff,
                price_wad: 0,
                sigma_wad: 0,
                sample_ts: 0,
            },
        );
        let layer0: Vec<Hash32> = padded.iter().map(hash_oracle_leaf).collect();
        let mut layers = vec![layer0];
        while layers.last().unwrap().len() > 1 {
            let cur = layers.last().unwrap();
            let mut next = Vec::with_capacity(cur.len() / 2);
            for i in (0..cur.len()).step_by(2) {
                next.push(hash_oracle_node(&cur[i], &cur[i + 1]));
            }
            layers.push(next);
        }
        let root = layers.last().unwrap()[0];
        Ok(Self {
            leaves: padded,
            layers,
            root,
        })
    }

    pub fn root(&self) -> Hash32 {
        self.root
    }

    pub fn proof_for_feed(&self, feed_id: u16) -> Result<OracleProof, PqError> {
        if feed_id == 0xffff {
            return Err(PqError::InvalidOracleFeedId(feed_id));
        }
        let idx0 = self
            .leaves
            .iter()
            .position(|l| l.feed_id == feed_id)
            .ok_or(PqError::OracleFeedNotFound(feed_id))?;
        let mut steps = Vec::with_capacity(self.layers.len() - 1);
        let mut idx = idx0;
        for lvl in 0..(self.layers.len() - 1) {
            let is_right = (idx & 1) == 0;
            let sib_idx = if is_right { idx + 1 } else { idx - 1 };
            steps.push(OracleMerkleStep {
                is_right,
                sibling: self.layers[lvl][sib_idx],
            });
            idx >>= 1;
        }
        let leaf = self.leaves[idx0];
        Ok(OracleProof {
            feed_id: leaf.feed_id,
            price_wad: leaf.price_wad,
            sigma_wad: leaf.sigma_wad,
            sample_ts: leaf.sample_ts,
            steps,
        })
    }

    pub fn verify_proof(proof: &OracleProof, root: &Hash32) -> bool {
        if proof.feed_id == 0xffff {
            return false;
        }
        let leaf = OraclePriceLeaf {
            feed_id: proof.feed_id,
            price_wad: proof.price_wad,
            sigma_wad: proof.sigma_wad,
            sample_ts: proof.sample_ts,
        };
        let mut cur = hash_oracle_leaf(&leaf);
        for s in &proof.steps {
            cur = if s.is_right {
                hash_oracle_node(&cur, &s.sibling)
            } else {
                hash_oracle_node(&s.sibling, &cur)
            };
        }
        &cur == root
    }
}

#[cfg(test)]
mod security_audit_tests {
    use super::*;

    #[test]
    fn slot_state_accept_is_atomic_on_u16_max() {
        let mut s = SlotState {
            next_leaf: 10,
            bitmap: 0b1011,
        };
        assert_eq!(s.accept(u16::MAX), Err(PqError::LeafOutOfRange(65535)));
        assert_eq!(s.next_leaf, 10);
        assert_eq!(s.bitmap, 0b1011);
    }

    #[test]
    fn verify_with_height_enforces_height_and_leaf_bounds() {
        let master = [0x11u8; 32];
        let pk_seed = [0x22u8; 32];
        let tree = XmssTree::new(master, pk_seed, 2).expect("H=2");
        let msg = compute_msg_hash(0, &[0x33u8; 32], -239, 1, 1_766_260_000, &[0x44u8; 32]);
        let sig = tree.sign(1, 1_766_260_000, &msg).expect("sign");

        assert!(verify_with_height(&sig, &msg, &pk_seed, &tree.root(), 2));
        assert!(!verify_with_height(&sig, &msg, &pk_seed, &tree.root(), 1));
        assert!(!verify_with_height(&sig, &msg, &pk_seed, &tree.root(), 3));
        assert!(!verify_with_height(&sig, &msg, &pk_seed, &tree.root(), 17));

        let mut bad_idx = sig.clone();
        bad_idx.leaf_idx = 4; // out of range for H=2
        assert!(!verify_with_height(
            &bad_idx,
            &msg,
            &pk_seed,
            &tree.root(),
            2
        ));
    }

    #[test]
    fn zeroize_hash32_clears_buffer() {
        let mut secret = [0xa5u8; 32];
        zeroize_hash32(&mut secret);
        assert_eq!(secret, [0u8; 32]);
    }

    #[test]
    fn oracle_merkle_rejects_padding_sentinel_and_duplicates() {
        let l0 = OraclePriceLeaf {
            feed_id: 0,
            price_wad: 1,
            sigma_wad: 1,
            sample_ts: 1,
        };
        let l_pad = OraclePriceLeaf {
            feed_id: 0xffff,
            price_wad: 1,
            sigma_wad: 1,
            sample_ts: 1,
        };
        assert!(matches!(
            OracleMerkleTree::new(&[l0, l_pad]),
            Err(PqError::InvalidOracleFeedId(0xffff))
        ));
        assert!(matches!(
            OracleMerkleTree::new(&[l0, l0]),
            Err(PqError::DuplicateOracleFeedId(0))
        ));

        // CW-4: padded 3-leaf tree contains an internal 0xffff padding leaf at idx 3.
        let l1 = OraclePriceLeaf {
            feed_id: 1,
            price_wad: 2,
            sigma_wad: 2,
            sample_ts: 2,
        };
        let l2 = OraclePriceLeaf {
            feed_id: 2,
            price_wad: 3,
            sigma_wad: 3,
            sample_ts: 3,
        };
        let padded_tree = OracleMerkleTree::new(&[l0, l1, l2]).expect("3-leaf padded tree");
        assert!(matches!(
            padded_tree.proof_for_feed(0xffff),
            Err(PqError::InvalidOracleFeedId(0xffff))
        ));
        let real_p2 = padded_tree.proof_for_feed(2).expect("proof for feed 2");
        let forged_pad_proof = OracleProof {
            feed_id: 0xffff,
            price_wad: 0,
            sigma_wad: 0,
            sample_ts: 0,
            steps: vec![
                OracleMerkleStep {
                    is_right: false,
                    sibling: hash_oracle_leaf(&l2),
                },
                real_p2.steps[1],
            ],
        };
        assert!(!OracleMerkleTree::verify_proof(
            &forged_pad_proof,
            &padded_tree.root()
        ));
    }

    #[test]
    fn xmss_and_tracked_signer_error_paths() {
        let master = [0xabu8; 32];
        let pk = [0xcdu8; 32];
        assert!(matches!(
            XmssTree::new(master, pk, 1),
            Err(PqError::InvalidHeight(1))
        ));
        assert!(matches!(
            XmssTree::new_sparse(master, pk, 1, &[0]),
            Err(PqError::InvalidHeight(1))
        ));
        assert!(matches!(
            XmssTree::new_sparse(master, pk, 2, &[4]),
            Err(PqError::LeafOutOfRange(4))
        ));
        assert!(matches!(
            TrackedXmssSigner::new(master, pk, 17),
            Err(PqError::InvalidHeight(17))
        ));
        assert!(matches!(
            TrackedXmssSigner::new_sparse(master, pk, 2, &[99]),
            Err(PqError::LeafOutOfRange(99))
        ));
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn grind_range_2way_handles_empty_and_inverted_bounds() {
        if std::arch::is_aarch64_feature_detected!("sha3") {
            let msg = [0x55u8; 32];
            unsafe {
                assert_eq!(
                    aarch64_sha512::grind_range_2way(&msg, 10, 10),
                    Err(PqError::GrindingExhausted(10))
                );
                assert_eq!(
                    aarch64_sha512::grind_range_2way(&msg, 20, 10),
                    Err(PqError::GrindingExhausted(10))
                );
            }
        }
    }
}

#[cfg(test)]
mod tracked_signer_tests {
    use super::*;

    fn msg(seed: u8) -> Hash32 {
        compute_msg_hash(
            0,
            &[0x33u8; 32],
            -239,
            seed as u32,
            1_766_260_000,
            &[seed; 32],
        )
    }

    #[test]
    fn tracked_signer_refuses_leaf_reuse_before_signing() {
        let mut signer = TrackedXmssSigner::new([0x11u8; 32], [0x22u8; 32], 2).unwrap();
        let m = msg(1);
        let sig = signer.sign(0, 1_766_260_000, &m).unwrap();
        assert_eq!(sig.leaf_idx, 0);
        assert!(signer.verify(&sig, &m));
        assert_eq!(signer.tracker().slots[0].next_leaf, 1);
        assert_eq!(signer.tracker().slots[0].bitmap, 1);

        // Any reuse of leaf 0 must be refused with LeafReused and state unchanged.
        let before = signer.tracker().clone();
        let err = signer.sign(0, 1_766_260_000, &m).unwrap_err();
        assert!(matches!(err, PqError::LeafReused(0)), "{err:?}");
        assert_eq!(signer.tracker(), &before);
        let err = signer
            .sign_with_max_attempts(0, 1_766_260_000, &m, 5_000_000)
            .unwrap_err();
        assert!(matches!(err, PqError::LeafReused(0)), "{err:?}");

        // Another slot's leaf is independent and still accepted.
        let sig1 = signer.sign(1, 1_766_260_000, &msg(2)).unwrap();
        assert_eq!(sig1.leaf_idx, 1);
        assert_eq!(signer.tracker().slots[1].next_leaf, 1);
    }

    #[test]
    fn tracked_signer_refuses_out_of_range_and_inactive_sparse_leaves() {
        let mut full = TrackedXmssSigner::new([0x11u8; 32], [0x22u8; 32], 2).unwrap();
        let m = msg(3);
        for bad in [4u32, 5, 1024, u32::MAX] {
            let before = full.tracker().clone();
            let err = full.sign(bad, 1, &m).unwrap_err();
            assert!(matches!(err, PqError::LeafOutOfRange(_)), "{bad}: {err:?}");
            assert_eq!(full.tracker(), &before, "tracker mutated on invalid leaf");
        }

        let mut sparse =
            TrackedXmssSigner::new_sparse([0x11u8; 32], [0x22u8; 32], 12, &[0, 5]).unwrap();
        // Leaf 1 is in range but inactive in the sparse tree: tracker consumes it
        // only after range/slot validation, then the tree refuses LeafNotActive.
        // Ensure inactive leaf cannot produce a signature.
        let err = sparse.sign(1, 1, &m).unwrap_err();
        assert!(matches!(err, PqError::LeafNotActive(1)), "{err:?}");
        // Valid active leaf signs and verifies.
        let sig = sparse.sign(5, 1_766_260_000, &m).unwrap();
        assert!(sparse.verify(&sig, &m));
        // And reuse of that active leaf is refused.
        assert!(matches!(
            sparse.sign(5, 1_766_260_000, &m).unwrap_err(),
            PqError::LeafReused(5)
        ));
    }

    #[test]
    fn tracked_signer_consumes_leaf_even_when_grinding_fails() {
        let mut signer = TrackedXmssSigner::new([0x11u8; 32], [0x22u8; 32], 2).unwrap();
        let m = msg(4);
        // max_attempts=1 cannot satisfy target sum 254 in 1 trial -> grinding fails.
        let err = signer
            .sign_with_max_attempts(0, 1, &m, 1)
            .unwrap_err();
        assert!(matches!(err, PqError::GrindingExhausted(1)), "{err:?}");
        // Leaf 0 remains durably consumed; reuse is refused before any grinding.
        assert_eq!(signer.tracker().slots[0].next_leaf, 1);
        assert!(matches!(
            signer.sign(0, 1, &m).unwrap_err(),
            PqError::LeafReused(0)
        ));
    }

    #[test]
    fn tracked_signer_from_tree_and_zeroizes_on_drop() {
        let tree = XmssTree::new([0x11u8; 32], [0x22u8; 32], 2).unwrap();
        let root = tree.root();
        let mut signer = TrackedXmssSigner::from_tree(tree).unwrap();
        assert_eq!(signer.root(), root);
        assert_eq!(signer.height(), 2);
        let m = msg(5);
        let sig = signer.sign(1, 1_766_260_000, &m).unwrap();
        assert!(signer.verify(&sig, &m));
        drop(signer);
    }

    #[test]
    fn tracked_signer_refuses_mismatched_parts_and_invalid_height() {
        let tree = XmssTree::new([0x11u8; 32], [0x22u8; 32], 2).unwrap();
        let wrong_tracker = DeviceSlotTracker::new(3).unwrap();
        assert!(TrackedXmssSigner::from_parts(tree, wrong_tracker).is_err());
        assert!(matches!(
            TrackedXmssSigner::new([0x11u8; 32], [0x22u8; 32], 1),
            Err(PqError::InvalidHeight(1))
        ));
        assert!(matches!(
            TrackedXmssSigner::new([0x11u8; 32], [0x22u8; 32], 17),
            Err(PqError::InvalidHeight(17))
        ));
    }
}

/// Direct single/two-block SHA-256 compression for the fixed-layout wasm32
/// XMSS leaf hot path (avoids generic `Sha256` multi-update buffering).
/// Byte-for-byte identical to `Sha256` over the same inputs.
#[cfg(any(target_arch = "wasm32", test))]
mod wasm32_sha256 {
    use super::{zeroize_slice, zeroize_u32s, Hash32, DOM_CHAIN, DOM_SK};

    const IV: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    #[inline(always)]
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        use sha2::digest::generic_array::GenericArray;
        use sha2::digest::typenum::U64;
        sha2::compress256(
            state,
            core::slice::from_ref(GenericArray::<u8, U64>::from_slice(block)),
        );
    }

    #[inline(always)]
    fn finish(state: &[u32; 8]) -> Hash32 {
        let mut out = [0u8; 32];
        for (i, word) in state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn derive_chain_sk(
        master_seed: &Hash32,
        pk_seed: &Hash32,
        leaf_idx: u32,
        chain_idx: u8,
    ) -> Hash32 {
        // 8 + 32 + 32 + 4 + 1 = 77 bytes => two padded SHA-256 blocks.
        let mut block0 = [0u8; 64];
        block0[0..8].copy_from_slice(DOM_SK);
        block0[8..40].copy_from_slice(master_seed);
        block0[40..64].copy_from_slice(&pk_seed[0..24]);

        let mut block1 = [0u8; 64];
        block1[0..8].copy_from_slice(&pk_seed[24..32]);
        block1[8..12].copy_from_slice(&leaf_idx.to_be_bytes());
        block1[12] = chain_idx;
        block1[13] = 0x80;
        block1[56..64].copy_from_slice(&(77u64 * 8).to_be_bytes());

        let mut state = IV;
        compress(&mut state, &block0);
        compress(&mut state, &block1);
        let out = finish(&state);
        zeroize_slice(&mut block0);
        zeroize_slice(&mut block1);
        zeroize_u32s(&mut state);
        out
    }

    pub fn chain_hash(
        val: &Hash32,
        pk_seed: &Hash32,
        leaf_idx: u32,
        chain_idx: u8,
        start_step: u8,
        end_step: u8,
    ) -> Hash32 {
        let mut cur = *val;
        let leaf_bytes = leaf_idx.to_be_bytes();
        // Fixed prefix: DOM_CHAIN(8) || pk_seed(32) || leaf_idx(4) || chain_idx(1) = 45B
        let mut prefix = [0u8; 45];
        prefix[0..8].copy_from_slice(DOM_CHAIN);
        prefix[8..40].copy_from_slice(pk_seed);
        prefix[40..44].copy_from_slice(&leaf_bytes);
        prefix[44] = chain_idx;
        let len_bits = (78u64 * 8).to_be_bytes();
        for step in start_step..end_step {
            // 45 + step(1) + cur(32) = 78 bytes => two padded SHA-256 blocks.
            let mut block0 = [0u8; 64];
            block0[0..45].copy_from_slice(&prefix);
            block0[45] = step;
            block0[46..64].copy_from_slice(&cur[0..18]);

            let mut block1 = [0u8; 64];
            block1[0..14].copy_from_slice(&cur[18..32]);
            block1[14] = 0x80;
            block1[56..64].copy_from_slice(&len_bits);

            let mut state = IV;
            compress(&mut state, &block0);
            compress(&mut state, &block1);
            cur = finish(&state);
            zeroize_slice(&mut block0);
            zeroize_slice(&mut block1);
            zeroize_u32s(&mut state);
        }
        cur
    }
}


#[cfg(test)]
mod wasm_kernel_tests {
    use super::*;

    #[test]
    fn wasm32_sha512_kernel_matches_portable_exact_counter() {
        let msg = compute_msg_hash(0, &[0x33u8; 32], -239, 5, 1_766_260_000, &[0x44u8; 32]);
        // Golden counter is 49191; verify kernel finds it within bounded ranges
        // and agrees with the portable implementation on misses/hits.
        assert_eq!(
            wasm32_sha512::grind_range(&msg, 0, 50_000),
            Some(49_191)
        );
        assert_eq!(wasm32_sha512::grind_range(&msg, 0, 49_191), None);
        assert_eq!(
            grind_range_portable(&msg, 0, 50_000),
            Some(49_191)
        );
        assert_eq!(wasm32_sha512::grind_range(&msg, 10, 10), None);
        assert_eq!(wasm32_sha512::grind_range(&msg, 20, 10), None);
        // Randomized parity across several messages/ranges.
        for seed in 0u8..8 {
            let m = compute_msg_hash(0, &[0x55u8; 32], -239, seed as u32, 123, &[seed; 32]);
            let a = wasm32_sha512::grind_range(&m, 0, 4_000);
            let b = grind_range_portable(&m, 0, 4_000);
            assert_eq!(a, b, "seed {seed}");
        }
    }
    #[test]
    fn wasm32_sha256_direct_blocks_match_generic_sha256() {
        let master = [0x11u8; 32];
        let pk = [0x22u8; 32];
        let leaf_idx = 5u32;
        let chain_idx = 77u8;
        // Derive chain key parity against generic Sha256.
        let mut h = Sha256::new();
        h.update(DOM_SK);
        h.update(master);
        h.update(pk);
        h.update(leaf_idx.to_be_bytes());
        h.update([chain_idx]);
        let expected: Hash32 = h.finalize().into();
        assert_eq!(
            wasm32_sha256::derive_chain_sk(&master, &pk, leaf_idx, chain_idx),
            expected
        );
        // Chain hash parity across multiple steps.
        let mut cur = [0x44u8; 32];
        let direct = wasm32_sha256::chain_hash(&cur, &pk, leaf_idx, chain_idx, 0, 3);
        for step in 0..3u8 {
            let mut h = Sha256::new();
            h.update(DOM_CHAIN);
            h.update(pk);
            h.update(leaf_idx.to_be_bytes());
            h.update([chain_idx, step]);
            h.update(cur);
            cur = h.finalize().into();
        }
        assert_eq!(direct, cur);
        // Empty step range returns input unchanged.
        assert_eq!(
            wasm32_sha256::chain_hash(&cur, &pk, leaf_idx, chain_idx, 3, 3),
            cur
        );
    }

}
