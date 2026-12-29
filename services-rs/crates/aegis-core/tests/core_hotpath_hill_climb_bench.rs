//! Frozen hill-climb benchmark harness for `aegis-core` hot paths (Wave HC-2).
//!
//! Single ignored entry point:
//! `hill_climb_core_hot_path_bench`.
//!
//! Determinism:
//! - Fixed-seed SplitMix64 fixtures; zero network and zero disk I/O.
//! - Zero wall-clock/env reads inside timed regions (explicit `now_sec` only).
//! - Golden SHA-256 digests over explicit fixed-width canonical encodings
//!   (never `Debug` text). Every digest is captured once before timing and
//!   once after timing to verify in-process determinism.
//!
//! Stages:
//! - S1: stack JSON (legacy v2 + v3 + malformed) & VM stack TL-B codec
//! - S2: transaction-list / single BOC parse (deterministic chain + mutations)
//! - S3: BOC / Merkle proof verification + ProofSlice reads + adversarial rejects
//! - S4: address canonicalization (raw/friendly valid + invalid rejects)
//! - S5: KytGateway cache cold/warm/TTL/eviction, response parsers, C5/C7 guards
//! - S6: Pade/exp, directed rounding, IRM accrual, liquidation scan/sim

use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use aegis_core::address::{canonicalize_basechain, crc16_ccitt, TonAddress};
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::kyt::{
    parse_chainalysis_response, parse_custom_response, parse_trm_response, KytConfig, KytGateway,
    KytProvider, KytProviderKind, KytRiskLevel, KytScreenResult, KytVerdict,
};
use aegis_core::liquidation::{
    default_markets, scan_position, simulate_liquidation, FeedSnapshot, LiquidationSimulation,
    MarketConfig, PoolStateSnapshot, PositionSnapshot, ScannedOpportunity,
};
use aegis_core::math::{
    compute_irm_accrual, exp_neg_ray, pade33_m6, to_assets_ceil,
    to_assets_floor, to_shares_ceil, to_shares_floor, IrmAccrual, WAD,
};
use aegis_core::ton::boc_proof::{
    unwrap_merkle_proof, ProofCell, ProofSlice,
};
use aegis_core::ton::cell::{Cell, CellBuilder};
use aegis_core::ton::stack::{
    decode_vm_stack, encode_vm_stack, parse_stack_json, StackValue, TonInt,
};
use aegis_core::ton::tlb_tx::{
    parse_transaction_boc, parse_transaction_cell, verify_and_parse_transaction_list,
    ParsedTlbActionPhase, ParsedTlbComputePhase, ParsedTlbMessage, ParsedTlbTransaction,
};
use aegis_core::u256::{mul_div_ceil_u128, mul_div_floor_u128, U256};

// ============================================================================
// Golden SHA-256 digests (frozen at Exp #0; never edited afterwards)
// ============================================================================

const GOLDEN_S1_JSON: &str = "16b01ef6ddae14c93e9558c1a796a0302d2e4d7138b3f0ffd7fca5ab3e53fd89";
const GOLDEN_S1_VM: &str = "c5203f55a65408a1bafbd1dc642bc3c7f32ba5d081b5254bbe9098b6a8fb33a6";
const GOLDEN_S2_TXLIST: &str = "b793c6a6cca13fad1b9053e68e8547d02242c561e33a8df62bfae35ffc4c2486";
const GOLDEN_S2_BOC: &str = "57105bb40f8a1278cfcd50704dd23e5649b62d8bbc6c9b024ba08bf0187344b3";
const GOLDEN_S3_PARSE: &str = "f914662cab3e08b9243dd5e46b9bd1fd2f1812f87f04b4d5cb90f4b3945d75a7";
const GOLDEN_S3_SLICE: &str = "656031248eed12ce560daa84561d41956f4c1797da828ab7bf9bfcdc05c94f3a";
const GOLDEN_S3_ADV: &str = "0bed7d98a8a3705328772d5ac3e8525679192f39ac12655ae64caa1a4c0cd202";
const GOLDEN_S4_ADDR: &str = "13d3433f5365d57b0e1ebd457d40bec5bf39adcfcf5f16eb8875cff07f00737b";
const GOLDEN_S5_CACHE: &str = "ad7b5e08eba8fb6d92f30d6bf2b4e55ab0ee36dd2c39fd49c30d23fe372b1610";
const GOLDEN_S5_PARSER: &str = "685833809bc9798b0a99c8f709cb368e41859b3d2ae62264fe1db7c24fc50b9f";
const GOLDEN_S6_MATH: &str = "b91d496f1807c9fc4a51b9d57558861ed8ccd97557fe085b8355e618e83ecec6";
const GOLDEN_S6_LIQ: &str = "06299bca87d97ee3fa9e51ecb51ff33bfe51218566aaeee48ec568b21a3d5632";

fn check_golden(label: &str, actual: &str, expected: &str) {
    println!("GOLDEN_{label}={actual}");
    assert_eq!(
        actual, expected,
        "GOLDEN_{label} mismatch: expected {expected}, got {actual}"
    );
}

// ============================================================================
// Deterministic RNG + canonical golden accumulator
// ============================================================================

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u128(&mut self) -> u128 {
        let hi = self.next_u64() as u128;
        let lo = self.next_u64() as u128;
        (hi << 64) | lo
    }

    fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }

    fn next_hash32(&mut self) -> [u8; 32] {
        let mut hash = [0u8; 32];
        for chunk in hash.chunks_mut(8) {
            let v = self.next_u64();
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        hash
    }
}

struct GoldenAccum {
    hasher: Sha256,
}

impl GoldenAccum {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        self.hasher.update((bytes.len() as u64).to_be_bytes());
        self.hasher.update(bytes);
    }

    fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    fn push_u8(&mut self, v: u8) {
        self.hasher.update([v]);
    }

    fn push_bool(&mut self, v: bool) {
        self.push_u8(u8::from(v));
    }

    fn push_u16(&mut self, v: u16) {
        self.hasher.update(v.to_be_bytes());
    }

    fn push_u64(&mut self, v: u64) {
        self.hasher.update(v.to_be_bytes());
    }

    fn push_u128(&mut self, v: u128) {
        self.hasher.update(v.to_be_bytes());
    }

    fn push_i32(&mut self, v: i32) {
        self.hasher.update(v.to_be_bytes());
    }

    fn push_i64(&mut self, v: i64) {
        self.hasher.update(v.to_be_bytes());
    }

    fn push_opt_i64(&mut self, v: Option<i64>) {
        match v {
            Some(x) => {
                self.push_u8(1);
                self.push_i64(x);
            }
            None => self.push_u8(0),
        }
    }

    fn push_opt_str(&mut self, v: Option<&str>) {
        match v {
            Some(s) => {
                self.push_u8(1);
                self.push_str(s);
            }
            None => self.push_u8(0),
        }
    }

    fn push_error(&mut self, err: &CoreError) {
        let code: u8 = match err {
            CoreError::Io(_) => 0,
            CoreError::Json(_) => 1,
            CoreError::Math(_) => 2,
            CoreError::Overflow(_) => 3,
            CoreError::InvalidInput(_) => 4,
            CoreError::Crypto(_) => 5,
            CoreError::Keystore(_) => 6,
            CoreError::Lock(_) => 7,
            CoreError::Address(_) => 8,
            CoreError::Rpc { .. } => 9,
            CoreError::RpcTransport(_) => 10,
            CoreError::Http(_) => 11,
            CoreError::Timeout(_) => 12,
            CoreError::Protocol(_) => 13,
            CoreError::Pq(_) => 14,
            CoreError::Config(_) => 15,
            CoreError::NotFound(_) => 16,
            CoreError::RateLimited { .. } => 17,
            CoreError::CursorTooOld(_) => 18,
        };
        self.push_u8(code);
        match err {
            CoreError::Io(m)
            | CoreError::Json(m)
            | CoreError::Math(m)
            | CoreError::Overflow(m)
            | CoreError::InvalidInput(m)
            | CoreError::Crypto(m)
            | CoreError::Keystore(m)
            | CoreError::Lock(m)
            | CoreError::Address(m)
            | CoreError::RpcTransport(m)
            | CoreError::Http(m)
            | CoreError::Timeout(m)
            | CoreError::Protocol(m)
            | CoreError::Pq(m)
            | CoreError::Config(m)
            | CoreError::NotFound(m)
            | CoreError::CursorTooOld(m) => self.push_str(m),
            CoreError::Rpc { method, exit_code } => {
                self.push_str(method);
                self.push_i64(*exit_code);
            }
            CoreError::RateLimited { retry_after_sec } => {
                self.push_u64(*retry_after_sec);
            }
        }
    }

    fn finish_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

fn push_stack_value(a: &mut GoldenAccum, v: &StackValue) {
    match v {
        StackValue::Int(n) => {
            a.push_u8(1);
            a.push_bool(n.is_negative());
            a.push_bytes(&n.magnitude().to_be_bytes());
        }
        StackValue::Bool(b) => {
            a.push_u8(2);
            a.push_bool(*b);
        }
        StackValue::Null => a.push_u8(3),
        StackValue::Cell(bytes) => {
            a.push_u8(4);
            a.push_bytes(bytes);
        }
        StackValue::Slice(bytes) => {
            a.push_u8(5);
            a.push_bytes(bytes);
        }
        StackValue::Tuple(items) => {
            a.push_u8(6);
            a.push_u64(items.len() as u64);
            for item in items {
                push_stack_value(a, item);
            }
        }
    }
}

fn risk_code(level: KytRiskLevel) -> u8 {
    match level {
        KytRiskLevel::Low => 0,
        KytRiskLevel::Medium => 1,
        KytRiskLevel::High => 2,
        KytRiskLevel::Severe => 3,
        KytRiskLevel::Unavailable => 4,
    }
}

fn push_screen_result(a: &mut GoldenAccum, r: &KytScreenResult) {
    a.push_str(&r.address);
    a.push_bool(r.allowed);
    a.push_u8(risk_code(r.risk_level));
    a.push_u64(r.categories.len() as u64);
    for c in &r.categories {
        a.push_str(c);
    }
    a.push_str(&r.provider);
    a.push_u64(r.screened_at);
    a.push_bool(r.cached);
    a.push_str(&r.reason);
}

fn push_verdict(a: &mut GoldenAccum, v: &KytVerdict) {
    a.push_u8(risk_code(v.risk_level));
    a.push_u64(v.categories.len() as u64);
    for c in &v.categories {
        a.push_str(c);
    }
    a.push_opt_str(v.reason.as_deref());
    a.push_bool(v.explicit_blocked);
}

fn push_tx(a: &mut GoldenAccum, tx: &ParsedTlbTransaction) {
    a.push_bytes(&tx.hash);
    a.push_bytes(&tx.account_addr);
    a.push_u64(tx.lt);
    a.push_bytes(&tx.prev_trans_hash);
    a.push_u64(tx.prev_trans_lt);
    a.push_u64(tx.utime);
    a.push_u16(tx.outmsg_cnt);
    a.push_str(tx.orig_status);
    a.push_str(tx.end_status);
    a.push_bool(tx.aborted);
    match &tx.compute_phase {
        Some(p) => {
            a.push_u8(1);
            push_compute(a, p);
        }
        None => a.push_u8(0),
    }
    match &tx.action_phase {
        Some(p) => {
            a.push_u8(1);
            push_action(a, p);
        }
        None => a.push_u8(0),
    }
    a.push_bool(tx.success);
    match &tx.in_msg {
        Some(m) => {
            a.push_u8(1);
            push_msg(a, m);
        }
        None => a.push_u8(0),
    }
    a.push_u64(tx.out_msgs.len() as u64);
    for m in &tx.out_msgs {
        push_msg(a, m);
    }
}

fn push_compute(a: &mut GoldenAccum, p: &ParsedTlbComputePhase) {
    a.push_bool(p.skipped);
    a.push_bool(p.success);
    a.push_opt_i64(p.exit_code);
}

fn push_action(a: &mut GoldenAccum, p: &ParsedTlbActionPhase) {
    a.push_bool(p.success);
    a.push_i64(p.result_code);
    a.push_u64(p.skipped_actions);
    a.push_u64(p.total_actions);
}

fn push_msg(a: &mut GoldenAccum, m: &ParsedTlbMessage) {
    a.push_str(m.msg_type);
    a.push_bool(m.bounced);
    match &m.src {
        Some(addr) => {
            a.push_u8(1);
            a.push_i32(i32::from(addr.workchain));
            a.push_bytes(&addr.hash);
        }
        None => a.push_u8(0),
    }
    match &m.dest {
        Some(addr) => {
            a.push_u8(1);
            a.push_i32(i32::from(addr.workchain));
            a.push_bytes(&addr.hash);
        }
        None => a.push_u8(0),
    }
    a.push_u64(m.created_lt);
    a.push_bytes(&m.body_boc);
}

fn push_irm(a: &mut GoldenAccum, r: &IrmAccrual) {
    a.push_u128(r.new_r_star_wad);
    a.push_u128(r.avg_rate_wad);
    a.push_u128(r.inst_rate_wad);
    a.push_u128(r.delta_borrow);
    a.push_u128(r.delta_reserve);
}

fn push_sim(a: &mut GoldenAccum, s: &LiquidationSimulation) {
    a.push_u128(s.effective_col_shares);
    a.push_u128(s.actual_col_shares);
    a.push_u128(s.col_amount);
    a.push_u128(s.actual_col_amount);
    a.push_u128(s.debt_amount);
    a.push_u128(s.col_value_usd_wad);
    a.push_u128(s.debt_value_usd_wad);
    a.push_u128(s.p_col_low_wad);
    a.push_u128(s.p_loan_high_wad);
    a.push_u64(s.oracle_age_sec);
    a.push_u128(s.relative_spread_wad);
    a.push_u128(s.health_factor_wad);
    a.push_u128(s.lif_cap_wad);
    a.push_u128(s.lif_wad);
    a.push_bool(s.is_liquidatable);
    a.push_bool(s.is_zombie);
    a.push_bool(s.is_full_liquidation);
    a.push_u128(s.target_repay_value_wad);
    a.push_u128(s.repay_value_wad);
    a.push_u128(s.dsb);
    a.push_u128(s.actual_repay);
    a.push_u128(s.seize_cs);
    a.push_u128(s.seize_amt);
    a.push_u128(s.refund_amt);
    a.push_u128(s.bad_debt_shares);
    a.push_u128(s.fee_col);
    a.push_u128(s.expected_profit_usd_wad);
}

fn push_scan(a: &mut GoldenAccum, s: &ScannedOpportunity) {
    a.push_u16(s.market_id);
    a.push_str(&s.market_name);
    a.push_str(&s.owner);
    a.push_u128(s.effective_col_shares);
    a.push_u128(s.actual_col_shares);
    a.push_u128(s.col_amount);
    a.push_u128(s.actual_col_amount);
    a.push_u128(s.debt_amount);
    a.push_u128(s.col_value_usd_wad);
    a.push_u128(s.debt_value_usd_wad);
    a.push_u128(s.p_col_low_wad);
    a.push_u128(s.p_loan_high_wad);
    a.push_u64(s.oracle_age_sec);
    a.push_u128(s.relative_spread_wad);
    a.push_u128(s.health_factor_wad);
    a.push_u128(s.lif_cap_wad);
    a.push_u128(s.lif_wad);
    a.push_bool(s.is_liquidatable);
    a.push_bool(s.is_zombie);
    a.push_bool(s.is_full_liquidation);
    a.push_u128(s.repay_value_usd_wad);
    a.push_u128(s.repay_amount_loan_units);
    a.push_u128(s.seize_amount_col_units);
    a.push_u128(s.seize_shares);
    a.push_u128(s.protocol_fee_col_units);
    a.push_u128(s.bad_debt_shares);
    a.push_u128(s.refund_amount);
    a.push_u128(s.expected_profit_usd_wad);
    a.push_u128(s.min_seize_recommended);
}

// ============================================================================
// Stage iteration calibration (tuned so one full pass is ~30-80 ms)
// ============================================================================

const S1_JSON_ITERS: usize = 5;
const S1_VM_ITERS: usize = 26;
const S2_TXLIST_ITERS: usize = 30;
const S2_BOC_ITERS: usize = 16;
const S3_PARSE_ITERS: usize = 10;
const S3_SLICE_ITERS: usize = 48;
const S3_SLICE_REPEAT: usize = 24;
const S3_ADV_ITERS: usize = 12;
const S4_ADDR_ITERS: usize = 60;
const S5_CACHE_ITERS: usize = 4;
const S5_PARSER_ITERS: usize = 30;
const S6_PADE_ITERS: usize = 18;
const S6_ROUNDING_ITERS: usize = 28;
const S6_IRM_ITERS: usize = 6;
const S6_LIQ_ITERS: usize = 12;

// ============================================================================
// S1 fixtures: stack JSON + VM stack codec + U256 number formatting
// ============================================================================

struct S1JsonCase {
    value: Value,
    expect_ok: bool,
}

struct S1StrCase {
    input: String,
    expect_ok: bool,
}

struct S1Fixtures {
    json_cases: Vec<S1JsonCase>,
    dec_cases: Vec<S1StrCase>,
    hex_cases: Vec<S1StrCase>,
    numbers: Vec<U256>,
    vm_stack: Vec<StackValue>,
    vm_boc: Vec<u8>,
    vm_bad_bocs: Vec<Vec<u8>>,
    vm_too_deep: Vec<StackValue>,
}

fn build_vm_bad_bocs() -> Vec<Vec<u8>> {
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

    // vm_stk_nan#02ff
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

    // vm_stk_cont#06
    let cont_boc = CellBuilder::new()
        .store_uint_u64(1, 24)
        .unwrap()
        .store_ref(nil.clone())
        .unwrap()
        .store_uint_u64(0x06, 8)
        .unwrap()
        .build()
        .unwrap()
        .to_boc();

    // Trailing bit on empty stack.
    let trailing_empty = CellBuilder::new()
        .store_uint_u64(0, 24)
        .unwrap()
        .store_bit(true)
        .unwrap()
        .build()
        .unwrap()
        .to_boc();

    // Non-empty nil cell.
    let bad_nil = CellBuilder::new()
        .store_bit(false)
        .unwrap()
        .build()
        .unwrap();
    let bad_nil_stack = CellBuilder::new()
        .store_uint_u64(1, 24)
        .unwrap()
        .store_ref(bad_nil)
        .unwrap()
        .store_uint_u64(0x00, 8)
        .unwrap()
        .build()
        .unwrap()
        .to_boc();

    // Unsupported value tag 0x09.
    let bad_tag = CellBuilder::new()
        .store_uint_u64(1, 24)
        .unwrap()
        .store_ref(nil)
        .unwrap()
        .store_uint_u64(0x09, 8)
        .unwrap()
        .build()
        .unwrap()
        .to_boc();

    vec![
        Vec::new(),
        b"bad!".to_vec(),
        neg_2_256,
        nan_boc,
        cont_boc,
        trailing_empty,
        bad_nil_stack,
        bad_tag,
    ]
}

fn s1_fixtures() -> S1Fixtures {
    let empty_cell = CellBuilder::new().build().unwrap();
    let cell_boc = CellBuilder::new()
        .store_uint_u64(0xdead_beef, 32)
        .unwrap()
        .build()
        .unwrap()
        .to_boc();
    let cell_b64 = empty_cell.to_boc_base64();
    let addr = TonAddress::parse_basechain("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c").unwrap();
    let addr_boc = CellBuilder::new()
        .store_address(&addr)
        .unwrap()
        .build()
        .unwrap()
        .to_boc();
    let addr_b64 = base64::engine::general_purpose::STANDARD.encode(&addr_boc);

    let max_dec = U256::MAX.to_decimal_string();
    let overflow_dec = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
    let many_zeros_42 = format!("{}42", "0".repeat(200));
    let many_zeros_79 = format!("{}{}", "0".repeat(200), "9".repeat(79));
    let max_hex = "f".repeat(64);

    let mut json_cases: Vec<S1JsonCase> = Vec::new();
    macro_rules! push_ok {
        ($value:expr) => {
            json_cases.push(S1JsonCase { value: $value, expect_ok: true })
        };
    }
    macro_rules! push_bad {
        ($value:expr) => {
            json_cases.push(S1JsonCase { value: $value, expect_ok: false })
        };
    }

    // Legacy toncenter v2 array entries.
    push_ok!(json!(["num", "0"]));
    push_ok!(json!(["num", "123456789012345678901234567890"]));
    push_ok!(json!(["num", "-0x2"]));
    push_ok!(json!(["num", format!("0x{}", "ff".repeat(32))]));
    push_ok!(json!(["num", "340282366920938463463374607431768211455"]));
    push_ok!(json!(["num", max_dec.clone()]));
    push_ok!(json!(["num", many_zeros_42.clone()]));
    push_ok!(json!(["num", " 123 "]));
    push_ok!(json!(["int", "-12345678901234567890"]));
    push_ok!(json!(["null"]));
    push_ok!(json!(["bool", true]));
    push_ok!(json!(["bool", false]));
    push_ok!(json!(["bool", -1]));
    push_ok!(json!(["bool", 0]));
    push_ok!(json!(["cell", {"bytes": cell_b64.clone()}]));
    push_ok!(json!(["cell", cell_b64.clone()]));
    push_ok!(json!(["slice", {"bytes": addr_b64.clone()}]));
    push_ok!(json!(["builder", addr_b64.clone()]));
    push_ok!(json!([
        "tuple",
        {"elements": [
            ["num", "1"],
            ["list", {"elements": [["num", "-0x2"], ["null"]]}]
        ]}
    ]));
    push_ok!(json!(["list", [["num", "9"]]]));

    // Legacy @type v3 stack entries.
    push_ok!(json!({
        "@type": "tvm.stackEntryNumber",
        "number": {"@type": "tvm.numberDecimal", "number": "12345"}
    }));
    push_ok!(json!({
        "@type": "tvm.stackEntryNumber",
        "number": {"@type": "tvm.numberDecimal", "number": "-0xef"}
    }));
    push_ok!(json!({
        "@type": "tvm.stackEntryNumber",
        "number": {"@type": "tvm.numberDecimal", "number": max_dec.clone()}
    }));
    push_ok!(json!({
        "@type": "tvm.stackEntryCell",
        "cell": {"@type": "tvm.cell", "bytes": cell_b64.clone()}
    }));
    push_ok!(json!({
        "@type": "tvm.stackEntrySlice",
        "slice": {"@type": "tvm.slice", "bytes": addr_b64.clone()}
    }));
    push_ok!(json!({
        "@type": "tvm.stackEntryTuple",
        "tuple": {"@type": "tvm.tuple", "elements": [
            {"@type": "tvm.numberDecimal", "number": "1"},
            {"@type": "tvm.stackEntryList", "list": {"@type": "tvm.list", "elements": [
                {"@type": "tvm.numberDecimal", "number": "-0x2"}
            ]}}
        ]}
    }));

    // Typed v3 `{type, value}` objects.
    push_ok!(json!({"type": "num", "value": "12345678901234567890"}));
    push_ok!(json!({"type": "num", "value": "-0xef"}));
    push_ok!(json!({"type": "int", "value": "-0x3"}));
    push_ok!(json!({"type": "num", "value": -7}));
    push_ok!(json!({"type": "num", "value": max_hex.clone()}));
    push_ok!(json!({"type": "num", "value": max_dec.clone()}));
    push_ok!(json!({"type": "null"}));
    push_ok!(json!({"type": "bool", "value": true}));
    push_ok!(json!({"type": "bool", "value": false}));
    push_ok!(json!({"type": "bool", "value": -1}));
    push_ok!(json!({"type": "bool", "value": 0}));
    push_ok!(json!({"type": "bool", "value": "-1"}));
    push_ok!(json!({"type": "cell", "value": cell_b64.clone()}));
    push_ok!(json!({"type": "builder", "value": {"bytes": cell_b64.clone()}}));
    push_ok!(json!({"type": "slice", "value": addr_b64.clone()}));
    push_ok!(json!({
        "type": "tuple",
        "value": [
            {"type": "num", "value": "1"},
            {"type": "list", "value": {"elements": [
                {"type": "num", "value": "-0x2"},
                {"type": "null"}
            ]}}
        ]
    }));
    push_ok!(json!({"type": "list", "value": [{"type": "num", "value": "9"}]}));

    // Malformed / C1 / C8 / C9 guardrail entries.
    push_bad!(json!([]));
    push_bad!(json!([1]));
    push_bad!(json!(["num"]));
    push_bad!(json!(["num", true]));
    push_bad!(json!(["num", "12a"]));
    push_bad!(json!(["num", "-1"]));
    push_bad!(json!(["num", "9".repeat(79)]));
    push_bad!(json!(["num", many_zeros_79.clone()]));
    push_bad!(json!(["num", overflow_dec]));
    push_bad!(json!(["bogus"]));
    push_bad!(json!({"@type": "tvm.unknown"}));
    push_bad!(json!({"type": "unknown"}));
    push_bad!(json!({"foo": 1}));
    push_bad!(json!({"type": "num"}));
    push_bad!(json!({"type": "num", "value": true}));
    push_bad!(json!({"type": "tuple", "value": {"elements": "nope"}}));
    let mut deep = json!({"type": "num", "value": "1"});
    for _ in 0..36 {
        deep = json!({"type": "tuple", "value": [deep]});
    }
    push_bad!(deep);
    let oversized_v3: Vec<Value> = (0..=255).map(|_| json!({"type": "null"})).collect();
    push_bad!(json!({"type": "tuple", "value": oversized_v3}));
    let oversized_v2: Vec<Value> = (0..=255).map(|_| json!(["null"])).collect();
    push_bad!(json!(["tuple", {"elements": oversized_v2}]));
    push_bad!(json!("not-a-stack-entry"));

    // U256 decimal conversion cases (C1 single-pass validation/early reject).
    let dec_cases = vec![
        S1StrCase { input: "0".to_string(), expect_ok: true },
        S1StrCase { input: "000000000000000000000000000000000000000000000".to_string(), expect_ok: true },
        S1StrCase { input: "42".to_string(), expect_ok: true },
        S1StrCase { input: "00042".to_string(), expect_ok: true },
        S1StrCase { input: " 123 ".to_string(), expect_ok: true },
        S1StrCase { input: u128::MAX.to_string(), expect_ok: true },
        S1StrCase { input: max_dec.clone(), expect_ok: true },
        S1StrCase { input: format!("{}{}", "0".repeat(50), max_dec), expect_ok: true },
        S1StrCase { input: many_zeros_42.clone(), expect_ok: true },
        S1StrCase { input: overflow_dec.to_string(), expect_ok: false },
        S1StrCase { input: "9".repeat(79), expect_ok: false },
        S1StrCase { input: many_zeros_79.clone(), expect_ok: false },
        S1StrCase { input: "12a".to_string(), expect_ok: false },
        S1StrCase { input: "-1".to_string(), expect_ok: false },
        S1StrCase { input: String::new(), expect_ok: false },
        S1StrCase { input: "   ".to_string(), expect_ok: false },
        S1StrCase { input: "1 2".to_string(), expect_ok: false },
        S1StrCase { input: "0x10".to_string(), expect_ok: false },
    ];

    // U256 hex conversion cases.
    let hex_cases = vec![
        S1StrCase { input: "0x0".to_string(), expect_ok: true },
        S1StrCase { input: "0xFF".to_string(), expect_ok: true },
        S1StrCase { input: "0Xff".to_string(), expect_ok: true },
        S1StrCase { input: max_hex.clone(), expect_ok: true },
        S1StrCase { input: max_hex.to_uppercase(), expect_ok: true },
        S1StrCase { input: format!("0x{}", "F".repeat(64)), expect_ok: true },
        S1StrCase { input: format!("0x{}", "a".repeat(63)), expect_ok: true },
        S1StrCase { input: " 0xab ".to_string(), expect_ok: true },
        S1StrCase { input: "1234567890abcdef".to_string(), expect_ok: true },
        S1StrCase { input: String::new(), expect_ok: false },
        S1StrCase { input: "0x".to_string(), expect_ok: false },
        S1StrCase { input: "f".repeat(65), expect_ok: false },
        S1StrCase { input: format!("0x{}", "f".repeat(65)), expect_ok: false },
        S1StrCase { input: "zz".to_string(), expect_ok: false },
        S1StrCase { input: "0x1g".to_string(), expect_ok: false },
        S1StrCase { input: "-0x1".to_string(), expect_ok: false },
    ];

    // Deterministic U256 values for decimal/hex roundtrips.
    let mut rng = SplitMix64::new(0xC0DE_0011_2233_4455);
    let mut numbers = vec![
        U256::ZERO,
        U256::ONE,
        U256::from_u64(u64::MAX),
        U256::from_u128(u128::MAX),
        U256::from_u128(9_999_999_999_999_999_999),
        U256::from_u128(10_000_000_000_000_000_000),
        U256::MAX,
        U256::MAX.checked_sub(U256::ONE).unwrap(),
        U256([0, 0, 1, 0]),
        U256([0xffff_ffff_ffff_ffff, 0, 0, 0]),
    ];
    for _ in 0..6 {
        numbers.push(U256([
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
        ]));
    }

    // VM stack fixture covering all variants and boundary widths.
    let mut vm_stack: Vec<StackValue> = vec![
        StackValue::Null,
        StackValue::Bool(false),
        StackValue::Bool(true),
        StackValue::int_i64(0),
        StackValue::int_i64(i64::MIN),
        StackValue::int_i64(i64::MAX),
        StackValue::Int(TonInt::from_signed_parts(
            true,
            U256::from_u64(1u64 << 63).checked_add(U256::ONE).unwrap(),
        )),
        StackValue::Int(TonInt::from_signed_parts(
            false,
            U256::from_u64(i64::MAX as u64).checked_add(U256::ONE).unwrap(),
        )),
        StackValue::Int(TonInt::from_u256(U256::MAX)),
        StackValue::Int(TonInt::from_signed_parts(true, U256::MAX)),
        StackValue::Cell(cell_boc),
        StackValue::Slice(addr_boc),
        StackValue::Tuple(vec![]),
        StackValue::Tuple(vec![StackValue::int_i64(1)]),
        StackValue::Tuple(vec![StackValue::int_i64(1), StackValue::Null]),
        StackValue::Tuple(vec![
            StackValue::int_i64(10),
            StackValue::Tuple(vec![StackValue::int_i64(20), StackValue::int_i64(-30)]),
            StackValue::int_i64(40),
            StackValue::Null,
        ]),
    ];
    for i in 0..24i64 {
        vm_stack.push(StackValue::int_i64(i * 977 - 11_000));
    }
    for i in 0..8u64 {
        let v = U256([
            (i + 1) << 60,
            (i + 3) << 40,
            (i + 5) << 20,
            (i + 7) << 4,
        ]);
        let signed = if i % 2 == 0 {
            TonInt::from_u256(v)
        } else {
            TonInt::from_signed_parts(true, v)
        };
        vm_stack.push(StackValue::Int(signed));
    }
    let vm_boc = encode_vm_stack(&vm_stack).unwrap();
    let vm_too_deep = vec![StackValue::Null; 513];

    S1Fixtures {
        json_cases,
        dec_cases,
        hex_cases,
        numbers,
        vm_stack,
        vm_boc,
        vm_bad_bocs: build_vm_bad_bocs(),
        vm_too_deep,
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S1JsonCounters {
    json_ok: u64,
    json_reject: u64,
    dec_ok: u64,
    dec_err: u64,
    hex_ok: u64,
    hex_err: u64,
    number_roundtrips: u64,
}

fn run_s1_json(
    fx: &S1Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S1JsonCounters {
    let mut c = S1JsonCounters::default();
    for _ in 0..iters {
        for case in &fx.json_cases {
            match parse_stack_json(&case.value) {
                Ok(v) => {
                    c.json_ok += 1;
                    let rj = v.to_request_json();
                    let vj = v.to_v3_request_json();
                    black_box(&v);
                    black_box(&rj);
                    black_box(&vj);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        push_stack_value(g, &v);
                        match serde_json::to_vec(&rj) {
                            Ok(bytes) => {
                                g.push_u8(1);
                                g.push_bytes(&bytes);
                            }
                            Err(e) => {
                                g.push_u8(0);
                                g.push_str(&e.to_string());
                            }
                        }
                        match serde_json::to_vec(&vj) {
                            Ok(bytes) => {
                                g.push_u8(1);
                                g.push_bytes(&bytes);
                            }
                            Err(e) => {
                                g.push_u8(0);
                                g.push_str(&e.to_string());
                            }
                        }
                    }
                }
                Err(e) => {
                    c.json_reject += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        for case in &fx.dec_cases {
            match U256::from_dec_str(&case.input) {
                Ok(v) => {
                    c.dec_ok += 1;
                    black_box(&v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_bytes(&v.to_be_bytes());
                    }
                }
                Err(e) => {
                    c.dec_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        for case in &fx.hex_cases {
            match U256::from_hex_str(&case.input) {
                Ok(v) => {
                    c.hex_ok += 1;
                    black_box(&v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_bytes(&v.to_be_bytes());
                    }
                }
                Err(e) => {
                    c.hex_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        for v in &fx.numbers {
            let dec = v.to_decimal_string();
            let back = U256::from_dec_str(&dec);
            let hex = v.to_hex_string();
            let back_hex = U256::from_hex_str(&hex);
            black_box(&dec);
            black_box(&back);
            black_box(&hex);
            black_box(&back_hex);
            c.number_roundtrips += 1;
            if let Some(g) = capture.as_deref_mut() {
                g.push_str(&dec);
                match back {
                    Ok(v2) => {
                        g.push_u8(1);
                        g.push_bytes(&v2.to_be_bytes());
                    }
                    Err(e) => {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
                g.push_str(&hex);
                match back_hex {
                    Ok(v2) => {
                        g.push_u8(1);
                        g.push_bytes(&v2.to_be_bytes());
                    }
                    Err(e) => {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
    }
    let expected_ok = fx.json_cases.iter().filter(|c| c.expect_ok).count() as u64 * iters as u64;
    let expected_bad = fx.json_cases.iter().filter(|c| !c.expect_ok).count() as u64 * iters as u64;
    assert_eq!(c.json_ok, expected_ok, "s1 json ok counter mismatch");
    assert_eq!(c.json_reject, expected_bad, "s1 json reject counter mismatch");
    let n = iters as u64;
    assert_eq!(
        c.dec_ok,
        fx.dec_cases.iter().filter(|c| c.expect_ok).count() as u64 * n,
        "s1 dec_ok"
    );
    assert_eq!(
        c.dec_err,
        fx.dec_cases.iter().filter(|c| !c.expect_ok).count() as u64 * n,
        "s1 dec_err"
    );
    assert_eq!(
        c.hex_ok,
        fx.hex_cases.iter().filter(|c| c.expect_ok).count() as u64 * n,
        "s1 hex_ok"
    );
    assert_eq!(
        c.hex_err,
        fx.hex_cases.iter().filter(|c| !c.expect_ok).count() as u64 * n,
        "s1 hex_err"
    );
    assert_eq!(c.number_roundtrips, fx.numbers.len() as u64 * iters as u64);
    c
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S1VmCounters {
    encode_ok: u64,
    decode_ok: u64,
    decode_reject: u64,
    encode_reject: u64,
    items_decoded: u64,
}

fn run_s1_vm(
    fx: &S1Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S1VmCounters {
    let mut c = S1VmCounters::default();
    for _ in 0..iters {
        match encode_vm_stack(&fx.vm_stack) {
            Ok(boc) => {
                c.encode_ok += 1;
                black_box(&boc);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    g.push_bytes(&boc);
                }
                match decode_vm_stack(&boc) {
                    Ok(vals) => {
                        c.decode_ok += 1;
                        c.items_decoded += vals.len() as u64;
                        black_box(&vals);
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(1);
                            g.push_u64(vals.len() as u64);
                            for v in &vals {
                                push_stack_value(g, v);
                            }
                        }
                    }
                    Err(e) => {
                        c.decode_reject += 1;
                        black_box(&e);
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(0);
                            g.push_error(&e);
                        }
                    }
                }
            }
            Err(e) => {
                c.encode_reject += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
        match decode_vm_stack(&fx.vm_boc) {
            Ok(vals) => {
                c.decode_ok += 1;
                c.items_decoded += vals.len() as u64;
                black_box(&vals);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    g.push_u64(vals.len() as u64);
                    for v in &vals {
                        push_stack_value(g, v);
                    }
                }
            }
            Err(e) => {
                c.decode_reject += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
        for bad in &fx.vm_bad_bocs {
            match decode_vm_stack(bad) {
                Ok(vals) => {
                    c.decode_ok += 1;
                    black_box(&vals);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u64(vals.len() as u64);
                        for v in &vals {
                            push_stack_value(g, v);
                        }
                    }
                }
                Err(e) => {
                    c.decode_reject += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        match encode_vm_stack(&fx.vm_too_deep) {
            Ok(boc) => {
                c.encode_ok += 1;
                black_box(&boc);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    g.push_bytes(&boc);
                }
            }
            Err(e) => {
                c.encode_reject += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
    }
    let n = iters as u64;
    let items = fx.vm_stack.len() as u64;
    assert_eq!(c.encode_ok, n, "s1 vm encode_ok");
    assert_eq!(c.decode_ok, 2 * n, "s1 vm decode_ok");
    assert_eq!(c.items_decoded, 2 * items * n, "s1 vm items_decoded");
    assert_eq!(c.decode_reject, fx.vm_bad_bocs.len() as u64 * n, "s1 vm decode_reject");
    assert_eq!(c.encode_reject, n, "s1 vm encode_reject");
    c
}

// ============================================================================
// S2 fixtures: transaction list / single BOC parse
// ============================================================================

fn write_be_var(out: &mut Vec<u8>, value: usize, n: usize) {
    for i in (0..n).rev() {
        out.push(((value >> (i * 8)) & 0xff) as u8);
    }
}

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
    let size_bytes = std::cmp::max((bits_for(cells_num) + 7) / 8, 1);
    let mut total_cell_size = 0usize;
    for node in &nodes {
        total_cell_size += 2 + node.data.len() + node.refs.len() * size_bytes;
    }
    let offset_bytes = std::cmp::max((bits_for(total_cell_size) + 7) / 8, 1);

    let mut out = Vec::new();
    out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
    out.push(size_bytes as u8 & 0x07);
    out.push(offset_bytes as u8);
    write_be_var(&mut out, cells_num, size_bytes);
    write_be_var(&mut out, roots.len(), size_bytes);
    write_be_var(&mut out, 0, size_bytes);
    write_be_var(&mut out, total_cell_size, offset_bytes);
    for idx in &root_idxs {
        write_be_var(&mut out, *idx, size_bytes);
    }
    for node in &nodes {
        out.push(node.refs.len() as u8);
        out.push((node.data.len() + node.bit_len / 8) as u8);
        out.extend_from_slice(&node.data);
        for r in &node.refs {
            write_be_var(&mut out, *r, size_bytes);
        }
    }
    out
}

fn build_tx_compute_detail_cell() -> Cell {
    let mut d = CellBuilder::new();
    d.store_uint_u64(0, 3).unwrap();
    d.store_uint_u64(0, 3).unwrap();
    d.store_bit(false).unwrap();
    d.store_int_i64(0, 8).unwrap();
    d.store_int_i64(0, 32).unwrap();
    d.store_bit(false).unwrap();
    d.store_uint_u64(1, 32).unwrap();
    d.store_bytes(&[0u8; 32]).unwrap();
    d.store_bytes(&[0u8; 32]).unwrap();
    d.build().unwrap()
}

fn build_tx_action_cell() -> Cell {
    let mut a = CellBuilder::new();
    a.store_bit(true).unwrap();
    a.store_bit(true).unwrap();
    a.store_bit(false).unwrap();
    a.store_bit(false).unwrap();
    a.store_bit(true).unwrap();
    a.store_coins(3).unwrap();
    a.store_bit(true).unwrap();
    a.store_coins(2).unwrap();
    a.store_int_i64(0, 32).unwrap();
    a.store_bit(false).unwrap();
    a.store_uint_u64(2, 16).unwrap();
    a.store_uint_u64(1, 16).unwrap();
    a.store_uint_u64(0, 16).unwrap();
    a.store_uint_u64(2, 16).unwrap();
    a.store_bytes(&[0u8; 32]).unwrap();
    a.store_uint_u64(0, 3).unwrap();
    a.store_uint_u64(0, 3).unwrap();
    a.build().unwrap()
}

fn build_tx_descr_cell() -> Cell {
    let mut b = CellBuilder::new();
    b.store_uint_u64(0b0000, 4).unwrap();
    b.store_bit(true).unwrap(); // credit_first
    b.store_bit(true).unwrap();
    b.store_coins(5).unwrap();
    b.store_bit(false).unwrap();
    b.store_bit(false).unwrap();
    b.store_bit(true).unwrap();
    b.store_bit(false).unwrap();
    b.store_coins(9).unwrap();
    b.store_bit(false).unwrap();
    b.store_bit(true).unwrap(); // vm compute phase
    b.store_bit(true).unwrap(); // success
    b.store_bit(false).unwrap(); // msg_state_used
    b.store_bit(true).unwrap(); // account_activated
    b.store_coins(10).unwrap();
    b.store_ref(build_tx_compute_detail_cell()).unwrap();
    b.store_bit(true).unwrap(); // action present
    b.store_ref(build_tx_action_cell()).unwrap();
    b.store_bit(false).unwrap(); // aborted
    b.store_bit(false).unwrap(); // bounce None
    b.store_bit(false).unwrap(); // destroyed
    b.build().unwrap()
}

fn build_tx_state_update_cell() -> Cell {
    let mut b = CellBuilder::new();
    b.store_uint_u64(0x72, 8).unwrap();
    b.store_bytes(&[0x5au8; 64]).unwrap();
    b.build().unwrap()
}

fn build_tx_cell(account: &[u8; 32], lt: u64, prev_hash: &[u8; 32], prev_lt: u64) -> Cell {
    let mut b = CellBuilder::new();
    b.store_uint_u64(0b0111, 4).unwrap();
    b.store_bytes(account).unwrap();
    b.store_uint_u64(lt, 64).unwrap();
    b.store_bytes(prev_hash).unwrap();
    b.store_uint_u64(prev_lt, 64).unwrap();
    b.store_uint_u64(1_000_000 + lt, 32).unwrap();
    b.store_uint_u64(0, 15).unwrap(); // outmsg_cnt
    b.store_uint_u64(2, 2).unwrap(); // orig active
    b.store_uint_u64(2, 2).unwrap(); // end active
    let mut r1 = CellBuilder::new();
    r1.store_bit(false).unwrap(); // no in_msg
    r1.store_bit(false).unwrap(); // empty out_msgs hashmap
    b.store_ref(r1.build().unwrap()).unwrap();
    b.store_coins(100).unwrap();
    b.store_bit(false).unwrap();
    b.store_ref(build_tx_state_update_cell()).unwrap();
    b.store_ref(build_tx_descr_cell()).unwrap();
    b.build().unwrap()
}

struct S2TxRejectCase {
    boc: Vec<u8>,
    expected_account: TonAddress,
    start_lt: u64,
    start_hash: [u8; 32],
    max_count: usize,
}

struct S2Fixtures {
    chain_boc: Vec<u8>,
    single_tx_boc: Vec<u8>,
    single_tx_cell: Cell,
    expected_account: TonAddress,
    newest_hash: [u8; 32],
    chain_len: usize,
    tx_reject_cases: Vec<S2TxRejectCase>,
    cell_chain_boc: Vec<u8>,
    boc_reject_cases: Vec<Vec<u8>>,
}

fn s2_fixtures() -> S2Fixtures {
    let account = [0xab; 32];
    let expected_account = TonAddress::new(0, account);
    let mut txs: Vec<Cell> = Vec::new();
    let mut prev_hash = [0x11u8; 32];
    let mut prev_lt = 90u64;
    for i in 1..=8u64 {
        let lt = i * 100;
        let tx = build_tx_cell(&account, lt, &prev_hash, prev_lt);
        prev_hash = tx.hash();
        prev_lt = lt;
        txs.push(tx);
    }
    let mut roots: Vec<Cell> = txs.iter().rev().cloned().collect();
    let newest = roots.remove(0);
    let newest_hash = newest.hash();
    roots.insert(0, newest.clone());
    let chain_boc = boc_from_roots(&roots);
    let single_tx_boc = newest.to_boc();
    let single_tx_cell = newest.clone();

    let mut tx_reject_cases = Vec::new();
    let mut wrong_hash = newest_hash;
    wrong_hash[0] ^= 0xff;
    tx_reject_cases.push(S2TxRejectCase {
        boc: chain_boc.clone(),
        expected_account,
        start_lt: 800,
        start_hash: wrong_hash,
        max_count: 10,
    });
    tx_reject_cases.push(S2TxRejectCase {
        boc: chain_boc.clone(),
        expected_account,
        start_lt: 801,
        start_hash: newest_hash,
        max_count: 10,
    });
    tx_reject_cases.push(S2TxRejectCase {
        boc: chain_boc.clone(),
        expected_account,
        start_lt: 800,
        start_hash: newest_hash,
        max_count: 7,
    });
    tx_reject_cases.push(S2TxRejectCase {
        boc: chain_boc.clone(),
        expected_account,
        start_lt: 800,
        start_hash: newest_hash,
        max_count: 0,
    });
    tx_reject_cases.push(S2TxRejectCase {
        boc: chain_boc.clone(),
        expected_account,
        start_lt: 800,
        start_hash: newest_hash,
        max_count: 65,
    });
    // Wrong account binding.
    tx_reject_cases.push(S2TxRejectCase {
        boc: chain_boc.clone(),
        expected_account: TonAddress::new(0, [0xcd; 32]),
        start_lt: 800,
        start_hash: newest_hash,
        max_count: 10,
    });
    // Masterchain expected account rejected at entry.
    tx_reject_cases.push(S2TxRejectCase {
        boc: chain_boc.clone(),
        expected_account: TonAddress::new(-1, account),
        start_lt: 800,
        start_hash: newest_hash,
        max_count: 10,
    });
    tx_reject_cases.push(S2TxRejectCase {
        boc: chain_boc.clone(),
        expected_account,
        start_lt: 0,
        start_hash: newest_hash,
        max_count: 10,
    });

    // Non-monotonic lt chain.
    let older = build_tx_cell(&account, 200, &[0x02; 32], 190);
    let non_mono = build_tx_cell(&account, 100, &older.hash(), 200);
    let non_mono_boc = boc_from_roots(&[non_mono.clone(), older]);
    tx_reject_cases.push(S2TxRejectCase {
        boc: non_mono_boc,
        expected_account,
        start_lt: 100,
        start_hash: non_mono.hash(),
        max_count: 10,
    });

    // Duplicate lt chain.
    let dup_prev = build_tx_cell(&account, 100, &[0x03; 32], 90);
    let dup_newest = build_tx_cell(&account, 100, &dup_prev.hash(), 100);
    let dup_boc = boc_from_roots(&[dup_newest.clone(), dup_prev]);
    tx_reject_cases.push(S2TxRejectCase {
        boc: dup_boc,
        expected_account,
        start_lt: 100,
        start_hash: dup_newest.hash(),
        max_count: 10,
    });

    // Broken prev_trans_hash link.
    let broken_newest = build_tx_cell(&account, 800, &[0xee; 32], 700);
    let mut broken_roots = roots.clone();
    broken_roots[0] = broken_newest.clone();
    let broken_boc = boc_from_roots(&broken_roots);
    tx_reject_cases.push(S2TxRejectCase {
        boc: broken_boc,
        expected_account,
        start_lt: 800,
        start_hash: broken_newest.hash(),
        max_count: 10,
    });

    // Deterministic ordinary cell chain BOC (24 levels).
    let mut cell_chain = CellBuilder::new()
        .store_uint_u64(0x5eed_0001, 64)
        .unwrap()
        .build()
        .unwrap();
    for i in 1..24u64 {
        cell_chain = CellBuilder::new()
            .store_uint_u64(i * 0x9e37_79b9, 64)
            .unwrap()
            .store_ref(cell_chain)
            .unwrap()
            .build()
            .unwrap();
    }
    let cell_chain_boc = cell_chain.to_boc();

    let mut boc_reject_cases = Vec::new();
    let mut bad_crc = single_tx_boc.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0x01;
    boc_reject_cases.push(bad_crc);
    boc_reject_cases.push(single_tx_boc[..single_tx_boc.len() / 2].to_vec());
    let mut trailing = single_tx_boc.clone();
    trailing.push(0);
    boc_reject_cases.push(trailing);
    let mut bad_magic = cell_chain_boc.clone();
    bad_magic[0] ^= 0x01;
    boc_reject_cases.push(bad_magic);
    let mut chain_bad_crc = cell_chain_boc.clone();
    let last = chain_bad_crc.len() - 1;
    chain_bad_crc[last] ^= 0x80;
    boc_reject_cases.push(chain_bad_crc);
    let mut chain_truncated = cell_chain_boc.clone();
    chain_truncated.truncate(chain_truncated.len() - 7);
    boc_reject_cases.push(chain_truncated);

    S2Fixtures {
        chain_boc,
        single_tx_boc,
        single_tx_cell,
        expected_account,
        newest_hash,
        chain_len: 8,
        tx_reject_cases,
        cell_chain_boc,
        boc_reject_cases,
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S2TxListCounters {
    valid_parses: u64,
    parsed_txs: u64,
    single_boc_ok: u64,
    single_cell_ok: u64,
    rejects: u64,
}

fn run_s2_txlist(
    fx: &S2Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S2TxListCounters {
    let mut c = S2TxListCounters::default();
    for _ in 0..iters {
        for max_count in [10usize, fx.chain_len] {
            match verify_and_parse_transaction_list(
                &fx.chain_boc,
                &fx.expected_account,
                800,
                &fx.newest_hash,
                max_count,
            ) {
                Ok(txs) => {
                    c.valid_parses += 1;
                    c.parsed_txs += txs.len() as u64;
                    black_box(&txs);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u64(txs.len() as u64);
                        for tx in &txs {
                            push_tx(g, tx);
                        }
                    }
                }
                Err(e) => {
                    c.rejects += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        match parse_transaction_boc(&fx.single_tx_boc) {
            Ok(tx) => {
                c.single_boc_ok += 1;
                black_box(&tx);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    push_tx(g, &tx);
                }
            }
            Err(e) => {
                c.rejects += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
        match parse_transaction_cell(&fx.single_tx_cell) {
            Ok(tx) => {
                c.single_cell_ok += 1;
                black_box(&tx);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    push_tx(g, &tx);
                }
            }
            Err(e) => {
                c.rejects += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
        for case in &fx.tx_reject_cases {
            match verify_and_parse_transaction_list(
                &case.boc,
                &case.expected_account,
                case.start_lt,
                &case.start_hash,
                case.max_count,
            ) {
                Ok(txs) => {
                    c.valid_parses += 1;
                    c.parsed_txs += txs.len() as u64;
                    black_box(&txs);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u64(txs.len() as u64);
                        for tx in &txs {
                            push_tx(g, tx);
                        }
                    }
                }
                Err(e) => {
                    c.rejects += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
    }
    let n = iters as u64;
    assert_eq!(c.valid_parses, 2 * n, "s2 txlist valid_parses");
    assert_eq!(c.parsed_txs, 2 * fx.chain_len as u64 * n, "s2 txlist parsed_txs");
    assert_eq!(c.single_boc_ok, n, "s2 single boc ok");
    assert_eq!(c.single_cell_ok, n, "s2 single cell ok");
    assert_eq!(c.rejects, fx.tx_reject_cases.len() as u64 * n, "s2 txlist rejects");
    c
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S2BocCounters {
    cell_ok: u64,
    proof_ok: u64,
    rejects: u64,
}

fn run_s2_boc(
    fx: &S2Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S2BocCounters {
    let mut c = S2BocCounters::default();
    for _ in 0..iters {
        for bytes in [&fx.cell_chain_boc, &fx.single_tx_boc] {
            match Cell::from_boc(bytes) {
                Ok(roots) => {
                    c.cell_ok += 1;
                    if let Some(root) = roots.first() {
                        black_box(root.hash());
                        black_box(root.depth());
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(1);
                            g.push_u64(roots.len() as u64);
                            for root in &roots {
                                g.push_bytes(&root.hash());
                                g.push_u16(root.depth());
                                g.push_u16(root.bit_len() as u16);
                                g.push_bytes(root.data());
                            }
                        }
                    }
                    black_box(&roots);
                }
                Err(e) => {
                    c.rejects += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
            match ProofCell::from_boc(bytes) {
                Ok(roots) => {
                    c.proof_ok += 1;
                    if let Some(root) = roots.first() {
                        black_box(root.hash(0));
                        black_box(root.depth(0));
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(1);
                            g.push_u64(roots.len() as u64);
                            for root in &roots {
                                g.push_bytes(&root.hash(0));
                                g.push_u16(root.depth(0));
                                g.push_u16(root.bit_len() as u16);
                                g.push_bytes(root.data());
                            }
                        }
                    }
                    black_box(&roots);
                }
                Err(e) => {
                    c.rejects += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        for bytes in &fx.boc_reject_cases {
            match Cell::from_boc(bytes) {
                Ok(roots) => {
                    c.cell_ok += 1;
                    black_box(&roots);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u64(roots.len() as u64);
                    }
                }
                Err(e) => {
                    c.rejects += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
            match ProofCell::from_boc(bytes) {
                Ok(roots) => {
                    c.proof_ok += 1;
                    black_box(&roots);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u64(roots.len() as u64);
                    }
                }
                Err(e) => {
                    c.rejects += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
    }
    let n = iters as u64;
    assert_eq!(c.cell_ok, 2 * n, "s2 boc cell_ok");
    assert_eq!(c.proof_ok, 2 * n, "s2 boc proof_ok");
    assert_eq!(c.rejects, 2 * fx.boc_reject_cases.len() as u64 * n, "s2 boc rejects");
    c
}

// ============================================================================
// S3 fixtures: BOC / Merkle proof verification + ProofSlice + adversarial
// ============================================================================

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
        if self.bit_len % 8 == 0 {
            self.data.push(0);
        }
        if bit {
            let idx = self.bit_len / 8;
            self.data[idx] |= 1u8 << (7 - (self.bit_len % 8));
        }
        self.bit_len += 1;
    }
    fn store_uint(&mut self, value: u128, bits: usize) {
        for i in (0..bits).rev() {
            self.store_bit(((value >> i) & 1) != 0);
        }
    }
    fn store_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.store_uint(b as u128, 8);
        }
    }
    fn finish(mut self) -> (Vec<u8>, usize) {
        if self.bit_len % 8 != 0 {
            let idx = self.bit_len / 8;
            if idx >= self.data.len() {
                self.data.push(0);
            }
            self.data[idx] |= 1u8 << (7 - (self.bit_len % 8));
        }
        (self.data, self.bit_len)
    }
}

#[derive(Clone)]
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
        (self.data.len() + self.bit_len / 8) as u8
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

fn encode_raw_boc(nodes: &[RawNode], roots: &[usize], has_crc: bool) -> Vec<u8> {
    let size_bytes = if nodes.len() <= 0xff {
        1
    } else if nodes.len() <= 0xffff {
        2
    } else {
        3
    };
    let offset_bytes = 4usize;
    let mut total = 0usize;
    for node in nodes {
        total += node.size(size_bytes);
    }
    let flags = ((has_crc as u8) << 6) | (size_bytes as u8 & 0x07);
    let mut out = Vec::new();
    out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
    out.push(flags);
    out.push(offset_bytes as u8);
    write_be_var(&mut out, nodes.len(), size_bytes);
    write_be_var(&mut out, roots.len(), size_bytes);
    write_be_var(&mut out, 0, size_bytes);
    write_be_var(&mut out, total, offset_bytes);
    for &root in roots {
        write_be_var(&mut out, root, size_bytes);
    }
    for node in nodes {
        out.push(node.d1());
        out.push(node.d2());
        if node.has_hashes {
            let skip = (node.level_mask.count_ones() as usize + 1) * 34;
            out.extend(std::iter::repeat(0u8).take(skip));
        }
        out.extend_from_slice(&node.data);
        for &r in &node.refs {
            write_be_var(&mut out, r, size_bytes);
        }
    }
    if has_crc {
        let crc = aegis_core::ton::cell::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
    }
    out
}

fn encode_raw_subgraph(nodes: &[RawNode], roots: &[usize], has_crc: bool) -> Vec<u8> {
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
    encode_raw_boc(&new_nodes, &new_roots, has_crc)
}

fn raw_node_info(nodes: &[RawNode], idx: usize) -> ([u8; 32], u16, u8) {
    let boc = encode_raw_subgraph(nodes, &[idx], false);
    let roots = ProofCell::from_boc(&boc).expect("fixture subgraph should parse");
    let cell = &roots[0];
    (cell.hash(0), cell.depth(0), cell.level_mask().0)
}

fn add_raw_ordinary(nodes: &mut Vec<RawNode>, tb: Tb, refs: &[usize]) -> usize {
    let mut mask = 0u8;
    for &r in refs {
        mask |= nodes[r].level_mask;
    }
    let (data, bit_len) = tb.finish();
    let idx = nodes.len();
    nodes.push(RawNode {
        level_mask: mask,
        exotic: false,
        has_hashes: false,
        data,
        bit_len,
        refs: refs.to_vec(),
    });
    idx
}

struct S3Fixtures {
    deep_boc: Vec<u8>,
    dag_boc: Vec<u8>,
    merkle_boc: Vec<u8>,
    merkle_update_boc: Vec<u8>,
    merkle_root: ProofCell,
    merkle_expected_hash: [u8; 32],
    merkle_wrong_hash: [u8; 32],
    slice_cells: Vec<ProofCell>,
    adv_boc_cases: Vec<Vec<u8>>,
}

fn build_slice_cell(seed: u64) -> ProofCell {
    let mut rng = SplitMix64::new(seed);
    let mut tb = Tb::new();
    tb.store_uint((seed & 0x7) as u128, 3);
    tb.store_uint(0xaa, 8);
    tb.store_uint((rng.next_u64() & 0x7f) as u128, 7);
    tb.store_uint((rng.next_u64() & 0x1fff) as u128, 13);
    tb.store_uint((rng.next_u64() & 0xff_ffff) as u128, 24);
    tb.store_uint(rng.next_u128() & ((1u128 << 37) - 1), 37);
    tb.store_uint(rng.next_u128() as u128, 64);
    tb.store_uint(rng.next_u128() & ((1u128 << 99) - 1), 99);
    tb.store_uint(rng.next_u128(), 128);
    let hash = rng.next_hash32();
    tb.store_bytes(&hash);
    tb.store_uint((rng.next_u64() & 0x1fff) as u128, 13);
    tb.store_bit(true);
    tb.store_bit(false);
    let (data, bit_len) = tb.finish();
    let node = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data,
        bit_len,
        refs: Vec::new(),
    };
    let boc = encode_raw_boc(&[node], &[0], true);
    ProofCell::from_boc(&boc).expect("slice fixture should parse").remove(0)
}

fn s3_fixtures() -> S3Fixtures {
    // Deep 128-level ordinary chain.
    let mut nodes: Vec<RawNode> = Vec::new();
    let mut tb = Tb::new();
    tb.store_bytes(&[0x11; 16]);
    let mut idx = add_raw_ordinary(&mut nodes, tb, &[]);
    for i in 1..128u64 {
        let mut tb = Tb::new();
        tb.store_uint(i as u128, 64);
        tb.store_bytes(&[0x22; 8]);
        idx = add_raw_ordinary(&mut nodes, tb, &[idx]);
    }
    let deep_boc = encode_raw_boc(&nodes, &[idx], true);

    // Shared-cell DAG: 9 raw cells expanding to 511 ProofCell nodes.
    let mut dag_nodes: Vec<RawNode> = Vec::new();
    let mut tb = Tb::new();
    tb.store_bytes(&[0x33; 8]);
    let mut dag_idx = add_raw_ordinary(&mut dag_nodes, tb, &[]);
    for i in 1..=8u64 {
        let mut tb = Tb::new();
        tb.store_uint(i as u128, 32);
        dag_idx = add_raw_ordinary(&mut dag_nodes, tb, &[dag_idx, dag_idx]);
    }
    let dag_boc = encode_raw_boc(&dag_nodes, &[dag_idx], true);

    // MerkleProof over a deterministic 256-bit leaf.
    let mut m_nodes: Vec<RawNode> = Vec::new();
    let mut tb = Tb::new();
    tb.store_bytes(&[0x5a; 32]);
    let leaf = add_raw_ordinary(&mut m_nodes, tb, &[]);
    let (leaf_hash, leaf_depth, leaf_mask) = raw_node_info(&m_nodes, leaf);
    let mut mp_data = vec![3u8];
    mp_data.extend_from_slice(&leaf_hash);
    mp_data.extend_from_slice(&leaf_depth.to_be_bytes());
    let mp_idx = m_nodes.len();
    m_nodes.push(RawNode {
        level_mask: leaf_mask >> 1,
        exotic: true,
        has_hashes: false,
        data: mp_data,
        bit_len: 280,
        refs: vec![leaf],
    });
    let merkle_boc = encode_raw_subgraph(&m_nodes, &[mp_idx], true);
    let merkle_root = ProofCell::from_boc(&merkle_boc)
        .expect("merkle fixture should parse")
        .remove(0);
    let merkle_expected_hash = leaf_hash;
    let mut merkle_wrong_hash = leaf_hash;
    merkle_wrong_hash[7] ^= 0x40;

    // MerkleUpdate over two deterministic leaves.
    let mut mu_nodes: Vec<RawNode> = Vec::new();
    let mut tb_old = Tb::new();
    tb_old.store_bytes(&[0x77; 16]);
    let old = add_raw_ordinary(&mut mu_nodes, tb_old, &[]);
    let (old_hash, old_depth, old_mask) = raw_node_info(&mu_nodes, old);
    let mut tb_new = Tb::new();
    tb_new.store_bytes(&[0x88; 16]);
    let new = add_raw_ordinary(&mut mu_nodes, tb_new, &[]);
    let (new_hash, new_depth, new_mask) = raw_node_info(&mu_nodes, new);
    let mut mu_data = vec![4u8];
    mu_data.extend_from_slice(&old_hash);
    mu_data.extend_from_slice(&new_hash);
    mu_data.extend_from_slice(&old_depth.to_be_bytes());
    mu_data.extend_from_slice(&new_depth.to_be_bytes());
    let mu_idx = mu_nodes.len();
    mu_nodes.push(RawNode {
        level_mask: (old_mask | new_mask) >> 1,
        exotic: true,
        has_hashes: false,
        data: mu_data,
        bit_len: 552,
        refs: vec![old, new],
    });
    let merkle_update_boc = encode_raw_subgraph(&mu_nodes, &[mu_idx], true);

    let slice_cells = vec![
        build_slice_cell(0x1001),
        build_slice_cell(0x1002),
        build_slice_cell(0x1003),
    ];

    // Adversarial BOC rejects (all must fail fast).
    let mut adv_boc_cases: Vec<Vec<u8>> = Vec::new();

    // 4-ref exponential DAG bomb.
    let mut bomb: Vec<RawNode> = Vec::new();
    let leaf_data = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: vec![0x01],
        bit_len: 8,
        refs: Vec::new(),
    };
    bomb.push(leaf_data);
    let mut prev = 0usize;
    for _ in 0..9 {
        let idx = bomb.len();
        bomb.push(RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: vec![0x02],
            bit_len: 8,
            refs: vec![prev, prev, prev, prev],
        });
        prev = idx;
    }
    adv_boc_cases.push(encode_raw_boc(&bomb, &[prev], true));

    // Cyclic refs.
    let cyclic = vec![
        RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: vec![],
            bit_len: 0,
            refs: vec![1],
        },
        RawNode {
            level_mask: 0,
            exotic: false,
            has_hashes: false,
            data: vec![],
            bit_len: 0,
            refs: vec![0],
        },
    ];
    adv_boc_cases.push(encode_raw_boc(&cyclic, &[0], true));

    // Depth > MAX_BOC_DEPTH (512): 514 unique chain nodes.
    let mut deep_over: Vec<RawNode> = Vec::new();
    let mut tb = Tb::new();
    tb.store_uint(0, 8);
    let mut dex = add_raw_ordinary(&mut deep_over, tb, &[]);
    for i in 1..514u64 {
        let mut tb = Tb::new();
        tb.store_uint(i as u128, 16);
        dex = add_raw_ordinary(&mut deep_over, tb, &[dex]);
    }
    adv_boc_cases.push(encode_raw_boc(&deep_over, &[dex], true));

    // Tampered MerkleProof child hash.
    let mut bad_merkle_nodes = m_nodes.clone();
    bad_merkle_nodes[mp_idx].data[1] ^= 0x01;
    adv_boc_cases.push(encode_raw_subgraph(&bad_merkle_nodes, &[mp_idx], true));

    // Pruned branch level mask out of range.
    let mut bad_pruned_data = vec![1u8, 0x08];
    bad_pruned_data.extend_from_slice(&[0u8; 34]);
    let bad_pruned = vec![RawNode {
        level_mask: 0,
        exotic: true,
        has_hashes: false,
        data: bad_pruned_data,
        bit_len: 288,
        refs: Vec::new(),
    }];
    adv_boc_cases.push(encode_raw_boc(&bad_pruned, &[0], true));

    // CRC / magic / truncation / trailing mutations on valid BOCs.
    let mut bad_crc = merkle_boc.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0x01;
    adv_boc_cases.push(bad_crc);
    let mut bad_magic = deep_boc.clone();
    bad_magic[0] ^= 0x10;
    adv_boc_cases.push(bad_magic);
    let mut truncated = deep_boc.clone();
    truncated.truncate(truncated.len() - 5);
    adv_boc_cases.push(truncated);
    let mut trailing = merkle_boc.clone();
    trailing.push(0);
    adv_boc_cases.push(trailing);

    S3Fixtures {
        deep_boc,
        dag_boc,
        merkle_boc,
        merkle_update_boc,
        merkle_root,
        merkle_expected_hash,
        merkle_wrong_hash,
        slice_cells,
        adv_boc_cases,
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S3ParseCounters {
    parse_ok: u64,
    unwrap_ok: u64,
    rejects: u64,
}

fn run_s3_parse(
    fx: &S3Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S3ParseCounters {
    let mut c = S3ParseCounters::default();
    for _ in 0..iters {
        match ProofCell::from_boc(&fx.deep_boc) {
            Ok(roots) => {
                c.parse_ok += 1;
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    g.push_u64(roots.len() as u64);
                    for root in &roots {
                        g.push_bytes(&root.hash(0));
                        g.push_u16(root.depth(0));
                        g.push_u8(root.cell_type() as u8);
                        g.push_u16(root.bit_len() as u16);
                        g.push_bytes(root.data());
                    }
                }
                black_box(&roots);
            }
            Err(e) => {
                c.rejects += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
        match ProofCell::from_boc(&fx.dag_boc) {
            Ok(roots) => {
                c.parse_ok += 1;
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    g.push_u64(roots.len() as u64);
                    for root in &roots {
                        g.push_bytes(&root.hash(0));
                        g.push_u16(root.depth(0));
                        g.push_u8(root.cell_type() as u8);
                        g.push_u16(root.bit_len() as u16);
                        g.push_u64(root.refs().len() as u64);
                    }
                }
                black_box(&roots);
            }
            Err(e) => {
                c.rejects += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
        match ProofCell::from_boc(&fx.merkle_boc) {
            Ok(roots) => {
                c.parse_ok += 1;
                match roots.first().map(|root| {
                    unwrap_merkle_proof(root, &fx.merkle_expected_hash)
                }) {
                    Some(Ok(child)) => {
                        c.unwrap_ok += 1;
                        black_box(child.hash(0));
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(1);
                            g.push_bytes(&roots[0].hash(0));
                            g.push_u16(roots[0].depth(0));
                            g.push_u8(roots[0].cell_type() as u8);
                            g.push_bytes(&child.hash(0));
                            g.push_u16(child.depth(0));
                            g.push_bytes(child.data());
                        }
                    }
                    Some(Err(e)) => {
                        c.rejects += 1;
                        black_box(&e);
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(0);
                            g.push_error(&e);
                        }
                    }
                    None => {
                        c.rejects += 1;
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(0);
                        }
                    }
                }
                black_box(&roots);
            }
            Err(e) => {
                c.rejects += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
        match ProofCell::from_boc(&fx.merkle_update_boc) {
            Ok(roots) => {
                c.parse_ok += 1;
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    if let Some(root) = roots.first() {
                        g.push_bytes(&root.hash(0));
                        g.push_u16(root.depth(0));
                        g.push_u8(root.cell_type() as u8);
                        g.push_bytes(root.data());
                        g.push_u64(root.refs().len() as u64);
                        for r in root.refs() {
                            g.push_bytes(&r.hash(0));
                        }
                    }
                }
                black_box(&roots);
            }
            Err(e) => {
                c.rejects += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
    }
    let n = iters as u64;
    assert_eq!(c.parse_ok, 4 * n, "s3 parse_ok");
    assert_eq!(c.unwrap_ok, n, "s3 unwrap_ok");
    assert_eq!(c.rejects, 0, "s3 unexpected rejects");
    c
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S3SliceCounters {
    uint_reads: u64,
    bits256_reads: u64,
    bool_reads: u64,
    rejects: u64,
}

fn run_s3_slice(
    fx: &S3Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S3SliceCounters {
    let mut c = S3SliceCounters::default();
    for it in 0..iters {
        for rep in 0..S3_SLICE_REPEAT {
            let mut acc: u128 = 0;
            for cell in &fx.slice_cells {
                let mut s = match ProofSlice::new(cell) {
                    Ok(s) => s,
                    Err(e) => {
                        c.rejects += 1;
                        black_box(&e);
                        continue;
                    }
                };
                let r0 = s.read_uint(3);
                let r1 = s.read_u8();
                let r2 = s.read_uint(7);
                let r3 = s.read_uint(13);
                let r4 = s.read_uint(24);
                let r5 = s.read_uint(37);
                let r6 = s.read_u64();
                let r7 = s.read_uint(99);
                let r8 = s.read_uint(128);
                let h = s.read_bits_256();
                let r9 = s.read_uint(13);
                let b0 = s.read_bool();
                let b1 = s.read_bool();
                c.uint_reads += 12;
                c.bits256_reads += 1;
                c.bool_reads += 2;
                match (&r0, &r1, &r2, &r3, &r4, &r5, &r6, &r7, &r8, &h, &r9, &b0, &b1) {
                    (Ok(v0), Ok(v1), Ok(v2), Ok(v3), Ok(v4), Ok(v5), Ok(v6), Ok(v7), Ok(v8), Ok(hh), Ok(v9), Ok(bb0), Ok(bb1)) => {
                        acc = acc.wrapping_add(*v0)
                            .wrapping_add(u128::from(*v1))
                            .wrapping_add(*v2)
                            .wrapping_add(*v3)
                            .wrapping_add(*v4)
                            .wrapping_add(*v5)
                            .wrapping_add(u128::from(*v6))
                            .wrapping_add(*v7)
                            .wrapping_add(*v8)
                            .wrapping_add(u128::from(hh[0]))
                            .wrapping_add(*v9)
                            .wrapping_add(u128::from(*bb0))
                            .wrapping_add(u128::from(*bb1));
                        if rep == 0 && it == 0 {
                            if let Some(g) = capture.as_deref_mut() {
                                g.push_u128(*v0);
                                g.push_u8(*v1);
                                g.push_u128(*v2);
                                g.push_u128(*v3);
                                g.push_u128(*v4);
                                g.push_u128(*v5);
                                g.push_u64(*v6);
                                g.push_u128(*v7);
                                g.push_u128(*v8);
                                g.push_bytes(hh);
                                g.push_u128(*v9);
                                g.push_bool(*bb0);
                                g.push_bool(*bb1);
                            }
                        }
                    }
                    _ => {
                        c.rejects += 1;
                        if let Some(g) = capture.as_deref_mut() {
                            if rep == 0 && it == 0 {
                                g.push_u8(0);
                                if let Err(e) = &r0 { g.push_error(e); }
                                if let Err(e) = &r1 { g.push_error(e); }
                                if let Err(e) = &r2 { g.push_error(e); }
                                if let Err(e) = &r3 { g.push_error(e); }
                                if let Err(e) = &r4 { g.push_error(e); }
                                if let Err(e) = &r5 { g.push_error(e); }
                                if let Err(e) = &r6 { g.push_error(e); }
                                if let Err(e) = &r7 { g.push_error(e); }
                                if let Err(e) = &r8 { g.push_error(e); }
                                if let Err(e) = &h { g.push_error(e); }
                                if let Err(e) = &r9 { g.push_error(e); }
                                if let Err(e) = &b0 { g.push_error(e); }
                                if let Err(e) = &b1 { g.push_error(e); }
                            }
                        }
                    }
                }
            }
            black_box(acc);
        }
        // Error-path guardrails: width > 128 and both underflows.
        if let Some(cell) = fx.slice_cells.first() {
            if let Ok(mut s) = ProofSlice::new(cell) {
                match s.read_uint(129) {
                    Ok(v) => {
                        black_box(v);
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(1);
                        }
                    }
                    Err(e) => {
                        c.rejects += 1;
                        black_box(&e);
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(0);
                            g.push_error(&e);
                        }
                    }
                }
                let _ = s.skip_bits(cell.bit_len());
                match s.read_uint(1) {
                    Ok(v) => {
                        black_box(v);
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(1);
                        }
                    }
                    Err(e) => {
                        c.rejects += 1;
                        black_box(&e);
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(0);
                            g.push_error(&e);
                        }
                    }
                }
                match s.read_bits_256() {
                    Ok(_) => {
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(1);
                        }
                    }
                    Err(e) => {
                        c.rejects += 1;
                        black_box(&e);
                        if let Some(g) = capture.as_deref_mut() {
                            g.push_u8(0);
                            g.push_error(&e);
                        }
                    }
                }
            }
        }
    }
    let n = iters as u64;
    let per_iter_cells = fx.slice_cells.len() as u64 * S3_SLICE_REPEAT as u64;
    assert_eq!(c.uint_reads, per_iter_cells * 12 * n, "s3 slice uint_reads");
    assert_eq!(c.bits256_reads, per_iter_cells * n, "s3 slice bits256_reads");
    assert_eq!(c.bool_reads, per_iter_cells * 2 * n, "s3 slice bool_reads");
    assert_eq!(c.rejects, 3 * n, "s3 slice rejects");
    c
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S3AdvCounters {
    rejects: u64,
    max_reject_ns: u64,
}

fn run_s3_adv(
    fx: &S3Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S3AdvCounters {
    let mut c = S3AdvCounters::default();
    let limit_ns: u64 = 1_000_000;
    for _ in 0..iters {
        for bytes in &fx.adv_boc_cases {
            let started = Instant::now();
            let res = ProofCell::from_boc(bytes);
            let elapsed = started.elapsed().as_nanos() as u64;
            if elapsed > c.max_reject_ns {
                c.max_reject_ns = elapsed;
            }
            match res {
                Ok(roots) => {
                    black_box(&roots);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u64(roots.len() as u64);
                    }
                }
                Err(e) => {
                    c.rejects += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
            assert!(
                elapsed < limit_ns,
                "adversarial BOC reject exceeded 1ms: {elapsed} ns"
            );
        }
        let started = Instant::now();
        let res = unwrap_merkle_proof(&fx.merkle_root, &fx.merkle_wrong_hash);
        let elapsed = started.elapsed().as_nanos() as u64;
        if elapsed > c.max_reject_ns {
            c.max_reject_ns = elapsed;
        }
        match res {
            Ok(child) => {
                black_box(child);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    g.push_bytes(&child.hash(0));
                }
            }
            Err(e) => {
                c.rejects += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
        assert!(
            elapsed < limit_ns,
            "adversarial MerkleProof reject exceeded 1ms: {elapsed} ns"
        );
    }
    let expected = (fx.adv_boc_cases.len() as u64 + 1) * iters as u64;
    assert_eq!(c.rejects, expected, "s3 adversarial rejects");
    assert!(c.max_reject_ns < limit_ns, "s3 adversarial max reject >= 1ms");
    c
}

// ============================================================================
// S4 fixtures: address canonicalization
// ============================================================================

struct AddrCase {
    input: String,
    expect_parse_ok: bool,
    expect_basechain_ok: bool,
}

struct S4Fixtures {
    cases: Vec<AddrCase>,
    canonicalize_valid: Vec<String>,
    canonicalize_invalid: Vec<String>,
}

fn s4_fixtures() -> S4Fixtures {
    let mut rng = SplitMix64::new(0xA11D_0001_0002_0003);
    let mut cases: Vec<AddrCase> = Vec::new();
    let mut valid_basechain_inputs: Vec<String> = Vec::new();

    for i in 0..8 {
        let hash = rng.next_hash32();
        let addr = TonAddress::new(0, hash);
        let raw = addr.to_raw_string();
        let raw_upper = format!("0:{}", addr.to_hex_hash().to_uppercase());
        let friendly_bounce = addr.to_friendly(true, false);
        let friendly_nonbounce = addr.to_friendly(false, false);
        let friendly_testnet = addr.to_friendly(true, true);
        let forms = if i < 4 {
            vec![raw.clone(), raw_upper, friendly_bounce, friendly_nonbounce, friendly_testnet]
        } else {
            vec![raw.clone(), friendly_bounce, friendly_nonbounce]
        };
        for input in forms {
            valid_basechain_inputs.push(input.clone());
            cases.push(AddrCase {
                input,
                expect_parse_ok: true,
                expect_basechain_ok: true,
            });
        }
    }

    // Valid parse, non-basechain (masterchain and workchain 2).
    let mc = TonAddress::new(-1, [0x33; 32]);
    for input in [mc.to_raw_string(), mc.to_friendly(true, false)] {
        cases.push(AddrCase {
            input,
            expect_parse_ok: true,
            expect_basechain_ok: false,
        });
    }
    let wc2 = TonAddress::new(2, [0x44; 32]);
    cases.push(AddrCase {
        input: wc2.to_raw_string(),
        expect_parse_ok: true,
        expect_basechain_ok: false,
    });
    // Trimmed valid raw input.
    let trimmed = format!("  {}  ", valid_basechain_inputs[0]);
    cases.push(AddrCase {
        input: trimmed,
        expect_parse_ok: true,
        expect_basechain_ok: true,
    });

    // Invalid inputs preserved across every error branch.
    let invalid_inputs: Vec<String> = vec![
        String::new(),
        "   ".to_string(),
        "not-an-address".to_string(),
        "0:1234".to_string(),
        format!("0:{}", "zz".repeat(32)),
        format!("0:{}", "0".repeat(63)),
        format!("128:{}", "0".repeat(64)),
        format!("-129:{}", "0".repeat(64)),
        format!("0x1:{}", "0".repeat(64)),
        format!("--1:{}", "0".repeat(64)),
        format!(":{}", "0".repeat(64)),
        format!("anycast:0:{}", "0".repeat(64)),
        format!("ADDR_STD:0:{}", "0".repeat(64)),
        format!("TON://0:{}", "0".repeat(64)),
        format!("MC:0:{}", "0".repeat(64)),
        "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9d".to_string(),
        "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sD".to_string(),
        "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDsx".to_string(),
        "EQ AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        "EQ\u{0001}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        "EQ\u{00a0}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        "café".to_string(),
        format!("0:{}", "a".repeat(64) + "0"),
        "A".repeat(129),
    ];
    for input in invalid_inputs {
        cases.push(AddrCase {
            input,
            expect_parse_ok: false,
            expect_basechain_ok: false,
        });
    }
    // Friendly with valid CRC but unsupported tag.
    let mut buf = [0u8; 36];
    buf[0] = 0x71;
    buf[1] = 0;
    let crc = crc16_ccitt(&buf[..34]);
    buf[34..36].copy_from_slice(&crc.to_be_bytes());
    let bad_tag = URL_SAFE_NO_PAD.encode(buf);
    cases.push(AddrCase {
        input: bad_tag,
        expect_parse_ok: false,
        expect_basechain_ok: false,
    });

    let canonicalize_valid = valid_basechain_inputs
        .iter()
        .take(8)
        .cloned()
        .collect::<Vec<_>>();
    let canonicalize_invalid = vec![
        "not-an-address".to_string(),
        format!("-1:{}", "1".repeat(64)),
    ];

    S4Fixtures {
        cases,
        canonicalize_valid,
        canonicalize_invalid,
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S4Counters {
    parse_ok: u64,
    parse_reject: u64,
    basechain_ok: u64,
    basechain_reject: u64,
    canonicalize_ok: u64,
    canonicalize_reject: u64,
}

fn run_s4(
    fx: &S4Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S4Counters {
    let mut c = S4Counters::default();
    for _ in 0..iters {
        for case in &fx.cases {
            match TonAddress::parse(&case.input) {
                Ok(addr) => {
                    c.parse_ok += 1;
                    let raw = addr.to_raw_string();
                    black_box(&raw);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_i32(i32::from(addr.workchain));
                        g.push_bytes(&addr.hash);
                        g.push_str(&raw);
                    }
                }
                Err(e) => {
                    c.parse_reject += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
            match TonAddress::parse_basechain(&case.input) {
                Ok(addr) => {
                    c.basechain_ok += 1;
                    let raw = addr.to_raw_string();
                    black_box(&raw);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_bytes(&addr.hash);
                        g.push_str(&raw);
                    }
                }
                Err(e) => {
                    c.basechain_reject += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        for input in &fx.canonicalize_valid {
            match canonicalize_basechain(input) {
                Ok(s) => {
                    c.canonicalize_ok += 1;
                    black_box(&s);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_str(&s);
                    }
                }
                Err(e) => {
                    c.canonicalize_reject += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        for input in &fx.canonicalize_invalid {
            match canonicalize_basechain(input) {
                Ok(s) => {
                    c.canonicalize_ok += 1;
                    black_box(&s);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_str(&s);
                    }
                }
                Err(e) => {
                    c.canonicalize_reject += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
    }
    let n = iters as u64;
    let parse_ok = fx.cases.iter().filter(|c| c.expect_parse_ok).count() as u64;
    let basechain_ok = fx.cases.iter().filter(|c| c.expect_basechain_ok).count() as u64;
    let total = fx.cases.len() as u64;
    assert_eq!(c.parse_ok, parse_ok * n, "s4 parse_ok");
    assert_eq!(c.parse_reject, (total - parse_ok) * n, "s4 parse_reject");
    assert_eq!(c.basechain_ok, basechain_ok * n, "s4 basechain_ok");
    assert_eq!(c.basechain_reject, (total - basechain_ok) * n, "s4 basechain_reject");
    assert_eq!(c.canonicalize_ok, fx.canonicalize_valid.len() as u64 * n, "s4 canonicalize_ok");
    assert_eq!(c.canonicalize_reject, fx.canonicalize_invalid.len() as u64 * n, "s4 canonicalize_reject");
    c
}

// ============================================================================
// S5 fixtures: KytGateway cache, parsers, C5/C7 guards
// ============================================================================

#[derive(Clone, Copy)]
enum ProviderMode {
    Deterministic,
    Unavailable,
}

struct CountingProvider {
    kind: KytProviderKind,
    calls: Arc<AtomicUsize>,
    mode: ProviderMode,
    denylist_count: Option<usize>,
}

#[async_trait]
impl KytProvider for CountingProvider {
    fn kind(&self) -> KytProviderKind {
        self.kind
    }

    async fn lookup(&self, canonical_address: &str) -> CoreResult<KytVerdict> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            ProviderMode::Deterministic => {
                let last = canonical_address.as_bytes().last().copied().unwrap_or(0);
                if last % 17 == 0 {
                    Ok(KytVerdict {
                        risk_level: KytRiskLevel::Severe,
                        categories: vec!["sanctions".to_string()],
                        reason: Some("counting severe hit".to_string()),
                        explicit_blocked: true,
                    })
                } else {
                    Ok(KytVerdict {
                        risk_level: KytRiskLevel::Low,
                        categories: Vec::new(),
                        reason: Some("counting clear".to_string()),
                        explicit_blocked: false,
                    })
                }
            }
            ProviderMode::Unavailable => Ok(KytVerdict {
                risk_level: KytRiskLevel::Unavailable,
                categories: vec!["provider_unavailable".to_string()],
                reason: Some("counting unavailable".to_string()),
                explicit_blocked: false,
            }),
        }
    }

    fn denylist_entry_count(&self) -> Option<usize> {
        self.denylist_count
    }
}

#[derive(Clone, Copy)]
enum ParserKind {
    Chainalysis,
    Trm,
    Custom,
}

struct ParserCase {
    kind: ParserKind,
    body: Vec<u8>,
    expected_address: String,
    expect_ok: bool,
}

struct S5Fixtures {
    config: KytConfig,
    cold: Vec<String>,
    churn: Vec<String>,
    probe_address: String,
    parser_cases: Vec<ParserCase>,
    c7_keys: Vec<String>,
}

fn raw_addr_from_hash(hash: &[u8; 32]) -> String {
    format!("0:{}", hex::encode(hash))
}

fn s5_fixtures() -> S5Fixtures {
    let mut rng = SplitMix64::new(0x5C5E_C0DE_1234_5678);
    let mut cold = Vec::with_capacity(128);
    for _ in 0..128 {
        cold.push(raw_addr_from_hash(&rng.next_hash32()));
    }
    let mut churn = Vec::with_capacity(512);
    for _ in 0..512 {
        churn.push(raw_addr_from_hash(&rng.next_hash32()));
    }
    let probe_address = raw_addr_from_hash(&rng.next_hash32());
    let a0 = cold[0].clone();
    let a1 = cold[1].clone();
    let a2 = cold[2].clone();
    let config = KytConfig {
        enabled: true,
        provider: KytProviderKind::LocalDenylist,
        cache_ttl_sec: 300,
        ..KytConfig::default()
    };

    let mut parser_cases = Vec::new();
    macro_rules! push_case {
        ($kind:expr, $body:expr, $expected_address:expr, $expect_ok:expr $(,)?) => {
            parser_cases.push(ParserCase {
                kind: $kind,
                body: serde_json::to_vec(&$body).unwrap(),
                expected_address: $expected_address.to_string(),
                expect_ok: $expect_ok,
            })
        };
    }
    // C4: sanctioned == Some(true) forces Severe before unavailable risk.
    push_case!(
        ParserKind::Chainalysis,
        json!({
            "address": a0,
            "risk": "Unavailable",
            "sanctioned": true,
            "identifications": [{"category": "sanctions"}]
        }),
        &a0,
        true,
    );
    push_case!(
        ParserKind::Chainalysis,
        json!({"address": a1, "risk": "Low", "riskScore": 1}),
        &a1,
        true,
    );
    push_case!(
        ParserKind::Chainalysis,
        json!({"address": a1, "riskScore": 85}),
        &a1,
        true,
    );
    push_case!(
        ParserKind::Chainalysis,
        json!({"address": a2, "risk": "Low"}),
        &a1,
        false,
    );
    push_case!(
        ParserKind::Chainalysis,
        json!({
            "address": format!("-1:{}", "11".repeat(32)),
            "risk": "Low"
        }),
        &a1,
        false,
    );
    push_case!(
        ParserKind::Chainalysis,
        json!({"address": a1, "riskLevel": "unavailable"}),
        &a1,
        false,
    );
    push_case!(
        ParserKind::Chainalysis,
        json!({"address": a1}),
        &a1,
        false,
    );
    parser_cases.push(ParserCase {
        kind: ParserKind::Chainalysis,
        body: b"{not valid json".to_vec(),
        expected_address: a1.clone(),
        expect_ok: false,
    });
    push_case!(
        ParserKind::Trm,
        json!([{"address": a2, "riskLevel": "Low"}]),
        &a2,
        true,
    );
    push_case!(
        ParserKind::Trm,
        json!([
            {"address": a2, "riskLevel": "Low"},
            {"address": a2, "riskLevel": "Low"}
        ]),
        &a2,
        false,
    );
    // C2: multi-item addressless list must be rejected.
    push_case!(
        ParserKind::Trm,
        json!([
            {"riskLevel": "Low"},
            {"riskLevel": "Low"}
        ]),
        &a1,
        false,
    );
    push_case!(
        ParserKind::Trm,
        json!([{"riskLevel": "High"}]),
        &a1,
        true,
    );
    push_case!(
        ParserKind::Trm,
        json!({"addresses": [{"address": a2, "riskLevel": "Low"}]}),
        &a1,
        false,
    );
    push_case!(
        ParserKind::Custom,
        json!({"data": {"address": a0, "sanctioned": true, "risk": "unavailable"}}),
        &a0,
        true,
    );
    push_case!(
        ParserKind::Custom,
        json!({
            "result": {
                "address": a1,
                "riskLevel": "High",
                "categories": ["mixer", "OFAC"],
                "riskReason": "  bad\nreason  "
            }
        }),
        &a1,
        true,
    );
    parser_cases.push(ParserCase {
        kind: ParserKind::Custom,
        body: b"42".to_vec(),
        expected_address: a1.clone(),
        expect_ok: false,
    });

    S5Fixtures {
        config,
        cold,
        churn,
        probe_address,
        parser_cases,
        c7_keys: vec![
            " secret-key-xyz ".to_string(),
            "line\nbreak-key".to_string(),
        ],
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S5CacheCounters {
    provider_calls_gw1: u64,
    provider_calls_gw2: u64,
    provider_calls_unavailable: u64,
    cold_misses: u64,
    warm_hits: u64,
    ttl_1299_hit: u64,
    ttl_1300_miss: u64,
    expiry_1601_miss: u64,
    cache_len_sum_gw1: u64,
    churn_insert_misses: u64,
    churn_evicted_probe_miss: u64,
    churn_resident_probe_hit: u64,
    churn_len_after_fill: u64,
    churn_len_after_probe_evict: u64,
    churn_len_after_shrink: u64,
    shrink_retained_probe_hit: u64,
    shrink_evicted_probe_miss: u64,
    evictions: u64,
    unavailable_results: u64,
    unavailable_cache_len: u64,
    offline_unavailable_results: u64,
    offline_cache_len: u64,
}

fn new_gateway(
    config: &KytConfig,
    calls: &Arc<AtomicUsize>,
    mode: ProviderMode,
) -> KytGateway {
    let provider = Arc::new(CountingProvider {
        kind: KytProviderKind::LocalDenylist,
        calls: Arc::clone(calls),
        mode,
        denylist_count: Some(1),
    });
    KytGateway::from_provider(config.clone(), provider).unwrap()
}

fn run_s5_cache(
    rt: &tokio::runtime::Runtime,
    fx: &S5Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S5CacheCounters {
    let mut c = S5CacheCounters::default();
    for _ in 0..iters {
        // Gateway 1: cold 128 unique, warm 512 hits, TTL boundary + expiry purge.
        let calls1 = Arc::new(AtomicUsize::new(0));
        let gw1 = new_gateway(&fx.config, &calls1, ProviderMode::Deterministic).with_max_cache_entries(4096);
        for addr in &fx.cold {
            let r = rt.block_on(gw1.screen_at(addr, 1_000)).unwrap();
            if !r.cached {
                c.cold_misses += 1;
            }
            black_box(&r);
            if let Some(g) = capture.as_deref_mut() {
                push_screen_result(g, &r);
            }
        }
        let len_cold = gw1.cache_len() as u64;
        c.cache_len_sum_gw1 += len_cold;
        for _round in 0..4 {
            for addr in &fx.cold {
                let r = rt.block_on(gw1.screen_at(addr, 1_100)).unwrap();
                if r.cached {
                    c.warm_hits += 1;
                }
                black_box(&r);
                if let Some(g) = capture.as_deref_mut() {
                    push_screen_result(g, &r);
                }
            }
        }
        let len_warm = gw1.cache_len() as u64;
        c.cache_len_sum_gw1 += len_warm;
        let ttl_hit = rt.block_on(gw1.screen_at(&fx.cold[0], 1_299)).unwrap();
        if ttl_hit.cached {
            c.ttl_1299_hit += 1;
        }
        if let Some(g) = capture.as_deref_mut() {
            push_screen_result(g, &ttl_hit);
        }
        let ttl_miss = rt.block_on(gw1.screen_at(&fx.cold[0], 1_300)).unwrap();
        if !ttl_miss.cached {
            c.ttl_1300_miss += 1;
        }
        if let Some(g) = capture.as_deref_mut() {
            push_screen_result(g, &ttl_miss);
        }
        let len_ttl = gw1.cache_len() as u64;
        c.cache_len_sum_gw1 += len_ttl;
        let expiry_miss = rt.block_on(gw1.screen_at(&fx.cold[1], 1_601)).unwrap();
        if !expiry_miss.cached {
            c.expiry_1601_miss += 1;
        }
        if let Some(g) = capture.as_deref_mut() {
            push_screen_result(g, &expiry_miss);
        }
        let len_expiry = gw1.cache_len() as u64;
        c.cache_len_sum_gw1 += len_expiry;
        c.provider_calls_gw1 += calls1.load(Ordering::SeqCst) as u64;

        // Gateway 2: max_entries=64 eviction churn + probes + shrink to 16.
        let calls2 = Arc::new(AtomicUsize::new(0));
        let gw2 = new_gateway(&fx.config, &calls2, ProviderMode::Deterministic)
            .with_max_cache_entries(64);
        for addr in &fx.churn {
            let r = rt.block_on(gw2.screen_at(addr, 2_000)).unwrap();
            if !r.cached {
                c.churn_insert_misses += 1;
            }
            black_box(&r);
            if let Some(g) = capture.as_deref_mut() {
                push_screen_result(g, &r);
            }
        }
        let len_fill = gw2.cache_len() as u64;
        iters_evict_assert(len_fill, 64);
        c.churn_len_after_fill += len_fill;
        c.evictions += fx.churn.len() as u64 - 64;

        let evicted_probe = rt.block_on(gw2.screen_at(&fx.churn[0], 2_001)).unwrap();
        if !evicted_probe.cached {
            c.churn_evicted_probe_miss += 1;
            c.evictions += 1;
        }
        if let Some(g) = capture.as_deref_mut() {
            push_screen_result(g, &evicted_probe);
        }
        let resident_probe = rt.block_on(gw2.screen_at(&fx.churn[511], 2_002)).unwrap();
        if resident_probe.cached {
            c.churn_resident_probe_hit += 1;
        }
        if let Some(g) = capture.as_deref_mut() {
            push_screen_result(g, &resident_probe);
        }
        let len_probe = gw2.cache_len() as u64;
        iters_evict_assert(len_probe, 64);
        c.churn_len_after_probe_evict += len_probe;

        let gw2 = gw2.with_max_cache_entries(16);
        let len_shrink = gw2.cache_len() as u64;
        iters_evict_assert(len_shrink, 16);
        c.churn_len_after_shrink += len_shrink;
        c.evictions += 64 - 16;

        let retained_probe = rt.block_on(gw2.screen_at(&fx.churn[497], 2_003)).unwrap();
        if retained_probe.cached {
            c.shrink_retained_probe_hit += 1;
        }
        if let Some(g) = capture.as_deref_mut() {
            push_screen_result(g, &retained_probe);
        }
        let shrink_evicted = rt.block_on(gw2.screen_at(&fx.churn[496], 2_004)).unwrap();
        if !shrink_evicted.cached {
            c.shrink_evicted_probe_miss += 1;
            c.evictions += 1;
        }
        if let Some(g) = capture.as_deref_mut() {
            push_screen_result(g, &shrink_evicted);
        }
        c.provider_calls_gw2 += calls2.load(Ordering::SeqCst) as u64;

        // Gateway 3: C5 Unavailable verdict must never be cached.
        let calls3 = Arc::new(AtomicUsize::new(0));
        let gw3 = new_gateway(&fx.config, &calls3, ProviderMode::Unavailable);
        for now in [3_000u64, 3_001] {
            let r = rt.block_on(gw3.screen_at(&fx.probe_address, now)).unwrap();
            if r.risk_level == KytRiskLevel::Unavailable && !r.allowed && !r.cached {
                c.unavailable_results += 1;
            }
            black_box(&r);
            if let Some(g) = capture.as_deref_mut() {
                push_screen_result(g, &r);
                g.push_u64(gw3.cache_len() as u64);
            }
            c.unavailable_cache_len += gw3.cache_len() as u64;
        }
        c.provider_calls_unavailable += calls3.load(Ordering::SeqCst) as u64;

        // Gateway 4: empty local denylist fail-closed Unavailable uncached.
        let offline = KytGateway::offline_empty();
        for now in [3_100u64, 3_101] {
            let r = rt.block_on(offline.screen_at(&fx.probe_address, now)).unwrap();
            if r.risk_level == KytRiskLevel::Unavailable && !r.allowed && !r.cached {
                c.offline_unavailable_results += 1;
            }
            black_box(&r);
            if let Some(g) = capture.as_deref_mut() {
                push_screen_result(g, &r);
                g.push_u64(offline.cache_len() as u64);
            }
            c.offline_cache_len += offline.cache_len() as u64;
        }
    }
    let n = iters as u64;
    assert_eq!(c.provider_calls_gw1, 130 * n, "gw1 provider calls");
    assert_eq!(c.provider_calls_gw2, 514 * n, "gw2 provider calls");
    assert_eq!(c.provider_calls_unavailable, 2 * n, "gw3 provider calls");
    assert_eq!(c.cold_misses, 128 * n, "cold misses");
    assert_eq!(c.warm_hits, 512 * n, "warm hits");
    assert_eq!(c.ttl_1299_hit, n, "ttl 1299 hit");
    assert_eq!(c.ttl_1300_miss, n, "ttl 1300 miss");
    assert_eq!(c.expiry_1601_miss, n, "expiry 1601 miss");
    assert_eq!(c.cache_len_sum_gw1, (128 + 128 + 1 + 1) * n, "gw1 cache len sum");
    assert_eq!(c.churn_insert_misses, 512 * n, "churn insert misses");
    assert_eq!(c.churn_evicted_probe_miss, n, "churn evicted probe miss");
    assert_eq!(c.churn_resident_probe_hit, n, "churn resident hit");
    assert_eq!(c.churn_len_after_fill, 64 * n, "churn len fill");
    assert_eq!(c.churn_len_after_probe_evict, 64 * n, "churn len probe");
    assert_eq!(c.churn_len_after_shrink, 16 * n, "churn len shrink");
    assert_eq!(c.shrink_retained_probe_hit, n, "shrink retained hit");
    assert_eq!(c.shrink_evicted_probe_miss, n, "shrink evicted miss");
    assert_eq!(c.evictions, 498 * n, "evictions");
    assert_eq!(c.unavailable_results, 2 * n, "C5 unavailable results");
    assert_eq!(c.unavailable_cache_len, 0, "C5 unavailable cache len");
    assert_eq!(c.offline_unavailable_results, 2 * n, "offline unavailable results");
    assert_eq!(c.offline_cache_len, 0, "offline unavailable cache len");
    c
}

fn iters_evict_assert(actual: u64, expected: u64) {
    assert_eq!(actual, expected, "cache len checkpoint mismatch");
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S5ParserCounters {
    parser_ok: u64,
    parser_reject: u64,
    c7_rejects: u64,
}

fn run_s5_parser(
    fx: &S5Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S5ParserCounters {
    let mut c = S5ParserCounters::default();
    for _ in 0..iters {
        for case in &fx.parser_cases {
            let res = match case.kind {
                ParserKind::Chainalysis => {
                    parse_chainalysis_response(&case.body, &case.expected_address)
                }
                ParserKind::Trm => parse_trm_response(&case.body, &case.expected_address),
                ParserKind::Custom => parse_custom_response(&case.body, &case.expected_address),
            };
            match res {
                Ok(verdict) => {
                    c.parser_ok += 1;
                    black_box(&verdict);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        push_verdict(g, &verdict);
                    }
                }
                Err(e) => {
                    c.parser_reject += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        // C7: whitespace/control API key rejected without leaking the secret.
        for key in &fx.c7_keys {
            let cfg = KytConfig {
                api_key: key.clone(),
                ..fx.config.clone()
            };
            let res = cfg.validate();
            match res {
                Ok(()) => {
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                    }
                }
                Err(e) => {
                    c.c7_rejects += 1;
                    let text = e.to_string();
                    assert!(!text.contains(key.trim()), "C7 secret leaked in error");
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
    }
    let n = iters as u64;
    let expected_ok = fx.parser_cases.iter().filter(|c| c.expect_ok).count() as u64 * n;
    let expected_bad = fx.parser_cases.iter().filter(|c| !c.expect_ok).count() as u64 * n;
    assert_eq!(c.parser_ok, expected_ok, "s5 parser ok");
    assert_eq!(c.parser_reject, expected_bad, "s5 parser reject");
    assert_eq!(c.c7_rejects, fx.c7_keys.len() as u64 * n, "s5 C7 rejects");
    c
}

// ============================================================================
// S6 fixtures: Pade/exp, directed rounding, IRM, liquidation
// ============================================================================

struct IrmCase {
    supply: u128,
    borrow: u128,
    r_star: u128,
    dt: u128,
    u_star: u128,
    kd: u128,
    ku: u128,
    kp: u128,
    dz_max: u128,
    r_star_min: u128,
    r_star_max: u128,
    r_min: u128,
    r_max: u128,
    reserve: u128,
}

struct LiqScenario {
    market: MarketConfig,
    pool: PoolStateSnapshot,
    pos: PositionSnapshot,
    col_feed: FeedSnapshot,
    loan_feed: FeedSnapshot,
    now_ts: u64,
    pay_amount: u128,
}

struct S6Fixtures {
    pade_inputs: Vec<u128>,
    expneg_inputs: Vec<u128>,
    rounding_cases: Vec<(u128, u128, u128)>,
    share_cases: Vec<(u128, u128, u128)>,
    irm_cases: Vec<IrmCase>,
    liq_scenarios: Vec<LiqScenario>,
    liq_mismatch_market: MarketConfig,
    liq_mismatch_pool: PoolStateSnapshot,
    liq_mismatch_bad_pos: PositionSnapshot,
    liq_mismatch_bad_pool: PoolStateSnapshot,
    liq_mismatch_col: FeedSnapshot,
    liq_mismatch_loan: FeedSnapshot,
}

fn s6_fixtures() -> S6Fixtures {
    let mut rng = SplitMix64::new(0x6A7E_0002_0003_0004);
    const RAY: u128 = 1_000_000_000_000_000_000_000_000_000;
    const MAX_EXP_INPUT_RAY: u128 = 4 * RAY;

    let mut pade_inputs = vec![
        0,
        1,
        RAY / 1_000,
        RAY,
        2 * RAY,
        MAX_EXP_INPUT_RAY,
        MAX_EXP_INPUT_RAY + 1,
        5 * RAY,
        39 * RAY,
        40 * RAY,
        u128::MAX,
    ];
    for _ in 0..20 {
        pade_inputs.push(rng.next_u128() % (MAX_EXP_INPUT_RAY + 1));
    }
    let mut expneg_inputs = vec![
        0,
        1,
        RAY / 10,
        RAY,
        4 * RAY,
        5 * RAY,
        20 * RAY,
        39 * RAY,
        40 * RAY,
        u128::MAX,
    ];
    for _ in 0..20 {
        expneg_inputs.push(rng.next_u128() % (40 * RAY));
    }

    let mut rounding_cases = vec![
        (0u128, 0u128, 1u128),
        (1, 1, 1),
        (u128::MAX, 1, u128::MAX),
        (u128::MAX, u128::MAX, u128::MAX),
        (1, 1, 3),
        (10, 10, 0),
    ];
    for _ in 0..96 {
        let a = rng.next_u128() >> (rng.below(65) as u32);
        let b = rng.next_u128() >> (rng.below(65) as u32);
        let c = 1 + (rng.next_u128() % (u128::MAX - 1));
        rounding_cases.push((a, b, c));
    }

    let mut share_cases = vec![
        (0u128, 0u128, 0u128),
        (1, 0, 0),
        (1_000_000, 0, 0),
        (123_456, 1_000_000_000, 2_000_000_000),
        (1, u128::MAX, 100),
    ];
    for _ in 0..24 {
        let assets = rng.next_u128() >> (rng.below(64) as u32);
        let total_assets = rng.next_u128() >> (rng.below(64) as u32);
        let total_shares = rng.next_u128() >> (rng.below(64) as u32);
        share_cases.push((assets, total_assets, total_shares));
    }

    let base_irm = |supply: u128,
                    borrow: u128,
                    r_star: u128,
                    dt: u128,
                    u_star: u128,
                    kd: u128,
                    ku: u128,
                    kp: u128,
                    dz_max: u128,
                    r_star_min: u128,
                    r_star_max: u128,
                    r_min: u128,
                    r_max: u128,
                    reserve: u128| IrmCase {
        supply,
        borrow,
        r_star,
        dt,
        u_star,
        kd,
        ku,
        kp,
        dz_max,
        r_star_min,
        r_star_max,
        r_min,
        r_max,
        reserve,
    };
    let mut irm_cases = vec![
        base_irm(
            1_000_000_000_000_000_000_000_000,
            500_000_000_000_000_000_000_000,
            WAD,
            86_400,
            WAD / 2,
            2 * WAD,
            3 * WAD,
            2 * WAD,
            WAD / 5,
            0,
            10 * WAD,
            0,
            10 * WAD,
            WAD / 10,
        ),
        base_irm(
            1_000_000_000_000_000_000_000_000,
            500_000_000_000_000_000_000_000,
            WAD,
            0,
            WAD / 2,
            2 * WAD,
            3 * WAD,
            2 * WAD,
            WAD / 5,
            0,
            10 * WAD,
            0,
            10 * WAD,
            WAD / 10,
        ),
        base_irm(
            2,
            1,
            WAD,
            4 * 31_557_600,
            WAD / 2,
            2 * WAD,
            3 * WAD,
            2 * WAD,
            WAD / 5,
            0,
            10 * WAD,
            0,
            10 * WAD,
            WAD / 10,
        ),
        // C3: extreme valid params push pre-clamp IRM intermediates past u128.
        base_irm(
            u128::MAX,
            u128::MAX,
            u128::MAX,
            u128::MAX,
            WAD / 2,
            2 * WAD,
            3 * WAD,
            u128::MAX,
            u128::MAX,
            0,
            10 * WAD,
            0,
            10 * WAD,
            WAD / 10,
        ),
        base_irm(
            0,
            0,
            0,
            0,
            WAD / 2,
            2 * WAD,
            3 * WAD,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ),
    ];
    for _ in 0..14 {
        let supply = 1 + rng.next_u128() % 1_000_000_000_000_000_000_000_000u128;
        let borrow = rng.next_u128() % (supply + supply / 4 + 1);
        let u_star = WAD / 10 + rng.next_u128() % (WAD * 8 / 10 + 1);
        let kd = WAD + WAD / 100 + rng.next_u128() % (2 * WAD + 1);
        let ku = WAD + WAD / 100 + rng.next_u128() % (2 * WAD + 1);
        let kp = rng.next_u128() % (3 * WAD + 1);
        let dz_max = rng.next_u128() % (WAD + 1);
        let r_star_min = rng.next_u128() % (WAD / 10 + 1);
        let r_star_max = r_star_min + WAD + rng.next_u128() % (4 * WAD + 1);
        let r_min = rng.next_u128() % (WAD / 10 + 1);
        let r_max = r_min + WAD + rng.next_u128() % (5 * WAD + 1);
        let reserve = rng.next_u128() % (WAD / 2 + 1);
        let r_star = r_star_min + rng.next_u128() % (r_star_max - r_star_min + 1);
        let dt = if irm_cases.len() % 5 == 0 {
            0
        } else {
            rng.next_u128() % (4 * 31_557_600 + 1)
        };
        irm_cases.push(base_irm(
            supply, borrow, r_star, dt, u_star, kd, ku, kp, dz_max, r_star_min, r_star_max,
            r_min, r_max, reserve,
        ));
    }

    let markets = default_markets();
    let mut liq_scenarios = Vec::new();
    for i in 0..12usize {
        let market = markets[i % markets.len()].clone();
        let c_shares = 1_000_000_000_000u128;
        let b_shares = 1_000_000_000_000u128;
        let c_factor = 1 + (i as u128 % 5);
        let b_factor = 1 + ((i as u128 + 2) % 5);
        let pool = PoolStateSnapshot {
            market_id: market.market_id,
            c_total: c_shares * c_factor,
            c_shares,
            b_total: b_shares * b_factor,
            b_shares,
            s_total: b_shares * b_factor,
            s_shares: b_shares,
            r_reserve: 0,
            bad_debt_socialized: 0,
            halted_insolvent: false,
            paused: false,
        };
        // Mix liquidatable (debt-heavy) and healthy positions, varied pending wd.
        let col_shares = if i % 4 == 3 {
            90_000_000_000_000u128
        } else {
            4_000_000_000_000u128 + (i as u128) * 300_000_000_000
        };
        let debt_shares = 5_000_000_000_000u128 + (i as u128) * 700_000_000_000;
        let pending_wd_col = if i % 3 == 0 {
            (i as u128) * 100_000_000_000
        } else {
            0
        };
        let pos = PositionSnapshot {
            market_id: market.market_id,
            owner: format!("0:{:064x}", i + 1),
            col_shares,
            sup_shares: 0,
            debt_shares,
            pending_wd_col,
            pending_wd_sup: 0,
        };
        let now_ts = 1_700_000_000u64 + (i as u64) * 37;
        let col_price = WAD + (i as u128 % 7) * (WAD / 100);
        let loan_price = WAD - (i as u128 % 5) * (WAD / 200);
        let col_feed = FeedSnapshot {
            feed_id: market.col_feed_id,
            price_wad: col_price,
            sigma0_wad: if i % 3 == 0 { 0 } else { col_price / 100 },
            sample_ts: (now_ts - (i as u64 % 120)) as u32,
        };
        let loan_feed = FeedSnapshot {
            feed_id: market.loan_feed_id,
            price_wad: loan_price,
            sigma0_wad: if i % 4 == 0 { 0 } else { loan_price / 80 },
            sample_ts: (now_ts - (i as u64 % 90)) as u32,
        };
        let pay_amount = 1 + rng.next_u128() % (borrow_units_for_test(&market, b_shares));
        liq_scenarios.push(LiqScenario {
            market,
            pool,
            pos,
            col_feed,
            loan_feed,
            now_ts,
            pay_amount,
        });
    }
    // Zombie 0-asset collateral debt branch.
    {
        let market = markets[0].clone();
        let pool = PoolStateSnapshot {
            market_id: 0,
            c_total: 0,
            c_shares: 1_000_000,
            b_total: 1_000_000,
            b_shares: 1_000_000,
            s_total: 1_000_000,
            s_shares: 1_000_000,
            r_reserve: 0,
            bad_debt_socialized: 0,
            halted_insolvent: false,
            paused: false,
        };
        let pos = PositionSnapshot {
            market_id: 0,
            owner: "0:zombie".to_string(),
            col_shares: 1,
            sup_shares: 0,
            debt_shares: 1,
            pending_wd_col: 0,
            pending_wd_sup: 0,
        };
        liq_scenarios.push(LiqScenario {
            market,
            pool,
            pos,
            col_feed: FeedSnapshot {
                feed_id: 0,
                price_wad: WAD,
                sigma0_wad: WAD / 100,
                sample_ts: 1_700_000_000,
            },
            loan_feed: FeedSnapshot {
                feed_id: 1,
                price_wad: WAD,
                sigma0_wad: WAD / 100,
                sample_ts: 1_700_000_000,
            },
            now_ts: 1_700_000_000,
            pay_amount: 1_000,
        });
    }
    // C14: i64::MAX clamp edge and wrap boundary (future sample ts).
    for now in [i64::MAX as u64, i64::MAX as u64 + 1] {
        let market = markets[0].clone();
        let pool = PoolStateSnapshot {
            market_id: 0,
            c_total: 1_000_000_000,
            c_shares: 1_000_000_000,
            b_total: 1_000_000_000,
            b_shares: 1_000_000_000,
            s_total: 1_000_000_000,
            s_shares: 1_000_000_000,
            r_reserve: 0,
            bad_debt_socialized: 0,
            halted_insolvent: false,
            paused: false,
        };
        let pos = PositionSnapshot {
            market_id: 0,
            owner: "0:edge".to_string(),
            col_shares: 1_000_000_000,
            sup_shares: 0,
            debt_shares: 1_000_000_000,
            pending_wd_col: 0,
            pending_wd_sup: 0,
        };
        liq_scenarios.push(LiqScenario {
            market,
            pool,
            pos,
            col_feed: FeedSnapshot {
                feed_id: 0,
                price_wad: WAD,
                sigma0_wad: WAD / 100,
                sample_ts: 0,
            },
            loan_feed: FeedSnapshot {
                feed_id: 1,
                price_wad: WAD,
                sigma0_wad: WAD / 100,
                sample_ts: 0,
            },
            now_ts: now,
            pay_amount: WAD,
        });
    }

    let liq_mismatch_market = markets[0].clone();
    let liq_mismatch_pool = PoolStateSnapshot {
        market_id: 0,
        c_total: 1_000_000_000,
        c_shares: 1_000_000_000,
        b_total: 1_000_000_000,
        b_shares: 1_000_000_000,
        s_total: 1_000_000_000,
        s_shares: 1_000_000_000,
        r_reserve: 0,
        bad_debt_socialized: 0,
        halted_insolvent: false,
        paused: false,
    };
    let liq_mismatch_bad_pos = PositionSnapshot {
        market_id: 1,
        owner: "0:badpos".to_string(),
        col_shares: 1_000,
        sup_shares: 0,
        debt_shares: 900,
        pending_wd_col: 0,
        pending_wd_sup: 0,
    };
    let mut liq_mismatch_bad_pool = liq_mismatch_pool.clone();
    liq_mismatch_bad_pool.market_id = 2;
    let liq_mismatch_col = FeedSnapshot {
        feed_id: 0,
        price_wad: WAD,
        sigma0_wad: 0,
        sample_ts: 1_700_000_000,
    };
    let liq_mismatch_loan = FeedSnapshot {
        feed_id: 1,
        price_wad: WAD,
        sigma0_wad: 0,
        sample_ts: 1_700_000_000,
    };

    S6Fixtures {
        pade_inputs,
        expneg_inputs,
        rounding_cases,
        share_cases,
        irm_cases,
        liq_scenarios,
        liq_mismatch_market,
        liq_mismatch_pool,
        liq_mismatch_bad_pos,
        liq_mismatch_bad_pool,
        liq_mismatch_col,
        liq_mismatch_loan,
    }
}

fn borrow_units_for_test(market: &MarketConfig, b_shares: u128) -> u128 {
    // Upper bound for deterministic pay amounts: keep pay in a reasonable
    // u128 range derived from share scale and decimals.
    let scale = if market.loan_decimals >= 9 {
        b_shares / 1_000
    } else {
        b_shares
    };
    scale.max(1)
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S6MathCounters {
    pade_ok: u64,
    pade_err: u64,
    expneg_ok: u64,
    expneg_err: u64,
    floor_ok: u64,
    floor_err: u64,
    ceil_ok: u64,
    ceil_err: u64,
    share_ok: u64,
    share_err: u64,
    irm_ok: u64,
    irm_err: u64,
}

fn run_s6_pade(
    fx: &S6Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> (u64, u64, u64, u64) {
    let mut pade_ok = 0u64;
    let mut pade_err = 0u64;
    let mut expneg_ok = 0u64;
    let mut expneg_err = 0u64;
    for _ in 0..iters {
        for &x in &fx.pade_inputs {
            match pade33_m6(x) {
                Ok(v) => {
                    pade_ok += 1;
                    black_box(v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u128(x);
                        g.push_u128(v);
                    }
                }
                Err(e) => {
                    pade_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_u128(x);
                        g.push_error(&e);
                    }
                }
            }
        }
        for &x in &fx.expneg_inputs {
            match exp_neg_ray(x) {
                Ok(v) => {
                    expneg_ok += 1;
                    black_box(v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u128(x);
                        g.push_u128(v);
                    }
                }
                Err(e) => {
                    expneg_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_u128(x);
                        g.push_error(&e);
                    }
                }
            }
        }
    }
    let n = iters as u64;
    assert_eq!(pade_ok + pade_err, fx.pade_inputs.len() as u64 * n);
    assert_eq!(expneg_ok + expneg_err, fx.expneg_inputs.len() as u64 * n);
    (pade_ok, pade_err, expneg_ok, expneg_err)
}

fn run_s6_rounding(
    fx: &S6Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S6MathCounters {
    let mut c = S6MathCounters::default();
    for _ in 0..iters {
        for &(a, b, d) in &fx.rounding_cases {
            match mul_div_floor_u128(a, b, d) {
                Ok(v) => {
                    c.floor_ok += 1;
                    black_box(v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u128(v);
                    }
                }
                Err(e) => {
                    c.floor_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
            match mul_div_ceil_u128(a, b, d) {
                Ok(v) => {
                    c.ceil_ok += 1;
                    black_box(v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u128(v);
                    }
                }
                Err(e) => {
                    c.ceil_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        for &(assets, total_assets, total_shares) in &fx.share_cases {
            match to_shares_floor(assets, total_assets, total_shares) {
                Ok(v) => {
                    c.share_ok += 1;
                    black_box(v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u128(v);
                    }
                }
                Err(e) => {
                    c.share_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
            match to_shares_ceil(assets, total_assets, total_shares) {
                Ok(v) => {
                    c.share_ok += 1;
                    black_box(v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u128(v);
                    }
                }
                Err(e) => {
                    c.share_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
            match to_assets_floor(assets, total_assets, total_shares) {
                Ok(v) => {
                    c.share_ok += 1;
                    black_box(v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u128(v);
                    }
                }
                Err(e) => {
                    c.share_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
            match to_assets_ceil(assets, total_assets, total_shares) {
                Ok(v) => {
                    c.share_ok += 1;
                    black_box(v);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        g.push_u128(v);
                    }
                }
                Err(e) => {
                    c.share_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
    }
    let n = iters as u64;
    assert_eq!(c.floor_ok + c.floor_err, fx.rounding_cases.len() as u64 * n);
    assert_eq!(c.ceil_ok + c.ceil_err, fx.rounding_cases.len() as u64 * n);
    assert_eq!(c.share_ok + c.share_err, 4 * fx.share_cases.len() as u64 * n);
    c
}

fn run_s6_irm(
    fx: &S6Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> (u64, u64) {
    let mut ok = 0u64;
    let mut err = 0u64;
    for _ in 0..iters {
        for case in &fx.irm_cases {
            let res = compute_irm_accrual(
                case.supply,
                case.borrow,
                case.r_star,
                case.dt,
                case.u_star,
                case.kd,
                case.ku,
                case.kp,
                case.dz_max,
                case.r_star_min,
                case.r_star_max,
                case.r_min,
                case.r_max,
                case.reserve,
            );
            match res {
                Ok(r) => {
                    ok += 1;
                    black_box(&r);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        push_irm(g, &r);
                    }
                }
                Err(e) => {
                    err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
    }
    let n = iters as u64;
    assert_eq!(ok + err, fx.irm_cases.len() as u64 * n);
    (ok, err)
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct S6LiqCounters {
    scan_ok: u64,
    scan_err: u64,
    sim_ok: u64,
    sim_err: u64,
    mismatch_rejects: u64,
}

fn run_s6_liquidation(
    fx: &S6Fixtures,
    iters: usize,
    capture: &mut Option<&mut GoldenAccum>,
) -> S6LiqCounters {
    let mut c = S6LiqCounters::default();
    for _ in 0..iters {
        for sc in &fx.liq_scenarios {
            match scan_position(
                &sc.market,
                &sc.pool,
                &sc.pos,
                &sc.col_feed,
                &sc.loan_feed,
                sc.now_ts,
            ) {
                Ok(scan) => {
                    c.scan_ok += 1;
                    black_box(&scan);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        push_scan(g, &scan);
                    }
                }
                Err(e) => {
                    c.scan_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
            match simulate_liquidation(
                &sc.market,
                &sc.pool,
                &sc.pos,
                &sc.col_feed,
                &sc.loan_feed,
                sc.now_ts,
                sc.pay_amount,
                0,
            ) {
                Ok(sim) => {
                    c.sim_ok += 1;
                    black_box(&sim);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(1);
                        push_sim(g, &sim);
                    }
                }
                Err(e) => {
                    c.sim_err += 1;
                    black_box(&e);
                    if let Some(g) = capture.as_deref_mut() {
                        g.push_u8(0);
                        g.push_error(&e);
                    }
                }
            }
        }
        // C15: market_id mismatch rejection for both public entry points.
        let bad_pos = &fx.liq_mismatch_bad_pos;
        match simulate_liquidation(
            &fx.liq_mismatch_market,
            &fx.liq_mismatch_pool,
            bad_pos,
            &fx.liq_mismatch_col,
            &fx.liq_mismatch_loan,
            1_700_000_000,
            1_000,
            0,
        ) {
            Ok(sim) => {
                black_box(&sim);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    push_sim(g, &sim);
                }
            }
            Err(e) => {
                c.mismatch_rejects += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
        match scan_position(
            &fx.liq_mismatch_market,
            &fx.liq_mismatch_bad_pool,
            &fx.liq_mismatch_bad_pos,
            &fx.liq_mismatch_col,
            &fx.liq_mismatch_loan,
            1_700_000_000,
        ) {
            Ok(scan) => {
                black_box(&scan);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(1);
                    push_scan(g, &scan);
                }
            }
            Err(e) => {
                c.mismatch_rejects += 1;
                black_box(&e);
                if let Some(g) = capture.as_deref_mut() {
                    g.push_u8(0);
                    g.push_error(&e);
                }
            }
        }
    }
    let n = iters as u64;
    assert_eq!(c.scan_ok + c.scan_err, fx.liq_scenarios.len() as u64 * n, "s6 scan count");
    assert_eq!(c.sim_ok + c.sim_err, fx.liq_scenarios.len() as u64 * n, "s6 sim count");
    assert_eq!(c.mismatch_rejects, 2 * n, "s6 mismatch rejects");
    c
}

// ============================================================================
// Frozen entry point: 2 warmups + 7 measured repeats
// ============================================================================

fn stats(samples: &[f64]) -> (f64, f64, f64, f64) {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = sorted[sorted.len() / 2];
    let min = sorted[0];
    let max = sorted[sorted.len() - 1];
    let spread_pct = if median > 0.0 {
        (max - min) / median * 100.0
    } else {
        0.0
    };
    (median, min, max, spread_pct)
}

fn micros(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000_000.0
}

fn report(name: &str, samples: &[f64]) -> (f64, f64, f64, f64) {
    let (median, min, max, spread_pct) = stats(samples);
    println!(
        "RESULT {name} median_us={median:.1} min_us={min:.1} max_us={max:.1} spread_pct={spread_pct:.2}"
    );
    (median, min, max, spread_pct)
}

#[test]
#[ignore]
fn hill_climb_core_hot_path_bench() {
    let s1 = s1_fixtures();
    let s2 = s2_fixtures();
    let s3 = s3_fixtures();
    let s4 = s4_fixtures();
    let s5 = s5_fixtures();
    let s6 = s6_fixtures();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Golden guardrails captured twice to prove in-process determinism.
    let mut g_s1_json = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s1_json);
        let _ = run_s1_json(&s1, 1, &mut cap);
    }
    let mut g_s1_vm = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s1_vm);
        let _ = run_s1_vm(&s1, 1, &mut cap);
    }
    let mut g_s2_txlist = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s2_txlist);
        let _ = run_s2_txlist(&s2, 1, &mut cap);
    }
    let mut g_s2_boc = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s2_boc);
        let _ = run_s2_boc(&s2, 1, &mut cap);
    }
    let mut g_s3_parse = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s3_parse);
        let _ = run_s3_parse(&s3, 1, &mut cap);
    }
    let mut g_s3_slice = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s3_slice);
        let _ = run_s3_slice(&s3, 1, &mut cap);
    }
    let mut g_s3_adv = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s3_adv);
        let _ = run_s3_adv(&s3, 1, &mut cap);
    }
    let mut g_s4 = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s4);
        let _ = run_s4(&s4, 1, &mut cap);
    }
    let mut g_s5_cache = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s5_cache);
        let _ = run_s5_cache(&rt, &s5, 1, &mut cap);
    }
    let mut g_s5_parser = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s5_parser);
        let _ = run_s5_parser(&s5, 1, &mut cap);
    }
    let mut g_s6_math = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s6_math);
        let _ = run_s6_pade(&s6, 1, &mut cap);
        let _ = run_s6_rounding(&s6, 1, &mut cap);
        let _ = run_s6_irm(&s6, 1, &mut cap);
    }
    let mut g_s6_liq = GoldenAccum::new();
    {
        let mut cap = Some(&mut g_s6_liq);
        let _ = run_s6_liquidation(&s6, 1, &mut cap);
    }

    let digest_s1_json = g_s1_json.finish_hex();
    let digest_s1_vm = g_s1_vm.finish_hex();
    let digest_s2_txlist = g_s2_txlist.finish_hex();
    let digest_s2_boc = g_s2_boc.finish_hex();
    let digest_s3_parse = g_s3_parse.finish_hex();
    let digest_s3_slice = g_s3_slice.finish_hex();
    let digest_s3_adv = g_s3_adv.finish_hex();
    let digest_s4 = g_s4.finish_hex();
    let digest_s5_cache = g_s5_cache.finish_hex();
    let digest_s5_parser = g_s5_parser.finish_hex();
    let digest_s6_math = g_s6_math.finish_hex();
    let digest_s6_liq = g_s6_liq.finish_hex();

    // Second golden capture to prove deterministic digests in this process.
    let mut g2_s1_json = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s1_json);
        let _ = run_s1_json(&s1, 1, &mut cap);
    }
    let mut g2_s1_vm = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s1_vm);
        let _ = run_s1_vm(&s1, 1, &mut cap);
    }
    let mut g2_s2_txlist = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s2_txlist);
        let _ = run_s2_txlist(&s2, 1, &mut cap);
    }
    let mut g2_s2_boc = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s2_boc);
        let _ = run_s2_boc(&s2, 1, &mut cap);
    }
    let mut g2_s3_parse = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s3_parse);
        let _ = run_s3_parse(&s3, 1, &mut cap);
    }
    let mut g2_s3_slice = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s3_slice);
        let _ = run_s3_slice(&s3, 1, &mut cap);
    }
    let mut g2_s3_adv = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s3_adv);
        let _ = run_s3_adv(&s3, 1, &mut cap);
    }
    let mut g2_s4 = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s4);
        let _ = run_s4(&s4, 1, &mut cap);
    }
    let mut g2_s5_cache = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s5_cache);
        let _ = run_s5_cache(&rt, &s5, 1, &mut cap);
    }
    let mut g2_s5_parser = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s5_parser);
        let _ = run_s5_parser(&s5, 1, &mut cap);
    }
    let mut g2_s6_math = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s6_math);
        let _ = run_s6_pade(&s6, 1, &mut cap);
        let _ = run_s6_rounding(&s6, 1, &mut cap);
        let _ = run_s6_irm(&s6, 1, &mut cap);
    }
    let mut g2_s6_liq = GoldenAccum::new();
    {
        let mut cap = Some(&mut g2_s6_liq);
        let _ = run_s6_liquidation(&s6, 1, &mut cap);
    }
    assert_eq!(digest_s1_json, g2_s1_json.finish_hex(), "S1_JSON not deterministic");
    assert_eq!(digest_s1_vm, g2_s1_vm.finish_hex(), "S1_VM not deterministic");
    assert_eq!(digest_s2_txlist, g2_s2_txlist.finish_hex(), "S2_TXLIST not deterministic");
    assert_eq!(digest_s2_boc, g2_s2_boc.finish_hex(), "S2_BOC not deterministic");
    assert_eq!(digest_s3_parse, g2_s3_parse.finish_hex(), "S3_PARSE not deterministic");
    assert_eq!(digest_s3_slice, g2_s3_slice.finish_hex(), "S3_SLICE not deterministic");
    assert_eq!(digest_s3_adv, g2_s3_adv.finish_hex(), "S3_ADV not deterministic");
    assert_eq!(digest_s4, g2_s4.finish_hex(), "S4_ADDR not deterministic");
    assert_eq!(digest_s5_cache, g2_s5_cache.finish_hex(), "S5_CACHE not deterministic");
    assert_eq!(digest_s5_parser, g2_s5_parser.finish_hex(), "S5_PARSER not deterministic");
    assert_eq!(digest_s6_math, g2_s6_math.finish_hex(), "S6_MATH not deterministic");
    assert_eq!(digest_s6_liq, g2_s6_liq.finish_hex(), "S6_LIQ not deterministic");

    check_golden("S1_JSON", &digest_s1_json, GOLDEN_S1_JSON);
    check_golden("S1_VM", &digest_s1_vm, GOLDEN_S1_VM);
    check_golden("S2_TXLIST", &digest_s2_txlist, GOLDEN_S2_TXLIST);
    check_golden("S2_BOC", &digest_s2_boc, GOLDEN_S2_BOC);
    check_golden("S3_PARSE", &digest_s3_parse, GOLDEN_S3_PARSE);
    check_golden("S3_SLICE", &digest_s3_slice, GOLDEN_S3_SLICE);
    check_golden("S3_ADV", &digest_s3_adv, GOLDEN_S3_ADV);
    check_golden("S4_ADDR", &digest_s4, GOLDEN_S4_ADDR);
    check_golden("S5_CACHE", &digest_s5_cache, GOLDEN_S5_CACHE);
    check_golden("S5_PARSER", &digest_s5_parser, GOLDEN_S5_PARSER);
    check_golden("S6_MATH", &digest_s6_math, GOLDEN_S6_MATH);
    check_golden("S6_LIQ", &digest_s6_liq, GOLDEN_S6_LIQ);

    const WARMUPS: usize = 2;
    const REPEATS: usize = 7;
    let mut samples: BTreeMap<&'static str, Vec<f64>> = BTreeMap::new();
    for pass in 0..(WARMUPS + REPEATS) {
        let mut cap_none: Option<&mut GoldenAccum> = None;

        let t = Instant::now();
        let _ = run_s1_json(&s1, S1_JSON_ITERS, &mut cap_none);
        let d_s1_json = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s1_vm(&s1, S1_VM_ITERS, &mut cap_none);
        let d_s1_vm = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s2_txlist(&s2, S2_TXLIST_ITERS, &mut cap_none);
        let d_s2_txlist = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s2_boc(&s2, S2_BOC_ITERS, &mut cap_none);
        let d_s2_boc = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s3_parse(&s3, S3_PARSE_ITERS, &mut cap_none);
        let d_s3_parse = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s3_slice(&s3, S3_SLICE_ITERS, &mut cap_none);
        let d_s3_slice = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s3_adv(&s3, S3_ADV_ITERS, &mut cap_none);
        let d_s3_adv = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s4(&s4, S4_ADDR_ITERS, &mut cap_none);
        let d_s4 = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s5_cache(&rt, &s5, S5_CACHE_ITERS, &mut cap_none);
        let d_s5_cache = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s5_parser(&s5, S5_PARSER_ITERS, &mut cap_none);
        let d_s5_parser = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s6_pade(&s6, S6_PADE_ITERS, &mut cap_none);
        let d_s6_pade = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s6_rounding(&s6, S6_ROUNDING_ITERS, &mut cap_none);
        let d_s6_rounding = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s6_irm(&s6, S6_IRM_ITERS, &mut cap_none);
        let d_s6_irm = micros(t.elapsed());

        let t = Instant::now();
        let _ = run_s6_liquidation(&s6, S6_LIQ_ITERS, &mut cap_none);
        let d_s6_liq = micros(t.elapsed());

        let d_stage_s1 = d_s1_json + d_s1_vm;
        let d_stage_s2 = d_s2_txlist + d_s2_boc;
        let d_stage_s3 = d_s3_parse + d_s3_slice + d_s3_adv;
        let d_stage_s4 = d_s4;
        let d_stage_s5 = d_s5_cache + d_s5_parser;
        let d_stage_s6 = d_s6_pade + d_s6_rounding + d_s6_irm + d_s6_liq;
        let d_total = d_stage_s1 + d_stage_s2 + d_stage_s3 + d_stage_s4 + d_stage_s5 + d_stage_s6;

        if pass >= WARMUPS {
            for (name, value) in [
                ("s1_json", d_s1_json),
                ("s1_vm", d_s1_vm),
                ("stage_s1", d_stage_s1),
                ("s2_txlist", d_s2_txlist),
                ("s2_boc", d_s2_boc),
                ("stage_s2", d_stage_s2),
                ("s3_parse", d_s3_parse),
                ("s3_slice", d_s3_slice),
                ("s3_adv", d_s3_adv),
                ("stage_s3", d_stage_s3),
                ("s4_addr", d_stage_s4),
                ("stage_s4", d_stage_s4),
                ("s5_cache", d_s5_cache),
                ("s5_parser", d_s5_parser),
                ("stage_s5", d_stage_s5),
                ("s6_pade", d_s6_pade),
                ("s6_rounding", d_s6_rounding),
                ("s6_irm", d_s6_irm),
                ("s6_liquidation", d_s6_liq),
                ("stage_s6", d_stage_s6),
                ("total", d_total),
            ] {
                samples.entry(name).or_default().push(value);
            }
        }
    }

    let _ = report("TOTAL", samples.get("total").map(Vec::as_slice).unwrap_or(&[]));
    let stage_names = [
        "STAGE_S1",
        "STAGE_S2",
        "STAGE_S3",
        "STAGE_S4",
        "STAGE_S5",
        "STAGE_S6",
    ];
    let stage_keys = ["stage_s1", "stage_s2", "stage_s3", "stage_s4", "stage_s5", "stage_s6"];
    for (label, key) in stage_names.iter().zip(stage_keys.iter()) {
        let _ = report(label, samples.get(key).map(Vec::as_slice).unwrap_or(&[]));
    }
    for key in [
        "s1_json",
        "s1_vm",
        "s2_txlist",
        "s2_boc",
        "s3_parse",
        "s3_slice",
        "s3_adv",
        "s4_addr",
        "s5_cache",
        "s5_parser",
        "s6_pade",
        "s6_rounding",
        "s6_irm",
        "s6_liquidation",
    ] {
        let _ = report(key, samples.get(key).map(Vec::as_slice).unwrap_or(&[]));
    }
}
