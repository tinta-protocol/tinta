//! Deterministic, offline financial-invariants property/fuzz suite for
//! `aegis-core` (Tinta Protocol).
//!
//! Zero external crates: all randomness comes from an inline fixed-seed
//! SplitMix64 generator, and all reference arithmetic is implemented with
//! primitive integers / 512-bit limb helpers below.
//!
//! Total randomized cases: 60,000
//! - `u256.rs`            : 16,000 cases
//! - `math.rs`            : 16,000 cases
//! - `liquidation.rs`     : 16,000 cases
//! - `oracle/aggregator.rs`: 12,000 cases
//!
//! Run with:
//! ```sh
//! RUSTFLAGS="-D warnings" cargo test --release --locked \
//!   --manifest-path /Users/immtes/Documents/aegis-ton-pq/services-rs/Cargo.toml \
//!   -p aegis-core --test financial_invariants_fuzz
//! ```

use std::cmp::Ordering;
use std::collections::BTreeSet;

use aegis_core::error::CoreError;
use aegis_core::liquidation::{
    default_markets, recommended_min_seize, scan_position, simulate_liquidation, FeedSnapshot,
    MarketConfig, PoolStateSnapshot, PositionSnapshot,
};
use aegis_core::math::{
    clamp_int, clamp_uint128_i128, compute_conservative_oracle_band, compute_dynamic_lif_wad,
    compute_ewma_outflow, compute_exact_to_target_repay, compute_health_factor_wad,
    compute_irm_accrual, compute_lif_cap_wad, compute_utilization_wad, exp_neg_ray, max_int,
    min_int, mul3_div_floor, pade33_m6, pow10, to_assets_ceil, to_assets_floor, to_shares_ceil,
    to_shares_floor, validate_irm_params, value_in_wad, HF_INFINITE_WAD, MAX_EXP_INPUT_RAY, RAY,
    SECONDS_PER_YEAR, STEP_4_RAY, VIRTUAL_ASSETS, VIRTUAL_SHARES, WAD,
};
use aegis_core::oracle::aggregator::{
    aggregate_feed, AggregatedFeed, AggregatorOptions, PriceQuote, FEED_ID_SENTINEL,
};
use aegis_core::u256::{
    clamp_u128, mul3_div_floor_u128, mul_div_ceil_u128, mul_div_floor_u128, mul_div_floor_wide,
    U256,
};

// ============================================================================
// Deterministic PRNG: SplitMix64 (fixed seeds, zero external deps)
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

    fn below_u128(&mut self, bound: u128) -> u128 {
        if bound == 0 {
            0
        } else {
            self.next_u128() % bound
        }
    }
}

fn rand_bits_u128(rng: &mut SplitMix64, bits: u32) -> u128 {
    let v = rng.next_u128();
    if bits == 0 {
        0
    } else if bits >= 128 {
        v
    } else {
        v >> (128 - bits)
    }
}

fn rand_u128(rng: &mut SplitMix64) -> u128 {
    match rng.below(6) {
        0 => 0,
        1 => u128::MAX,
        2 => rng.below(1_000_000) as u128,
        3 => {
            let bits = (rng.below(64) + 1) as u32;
            rand_bits_u128(rng, bits)
        }
        4 => rand_bits_u128(rng, 128),
        _ => rng.next_u128(),
    }
}

fn rand_u256(rng: &mut SplitMix64) -> U256 {
    match rng.below(8) {
        0 => U256::ZERO,
        1 => U256::from_u64(rng.next_u64()),
        2 => U256::from_u128(rng.next_u128()),
        3 => {
            let bits = (rng.below(64) + 1) as u32;
            U256::from_u128(rand_bits_u128(rng, bits))
        }
        4 => U256([rng.next_u64(), rng.next_u64(), 0, 0]),
        5 => U256([
            u64::MAX - rng.below(8),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
        ]),
        6 => U256::MAX,
        _ => U256([
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
        ]),
    }
}

fn shuffle<T>(slice: &mut [T], rng: &mut SplitMix64) {
    for i in (1..slice.len()).rev() {
        let j = rng.below((i + 1) as u64) as usize;
        slice.swap(i, j);
    }
}

fn abs_diff_u128(a: u128, b: u128) -> u128 {
    if a >= b {
        a - b
    } else {
        b - a
    }
}

// ============================================================================
// Independent 512-bit reference helpers used to verify U256 / mulDiv math
// ============================================================================

fn mul512_ref(a: U256, b: U256) -> [u64; 8] {
    let mut out = [0u64; 8];
    for i in 0..4 {
        let ai = a.0[i] as u128;
        if ai == 0 {
            continue;
        }
        let mut carry: u128 = 0;
        for j in 0..4 {
            let idx = i + j;
            let v = ai * (b.0[j] as u128) + (out[idx] as u128) + carry;
            out[idx] = v as u64;
            carry = v >> 64;
        }
        let mut k = i + 4;
        let mut c = carry;
        while c != 0 {
            assert!(k < 8, "512-bit reference product overflowed");
            let v = (out[k] as u128) + c;
            out[k] = v as u64;
            c = v >> 64;
            k += 1;
        }
    }
    out
}

fn cmp512_ref(a: &[u64; 8], b: &[u64; 8]) -> Ordering {
    for i in (0..8).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    Ordering::Equal
}

fn sub512_ref(a: &[u64; 8], b: &[u64; 8]) -> [u64; 8] {
    let mut out = [0u64; 8];
    let mut borrow: u128 = 0;
    for i in 0..8 {
        let ai = a[i] as u128;
        let bi = b[i] as u128 + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
    }
    assert_eq!(borrow, 0, "sub512_ref underflow");
    out
}

fn to512_ref(u: U256) -> [u64; 8] {
    [u.0[0], u.0[1], u.0[2], u.0[3], 0, 0, 0, 0]
}

fn shl256_ref(u: U256) -> [u64; 8] {
    [0, 0, 0, 0, u.0[0], u.0[1], u.0[2], u.0[3]]
}

fn shl128_ref(u: U256) -> [u64; 8] {
    [0, 0, u.0[0], u.0[1], u.0[2], u.0[3], 0, 0]
}

fn add256_ref(a: U256, b: U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let s = a.0[i] as u128 + b.0[i] as u128 + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    (U256(out), carry != 0)
}

fn mul_u128_to_u256(a: u128, b: u128) -> U256 {
    let p = mul512_ref(U256::from_u128(a), U256::from_u128(b));
    assert!(
        p[4..].iter().all(|&l| l == 0),
        "u128*u128 unexpectedly exceeded 256 bits"
    );
    U256([p[0], p[1], p[2], p[3]])
}

fn bit_len_ref(v: U256) -> u32 {
    let bytes = v.to_be_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != 0 {
            return ((32 - i as u32) * 8) - b.leading_zeros();
        }
    }
    0
}

fn assert_directed_rounding(
    factor_a: u128,
    factor_b: u128,
    denominator: u128,
    floor_q: u128,
    ceil_q: u128,
) {
    let prod = mul_u128_to_u256(factor_a, factor_b);
    let den = U256::from_u128(denominator);
    let qf_den = mul_u128_to_u256(floor_q, denominator);
    assert!(qf_den <= prod, "floor quotient too large");
    let rem = prod.checked_sub(qf_den).expect("prod >= floor_q*den");
    assert!(rem < den, "floor remainder >= denominator");
    let qc_den = mul_u128_to_u256(ceil_q, denominator);
    assert!(qc_den >= prod, "ceil quotient too small");
    if ceil_q > 0 {
        let prev = mul_u128_to_u256(ceil_q - 1, denominator);
        assert!(prev < prod, "ceil quotient is not minimal");
    } else {
        assert!(prod.is_zero());
    }
    assert!(ceil_q >= floor_q);
    assert!(ceil_q - floor_q <= 1);
}

// ============================================================================
// 1. u256.rs — 16,000 randomized cases
// ============================================================================

#[test]
fn u256_mul_div_floor_exact_512bit_reference_and_fail_closed() {
    // Fixed fail-closed boundaries.
    assert!(matches!(
        U256::ONE.mul_div_floor(U256::ONE, U256::ZERO),
        Err(CoreError::Math(_))
    ));
    assert_eq!(
        U256::MAX.mul_div_floor(U256::MAX, U256::MAX).unwrap(),
        U256::MAX
    );
    assert!(U256::MAX
        .mul_div_floor(U256::MAX, U256::ONE)
        .is_err());
    assert_eq!(
        mul_div_floor_wide(u128::MAX, U256::MAX, U256::MAX).unwrap(),
        Some(u128::MAX)
    );
    assert_eq!(
        mul_div_floor_wide(u128::MAX, U256::from_u64(2), U256::ONE).unwrap(),
        None
    );
    assert!(mul_div_floor_wide(1, U256::ONE, U256::ZERO).is_err());

    let mut rng = SplitMix64::new(0x5536_5EED_0001_0001);
    let mut ok_cases = 0u64;
    let mut err_cases = 0u64;
    const CASES: u64 = 8_000;

    for case in 0..CASES {
        let a = rand_u256(&mut rng);
        let b = rand_u256(&mut rng);
        let c = if case % 17 == 0 {
            U256::ZERO
        } else {
            rand_u256(&mut rng)
        };
        let prod = mul512_ref(a, b);

        if c.is_zero() {
            let err = a
                .mul_div_floor(b, c)
                .expect_err("division by zero must fail");
            assert!(
                matches!(err, CoreError::Math(_)),
                "case={case} expected Math error, got {err:?}"
            );
            assert!(b.mul_div_floor(a, c).is_err());
            if let Ok(au) = a.to_u128() {
                assert!(mul_div_floor_wide(au, b, c).is_err());
            }
            continue;
        }

        match a.mul_div_floor(b, c) {
            Ok(q) => {
                ok_cases += 1;
                let qc = mul512_ref(q, c);
                assert!(
                    cmp512_ref(&qc, &prod) != Ordering::Greater,
                    "case={case}: q*c > a*b (a={a:?}, b={b:?}, c={c:?}, q={q:?})"
                );
                let rem = sub512_ref(&prod, &qc);
                assert!(
                    cmp512_ref(&rem, &to512_ref(c)) == Ordering::Less,
                    "case={case}: remainder >= c (a={a:?}, b={b:?}, c={c:?}, q={q:?})"
                );
                let q_comm = b.mul_div_floor(a, c).expect("commuted product fits");
                assert_eq!(q, q_comm, "case={case}: mul_div_floor not commutative");

                if let Ok(au) = a.to_u128() {
                    let wide = mul_div_floor_wide(au, b, c).unwrap();
                    match q.to_u128() {
                        Ok(qv) => assert_eq!(wide, Some(qv), "case={case}: wide mismatch"),
                        Err(_) => assert_eq!(wide, None, "case={case}: wide should be None"),
                    }
                }

                if let (Ok(au), Ok(bu), Ok(cu)) = (a.to_u128(), b.to_u128(), c.to_u128()) {
                    let uref = mul_div_floor_u128(au, bu, cu);
                    match q.to_u128() {
                        Ok(qv) => assert_eq!(
                            uref.expect("u128 result must fit"),
                            qv,
                            "case={case}: u128 reference mismatch"
                        ),
                        Err(_) => assert!(
                            uref.is_err(),
                            "case={case}: u128 helper must overflow"
                        ),
                    }
                }
            }
            Err(err) => {
                err_cases += 1;
                assert!(
                    matches!(err, CoreError::Overflow(_)),
                    "case={case}: expected overflow, got {err:?}"
                );
                let threshold = shl256_ref(c);
                assert!(
                    cmp512_ref(&prod, &threshold) != Ordering::Less,
                    "case={case}: reported overflow but a*b < c*2^256 (a={a:?}, b={b:?}, c={c:?})"
                );
                assert!(
                    b.mul_div_floor(a, c).is_err(),
                    "case={case}: commutativity of overflow failed"
                );
                if let Ok(au) = a.to_u128() {
                    assert_eq!(mul_div_floor_wide(au, b, c).unwrap(), None);
                }
                if let (Ok(au), Ok(bu), Ok(cu)) = (a.to_u128(), b.to_u128(), c.to_u128()) {
                    assert!(mul_div_floor_u128(au, bu, cu).is_err());
                }
            }
        }
    }

    assert!(
        ok_cases > 1_000 && err_cases > 100,
        "insufficient coverage: ok={ok_cases} err={err_cases}"
    );
    eprintln!("u256_mul_div_floor: {CASES} cases (ok={ok_cases}, err={err_cases})");
}

#[test]
fn u256_mul_div_u128_floor_vs_ceil_and_mul3() {
    // Fixed edge checks.
    assert_eq!(mul_div_floor_u128(0, 5, 3).unwrap(), 0);
    assert_eq!(mul_div_ceil_u128(0, 5, 3).unwrap(), 0);
    assert_eq!(mul_div_floor_u128(1, 1, 3).unwrap(), 0);
    assert_eq!(mul_div_ceil_u128(1, 1, 3).unwrap(), 1);
    assert!(mul_div_floor_u128(1, 1, 0).is_err());
    assert!(mul_div_ceil_u128(1, 1, 0).is_err());
    assert_eq!(
        mul_div_floor_u128(u128::MAX, u128::MAX, u128::MAX).unwrap(),
        u128::MAX
    );
    assert_eq!(
        mul_div_ceil_u128(u128::MAX, u128::MAX, u128::MAX).unwrap(),
        u128::MAX
    );
    assert_eq!(
        mul3_div_floor_u128(1_000_000_000_000_000_000, 1_000_000_000, 60, 31_557_600).unwrap(),
        (1_000_000_000_000_000_000u128 * 1_000_000_000u128 * 60u128) / 31_557_600u128
    );
    assert!(mul3_div_floor_u128(1, 2, 3, 0).is_err());

    let mut rng = SplitMix64::new(0x5536_5EED_0002_0002);
    let mut floor_ok = 0u64;
    let mut ceil_ok = 0u64;
    let mut exact_divisible = 0u64;
    const CASES: u64 = 4_000;

    for case in 0..CASES {
        let a = rand_u128(&mut rng);
        let b = rand_u128(&mut rng);
        let c = if case % 29 == 0 {
            0
        } else {
            rand_u128(&mut rng)
        };

        if c == 0 {
            assert!(mul_div_floor_u128(a, b, c).is_err());
            assert!(mul_div_ceil_u128(a, b, c).is_err());
        } else {
            let prod = mul_u128_to_u256(a, b);
            let (q, r) = prod.div_rem(U256::from_u128(c)).unwrap();
            let floor = mul_div_floor_u128(a, b, c);
            let ceil = mul_div_ceil_u128(a, b, c);
            let floor_comm = mul_div_floor_u128(b, a, c);
            let ceil_comm = mul_div_ceil_u128(b, a, c);
            assert_eq!(floor, floor_comm, "case={case}: floor not commutative");
            assert_eq!(ceil, ceil_comm, "case={case}: ceil not commutative");

            match q.to_u128() {
                Ok(qv) => {
                    floor_ok += 1;
                    assert_eq!(floor.as_ref(), Ok(&qv), "case={case}: floor mismatch");
                    if r.is_zero() {
                        exact_divisible += 1;
                        assert_eq!(ceil.as_ref(), Ok(&qv), "case={case}: ceil mismatch (divisible)");
                    } else if qv == u128::MAX {
                        assert!(matches!(ceil, Err(CoreError::Overflow(_))));
                    } else {
                        ceil_ok += 1;
                        assert_eq!(
                            ceil.as_ref(),
                            Ok(&(qv + 1)),
                            "case={case}: ceil mismatch (non-divisible)"
                        );
                    }
                    if let (Ok(f), Ok(cl)) = (floor, ceil) {
                        assert!(cl >= f);
                        assert!(cl - f <= 1);
                        if r.is_zero() {
                            assert_eq!(f, cl);
                        } else {
                            assert_eq!(cl, f + 1);
                        }
                    }
                }
                Err(_) => {
                    assert!(
                        matches!(floor, Err(CoreError::Overflow(_))),
                        "case={case}: floor must overflow"
                    );
                    assert!(
                        matches!(ceil, Err(CoreError::Overflow(_))),
                        "case={case}: ceil must overflow"
                    );
                }
            }

            // Native u128 reference on non-overflowing products.
            if let Some(p) = a.checked_mul(b) {
                let exp_floor = p / c;
                let exp_ceil = exp_floor + u128::from(p % c != 0);
                assert_eq!(mul_div_floor_u128(a, b, c).unwrap(), exp_floor);
                assert_eq!(mul_div_ceil_u128(a, b, c).unwrap(), exp_ceil);
            }
        }

        // mul3_div_floor_u128 against exact 512-bit bounds.
        let d = if case % 31 == 0 {
            0
        } else {
            1 + rand_u128(&mut rng)
        };
        let ab = mul_u128_to_u256(a, b);
        let prod3 = mul512_ref(ab, U256::from_u128(c));
        let res = mul3_div_floor_u128(a, b, c, d);
        if d == 0 {
            assert!(matches!(res, Err(CoreError::Math(_))));
        } else {
            let d256 = U256::from_u128(d);
            match res {
                Ok(q) => {
                    let qd = mul512_ref(U256::from_u128(q), d256);
                    assert!(cmp512_ref(&qd, &prod3) != Ordering::Greater);
                    let rem = sub512_ref(&prod3, &qd);
                    assert!(cmp512_ref(&rem, &to512_ref(d256)) == Ordering::Less);
                    let perm = mul3_div_floor_u128(c, a, b, d);
                    assert_eq!(perm, Ok(q), "case={case}: mul3 order dependence");
                }
                Err(err) => {
                    assert!(matches!(err, CoreError::Overflow(_)));
                    let threshold = shl128_ref(d256);
                    assert!(
                        cmp512_ref(&prod3, &threshold) != Ordering::Less,
                        "case={case}: mul3 overflow but quotient fits u128"
                    );
                    assert!(mul3_div_floor_u128(c, a, b, d).is_err());
                }
            }
        }
    }

    assert!(
        floor_ok > 1_000 && ceil_ok > 500 && exact_divisible > 50,
        "insufficient coverage: floor_ok={floor_ok} ceil_ok={ceil_ok} exact={exact_divisible}"
    );
    eprintln!("u256_mul_div_u128 + mul3: {CASES} cases");
}

#[test]
fn u256_arithmetic_roundtrips_and_overflow_safety() {
    // Fixed boundary values.
    assert_eq!(U256::ZERO.bit_len(), 0);
    assert_eq!(U256::ONE.bit_len(), 1);
    assert_eq!(U256::MAX.bit_len(), 256);
    assert_eq!(U256::MAX.to_decimal_string().len(), 78);
    assert_eq!(
        U256::from_dec_str(&U256::MAX.to_decimal_string()).unwrap(),
        U256::MAX
    );
    assert_eq!(
        U256::from_hex_str(&U256::MAX.to_hex_string()).unwrap(),
        U256::MAX
    );
    assert_eq!(U256::from_hex_str("0xFF").unwrap(), U256::from_u64(255));
    assert_eq!(U256::from_hex_str("0Xff").unwrap(), U256::from_u64(255));
    assert!(U256::from_dec_str("").is_err());
    assert!(U256::from_dec_str("12a").is_err());
    assert!(U256::from_dec_str("-1").is_err());
    assert!(U256::from_dec_str(
        "115792089237316195423570985008687907853269984665640564039457584007913129639936"
    )
    .is_err());
    assert!(U256::from_hex_str("").is_err());
    assert!(U256::from_hex_str("0x").is_err());
    assert!(U256::from_hex_str(&"f".repeat(65)).is_err());
    assert!(U256::from_hex_str("zz").is_err());
    assert!(U256::from_be_slice(&[0u8; 31]).is_err());
    assert!(U256::from_be_slice(&[0u8; 33]).is_err());
    assert_eq!(U256::from_be_slice(&[0u8; 32]).unwrap(), U256::ZERO);

    let max_u128_as_u256 = U256::from_u128(u128::MAX);
    assert_eq!(max_u128_as_u256.to_u128().unwrap(), u128::MAX);
    assert!(max_u128_as_u256.to_u64().is_err());
    assert_eq!(
        U256::from_u64(u64::MAX).to_u64().unwrap(),
        u64::MAX
    );
    let beyond_u128 = max_u128_as_u256.checked_add(U256::ONE).unwrap();
    assert!(beyond_u128.to_u128().is_err());
    assert!(beyond_u128.to_u64().is_err());
    assert_eq!(beyond_u128.low_u64(), 0);
    assert_eq!(U256::MAX.checked_add(U256::ONE), Err(CoreError::overflow("U256 addition overflow")));
    assert!(U256::ZERO.checked_sub(U256::ONE).is_err());
    assert!(U256::MAX.checked_mul(U256::from_u64(2)).is_err());
    assert_eq!(U256::MAX.checked_mul(U256::ONE).unwrap(), U256::MAX);
    assert_eq!(U256::MAX.mul_div_floor(U256::ONE, U256::ONE).unwrap(), U256::MAX);
    assert_eq!(U256::ONE.shr1(), U256::ZERO);
    assert_eq!(U256::from_u64(2).shr1(), U256::ONE);
    assert_eq!(U256::from_u64(3).shr1(), U256::ONE);
    assert_eq!(U256::MAX.shr1().bit_len(), 255);

    let mut rng = SplitMix64::new(0x5536_5EED_0003_0003);
    let mut add_ok = 0u64;
    let mut mul_ok = 0u64;
    const CASES: u64 = 4_000;

    for case in 0..CASES {
        let a = rand_u256(&mut rng);
        let b = rand_u256(&mut rng);

        // Ordering matches big-endian byte lexicographic ordering.
        assert_eq!(
            a.cmp(&b),
            a.to_be_bytes().cmp(&b.to_be_bytes()),
            "case={case}: Ord mismatch"
        );
        assert_eq!(a.partial_cmp(&b), Some(a.cmp(&b)));
        assert_eq!(a.is_zero(), a.0 == [0, 0, 0, 0]);
        assert_eq!(a.low_u64(), a.0[0]);

        // Big-endian / slice roundtrip.
        let bytes = a.to_be_bytes();
        assert_eq!(U256::from_be_bytes(bytes), a);
        assert_eq!(U256::from_be_slice(&bytes).unwrap(), a);

        // Hex roundtrip.
        let hex = a.to_hex_string();
        assert_eq!(hex.len(), 64);
        assert_eq!(U256::from_hex_str(&hex).unwrap(), a);
        assert_eq!(U256::from_hex_str(&format!("0x{hex}")).unwrap(), a);
        assert_eq!(U256::from_hex_str(&hex.to_uppercase()).unwrap(), a);

        // Decimal roundtrip (sampled to keep runtime low) plus u128 cross-check.
        if case % 4 == 0 {
            let dec = a.to_decimal_string();
            assert_eq!(U256::from_dec_str(&dec).unwrap(), a, "case={case}: dec roundtrip");
            if let Ok(av) = a.to_u128() {
                assert_eq!(dec, av.to_string());
            }
        }
        if let Ok(av) = a.to_u128() {
            assert_eq!(U256::from_u128(av), a);
            assert_eq!(a.to_u128().unwrap(), av);
        }
        if let Ok(av) = a.to_u64() {
            assert_eq!(U256::from_u64(av), a);
            assert_eq!(a.to_u64().unwrap(), av);
            assert!(a.0[1] == 0 && a.0[2] == 0 && a.0[3] == 0);
        }

        // checked_add.
        let (sum_ref, sum_overflow) = add256_ref(a, b);
        match a.checked_add(b) {
            Ok(sum) => {
                add_ok += 1;
                assert!(!sum_overflow);
                assert_eq!(sum, sum_ref, "case={case}: checked_add mismatch");
                assert_eq!(b.checked_add(a).unwrap(), sum);
                assert_eq!(sum.checked_sub(b).unwrap(), a);
                if let (Ok(au), Ok(bu)) = (a.to_u128(), b.to_u128()) {
                    if let Some(native) = au.checked_add(bu) {
                        assert_eq!(sum.to_u128().unwrap(), native);
                    }
                }
            }
            Err(err) => {
                assert!(sum_overflow, "case={case}: false add overflow");
                assert!(matches!(err, CoreError::Overflow(_)));
            }
        }

        // checked_sub.
        match a.checked_sub(b) {
            Ok(diff) => {
                assert!(a >= b);
                assert_eq!(add256_ref(diff, b).0, a, "case={case}: a - b + b != a");
                assert!(!add256_ref(diff, b).1);
                if let (Ok(au), Ok(bu)) = (a.to_u128(), b.to_u128()) {
                    assert_eq!(diff.to_u128().unwrap(), au - bu);
                }
            }
            Err(err) => {
                assert!(a < b, "case={case}: false sub underflow");
                assert!(matches!(err, CoreError::Overflow(_)));
            }
        }

        // checked_mul vs 512-bit reference.
        let prod = mul512_ref(a, b);
        let fits = prod[4..].iter().all(|&l| l == 0);
        match a.checked_mul(b) {
            Ok(p) => {
                mul_ok += 1;
                assert!(fits, "case={case}: mul reported fit but product > 256 bits");
                assert_eq!(p, U256([prod[0], prod[1], prod[2], prod[3]]));
                assert_eq!(b.checked_mul(a).unwrap(), p);
                if let (Ok(au), Ok(bu)) = (a.to_u128(), b.to_u128()) {
                    if let Some(native) = au.checked_mul(bu) {
                        assert_eq!(p.to_u128().unwrap(), native);
                    }
                }
            }
            Err(err) => {
                assert!(!fits, "case={case}: false mul overflow");
                assert!(matches!(err, CoreError::Overflow(_)));
            }
        }

        // div_rem reference invariants.
        if b.is_zero() {
            assert!(matches!(
                a.div_rem(b),
                Err(CoreError::Math(_))
            ));
        } else {
            let (q, r) = a.div_rem(b).expect("non-zero divisor");
            assert!(r < b, "case={case}: remainder >= divisor");
            let qb = q.checked_mul(b).expect("q*b <= a must fit");
            assert_eq!(qb.checked_add(r).unwrap(), a, "case={case}: q*b + r != a");
            assert!(q <= a);
            if let (Ok(au), Ok(bu)) = (a.to_u128(), b.to_u128()) {
                assert_eq!(q.to_u128().unwrap(), au / bu);
                assert_eq!(r.to_u128().unwrap(), au % bu);
            }
            if case % 8 == 0 {
                let qm = a.mul_div_floor(U256::ONE, b).unwrap();
                assert_eq!(q, qm, "case={case}: div_rem vs mul_div_floor mismatch");
            }
        }

        // shr1 and bit_len.
        let half = a.shr1();
        if a.is_zero() {
            assert!(half.is_zero());
        } else {
            let (q2, r2) = a.div_rem(U256::from_u64(2)).unwrap();
            assert_eq!(half, q2, "case={case}: shr1 != floor(a/2)");
            assert!(r2.is_zero() || r2 == U256::ONE);
            assert_eq!(
                half.checked_add(half).unwrap(),
                a.checked_sub(r2).unwrap()
            );
        }
        if let Ok(av) = a.to_u128() {
            assert_eq!(half.to_u128().unwrap(), av >> 1);
        }
        assert_eq!(a.bit_len(), bit_len_ref(a));
        assert!(a.bit_len() <= 256);
    }

    // clamp_u128 sanity.
    let mut rng2 = SplitMix64::new(0x5536_5EED_0003_0004);
    for case in 0..256u64 {
        let x = rand_bits_u128(&mut rng2, 64);
        let lo = rand_bits_u128(&mut rng2, 64);
        let hi = lo + rand_bits_u128(&mut rng2, 32);
        let c = clamp_u128(x, lo, hi);
        assert!(c >= lo && c <= hi);
        if x < lo {
            assert_eq!(c, lo);
        } else if x > hi {
            assert_eq!(c, hi);
        } else {
            assert_eq!(c, x);
        }
        assert_eq!(c, clamp_int(x, lo, hi), "case={case}: clamp mismatch");
    }

    assert!(
        add_ok > 500 && mul_ok > 100,
        "insufficient coverage: add_ok={add_ok} mul_ok={mul_ok}"
    );
    eprintln!("u256_arithmetic_roundtrips: {CASES} cases");
}

// ============================================================================
// 2. math.rs — 16,000 randomized cases
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn irm_call(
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
) -> Result<aegis_core::math::IrmAccrual, CoreError> {
    compute_irm_accrual(
        supply, borrow, r_star, dt, u_star, kd, ku, kp, dz_max, r_star_min, r_star_max, r_min,
        r_max, reserve,
    )
}

#[test]
fn math_pade33_and_exp_neg_invariants() {
    // Fixed identities / guards / clamp domain.
    assert_eq!(pade33_m6(0).unwrap(), RAY);
    assert_eq!(pade33_m6(MAX_EXP_INPUT_RAY).unwrap(), STEP_4_RAY);
    assert_eq!(pade33_m6(MAX_EXP_INPUT_RAY + 1).unwrap(), STEP_4_RAY);
    assert_eq!(pade33_m6(5 * RAY).unwrap(), STEP_4_RAY);
    assert_eq!(pade33_m6(u128::MAX).unwrap(), STEP_4_RAY);
    assert_eq!(exp_neg_ray(0).unwrap(), RAY);
    assert_eq!(exp_neg_ray(40 * RAY).unwrap(), 0);
    assert_eq!(exp_neg_ray(u128::MAX).unwrap(), 0);
    let e1 = exp_neg_ray(RAY).unwrap();
    assert!(e1 > 0 && e1 < RAY);

    let mut rng = SplitMix64::new(0x4A7A_5EED_0010_0001);
    const CASES: u64 = 3_000;

    for case in 0..CASES {
        let x = match rng.below(5) {
            0 => rng.below_u128(MAX_EXP_INPUT_RAY + 1),
            1 => rng.below_u128(RAY / 1_000 + 1),
            2 => MAX_EXP_INPUT_RAY.saturating_sub(rng.below_u128(RAY)),
            3 => rng.next_u128(),
            _ => RAY * (rng.below(5) as u128),
        };

        let v = pade33_m6(x).unwrap();
        if x == 0 {
            assert_eq!(v, RAY, "case={case}");
        }
        if x <= MAX_EXP_INPUT_RAY {
            assert!(
                v >= RAY + x,
                "case={case}: pade guard violated x={x} v={v}"
            );
            assert!(v >= RAY);
            assert!(v <= STEP_4_RAY);
        } else {
            assert_eq!(v, STEP_4_RAY, "case={case}: clamp failed for x={x}");
        }

        // Monotonicity in x (documented: zero monotonicity dips).
        let delta = match rng.below(4) {
            0 => rng.below(10_000) as u128,
            1 => rng.below_u128(RAY / 1_000 + 1),
            2 => rng.below_u128(MAX_EXP_INPUT_RAY + 1),
            _ => rng.below(10) as u128,
        };
        let x_hi = x.saturating_add(delta);
        let v_hi = pade33_m6(x_hi).unwrap();
        assert!(
            v_hi >= v,
            "case={case}: pade not monotone x={x} x_hi={x_hi} v={v} v_hi={v_hi}"
        );

        // Compounding consistency within the documented 4*RAY Pade domain:
        // pade(x1 + x2) ~= mul_ray(pade(x1), pade(x2)). Tolerance 1e-9
        // relative (documented worst-case Pade error <= 2.4e-12) + 8 ulps
        // for integer floor rounding at each step.
        let x1 = rng.below_u128(MAX_EXP_INPUT_RAY / 2 + 1);
        let x2 = rng.below_u128(MAX_EXP_INPUT_RAY - x1 + 1);
        let f1 = pade33_m6(x1).unwrap();
        let f2 = pade33_m6(x2).unwrap();
        let fsum = pade33_m6(x1 + x2).unwrap();
        let combined = mul_div_floor_u128(f1, f2, RAY).unwrap();
        let diff = abs_diff_u128(fsum, combined);
        let tol = max_int(fsum, combined) / 1_000_000_000 + 8;
        assert!(
            diff <= tol,
            "case={case}: pade compounding mismatch x1={x1} x2={x2} sum={fsum} mul={combined} diff={diff} tol={tol}"
        );

        // exp(-x) monotonicity and compounding consistency.
        let e = exp_neg_ray(x).unwrap();
        let e_hi = exp_neg_ray(x_hi).unwrap();
        assert!(
            e_hi <= e,
            "case={case}: exp_neg not monotone x={x} x_hi={x_hi} e={e} e_hi={e_hi}"
        );

        let y1 = rng.below_u128(19 * RAY + 1);
        let y2 = rng.below_u128(20 * RAY + 1);
        let g1 = exp_neg_ray(y1).unwrap();
        let g2 = exp_neg_ray(y2).unwrap();
        let gsum = exp_neg_ray(y1 + y2).unwrap();
        let gmul = mul_div_floor_u128(g1, g2, RAY).unwrap();
        let gdiff = abs_diff_u128(gsum, gmul);
        let gtol = max_int(gsum, gmul) / 1_000_000_000 + 8;
        assert!(
            gdiff <= gtol,
            "case={case}: exp_neg compounding mismatch y1={y1} y2={y2} sum={gsum} mul={gmul} diff={gdiff} tol={gtol}"
        );
    }

    eprintln!("math_pade33_and_exp_neg: {CASES} cases");
}

#[test]
fn math_irm_accrual_invariants() {
    // Validation / fixed identity edge cases.
    assert!(validate_irm_params(0, 2 * WAD, 3 * WAD).is_err());
    assert!(validate_irm_params(WAD, 2 * WAD, 3 * WAD).is_err());
    assert!(validate_irm_params(WAD / 2, WAD, 3 * WAD).is_err());
    assert!(validate_irm_params(WAD / 2, 2 * WAD, WAD).is_err());
    assert!(validate_irm_params(WAD / 2, 2 * WAD, 3 * WAD).is_ok());

    let base = |r_star: u128, dt: u128, r_star_min: u128, r_min: u128| {
        irm_call(
            10_000_000_000_000_000_000_000,
            5_000_000_000_000_000_000_000,
            r_star,
            dt,
            WAD / 2,
            2 * WAD,
            3 * WAD,
            2 * WAD,
            WAD / 5,
            r_star_min,
            10 * WAD,
            r_min,
            10 * WAD,
            WAD / 10,
        )
        .unwrap()
    };
    let dt_zero = base(WAD, 0, 0, 0);
    assert_eq!(dt_zero.delta_borrow, 0);
    assert_eq!(dt_zero.delta_reserve, 0);
    assert_eq!(dt_zero.new_r_star_wad, WAD);
    assert_eq!(dt_zero.avg_rate_wad, dt_zero.inst_rate_wad);
    let r_zero = base(0, 31_557_600, 0, 0);
    assert_eq!(r_zero.new_r_star_wad, 0);
    assert_eq!(r_zero.avg_rate_wad, 0);
    assert_eq!(r_zero.inst_rate_wad, 0);
    assert_eq!(r_zero.delta_borrow, 0);
    assert_eq!(r_zero.delta_reserve, 0);

    // Invalid params rejected by the full call too.
    assert!(irm_call(
        10, 5, WAD, 100, 0, 2 * WAD, 3 * WAD, 2 * WAD, WAD / 5, 0, 10 * WAD, 0, 10 * WAD, WAD / 10
    )
    .is_err());

    let mut rng = SplitMix64::new(0x4A7A_5EED_0020_0002);
    const CASES: u64 = 3_000;
    let one_e24: u128 = 1_000_000_000_000_000_000_000_000;

    for case in 0..CASES {
        let u_star = WAD / 10 + rng.below_u128(WAD * 8 / 10 + 1);
        let kd = WAD + WAD / 100 + rng.below_u128(2 * WAD + 1);
        let ku = WAD + WAD / 100 + rng.below_u128(2 * WAD + 1);
        let kp = rng.below_u128(3 * WAD + 1);
        let dz_max = rng.below_u128(WAD + 1);
        let r_star_min = rng.below_u128(WAD / 10 + 1);
        let r_star_max = r_star_min + WAD + rng.below_u128(4 * WAD + 1);
        let r_min = rng.below_u128(WAD / 10 + 1);
        let r_max = r_min + WAD + rng.below_u128(5 * WAD + 1);
        let reserve = rng.below_u128(WAD / 2 + 1);
        let supply = 1 + rng.below_u128(one_e24);
        let borrow = rng.below_u128(supply + supply / 4 + 1);
        let r_star = if case % 4 == 0 {
            r_star_min + rng.below_u128(r_star_max - r_star_min + 1)
        } else {
            rng.below_u128(r_star_max + 1)
        };
        let dt = if case % 40 == 0 {
            0
        } else {
            rng.below_u128(4 * SECONDS_PER_YEAR + 1)
        };

        let r0 = irm_call(
            supply, borrow, r_star, dt, u_star, kd, ku, kp, dz_max, r_star_min, r_star_max,
            r_min, r_max, reserve,
        )
        .unwrap_or_else(|e| panic!("case={case}: unexpected IRM error {e:?}"));

        assert!(r0.new_r_star_wad >= r_star_min && r0.new_r_star_wad <= r_star_max);
        assert!(r0.avg_rate_wad >= r_min && r0.avg_rate_wad <= r_max);
        assert!(r0.inst_rate_wad >= r_min && r0.inst_rate_wad <= r_max);
        assert_eq!(
            r0.delta_reserve,
            mul_div_floor_u128(r0.delta_borrow, reserve, WAD).unwrap(),
            "case={case}: reserve formula mismatch"
        );
        if dt == 0 {
            assert_eq!(r0.delta_borrow, 0);
            assert_eq!(r0.delta_reserve, 0);
            assert_eq!(
                r0.new_r_star_wad,
                clamp_int(r_star, r_star_min, r_star_max)
            );
            assert_eq!(r0.avg_rate_wad, r0.inst_rate_wad);
        }

        // Determinism.
        if case % 4 == 0 {
            let again = irm_call(
                supply, borrow, r_star, dt, u_star, kd, ku, kp, dz_max, r_star_min, r_star_max,
                r_min, r_max, reserve,
            )
            .unwrap();
            assert_eq!(r0, again, "case={case}: non-deterministic");
        }

        // Identity at r == 0 (with zero lower bounds).
        if case % 100 == 0 {
            let rz = irm_call(
                supply, borrow, 0, dt, u_star, kd, ku, kp, dz_max, 0, r_star_max, 0, r_max,
                reserve,
            )
            .unwrap();
            assert_eq!(rz.new_r_star_wad, 0);
            assert_eq!(rz.avg_rate_wad, 0);
            assert_eq!(rz.inst_rate_wad, 0);
            assert_eq!(rz.delta_borrow, 0);
            assert_eq!(rz.delta_reserve, 0);
        }

        // Monotonicity in dt.
        let dt2 = dt + 1 + rng.below_u128(SECONDS_PER_YEAR);
        let r_dt = irm_call(
            supply, borrow, r_star, dt2, u_star, kd, ku, kp, dz_max, r_star_min, r_star_max,
            r_min, r_max, reserve,
        )
        .unwrap_or_else(|e| panic!("case={case}: dt2 error {e:?}"));
        assert!(
            r_dt.delta_borrow >= r0.delta_borrow,
            "case={case}: delta_borrow decreased with dt dt={dt} dt2={dt2}"
        );
        assert!(r_dt.delta_reserve >= r0.delta_reserve);
        let u = compute_utilization_wad(borrow, supply).unwrap();
        if u > u_star {
            assert!(r_dt.new_r_star_wad >= r0.new_r_star_wad, "case={case}: above u* dt drift");
        } else if u < u_star {
            assert!(r_dt.new_r_star_wad <= r0.new_r_star_wad, "case={case}: below u* dt drift");
        } else {
            assert_eq!(r_dt.new_r_star_wad, r0.new_r_star_wad);
        }

        // Monotonicity in rate.
        let rate_inc = 1 + rng.below_u128(r_star_max + 1);
        let r_star2 = r_star.saturating_add(rate_inc);
        let r_rate = irm_call(
            supply, borrow, r_star2, dt, u_star, kd, ku, kp, dz_max, r_star_min, r_star_max,
            r_min, r_max, reserve,
        )
        .unwrap_or_else(|e| panic!("case={case}: rate2 error {e:?}"));
        assert!(r_rate.new_r_star_wad >= r0.new_r_star_wad, "case={case}: new r* not monotone");
        assert!(r_rate.avg_rate_wad >= r0.avg_rate_wad, "case={case}: avg rate not monotone");
        assert!(r_rate.inst_rate_wad >= r0.inst_rate_wad, "case={case}: inst rate not monotone");
        assert!(
            r_rate.delta_borrow >= r0.delta_borrow,
            "case={case}: delta_borrow decreased with rate"
        );
        assert!(r_rate.delta_reserve >= r0.delta_reserve);

        // Extreme / boundary values must fail closed without panic.
        if case % 37 == 0 {
            let extreme = irm_call(
                if case % 2 == 0 { u128::MAX } else { 0 },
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
            );
            if let Ok(r) = extreme {
                assert!(r.new_r_star_wad <= 10 * WAD);
                assert!(r.avg_rate_wad <= 10 * WAD);
                assert!(r.inst_rate_wad <= 10 * WAD);
            }
            let _ = irm_call(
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
            );
        }
    }

    eprintln!("math_irm_accrual: {CASES} cases");
}

#[test]
fn math_share_rounding_and_health_factor_invariants() {
    // pow10 boundary checks.
    for dec in 0..=38u32 {
        assert_eq!(pow10(dec).unwrap(), 10u128.pow(dec), "pow10({dec})");
    }
    assert!(pow10(39).is_err());
    assert!(pow10(u32::MAX).is_err());

    // Fixed rounded-share examples.
    assert_eq!(to_shares_floor(1, 0, 0).unwrap(), 1_000_000);
    assert_eq!(to_shares_ceil(1, 0, 0).unwrap(), 1_000_000);
    assert_eq!(to_assets_floor(1_000_000, 0, 0).unwrap(), 1);
    assert_eq!(to_assets_ceil(1_000_000, 0, 0).unwrap(), 1);
    assert_eq!(to_shares_floor(1, 3, 7).unwrap(), 250_001);
    assert_eq!(to_shares_ceil(1, 3, 7).unwrap(), 250_002);
    assert_eq!(to_assets_floor(1, 3, 7).unwrap(), 0);
    assert_eq!(to_assets_ceil(1, 3, 7).unwrap(), 1);
    assert_eq!(to_shares_floor(0, u128::MAX, u128::MAX).unwrap(), 0);
    assert_eq!(to_shares_ceil(0, u128::MAX, u128::MAX).unwrap(), 0);
    assert_eq!(to_assets_floor(0, u128::MAX, u128::MAX).unwrap(), 0);
    assert_eq!(to_assets_ceil(0, u128::MAX, u128::MAX).unwrap(), 0);

    // clamp & min/max helpers.
    assert_eq!(clamp_uint128_i128(-1), 0);
    assert_eq!(clamp_uint128_i128(0), 0);
    assert_eq!(clamp_uint128_i128(42), 42);
    assert_eq!(clamp_uint128_i128(i128::MAX), i128::MAX as u128);
    assert_eq!(min_int(3, 5), 3);
    assert_eq!(max_int(3, 5), 5);
    assert_eq!(mul3_div_floor(2, 3, 4, 5).unwrap(), 4);
    assert!(mul3_div_floor(2, 3, 4, 0).is_err());

    // Health factor fixed boundaries / documented debt==0 sentinel.
    assert_eq!(
        compute_health_factor_wad(100 * WAD, 0, WAD * 8 / 10).unwrap(),
        HF_INFINITE_WAD
    );
    assert_eq!(compute_health_factor_wad(0, 100 * WAD, WAD * 8 / 10).unwrap(), 0);
    assert_eq!(compute_health_factor_wad(100 * WAD, 100 * WAD, 0).unwrap(), 0);
    let hf_example =
        compute_health_factor_wad(150 * WAD, 100 * WAD, 800_000_000_000_000_000).unwrap();
    assert_eq!(hf_example, 1_200_000_000_000_000_000);

    let mut rng = SplitMix64::new(0x4A7A_5EED_0030_0003);
    const CASES: u64 = 5_000;
    let one_e18: u128 = 1_000_000_000_000_000_000;

    for case in 0..CASES {
        let (ta, ts, assets) = match case % 10 {
            0..=6 => (
                rng.below_u128(one_e18 + 1),
                rng.below_u128(one_e18 + 1),
                rng.below_u128(one_e18 + 1),
            ),
            7..=8 => (
                rand_bits_u128(&mut rng, 80),
                rand_bits_u128(&mut rng, 80),
                rand_bits_u128(&mut rng, 80),
            ),
            _ => (rand_u128(&mut rng), rand_u128(&mut rng), rand_u128(&mut rng)),
        };

        // ---- to_shares floor/ceil directed rounding ----
        let sf = to_shares_floor(assets, ta, ts);
        let sc = to_shares_ceil(assets, ta, ts);
        match (sf, sc) {
            (Ok(f), Ok(c)) => {
                if assets == 0 {
                    assert_eq!(f, 0);
                    assert_eq!(c, 0);
                } else {
                    let den = ta.checked_add(VIRTUAL_ASSETS).unwrap();
                    let num = ts.checked_add(VIRTUAL_SHARES).unwrap();
                    assert_directed_rounding(assets, num, den, f, c);
                    if let Ok(back) = to_assets_floor(f, ta, ts) {
                        assert!(back <= assets, "case={case}: floor roundtrip created value");
                    }
                    if let Ok(back) = to_assets_ceil(c, ta, ts) {
                        assert!(back >= assets, "case={case}: ceil roundtrip lost value");
                    }
                    let inc = 1 + rng.below_u128(1_000_000_000_000u128);
                    let assets2 = assets.saturating_add(inc);
                    if assets2 > assets {
                        if let Ok(f2) = to_shares_floor(assets2, ta, ts) {
                            assert!(f2 >= f, "case={case}: to_shares_floor not monotone");
                        }
                        if let Ok(c2) = to_shares_ceil(assets2, ta, ts) {
                            assert!(c2 >= c, "case={case}: to_shares_ceil not monotone");
                        }
                    }
                }
            }
            (sf_res, sc_res) => {
                if let Err(e) = sf_res {
                    assert!(matches!(e, CoreError::Overflow(_)), "case={case}: {e:?}");
                }
                if let Err(e) = sc_res {
                    assert!(matches!(e, CoreError::Overflow(_)), "case={case}: {e:?}");
                }
            }
        }

        // ---- to_assets floor/ceil directed rounding ----
        let shares = assets;
        let af = to_assets_floor(shares, ta, ts);
        let ac = to_assets_ceil(shares, ta, ts);
        match (af, ac) {
            (Ok(f), Ok(c)) => {
                if shares == 0 {
                    assert_eq!(f, 0);
                    assert_eq!(c, 0);
                } else {
                    let num = ta.checked_add(VIRTUAL_ASSETS).unwrap();
                    let den = ts.checked_add(VIRTUAL_SHARES).unwrap();
                    assert_directed_rounding(shares, num, den, f, c);
                    if let Ok(back) = to_shares_floor(f, ta, ts) {
                        assert!(back <= shares, "case={case}: assets->shares floor created value");
                    }
                    if let Ok(back) = to_shares_ceil(c, ta, ts) {
                        assert!(back >= shares, "case={case}: assets->shares ceil lost value");
                    }
                    let inc = 1 + rng.below_u128(1_000_000_000_000u128);
                    let shares2 = shares.saturating_add(inc);
                    if shares2 > shares {
                        if let Ok(f2) = to_assets_floor(shares2, ta, ts) {
                            assert!(f2 >= f, "case={case}: to_assets_floor not monotone");
                        }
                        if let Ok(c2) = to_assets_ceil(shares2, ta, ts) {
                            assert!(c2 >= c, "case={case}: to_assets_ceil not monotone");
                        }
                    }
                }
            }
            (af_res, ac_res) => {
                if let Err(e) = af_res {
                    assert!(matches!(e, CoreError::Overflow(_)), "case={case}: {e:?}");
                }
                if let Err(e) = ac_res {
                    assert!(matches!(e, CoreError::Overflow(_)), "case={case}: {e:?}");
                }
            }
        }

        // ---- value_in_wad exact floor & monotonicity ----
        let decimals = rng.below(19) as u32;
        let amount = rng.below_u128(one_e18 + 1);
        let price = rng.below_u128(one_e18 + 1);
        let scale = pow10(decimals).unwrap();
        let v = value_in_wad(amount, price, decimals).unwrap();
        assert_eq!(v, (amount * price) / scale, "case={case}: value_in_wad");
        assert_eq!(value_in_wad(0, price, decimals).unwrap(), 0);
        assert_eq!(value_in_wad(amount, 0, decimals).unwrap(), 0);
        let v_amount = value_in_wad(amount + 1, price, decimals).unwrap();
        assert!(v_amount >= v);
        let v_price = value_in_wad(amount, price + 1, decimals).unwrap();
        assert!(v_price >= v);

        // ---- utilization ----
        let supply = if case % 23 == 0 {
            0
        } else {
            rng.below_u128(1_000_000_000_000_000_000_000_000_000u128 + 1)
        };
        let borrow = rng.below_u128(1_000_000_000_000_000_000_000_000_000u128 + 1);
        let u = compute_utilization_wad(borrow, supply).unwrap();
        if supply == 0 {
            assert_eq!(u, 0);
        } else if borrow >= supply {
            assert_eq!(u, WAD);
        } else {
            assert_eq!(u, mul_div_floor_u128(borrow, WAD, supply).unwrap());
            assert!(u < WAD);
        }
        let u_borrow2 = compute_utilization_wad(borrow + 1, supply).unwrap();
        assert!(u_borrow2 >= u);
        if supply > 0 && borrow < supply {
            assert!(compute_utilization_wad(borrow, supply + 1).unwrap() <= u);
        }

        // ---- health factor monotonicity (positive debt avoids the documented
        // debt==0 sentinel discontinuity HF_INFINITE_WAD = 10^30) ----
        let lltv = WAD / 10 + rng.below_u128(WAD * 85 / 100 + 1);
        let col = rng.below_u128(1_000_000_000_000_000_000_000_000_001u128);
        let debt = 1_000_000_000_000u128 + rng.below_u128(1_000_000_000_000_000_000_000_000u128);
        let hf = compute_health_factor_wad(col, debt, lltv).unwrap();
        let weighted = mul_div_floor_u128(col, lltv, WAD).unwrap();
        let expected_hf = mul_div_floor_u128(weighted, WAD, debt).unwrap();
        assert_eq!(hf, expected_hf, "case={case}: HF formula");
        let col2 = col + rng.below_u128(1_000_000_000_000_000_000_000 + 1);
        let hf_col2 = compute_health_factor_wad(col2, debt, lltv).unwrap();
        assert!(hf_col2 >= hf, "case={case}: more collateral decreased HF");
        let debt2 = debt + 1 + rng.below_u128(1_000_000_000_000_000_000_000 + 1);
        let hf_debt2 = compute_health_factor_wad(col, debt2, lltv).unwrap();
        assert!(hf_debt2 <= hf, "case={case}: more debt increased HF");
        let lltv2 = lltv + rng.below_u128(WAD - lltv + 1);
        let hf_lltv2 = compute_health_factor_wad(col, debt, lltv2).unwrap();
        assert!(hf_lltv2 >= hf, "case={case}: higher lltv decreased HF");

        // clamp_uint128_i128 random roundtrip.
        let raw = rng.next_u128() as i128;
        let clamped = clamp_uint128_i128(raw);
        if raw <= 0 {
            assert_eq!(clamped, 0);
        } else {
            assert_eq!(clamped, raw as u128);
        }
    }

    eprintln!("math_share_rounding_and_health_factor: {CASES} cases");
}

#[test]
fn math_lif_exact_repay_oracle_band_and_ewma_invariants() {
    let profiles: [(u128, u128, u128, u128, u128, u128); 3] = [
        (
            WAD * 77 / 100,
            WAD * 105 / 100,
            WAD * 94 / 100,
            WAD * 103 / 100,
            WAD * 110 / 100,
            WAD * 2 / 100,
        ),
        (
            WAD * 75 / 100,
            WAD * 105 / 100,
            WAD * 94 / 100,
            WAD * 103 / 100,
            WAD * 110 / 100,
            WAD * 2 / 100,
        ),
        (
            WAD * 94 / 100,
            WAD * 103 / 100,
            WAD * 97 / 100,
            WAD * 101 / 100,
            WAD * 104 / 100,
            WAD * 2 / 100,
        ),
    ];

    // Fixed fail-closed checks.
    assert!(compute_lif_cap_wad(WAD / 2, WAD, WAD + 1).is_err());
    assert!(compute_lif_cap_wad(0, WAD, WAD / 100).is_err());
    assert!(compute_conservative_oracle_band(0, 0, 0, 0, 0).is_err());
    assert!(compute_exact_to_target_repay(
        100 * WAD,
        100 * WAD,
        WAD * 7 / 10,
        WAD / 2,
        WAD * 55 / 100,
        WAD * 9 / 10,
        WAD / 100,
        WAD * 12 / 10,
        WAD / 50,
        0
    )
    .is_err());

    let mut rng = SplitMix64::new(0x4A7A_5EED_0040_0004);
    const CASES: u64 = 5_000;
    let one_e24: u128 = 1_000_000_000_000_000_000_000_000;
    let one_e27: u128 = 1_000_000_000_000_000_000_000_000_000;

    for case in 0..CASES {
        match case % 3 {
            0 => {
                // ---- Dynamic LIF & exact-to-target repay ----
                let (lltv, hf_target, hf_crit, lif_min, lif_max, eps) =
                    profiles[rng.below(3) as usize];
                let lif_cap = compute_lif_cap_wad(lltv, lif_max, eps).unwrap();
                let solvency_cap = mul_div_floor_u128(WAD - eps, WAD, lltv).unwrap();
                assert_eq!(lif_cap, min_int(lif_max, solvency_cap));
                let hf = rng.below_u128(WAD * 15 / 10 + 1);
                let lif =
                    compute_dynamic_lif_wad(hf, lltv, hf_crit, lif_min, lif_max, eps).unwrap();
                assert!(lif >= lif_min, "case={case}: lif below min");
                if lif_cap > lif_min {
                    assert!(lif <= lif_cap, "case={case}: lif above cap");
                } else {
                    assert_eq!(lif, lif_min);
                }
                if hf >= WAD {
                    assert_eq!(lif, lif_min);
                }
                let hf_hi = hf
                    .saturating_add(rng.below_u128(WAD / 2 + 1))
                    .min(WAD * 15 / 10);
                let lif_hi =
                    compute_dynamic_lif_wad(hf_hi, lltv, hf_crit, lif_min, lif_max, eps).unwrap();
                assert!(lif_hi <= lif, "case={case}: LIF increased with HF");
                let lif_max2 = lif_max + rng.below_u128(WAD + 1);
                let lif2 =
                    compute_dynamic_lif_wad(hf, lltv, hf_crit, lif_min, lif_max2, eps).unwrap();
                assert!(lif2 >= lif, "case={case}: LIF decreased with lif_max");

                let col = rng.below_u128(one_e27 + 1);
                let debt = 1 + rng.below_u128(one_e27);
                let dust = rng.below_u128(WAD + 1);
                let res = compute_exact_to_target_repay(
                    col, debt, hf, lltv, hf_target, hf_crit, lif_min, lif_max, eps, dust,
                );
                if hf > hf_target {
                    assert!(res.is_err(), "case={case}: expected Err when hf > target");
                } else {
                    let r = res.unwrap_or_else(|e| panic!("case={case}: {e:?}"));
                    let exp_lif =
                        compute_dynamic_lif_wad(hf, lltv, hf_crit, lif_min, lif_max, eps)
                            .unwrap();
                    assert_eq!(r.lif_wad, exp_lif);
                    assert!(r.target_repay_value_wad <= debt);
                    if r.is_full_close {
                        assert_eq!(r.target_repay_value_wad, debt);
                    } else {
                        assert!(r.target_repay_value_wad < debt);
                        assert!(debt - r.target_repay_value_wad >= dust);
                        if hf < hf_target {
                            assert!(r.target_repay_value_wad > 0);
                        }
                    }
                    let lif_lltv = mul_div_floor_u128(r.lif_wad, lltv, WAD).unwrap();
                    if hf <= lif_lltv {
                        assert!(r.is_full_close);
                    }
                    if dust > 0 && debt - r.target_repay_value_wad < dust {
                        assert!(r.is_full_close);
                    }
                }
            }
            1 => {
                // ---- Conservative oracle band monotonicity ----
                let price = 10_000_000_000_000_000u128
                    + rng.below_u128(100_000_000_000_000_000_000u128);
                let sigma0 = rng.below_u128(price / 20 + 1);
                let alpha = rng.below_u128(2 * WAD + 1);
                let gamma = rng.below_u128(WAD / 100 + 1);
                let age = if rng.below(5) == 0 {
                    0i64
                } else {
                    rng.below(1_000_000_000) as i64
                };
                let b =
                    compute_conservative_oracle_band(price, sigma0, age, gamma, alpha).unwrap();
                assert!(b.p_low_wad >= 1 && b.p_low_wad <= price);
                assert!(b.p_high_wad >= price);

                if age == 0 {
                    let exp_rel = mul_div_floor_u128(sigma0, WAD, price).unwrap();
                    assert_eq!(b.rel_sigma_wad, exp_rel);
                    let haircut_floor = mul_div_floor_u128(alpha, sigma0, WAD).unwrap();
                    let haircut_ceil = mul_div_ceil_u128(alpha, sigma0, WAD).unwrap();
                    let p_low = if price > haircut_floor {
                        price - haircut_floor
                    } else {
                        1
                    };
                    assert_eq!(b.p_low_wad, p_low);
                    assert_eq!(b.p_high_wad, price + haircut_ceil);
                }
                if case % 20 == 0 {
                    let neg_age = -(1 + rng.below(100) as i64);
                    let b_neg =
                        compute_conservative_oracle_band(price, sigma0, neg_age, gamma, alpha)
                            .unwrap();
                    let b_zero =
                        compute_conservative_oracle_band(price, sigma0, 0, gamma, alpha).unwrap();
                    assert_eq!(b_neg, b_zero);
                }

                let age2 = age.saturating_add(1 + rng.below(1_000_000) as i64);
                let b_age =
                    compute_conservative_oracle_band(price, sigma0, age2, gamma, alpha).unwrap();
                assert!(b_age.p_low_wad <= b.p_low_wad, "case={case}: p_low grew with age");
                assert!(b_age.p_high_wad >= b.p_high_wad, "case={case}: p_high shrank with age");
                assert!(
                    b_age.rel_sigma_wad >= b.rel_sigma_wad,
                    "case={case}: rel sigma shrank with age"
                );

                let sigma2 = (sigma0 + rng.below_u128(price / 20 + 1)).min(price / 10);
                let b_sig = compute_conservative_oracle_band(price, sigma2, age, gamma, alpha)
                    .unwrap();
                assert!(b_sig.p_low_wad <= b.p_low_wad, "case={case}: p_low grew with sigma");
                assert!(b_sig.p_high_wad >= b.p_high_wad, "case={case}: p_high shrank with sigma");
                assert!(b_sig.rel_sigma_wad >= b.rel_sigma_wad);

                // Extreme band inputs must not panic and must fail closed when price==0.
                if case % 30 == 0 {
                    let choices = [0u128, 1, WAD, RAY, u128::MAX];
                    let ep = choices[rng.below(5) as usize];
                    let es = choices[rng.below(5) as usize];
                    let ea = choices[rng.below(5) as usize];
                    let eg = choices[rng.below(5) as usize];
                    let _ = compute_conservative_oracle_band(ep, es, i64::MAX, eg, u128::MAX);
                    let _ = compute_conservative_oracle_band(ep, es, i64::MIN, ea, eg);
                    let res = compute_conservative_oracle_band(ep, es, 0, ea, eg);
                    if ep == 0 {
                        assert!(res.is_err());
                    } else if let Ok(x) = res {
                        assert!(x.p_low_wad >= 1 && x.p_low_wad <= ep);
                        assert!(x.p_high_wad >= ep);
                    }
                }
            }
            _ => {
                // ---- EWMA outflow circuit breaker ----
                let window = 1 + rng.below(1_000_000) as u128;
                let dt = if rng.below(8) == 0 {
                    0
                } else {
                    rng.below_u128(100 * window + 1)
                };
                let prev = rng.below_u128(one_e24 + 1);
                let out = rng.below_u128(one_e24 + 1);
                let in_amt = rng.below_u128(one_e24 + 1);
                let beta = rng.below_u128(WAD + 1);
                let e = compute_ewma_outflow(prev, dt, window, out, in_amt, beta).unwrap();

                let credit = mul_div_floor_u128(in_amt, beta, WAD).unwrap();
                let decayed = if dt > 0 && window > 0 && prev > 0 {
                    let x = mul_div_floor_u128(dt, RAY, window).unwrap();
                    let d = exp_neg_ray(x).unwrap();
                    mul_div_floor_u128(prev, d, RAY).unwrap()
                } else {
                    prev
                };
                let total = decayed + out;
                let expected = if total > credit { total - credit } else { 0 };
                assert_eq!(e, expected, "case={case}: EWMA formula");

                let prev2 = prev + rng.below_u128(one_e24 + 1);
                let e_prev2 =
                    compute_ewma_outflow(prev2, dt, window, out, in_amt, beta).unwrap();
                assert!(e_prev2 >= e, "case={case}: EWMA decreased with prev");
                let out2 = out + rng.below_u128(one_e24 + 1);
                let e_out2 =
                    compute_ewma_outflow(prev, dt, window, out2, in_amt, beta).unwrap();
                assert!(e_out2 >= e, "case={case}: EWMA decreased with outflow");
                let in2 = in_amt + rng.below_u128(one_e24 + 1);
                let e_in2 =
                    compute_ewma_outflow(prev, dt, window, out, in2, beta).unwrap();
                assert!(e_in2 <= e, "case={case}: EWMA increased with inflow");
                let dt2 = dt + 1 + rng.below_u128(1_000);
                let e_dt2 =
                    compute_ewma_outflow(prev, dt2, window, out, in_amt, beta).unwrap();
                assert!(e_dt2 <= e, "case={case}: EWMA increased with dt");

                if case % 30 == 0 {
                    let _ = compute_ewma_outflow(u128::MAX, u128::MAX, 1, u128::MAX, 0, u128::MAX);
                    let _ = compute_ewma_outflow(u128::MAX, 0, 0, u128::MAX, u128::MAX, WAD);
                    let _ = compute_ewma_outflow(0, u128::MAX, 0, 0, u128::MAX, u128::MAX);
                }
            }
        }
    }

    eprintln!("math_lif_repay_band_ewma: {CASES} cases");
}

// ============================================================================
// 3. liquidation.rs — 16,000 randomized cases
// ============================================================================

const BASE_TS: u64 = 1_700_000_000;

fn rand_price(rng: &mut SplitMix64) -> u128 {
    WAD / 100 + rng.below_u128(100 * WAD + 1)
}

fn rand_sigma(rng: &mut SplitMix64, price: u128) -> u128 {
    rng.below_u128(price / 50 + 1)
}

fn rand_pool(rng: &mut SplitMix64, market_id: u16) -> PoolStateSnapshot {
    let c_shares = 1_000_000 + rng.below_u128(1_000_000_000_000);
    let c_factor = 1 + rng.below_u128(1_000);
    let b_shares = 1_000_000 + rng.below_u128(1_000_000_000_000);
    let b_factor = 1 + rng.below_u128(1_000);
    let b_total = b_shares * b_factor;
    PoolStateSnapshot {
        market_id,
        c_total: c_shares * c_factor,
        c_shares,
        b_total,
        b_shares,
        s_total: b_total,
        s_shares: b_shares,
        r_reserve: 0,
        bad_debt_socialized: 0,
        halted_insolvent: false,
        paused: false,
    }
}

fn rand_position(rng: &mut SplitMix64, market_id: u16, debt_min: u128) -> PositionSnapshot {
    let col_shares = if rng.below(10) == 0 {
        0
    } else {
        rng.below_u128(1_000_000_000_001)
    };
    let debt_shares = if debt_min == 0 {
        if rng.below(10) == 0 {
            0
        } else {
            1 + rng.below_u128(1_000_000_000_000)
        }
    } else {
        debt_min + rng.below_u128(1_000_000_000_000)
    };
    let pending_wd_col = if rng.below(3) == 0 {
        rng.below_u128(10_000_000_001)
    } else {
        0
    };
    PositionSnapshot {
        market_id,
        owner: "0:test".to_string(),
        col_shares,
        sup_shares: 0,
        debt_shares,
        pending_wd_col,
        pending_wd_sup: 0,
    }
}

fn rand_feed_pair(
    rng: &mut SplitMix64,
    market: &MarketConfig,
    now: u64,
    age_window: u64,
) -> (FeedSnapshot, FeedSnapshot) {
    let col_price = rand_price(rng);
    let loan_price = rand_price(rng);
    let col_sigma = rand_sigma(rng, col_price);
    let loan_sigma = rand_sigma(rng, loan_price);
    let age_off = rng.below(age_window + 1);
    let sample_ts = now.saturating_sub(age_off) as u32;
    (
        FeedSnapshot {
            feed_id: market.col_feed_id,
            price_wad: col_price,
            sigma0_wad: col_sigma,
            sample_ts,
        },
        FeedSnapshot {
            feed_id: market.loan_feed_id,
            price_wad: loan_price,
            sigma0_wad: loan_sigma,
            sample_ts,
        },
    )
}

#[test]
fn liquidation_health_factor_monotonicity() {
    let markets = default_markets();
    let mut rng = SplitMix64::new(0x11A0_0001_0001_0001);
    const CASES: u64 = 5_000;

    for case in 0..CASES {
        let market = &markets[rng.below(markets.len() as u64) as usize];
        let pool = rand_pool(&mut rng, market.market_id);
        let pos = rand_position(&mut rng, market.market_id, 1_000_000);
        let now = BASE_TS + rng.below(5_000);
        let (col, loan) = rand_feed_pair(&mut rng, market, now, 5_000);
        let pay = 1 + rng.below_u128(1_000_000_000_000_000_000u128);

        let sim = simulate_liquidation(market, &pool, &pos, &col, &loan, now, pay, 0)
            .unwrap_or_else(|e| panic!("case={case}: baseline error {e:?}"));
        let hf0 = sim.health_factor_wad;
        assert_eq!(
            hf0,
            compute_health_factor_wad(
                sim.col_value_usd_wad,
                sim.debt_value_usd_wad,
                market.lltv_wad
            )
            .unwrap(),
            "case={case}: HF formula mismatch"
        );

        match case % 4 {
            0 => {
                // More collateral never decreases HF.
                let delta = 1 + rng.below_u128(1_000_000_000);
                let mut pos2 = pos.clone();
                pos2.col_shares = pos2.col_shares.checked_add(delta).unwrap();
                let sim2 = simulate_liquidation(market, &pool, &pos2, &col, &loan, now, pay, 0)
                    .unwrap_or_else(|e| panic!("case={case}: more-col error {e:?}"));
                assert!(
                    sim2.health_factor_wad >= hf0,
                    "case={case}: more collateral decreased HF {} -> {}",
                    hf0,
                    sim2.health_factor_wad
                );
                assert!(sim2.effective_col_shares >= sim.effective_col_shares);
                assert!(sim2.col_value_usd_wad >= sim.col_value_usd_wad);
            }
            1 => {
                // Higher collateral price never decreases HF.
                let delta = 1 + rng.below_u128(col.price_wad / 2 + 1);
                let mut col2 = col.clone();
                col2.price_wad = col.price_wad + delta;
                let sim2 = simulate_liquidation(market, &pool, &pos, &col2, &loan, now, pay, 0)
                    .unwrap_or_else(|e| panic!("case={case}: col-price error {e:?}"));
                assert!(
                    sim2.health_factor_wad >= hf0,
                    "case={case}: higher col price decreased HF"
                );
                assert!(sim2.p_col_low_wad >= sim.p_col_low_wad);
                assert!(sim2.col_value_usd_wad >= sim.col_value_usd_wad);
            }
            2 => {
                // More debt never increases HF (both debts are positive here).
                let delta = 1 + rng.below_u128(1_000_000_000);
                let mut pos2 = pos.clone();
                pos2.debt_shares = pos2.debt_shares.checked_add(delta).unwrap();
                let sim2 = simulate_liquidation(market, &pool, &pos2, &col, &loan, now, pay, 0)
                    .unwrap_or_else(|e| panic!("case={case}: more-debt error {e:?}"));
                assert!(
                    sim2.health_factor_wad <= hf0,
                    "case={case}: more debt increased HF {} -> {}",
                    hf0,
                    sim2.health_factor_wad
                );
                assert!(sim2.debt_amount >= sim.debt_amount);
                assert!(sim2.debt_value_usd_wad >= sim.debt_value_usd_wad);
            }
            _ => {
                // Higher loan price never increases HF.
                let delta = 1 + rng.below_u128(loan.price_wad / 2 + 1);
                let mut loan2 = loan.clone();
                loan2.price_wad = loan.price_wad + delta;
                let sim2 = simulate_liquidation(market, &pool, &pos, &col, &loan2, now, pay, 0)
                    .unwrap_or_else(|e| panic!("case={case}: loan-price error {e:?}"));
                assert!(
                    sim2.health_factor_wad <= hf0,
                    "case={case}: higher loan price increased HF"
                );
                assert!(sim2.p_loan_high_wad >= sim.p_loan_high_wad);
                assert!(sim2.debt_value_usd_wad >= sim.debt_value_usd_wad);
            }
        }
    }

    eprintln!("liquidation_health_factor_monotonicity: {CASES} cases");
}

#[test]
fn liquidation_conservative_oracle_band_monotonicity() {
    let markets = default_markets();
    let mut rng = SplitMix64::new(0x11A0_0002_0002_0002);
    const CASES: u64 = 4_000;

    for case in 0..CASES {
        let market = &markets[rng.below(markets.len() as u64) as usize];
        let pool = rand_pool(&mut rng, market.market_id);
        let pos = rand_position(&mut rng, market.market_id, 1_000_000);
        let now = BASE_TS + rng.below(5_000);
        let (col, loan) = rand_feed_pair(&mut rng, market, now, 10_000);
        let pay = 1 + rng.below_u128(1_000_000_000_000_000_000u128);

        let sim = simulate_liquidation(market, &pool, &pos, &col, &loan, now, pay, 0)
            .unwrap_or_else(|e| panic!("case={case}: baseline error {e:?}"));
        let hf0 = sim.health_factor_wad;
        let col_age = now.saturating_sub(col.sample_ts as u64) as i64;
        let loan_age = now.saturating_sub(loan.sample_ts as u64) as i64;
        let b_col0 = compute_conservative_oracle_band(
            col.price_wad,
            col.sigma0_wad,
            col_age,
            market.gamma_oracle_wad,
            market.alpha_liq_wad,
        )
        .unwrap();
        let b_loan0 = compute_conservative_oracle_band(
            loan.price_wad,
            loan.sigma0_wad,
            loan_age,
            market.gamma_oracle_wad,
            market.alpha_liq_wad,
        )
        .unwrap();
        assert_eq!(sim.p_col_low_wad, b_col0.p_low_wad);
        assert_eq!(sim.p_loan_high_wad, b_loan0.p_high_wad);
        assert_eq!(
            sim.relative_spread_wad,
            max_int(b_col0.rel_sigma_wad, b_loan0.rel_sigma_wad)
        );

        match case % 4 {
            0 => {
                // Larger collateral sigma never inflates HF.
                let mut col2 = col.clone();
                col2.sigma0_wad = col.sigma0_wad + 1 + rng.below_u128(col.price_wad / 20 + 1);
                let sim2 = simulate_liquidation(market, &pool, &pos, &col2, &loan, now, pay, 0)
                    .unwrap_or_else(|e| panic!("case={case}: col-sigma error {e:?}"));
                assert!(sim2.health_factor_wad <= hf0, "case={case}: col sigma inflated HF");
                assert!(sim2.p_col_low_wad <= sim.p_col_low_wad);
                let b_col2 = compute_conservative_oracle_band(
                    col2.price_wad,
                    col2.sigma0_wad,
                    col_age,
                    market.gamma_oracle_wad,
                    market.alpha_liq_wad,
                )
                .unwrap();
                assert!(b_col2.p_low_wad <= b_col0.p_low_wad);
                assert!(b_col2.p_high_wad >= b_col0.p_high_wad);
                assert!(b_col2.rel_sigma_wad >= b_col0.rel_sigma_wad);
            }
            1 => {
                // Larger loan sigma never inflates HF.
                let mut loan2 = loan.clone();
                loan2.sigma0_wad = loan.sigma0_wad + 1 + rng.below_u128(loan.price_wad / 20 + 1);
                let sim2 = simulate_liquidation(market, &pool, &pos, &col, &loan2, now, pay, 0)
                    .unwrap_or_else(|e| panic!("case={case}: loan-sigma error {e:?}"));
                assert!(sim2.health_factor_wad <= hf0, "case={case}: loan sigma inflated HF");
                assert!(sim2.p_loan_high_wad >= sim.p_loan_high_wad);
                let b_loan2 = compute_conservative_oracle_band(
                    loan2.price_wad,
                    loan2.sigma0_wad,
                    loan_age,
                    market.gamma_oracle_wad,
                    market.alpha_liq_wad,
                )
                .unwrap();
                assert!(b_loan2.p_low_wad <= b_loan0.p_low_wad);
                assert!(b_loan2.p_high_wad >= b_loan0.p_high_wad);
                assert!(b_loan2.rel_sigma_wad >= b_loan0.rel_sigma_wad);
            }
            2 => {
                // Larger sigma on both feeds never inflates HF.
                let mut col2 = col.clone();
                let mut loan2 = loan.clone();
                col2.sigma0_wad = col.sigma0_wad + 1 + rng.below_u128(col.price_wad / 20 + 1);
                loan2.sigma0_wad = loan.sigma0_wad + 1 + rng.below_u128(loan.price_wad / 20 + 1);
                let sim2 = simulate_liquidation(market, &pool, &pos, &col2, &loan2, now, pay, 0)
                    .unwrap_or_else(|e| panic!("case={case}: both-sigma error {e:?}"));
                assert!(sim2.health_factor_wad <= hf0, "case={case}: sigma inflated HF");
                assert!(sim2.p_col_low_wad <= sim.p_col_low_wad);
                assert!(sim2.p_loan_high_wad >= sim.p_loan_high_wad);
            }
            _ => {
                // Older oracle samples never inflate HF.
                let delta = 1 + rng.below(50_000);
                let now2 = now + delta;
                let sim2 = simulate_liquidation(market, &pool, &pos, &col, &loan, now2, pay, 0)
                    .unwrap_or_else(|e| panic!("case={case}: age error {e:?}"));
                assert!(sim2.health_factor_wad <= hf0, "case={case}: larger age inflated HF");
                assert!(sim2.p_col_low_wad <= sim.p_col_low_wad);
                assert!(sim2.p_loan_high_wad >= sim.p_loan_high_wad);
                assert!(sim2.relative_spread_wad >= sim.relative_spread_wad);
                let col_age2 = now2.saturating_sub(col.sample_ts as u64) as i64;
                let loan_age2 = now2.saturating_sub(loan.sample_ts as u64) as i64;
                let b_col2 = compute_conservative_oracle_band(
                    col.price_wad,
                    col.sigma0_wad,
                    col_age2,
                    market.gamma_oracle_wad,
                    market.alpha_liq_wad,
                )
                .unwrap();
                let b_loan2 = compute_conservative_oracle_band(
                    loan.price_wad,
                    loan.sigma0_wad,
                    loan_age2,
                    market.gamma_oracle_wad,
                    market.alpha_liq_wad,
                )
                .unwrap();
                assert!(b_col2.p_low_wad <= b_col0.p_low_wad);
                assert!(b_loan2.p_high_wad >= b_loan0.p_high_wad);
                assert!(b_col2.rel_sigma_wad >= b_col0.rel_sigma_wad);
                assert!(b_loan2.rel_sigma_wad >= b_loan0.rel_sigma_wad);
            }
        }
    }

    eprintln!("liquidation_oracle_band_monotonicity: {CASES} cases");
}

#[test]
fn liquidation_conservation_and_bounds() {
    let markets = default_markets();
    let mut rng = SplitMix64::new(0x11A0_0003_0003_0003);
    const CASES: u64 = 4_000;

    for case in 0..CASES {
        let market = &markets[rng.below(markets.len() as u64) as usize];
        let pool = rand_pool(&mut rng, market.market_id);
        let pos = rand_position(&mut rng, market.market_id, 0);
        let now = BASE_TS;
        // Allow sample timestamps both slightly ahead and behind `now`.
        let col_price = rand_price(&mut rng);
        let loan_price = rand_price(&mut rng);
        let col_sigma = rand_sigma(&mut rng, col_price);
        let loan_sigma = rand_sigma(&mut rng, loan_price);
        let ts_jitter = |rng: &mut SplitMix64| -> u32 {
            (BASE_TS as i64 - 100_000 + rng.below(200_001) as i64) as u32
        };
        let col = FeedSnapshot {
            feed_id: market.col_feed_id,
            price_wad: col_price,
            sigma0_wad: col_sigma,
            sample_ts: ts_jitter(&mut rng),
        };
        let loan = FeedSnapshot {
            feed_id: market.loan_feed_id,
            price_wad: loan_price,
            sigma0_wad: loan_sigma,
            sample_ts: ts_jitter(&mut rng),
        };
        let pay = match rng.below(6) {
            0 => 0,
            1 => rng.below_u128(1_000),
            2 => rng.below_u128(1_000_000_000_000_000_000u128),
            3 => u128::MAX / 4,
            4 => u128::MAX,
            _ => 1 + rng.below_u128(1_000_000_000_000_000u128),
        };
        let min_seize = match rng.below(4) {
            0 => 0,
            1 => 1,
            2 => rng.below_u128(1_000_000_000),
            _ => rng.below_u128(1_000_000_000_000_000u128),
        };

        let sim = simulate_liquidation(market, &pool, &pos, &col, &loan, now, pay, min_seize)
            .unwrap_or_else(|e| panic!("case={case}: simulate error {e:?}"));

        let effective = pos
            .col_shares
            .checked_add(pos.pending_wd_col)
            .unwrap();
        assert_eq!(sim.effective_col_shares, effective);
        assert_eq!(sim.actual_col_shares, pos.col_shares);
        assert_eq!(
            sim.col_amount,
            to_assets_floor(effective, pool.c_total, pool.c_shares).unwrap()
        );
        assert_eq!(
            sim.actual_col_amount,
            to_assets_floor(pos.col_shares, pool.c_total, pool.c_shares).unwrap()
        );
        assert_eq!(
            sim.debt_amount,
            if pos.debt_shares > 0 {
                to_assets_ceil(pos.debt_shares, pool.b_total, pool.b_shares).unwrap()
            } else {
                0
            }
        );
        assert!(sim.actual_col_amount <= sim.col_amount);
        assert!(sim.actual_col_shares <= sim.effective_col_shares);
        assert_eq!(
            sim.health_factor_wad,
            compute_health_factor_wad(
                sim.col_value_usd_wad,
                sim.debt_value_usd_wad,
                market.lltv_wad
            )
            .unwrap()
        );
        assert!(sim.p_col_low_wad >= 1);
        assert!(sim.p_loan_high_wad >= loan.price_wad);
        assert_eq!(
            sim.lif_cap_wad,
            compute_lif_cap_wad(market.lltv_wad, market.lif_max_wad, market.epsilon_wad)
                .unwrap()
        );

        let expected_liquidatable =
            pos.debt_shares > 0 && pay > 0 && sim.health_factor_wad < WAD;
        assert_eq!(
            sim.is_liquidatable, expected_liquidatable,
            "case={case}: liquidatable predicate mismatch"
        );

        if !sim.is_liquidatable {
            assert_eq!(sim.seize_cs, 0);
            assert_eq!(sim.seize_amt, 0);
            assert_eq!(sim.actual_repay, 0);
            assert_eq!(sim.refund_amt, 0);
            assert_eq!(sim.dsb, 0);
            assert_eq!(sim.bad_debt_shares, 0);
            assert_eq!(sim.fee_col, 0);
            assert_eq!(sim.expected_profit_usd_wad, 0);
            assert_eq!(sim.repay_value_wad, 0);
            assert!(!sim.is_zombie);
            assert!(!sim.is_full_liquidation);
            if case % 100 == 0 {
                // Extreme inputs must fail closed without panicking.
                let mut xmarket = market.clone();
                xmarket.lltv_wad = u128::MAX;
                let xpool = PoolStateSnapshot {
                    market_id: market.market_id,
                    c_total: u128::MAX,
                    c_shares: u128::MAX,
                    b_total: u128::MAX,
                    b_shares: u128::MAX,
                    s_total: u128::MAX,
                    s_shares: u128::MAX,
                    r_reserve: u128::MAX,
                    bad_debt_socialized: u128::MAX,
                    halted_insolvent: true,
                    paused: true,
                };
                let xpos = PositionSnapshot {
                    market_id: market.market_id,
                    owner: "0:x".to_string(),
                    col_shares: u128::MAX,
                    sup_shares: u128::MAX,
                    debt_shares: u128::MAX,
                    pending_wd_col: u128::MAX,
                    pending_wd_sup: u128::MAX,
                };
                let xcol = FeedSnapshot {
                    feed_id: xmarket.col_feed_id,
                    price_wad: u128::MAX,
                    sigma0_wad: u128::MAX,
                    sample_ts: 0,
                };
                let xloan = FeedSnapshot {
                    feed_id: xmarket.loan_feed_id,
                    price_wad: 1,
                    sigma0_wad: u128::MAX,
                    sample_ts: u32::MAX,
                };
                let _ = simulate_liquidation(
                    &xmarket,
                    &xpool,
                    &xpos,
                    &xcol,
                    &xloan,
                    u64::MAX,
                    u128::MAX,
                    0,
                );
            }
            continue;
        }

        assert_eq!(sim.refund_amt, pay - sim.actual_repay, "case={case}: value leak");
        assert!(sim.actual_repay <= pay);
        assert!(sim.actual_repay <= sim.debt_amount);
        assert!(sim.seize_cs <= sim.actual_col_shares);
        assert!(sim.seize_amt <= sim.actual_col_amount);
        assert!(sim.dsb <= pos.debt_shares);
        assert!(sim.target_repay_value_wad <= sim.debt_value_usd_wad);
        assert_eq!(
            sim.lif_wad,
            compute_dynamic_lif_wad(
                sim.health_factor_wad,
                market.lltv_wad,
                market.hf_crit_wad,
                market.lif_min_wad,
                market.lif_max_wad,
                market.epsilon_wad,
            )
            .unwrap()
        );

        if sim.is_zombie {
            assert_eq!(pos.pending_wd_col, 0);
            assert_eq!(sim.col_amount, 0);
            assert_eq!(min_seize, 0);
            assert!(sim.is_full_liquidation);
            assert_eq!(sim.actual_repay, 0);
            assert_eq!(sim.dsb, 0);
            assert_eq!(sim.fee_col, 0);
            assert_eq!(sim.expected_profit_usd_wad, 0);
            assert_eq!(sim.repay_value_wad, 0);
            assert_eq!(sim.seize_cs, sim.actual_col_shares);
            assert_eq!(sim.seize_amt, sim.actual_col_amount);
            assert_eq!(sim.bad_debt_shares, pos.debt_shares);
            assert_eq!(sim.refund_amt, pay);
            assert_eq!(sim.target_repay_value_wad, 0);
            continue;
        }

        if sim.actual_repay == 0 {
            // Not executed (guard failed): no state change previewed.
            assert_eq!(sim.seize_cs, 0);
            assert_eq!(sim.seize_amt, 0);
            assert_eq!(sim.dsb, 0);
            assert_eq!(sim.bad_debt_shares, 0);
            assert_eq!(sim.fee_col, 0);
            assert_eq!(sim.expected_profit_usd_wad, 0);
            assert_eq!(sim.repay_value_wad, 0);
            assert!(!sim.is_full_liquidation);
            continue;
        }

        // Executed non-zombie liquidation.
        let loan_dec = market.loan_decimals;
        let col_dec = market.col_decimals;
        let loan_scale = pow10(loan_dec).unwrap();
        let col_scale = pow10(col_dec).unwrap();
        let repay_val_exp = value_in_wad(sim.actual_repay, sim.p_loan_high_wad, loan_dec).unwrap();
        assert_eq!(sim.repay_value_wad, repay_val_exp, "case={case}: repay value");
        assert!(sim.repay_value_wad <= sim.debt_value_usd_wad);
        let target_repay_amt = mul_div_ceil_u128(
            sim.target_repay_value_wad,
            loan_scale,
            sim.p_loan_high_wad,
        )
        .unwrap();
        assert!(
            sim.actual_repay <= target_repay_amt,
            "case={case}: close-factor target cap exceeded"
        );
        if sim.is_full_liquidation {
            assert_eq!(sim.actual_repay, sim.debt_amount);
            assert_eq!(sim.dsb, pos.debt_shares);
        }
        let expected_dsb = if sim.is_full_liquidation {
            pos.debt_shares
        } else {
            min_int(
                pos.debt_shares,
                to_shares_floor(sim.actual_repay, pool.b_total, pool.b_shares).unwrap(),
            )
        };
        assert_eq!(sim.dsb, expected_dsb, "case={case}: dsb formula");

        let remaining_col = sim.actual_col_shares - sim.seize_cs;
        let remaining_debt = pos.debt_shares - sim.dsb;
        let expected_bad = if remaining_col == 0 && pos.pending_wd_col == 0 && remaining_debt > 0 {
            remaining_debt
        } else {
            0
        };
        assert_eq!(
            sim.bad_debt_shares, expected_bad,
            "case={case}: bad-debt socialization mismatch"
        );
        if sim.bad_debt_shares > 0 {
            assert_eq!(sim.seize_cs, sim.actual_col_shares);
            assert_eq!(sim.seize_amt, sim.actual_col_amount);
            assert_eq!(pos.pending_wd_col, 0);
        }
        if pos.pending_wd_col == 0 && sim.seize_cs == sim.actual_col_shares {
            assert_eq!(
                sim.seize_amt, sim.actual_col_amount,
                "case={case}: all-shares seizure amount mismatch"
            );
        }

        let repay_in_col =
            mul_div_floor_u128(sim.repay_value_wad, col_scale, sim.p_col_low_wad).unwrap();
        let bonus_col = if sim.seize_amt > repay_in_col {
            sim.seize_amt - repay_in_col
        } else {
            0
        };
        assert_eq!(
            sim.fee_col,
            mul_div_floor_u128(bonus_col, market.phi_liq_wad, WAD).unwrap(),
            "case={case}: fee formula"
        );
        assert!(sim.fee_col <= sim.seize_amt);
        let seized_net = sim.seize_amt.saturating_sub(sim.fee_col);
        let seized_net_usd =
            value_in_wad(seized_net, sim.p_col_low_wad, col_dec).unwrap();
        let expected_profit = if seized_net_usd > sim.repay_value_wad {
            seized_net_usd - sim.repay_value_wad
        } else {
            0
        };
        assert_eq!(
            sim.expected_profit_usd_wad, expected_profit,
            "case={case}: expected profit formula"
        );
    }

    eprintln!("liquidation_conservation_and_bounds: {CASES} cases");
}

#[test]
fn liquidation_scan_consistency_and_min_seize() {
    let markets = default_markets();
    let mut rng = SplitMix64::new(0x11A0_0004_0004_0004);
    const CASES: u64 = 3_000;

    // Fixed recommended_min_seize edge cases.
    assert_eq!(recommended_min_seize(0, true, 150), 0);
    assert_eq!(recommended_min_seize(1_000_000, true, 150), 0);
    assert_eq!(recommended_min_seize(0, false, 150), 0);
    assert_eq!(recommended_min_seize(1_000_000, false, 150), 985_000);
    assert_eq!(recommended_min_seize(1_000_000, false, 100), 990_000);
    assert_eq!(recommended_min_seize(1_000_000, false, 10_000), 1);
    assert_eq!(recommended_min_seize(u128::MAX, false, 0), u128::MAX);

    for case in 0..CASES {
        // recommended_min_seize randomized properties.
        let expected_seize = match rng.below(5) {
            0 => 0,
            1 => 1 + rng.below_u128(1_000),
            2 => rng.below_u128(1_000_000_000_000_000_000u128),
            3 => u128::MAX,
            _ => rng.next_u128(),
        };
        let bps = if rng.below(4) == 0 {
            10_000 + rng.below(5_000) as u32
        } else {
            rng.below(10_001) as u32
        };
        let m = recommended_min_seize(expected_seize, false, bps);
        assert_eq!(recommended_min_seize(expected_seize, true, bps), 0);
        if expected_seize == 0 {
            assert_eq!(m, 0);
        } else {
            assert!(m >= 1 && m <= expected_seize);
            if bps >= 10_000 {
                assert_eq!(m, 1);
            }
            let expected2 = expected_seize.saturating_add(rng.below_u128(1_000_000_000_000u128));
            let m2 = recommended_min_seize(expected2, false, bps);
            assert!(m2 >= m, "case={case}: minSeize decreased with expected size");
        }

        let market = &markets[rng.below(markets.len() as u64) as usize];
        let pool = rand_pool(&mut rng, market.market_id);
        let pos = rand_position(&mut rng, market.market_id, 0);
        let now = BASE_TS + rng.below(1_000);
        let (col, loan) = rand_feed_pair(&mut rng, market, now, 50_000);

        let scan = scan_position(market, &pool, &pos, &col, &loan, now)
            .unwrap_or_else(|e| panic!("case={case}: scan error {e:?}"));
        let debt_amount = if pos.debt_shares > 0 {
            to_assets_ceil(pos.debt_shares, pool.b_total, pool.b_shares).unwrap()
        } else {
            0
        };
        let sim = simulate_liquidation(market, &pool, &pos, &col, &loan, now, debt_amount, 0)
            .unwrap_or_else(|e| panic!("case={case}: scan-sim error {e:?}"));

        assert_eq!(scan.effective_col_shares, sim.effective_col_shares);
        assert_eq!(scan.actual_col_shares, sim.actual_col_shares);
        assert_eq!(scan.col_amount, sim.col_amount);
        assert_eq!(scan.actual_col_amount, sim.actual_col_amount);
        assert_eq!(scan.debt_amount, sim.debt_amount);
        assert_eq!(scan.col_value_usd_wad, sim.col_value_usd_wad);
        assert_eq!(scan.debt_value_usd_wad, sim.debt_value_usd_wad);
        assert_eq!(scan.p_col_low_wad, sim.p_col_low_wad);
        assert_eq!(scan.p_loan_high_wad, sim.p_loan_high_wad);
        assert_eq!(scan.oracle_age_sec, sim.oracle_age_sec);
        assert_eq!(scan.relative_spread_wad, sim.relative_spread_wad);
        assert_eq!(scan.health_factor_wad, sim.health_factor_wad);
        assert_eq!(scan.lif_cap_wad, sim.lif_cap_wad);
        assert_eq!(scan.lif_wad, sim.lif_wad);
        assert_eq!(scan.is_liquidatable, sim.is_liquidatable);
        assert_eq!(scan.is_zombie, sim.is_zombie);
        assert_eq!(scan.is_full_liquidation, sim.is_full_liquidation);
        assert_eq!(scan.repay_value_usd_wad, sim.repay_value_wad);
        assert_eq!(scan.repay_amount_loan_units, sim.actual_repay);
        assert_eq!(scan.seize_amount_col_units, sim.seize_amt);
        assert_eq!(scan.seize_shares, sim.seize_cs);
        assert_eq!(scan.protocol_fee_col_units, sim.fee_col);
        assert_eq!(scan.bad_debt_shares, sim.bad_debt_shares);
        assert_eq!(scan.refund_amount, sim.refund_amt);
        assert_eq!(scan.expected_profit_usd_wad, sim.expected_profit_usd_wad);
        assert_eq!(
            scan.min_seize_recommended,
            recommended_min_seize(sim.seize_amt, sim.is_zombie, 150)
        );
        if sim.is_zombie {
            assert_eq!(scan.min_seize_recommended, 0);
        } else if sim.seize_amt > 0 {
            assert!(scan.min_seize_recommended >= 1);
            assert!(scan.min_seize_recommended <= sim.seize_amt);
        }

        if case % 10 == 0 {
            let mut bad_feed = col.clone();
            bad_feed.feed_id = bad_feed.feed_id.wrapping_add(1);
            assert!(scan_position(market, &pool, &pos, &bad_feed, &loan, now).is_err());
            let mut zero_feed = col.clone();
            zero_feed.price_wad = 0;
            assert!(scan_position(market, &pool, &pos, &zero_feed, &loan, now).is_err());
        }
    }

    eprintln!("liquidation_scan_consistency_and_min_seize: {CASES} cases");
}

// ============================================================================
// 4. oracle/aggregator.rs — 12,000 randomized cases
// ============================================================================

const SOURCES: [&str; 8] = [
    "pyth", "binance", "okx", "stonfi", "kraken", "coinbase", "bitfinex", "bybit",
];

fn quote(src: &str, price: u128, sigma: u128, ts: u32) -> PriceQuote {
    PriceQuote {
        source_id: src.to_string(),
        price_wad: price,
        sigma_wad: sigma,
        sample_ts: ts,
    }
}

fn sorted_sources(v: &[String]) -> Vec<String> {
    let mut out = v.to_vec();
    out.sort();
    out
}

fn assert_agg_equal_invariants(a: &AggregatedFeed, case: u64) {
    assert!(a.used_sources >= 3, "case={case}: used_sources < min_sources");
    // Caller checks quote count accounting; here ensure rejected entries are unique
    // (all randomized vectors use distinct source ids).
    let uniq: BTreeSet<&String> = a.rejected_sources.iter().collect();
    assert_eq!(
        uniq.len(),
        a.rejected_sources.len(),
        "case={case}: duplicate rejected source entries"
    );
    assert!(a.median_price_wad >= 1);
    assert!(a.p_col_low_wad >= 1);
    assert!(a.p_col_low_wad <= a.median_price_wad);
    assert!(a.p_debt_high_wad >= a.median_price_wad);
    let sigma_floor = AggregatorOptions::default().sigma_floor_wad;
    let floor_abs = mul_div_floor_u128(a.median_price_wad, sigma_floor, WAD).unwrap();
    assert!(
        a.sigma0_wad >= floor_abs,
        "case={case}: sigma0 below configured floor"
    );
}

fn assert_agg_same_result(a: &AggregatedFeed, b: &AggregatedFeed, case: u64) {
    assert_eq!(a.feed_id, b.feed_id, "case={case}");
    assert_eq!(a.symbol, b.symbol, "case={case}");
    assert_eq!(a.median_price_wad, b.median_price_wad, "case={case}");
    assert_eq!(a.sigma_mad_wad, b.sigma_mad_wad, "case={case}");
    assert_eq!(a.sigma0_wad, b.sigma0_wad, "case={case}");
    assert_eq!(a.sample_ts, b.sample_ts, "case={case}");
    assert_eq!(a.used_sources, b.used_sources, "case={case}");
    assert_eq!(a.p_col_low_wad, b.p_col_low_wad, "case={case}");
    assert_eq!(a.p_debt_high_wad, b.p_debt_high_wad, "case={case}");
    assert_eq!(a.relative_spread_wad, b.relative_spread_wad, "case={case}");
    assert_eq!(
        sorted_sources(&a.rejected_sources),
        sorted_sources(&b.rejected_sources),
        "case={case}: rejected source set mismatch"
    );
    if a.rejected_sources.is_empty() {
        assert_eq!(a, b, "case={case}: full result mismatch");
    }
}

#[test]
fn oracle_aggregator_input_permutation_invariance() {
    let mut rng = SplitMix64::new(0x0AC1_0001_0001_0001);
    const CASES: u64 = 4_000;

    for case in 0..CASES {
        let now = 1_000_000_000 + rng.below(1_000_000);
        let n = 3 + rng.below(5) as usize; // 3..=7 quotes
        let mut ids = [0usize, 1, 2, 3, 4, 5, 6, 7];
        shuffle(&mut ids, &mut rng);
        let base_price = rand_price(&mut rng);

        let mut quotes = Vec::with_capacity(n);
        for k in 0..n {
            let kind = rng.below(100);
            let price = if kind < 75 {
                let noise = rng.below_u128(base_price / 1_000 + 1);
                if rng.below(2) == 0 {
                    base_price.saturating_add(noise)
                } else {
                    base_price.saturating_sub(noise).max(1)
                }
            } else if kind < 88 {
                base_price.saturating_mul(2 + rng.below(8) as u128)
            } else if kind < 94 {
                0
            } else if kind < 98 {
                let extremes = [1u128, WAD * 1_000, 1u128 << 127, u128::MAX / 4];
                extremes[rng.below(4) as usize]
            } else {
                base_price
            };
            let ts = if kind < 70 {
                (now.saturating_sub(rng.below(61))) as u32
            } else if kind < 82 {
                (now.saturating_sub(61 + rng.below(100))) as u32
            } else if kind < 92 {
                (now + 6 + rng.below(100)) as u32
            } else {
                (now.saturating_sub(rng.below(10))) as u32
            };
            let sigma = if kind < 60 {
                rng.below_u128(WAD / 100 + 1)
            } else {
                rng.below_u128(3 * WAD + 1)
            };
            quotes.push(quote(SOURCES[ids[k]], price, sigma, ts));
        }

        let opts = AggregatorOptions {
            now_ts: now,
            ..AggregatorOptions::default()
        };
        let r1 = aggregate_feed(0, &quotes, &opts);
        let mut shuffled = quotes.clone();
        shuffle(&mut shuffled, &mut rng);
        let r2 = aggregate_feed(0, &shuffled, &opts);

        match (r1, r2) {
            (Ok(a), Ok(b)) => {
                assert_agg_same_result(&a, &b, case);
                assert_agg_equal_invariants(&a, case);
                assert_eq!(
                    a.used_sources + a.rejected_sources.len(),
                    quotes.len(),
                    "case={case}: quote accounting mismatch"
                );
            }
            (Err(e1), Err(e2)) => {
                assert_eq!(
                    e1.to_string(),
                    e2.to_string(),
                    "case={case}: order-dependent error"
                );
            }
            (a, b) => panic!("case={case}: order-dependent Ok/Err outcome: {a:?} vs {b:?}"),
        }
    }

    eprintln!("oracle_aggregator_input_permutation_invariance: {CASES} cases");
}

#[test]
fn oracle_aggregator_w1a_f01_two_of_three_collusion_fails_closed() {
    assert_eq!(AggregatorOptions::default().min_sources, 3);

    // Exact regression vector for W1A F-01.
    let fixed = vec![
        quote("colluder-a", 2 * WAD, 0, 100),
        quote("colluder-b", 2 * WAD, 0, 100),
        quote("honest-outlier", 2_100_000_000_000_000_000u128, 0, 100),
    ];
    let fixed_opts = AggregatorOptions::new(100);
    let err = aggregate_feed(0, &fixed, &fixed_opts).unwrap_err();
    assert!(
        err.to_string()
            .contains("insufficient inlier quotes after outlier filtering (2 < 3)"),
        "{err}"
    );
    let override_opts = AggregatorOptions {
        now_ts: 100,
        min_inlier_sources: Some(2),
        ..AggregatorOptions::default()
    };
    let err = aggregate_feed(0, &fixed, &override_opts).unwrap_err();
    assert!(err.to_string().contains("minInlierSources"), "{err}");

    let mut rng = SplitMix64::new(0x0AC1_0F01_0002_0002);
    const CASES: u64 = 3_000;

    for case in 0..CASES {
        let now = 1_000_000_000 + rng.below(1_000_000);
        let p = WAD / 10 + rng.below_u128(1_000 * WAD);
        let jitter = rng.below_u128(p / 10_000 + 1);
        let p2 = p + jitter;
        let factor = 105 + rng.below(995) as u128; // 1.05x .. 10.99x outlier
        let outlier = p.saturating_mul(factor) / 100;
        let ts = (now.saturating_sub(rng.below(60))) as u32;
        let sigma_choices = [0u128, WAD / 100, 3 * WAD];
        let sigma1 = sigma_choices[rng.below(3) as usize];
        let sigma2 = sigma_choices[rng.below(3) as usize];
        let sigma3 = sigma_choices[rng.below(3) as usize];

        let mut quotes = vec![
            quote("colluder-a", p, sigma1, ts),
            quote("colluder-b", p2, sigma2, ts),
            quote("honest-outlier", outlier, sigma3, ts),
        ];
        shuffle(&mut quotes, &mut rng);

        let opts = AggregatorOptions {
            now_ts: now,
            ..AggregatorOptions::default()
        };
        let err = aggregate_feed(0, &quotes, &opts)
            .expect_err("2-of-3 collusion must fail closed with min_sources=3");
        let msg = err.to_string();
        assert!(
            msg.contains("insufficient inlier quotes after outlier filtering (2 < 3)"),
            "case={case}: unexpected error {msg}"
        );

        // Silent lowering of min_inlier_sources below min_sources is rejected.
        let opts_override = AggregatorOptions {
            now_ts: now,
            min_inlier_sources: Some(2),
            ..AggregatorOptions::default()
        };
        let err = aggregate_feed(0, &quotes, &opts_override).unwrap_err();
        assert!(
            err.to_string().contains("minInlierSources"),
            "case={case}: override not rejected: {err}"
        );

        // Explicit min_inlier_sources=3 behaves identically to the default.
        let opts_three = AggregatorOptions {
            now_ts: now,
            min_inlier_sources: Some(3),
            ..AggregatorOptions::default()
        };
        assert!(
            aggregate_feed(0, &quotes, &opts_three).is_err(),
            "case={case}: explicit minInlierSources=3 passed with 2 inliers"
        );

        // Sanity: only an explicit min_sources=2 (pair mode) may accept the
        // two colluders after rejecting the outlier; it can never exceed 2 used.
        if case % 5 == 0 {
            let pair_opts = AggregatorOptions {
                now_ts: now,
                min_sources: 2,
                min_inlier_sources: Some(2),
                ..AggregatorOptions::default()
            };
            let agg = aggregate_feed(0, &quotes, &pair_opts)
                .unwrap_or_else(|e| panic!("case={case}: pair mode failed: {e:?}"));
            assert_eq!(agg.used_sources, 2);
            assert_eq!(agg.rejected_sources, vec!["honest-outlier".to_string()]);
            assert_eq!(agg.median_price_wad, (p + p2) / 2);
        }
    }

    eprintln!("oracle_aggregator_w1a_f01_collusion: {CASES} cases");
}

#[test]
fn oracle_aggregator_staleness_future_zero_and_extreme_prices() {
    // Fixed option boundary checks.
    let now_fixed = 1_000_000u64;
    let edge_opts = AggregatorOptions {
        now_ts: now_fixed,
        max_age_sec: 86_400 * 365,
        future_skew_sec: 86_400,
        ..AggregatorOptions::default()
    };
    let edge_quotes = vec![
        quote("a", WAD, 0, now_fixed as u32),
        quote("b", WAD, 0, now_fixed as u32),
        quote("c", WAD, 0, now_fixed as u32),
    ];
    assert_eq!(
        aggregate_feed(0, &edge_quotes, &edge_opts)
            .unwrap()
            .used_sources,
        3
    );

    let mut rng = SplitMix64::new(0x0AC1_0003_0003_0003);
    const CASES: u64 = 5_000;

    for case in 0..CASES {
        match case % 5 {
            0 => {
                // ---- Staleness / future-skew exact boundaries ----
                let now = 1_000_000_000 + rng.below(1_000_000);
                let max_age = 1 + rng.below(3_600);
                let skew = rng.below(120);
                let opts = AggregatorOptions {
                    now_ts: now,
                    max_age_sec: max_age,
                    future_skew_sec: skew,
                    ..AggregatorOptions::default()
                };
                let p = rand_price(&mut rng);
                let ts_ok = (now - max_age) as u32; // exact accepted boundary
                let good = vec![
                    quote("a", p, 0, ts_ok),
                    quote("b", p, 0, ts_ok),
                    quote("c", p, 0, ts_ok),
                ];
                let agg = aggregate_feed(0, &good, &opts).unwrap();
                assert_eq!(agg.used_sources, 3);
                assert_eq!(agg.sample_ts, ts_ok);

                let ts_stale = (now - max_age - 1) as u32;
                let mut with_stale = good.clone();
                with_stale.push(quote("stale", p, 0, ts_stale));
                let agg = aggregate_feed(0, &with_stale, &opts).unwrap();
                assert_eq!(agg.used_sources, 3);
                assert_eq!(agg.rejected_sources, vec!["stale".to_string()]);

                let all_stale = vec![
                    quote("a", p, 0, ts_stale),
                    quote("b", p, 0, ts_stale),
                    quote("c", p, 0, ts_stale),
                ];
                assert!(aggregate_feed(0, &all_stale, &opts).is_err());

                let ts_future_ok = (now + skew) as u32; // exact accepted boundary
                let future_ok = vec![
                    quote("a", p, 0, ts_future_ok),
                    quote("b", p, 0, ts_future_ok),
                    quote("c", p, 0, ts_future_ok),
                ];
                let agg = aggregate_feed(0, &future_ok, &opts).unwrap();
                assert_eq!(agg.used_sources, 3);
                assert_eq!(agg.sample_ts, ts_future_ok);

                let ts_future_bad = (now + skew + 1) as u32;
                let all_future_bad = vec![
                    quote("a", p, 0, ts_future_bad),
                    quote("b", p, 0, ts_future_bad),
                    quote("c", p, 0, ts_future_bad),
                ];
                assert!(aggregate_feed(0, &all_future_bad, &opts).is_err());
                let mut mixed = good.clone();
                mixed.push(quote("future-bad", p, 0, ts_future_bad));
                let agg = aggregate_feed(0, &mixed, &opts).unwrap();
                assert_eq!(agg.used_sources, 3);
                assert_eq!(agg.rejected_sources, vec!["future-bad".to_string()]);

                // now_ts + future_skew overflow fails closed.
                let overflow_opts = AggregatorOptions {
                    now_ts: u64::MAX,
                    future_skew_sec: 1,
                    ..AggregatorOptions::default()
                };
                let err = aggregate_feed(0, &good, &overflow_opts).unwrap_err();
                assert!(err.to_string().contains("overflow"), "{err}");
                let max_now_opts = AggregatorOptions {
                    now_ts: u64::MAX,
                    future_skew_sec: 0,
                    ..AggregatorOptions::default()
                };
                assert!(aggregate_feed(0, &good, &max_now_opts).is_err());
            }
            1 => {
                // ---- Zero prices and duplicate / empty source ids ----
                let now = 1_000_000_000 + rng.below(1_000_000);
                let ts = now as u32;
                let p = rand_price(&mut rng);
                let opts = AggregatorOptions {
                    now_ts: now,
                    ..AggregatorOptions::default()
                };
                let all_zero = vec![
                    quote("a", 0, 0, ts),
                    quote("b", 0, 0, ts),
                    quote("c", 0, 0, ts),
                ];
                assert!(aggregate_feed(0, &all_zero, &opts).is_err());

                let mut four = vec![
                    quote("a", p, 0, ts),
                    quote("b", p, 0, ts),
                    quote("c", p, 0, ts),
                    quote("zero", 0, 0, ts),
                ];
                shuffle(&mut four, &mut rng);
                let agg = aggregate_feed(0, &four, &opts).unwrap();
                assert_eq!(agg.used_sources, 3);
                assert_eq!(agg.rejected_sources, vec!["zero".to_string()]);

                let three_with_zero = vec![
                    quote("a", p, 0, ts),
                    quote("b", p, 0, ts),
                    quote("zero", 0, 0, ts),
                ];
                assert!(aggregate_feed(0, &three_with_zero, &opts).is_err());

                // Case-insensitive / trimmed duplicate source ids.
                let dup = vec![
                    quote("pyth", p, 0, ts),
                    quote("Pyth", p + 1, 0, ts),
                    quote("binance", p, 0, ts),
                    quote("okx", p, 0, ts),
                ];
                let agg = aggregate_feed(0, &dup, &opts).unwrap();
                assert_eq!(agg.used_sources, 3);
                assert_eq!(agg.rejected_sources, vec!["Pyth".to_string()]);

                let whitespace_dup = vec![
                    quote(" pyth ", p, 0, ts),
                    quote("PYTH", p + 1, 0, ts),
                    quote("binance", p, 0, ts),
                    quote("okx", p, 0, ts),
                ];
                let agg = aggregate_feed(0, &whitespace_dup, &opts).unwrap();
                assert_eq!(agg.used_sources, 3);
                assert_eq!(agg.rejected_sources, vec!["PYTH".to_string()]);

                let empty_src = vec![
                    quote("   ", p, 0, ts),
                    quote("binance", p, 0, ts),
                    quote("okx", p, 0, ts),
                ];
                assert!(aggregate_feed(0, &empty_src, &opts).is_err());
                let mut with_empty = empty_src;
                with_empty.push(quote("stonfi", p, 0, ts));
                let agg = aggregate_feed(0, &with_empty, &opts).unwrap();
                assert_eq!(agg.used_sources, 3);
                assert_eq!(agg.rejected_sources, vec!["   ".to_string()]);
            }
            2 => {
                // ---- Extreme prices fail closed without panic ----
                let now = 1_000_000_000 + rng.below(1_000_000);
                let ts = now as u32;
                let n = 3 + rng.below(4) as usize;
                let mut ids = [0usize, 1, 2, 3, 4, 5, 6, 7];
                shuffle(&mut ids, &mut rng);
                let prices = [
                    1u128,
                    WAD,
                    100 * WAD,
                    1u128 << 127,
                    u128::MAX / 4,
                    u128::MAX - 1,
                    u128::MAX,
                ];
                let sigmas = [0u128, WAD, u128::MAX / 4, u128::MAX];
                let mut quotes = Vec::with_capacity(n);
                for k in 0..n {
                    let price = prices[rng.below(prices.len() as u64) as usize];
                    let sigma = sigmas[rng.below(sigmas.len() as u64) as usize];
                    quotes.push(quote(SOURCES[ids[k]], price, sigma, ts));
                }
                let opts = AggregatorOptions {
                    now_ts: now,
                    ..AggregatorOptions::default()
                };
                match aggregate_feed(0, &quotes, &opts) {
                    Ok(a) => {
                        assert_agg_equal_invariants(&a, case);
                        assert_eq!(a.used_sources + a.rejected_sources.len(), quotes.len());
                        assert!(a.p_debt_high_wad >= a.median_price_wad);
                    }
                    Err(e) => assert!(!e.to_string().is_empty()),
                }

                let mut sentinel = quotes.clone();
                assert!(aggregate_feed(FEED_ID_SENTINEL, &sentinel, &opts).is_err());
                sentinel.clear();
                assert!(aggregate_feed(0, &sentinel, &opts).is_err());
            }
            3 => {
                // ---- Option validation fails closed ----
                let now = 1_000_000_000 + rng.below(1_000_000);
                let ts = now as u32;
                let p = rand_price(&mut rng);
                let mut quotes = vec![
                    quote("a", p, 0, ts),
                    quote("b", p, 0, ts),
                    quote("c", p, 0, ts),
                ];
                let mut opts = AggregatorOptions {
                    now_ts: now,
                    ..AggregatorOptions::default()
                };
                let mut feed_id = 0u16;
                match rng.below(9) {
                    0 => feed_id = FEED_ID_SENTINEL,
                    1 => opts.max_age_sec = 86_400 * 365 + 1 + rng.below(1_000),
                    2 => opts.future_skew_sec = 86_401 + rng.below(1_000),
                    3 => {
                        opts.min_sources = if rng.below(2) == 0 {
                            0
                        } else {
                            33 + rng.below(10) as usize
                        }
                    }
                    4 => {
                        opts.min_sources = 3;
                        opts.min_inlier_sources = Some(2);
                    }
                    5 => {
                        opts.min_sources = 3;
                        opts.min_inlier_sources = Some(33);
                    }
                    6 => opts.outlier_k = 0,
                    7 => {
                        opts.now_ts = u64::MAX;
                        opts.future_skew_sec = 1 + rng.below(10);
                    }
                    _ => quotes.clear(),
                }
                let res = aggregate_feed(feed_id, &quotes, &opts);
                assert!(res.is_err(), "case={case}: invalid options accepted");
            }
            _ => {
                // ---- MAD outlier rejection + quote accounting ----
                let now = 1_000_000_000 + rng.below(1_000_000);
                let ts = now as u32;
                let honest = 3 + rng.below(2) as usize; // 3..=4
                let outliers = 1 + rng.below(2) as usize; // 1..=2
                let total = honest + outliers;
                let base = rand_price(&mut rng);
                let mut ids = [0usize, 1, 2, 3, 4, 5, 6, 7];
                shuffle(&mut ids, &mut rng);
                let mut quotes = Vec::with_capacity(total);
                let mut outlier_srcs = Vec::new();
                for k in 0..honest {
                    let noise = rng.below_u128(base / 100_000 + 1);
                    let price = if rng.below(2) == 0 {
                        base + noise
                    } else {
                        (base - noise).max(1)
                    };
                    quotes.push(quote(SOURCES[ids[k]], price, 0, ts));
                }
                for k in 0..outliers {
                    let src = SOURCES[ids[honest + k]];
                    let factor = 2 + rng.below(8) as u128;
                    quotes.push(quote(src, base.saturating_mul(factor), 0, ts));
                    outlier_srcs.push(src.to_string());
                }
                shuffle(&mut quotes, &mut rng);
                let opts = AggregatorOptions {
                    now_ts: now,
                    ..AggregatorOptions::default()
                };
                let agg = aggregate_feed(0, &quotes, &opts)
                    .unwrap_or_else(|e| panic!("case={case}: {e:?}"));
                assert_eq!(agg.used_sources, honest);
                assert_eq!(agg.rejected_sources.len(), outliers);
                assert_eq!(agg.used_sources + agg.rejected_sources.len(), total);
                for src in &outlier_srcs {
                    assert!(
                        agg.rejected_sources.contains(src),
                        "case={case}: outlier {src} was not rejected"
                    );
                }
                assert_agg_equal_invariants(&agg, case);
            }
        }
    }

    eprintln!("oracle_aggregator_staleness_future_extreme: {CASES} cases");
}

/// C14 (fixed regression) — `liquidation.rs:243-256`.
///
/// `simulate_liquidation` computes `col_age`/`loan_age` as `u64` via
/// `now_ts.saturating_sub(sample_ts as u64)` and then casts them with
/// `col_age as i64` / `loan_age as i64`. For any age > `i64::MAX` (including
/// `now_ts = i64::MAX as u64 + 1` with `sample_ts = 0`) the cast wraps to a
/// negative `i64`. `compute_conservative_oracle_band` treats `age_sec <= 0` as
/// age 0, so the oracle confidence expansion is skipped and HF is inflated
/// instead of maximally pessimistic (violating "larger age never inflates HF").
///
/// Minimal repro (fixed inputs, no RNG required):
/// - market = `default_markets()[0]` (TON/USDT, lltv 0.77, gamma 2.5e14)
/// - pool (c_total=1e9, c_shares=1e9, b_total=1e9, b_shares=1e9)
/// - pos (col_shares=1e9, debt_shares=1e9, pending_wd_col=0)
/// - col_feed (id=0, price=1e18, sigma0=1e16, sample_ts=0)
/// - loan_feed (id=1, price=1e18, sigma0=1e16, sample_ts=0)
/// - pay_amount=1e18, min_seize=0
/// - now_ts = 9223372036854775807 (i64::MAX):
///   HF = 226130936669393, p_col_low = 454018499667266023,
///   p_loan_high = 1545981500332733977
/// - now_ts = 9223372036854775808 (i64::MAX + 1):
///   HF = 754752475247524 (about 3.34x higher), p_col_low = 990000000000000000,
///   p_loan_high = 1010000000000000000
/// Expected: HF(now+1) <= HF(now) (band saturates at max expansion).
/// Suggested fix: clamp age to `i64::MAX` before casting:
/// `col_age.min(i64::MAX as u64) as i64` (same for loan_age).
///
/// C14 is fixed in production `liquidation.rs`; this regression test is active
/// and runs as part of the default suite.
#[test]
fn known_bug_liquidation_u64_age_wrap_inflates_hf() {
    let market = &default_markets()[0];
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
        owner: "0:probe".to_string(),
        col_shares: 1_000_000_000,
        sup_shares: 0,
        debt_shares: 1_000_000_000,
        pending_wd_col: 0,
        pending_wd_sup: 0,
    };
    let col = FeedSnapshot {
        feed_id: 0,
        price_wad: WAD,
        sigma0_wad: WAD / 100,
        sample_ts: 0,
    };
    let loan = FeedSnapshot {
        feed_id: 1,
        price_wad: WAD,
        sigma0_wad: WAD / 100,
        sample_ts: 0,
    };
    let now_edge = i64::MAX as u64;
    let now_wrap = now_edge + 1;
    let s_edge = simulate_liquidation(market, &pool, &pos, &col, &loan, now_edge, WAD, 0).unwrap();
    let s_wrap = simulate_liquidation(market, &pool, &pos, &col, &loan, now_wrap, WAD, 0).unwrap();
    assert_eq!(s_edge.oracle_age_sec, now_edge);
    assert_eq!(s_wrap.oracle_age_sec, now_wrap);
    eprintln!(
        "edge now={} age={} hf={} p_low={} p_high={} col_val={} debt_val={}",
        now_edge,
        s_edge.oracle_age_sec,
        s_edge.health_factor_wad,
        s_edge.p_col_low_wad,
        s_edge.p_loan_high_wad,
        s_edge.col_value_usd_wad,
        s_edge.debt_value_usd_wad
    );
    eprintln!(
        "wrap now={} age={} hf={} p_low={} p_high={} col_val={} debt_val={}",
        now_wrap,
        s_wrap.oracle_age_sec,
        s_wrap.health_factor_wad,
        s_wrap.p_col_low_wad,
        s_wrap.p_loan_high_wad,
        s_wrap.col_value_usd_wad,
        s_wrap.debt_value_usd_wad
    );
    assert!(
        s_wrap.health_factor_wad <= s_edge.health_factor_wad,
        "larger age inflated HF: edge={} wrap={}",
        s_edge.health_factor_wad,
        s_wrap.health_factor_wad
    );
}
