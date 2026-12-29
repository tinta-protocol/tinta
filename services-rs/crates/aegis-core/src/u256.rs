//! Exact unsigned 256-bit integer arithmetic used to reproduce TVM 257-bit
//! integer math without floating-point or `u128` intermediate overflow.

use std::cmp::Ordering;
use std::fmt;

use crate::error::{CoreError, CoreResult};

/// Little-endian 64-bit limbs: `limbs[0]` is the least significant.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX; 4]);

    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let start = (3 - i) * 8;
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[start..start + 8]);
            limbs[i] = u64::from_be_bytes(chunk);
        }
        Self(limbs)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let start = (3 - i) * 8;
            out[start..start + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    pub fn from_be_slice(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() != 32 {
            return Err(CoreError::invalid(format!(
                "expected 32-byte big-endian integer, got {} bytes",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        Ok(Self::from_be_bytes(arr))
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn low_u64(self) -> u64 {
        self.0[0]
    }

    pub fn to_u64(self) -> CoreResult<u64> {
        if self.0[1] != 0 || self.0[2] != 0 || self.0[3] != 0 {
            return Err(CoreError::overflow(format!(
                "value {} does not fit in u64",
                self
            )));
        }
        Ok(self.0[0])
    }

    pub fn to_u128(self) -> CoreResult<u128> {
        if self.0[2] != 0 || self.0[3] != 0 {
            return Err(CoreError::overflow(format!(
                "value {} does not fit in u128",
                self
            )));
        }
        Ok((self.0[0] as u128) | ((self.0[1] as u128) << 64))
    }

    pub fn checked_add(self, rhs: Self) -> CoreResult<Self> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry != 0 {
            return Err(CoreError::overflow("U256 addition overflow"));
        }
        Ok(Self(out))
    }

    pub fn checked_sub(self, rhs: Self) -> CoreResult<Self> {
        if self < rhs {
            return Err(CoreError::overflow("U256 subtraction underflow"));
        }
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let diff = self.0[i] as i128 - rhs.0[i] as i128 - borrow;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = diff as u64;
                borrow = 0;
            }
        }
        Ok(Self(out))
    }

    pub fn checked_mul(self, rhs: Self) -> CoreResult<Self> {
        let mut tmp = [0u64; 8];
        for i in 0..4 {
            if self.0[i] == 0 {
                continue;
            }
            let mut carry: u128 = 0;
            for j in 0..4 {
                let t = (self.0[i] as u128) * (rhs.0[j] as u128) + (tmp[i + j] as u128) + carry;
                tmp[i + j] = t as u64;
                carry = t >> 64;
            }
            let mut k = i + 4;
            while carry != 0 && k < 8 {
                let t = tmp[k] as u128 + carry;
                tmp[k] = t as u64;
                carry = t >> 64;
                k += 1;
            }
            if carry != 0 {
                return Err(CoreError::overflow("U256 multiplication overflow"));
            }
        }
        if tmp[4] != 0 || tmp[5] != 0 || tmp[6] != 0 || tmp[7] != 0 {
            return Err(CoreError::overflow("U256 multiplication overflow"));
        }
        Ok(Self([tmp[0], tmp[1], tmp[2], tmp[3]]))
    }

    fn shl1_wrapping(self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            out[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        Self(out)
    }

    fn bitor_bit(self, bit: u64) -> Self {
        let mut out = self;
        out.0[0] |= bit & 1;
        out
    }

    fn wrapping_sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let a = self.0[i] as u128;
            let b = rhs.0[i] as u128 + borrow;
            if a >= b {
                out[i] = (a - b) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        Self(out)
    }

    /// Returns `(quotient, remainder)` using exact binary long division.
    pub fn div_rem(self, rhs: Self) -> CoreResult<(Self, Self)> {
        if rhs.is_zero() {
            return Err(CoreError::math("division by zero"));
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for bit in (0..256).rev() {
            let next_bit = ((self.0[bit / 64] >> (bit % 64)) & 1) as u64;
            let overflow = (r.0[3] >> 63) != 0;
            r = r.shl1_wrapping().bitor_bit(next_bit);
            if overflow || r >= rhs {
                // When overflow occurred the true remainder is 2^256 + r_mod,
                // which is always > rhs; wrapping subtraction yields the exact
                // remainder because the true result is < rhs < 2^256.
                r = r.wrapping_sub(rhs);
                let limb = bit / 64;
                q.0[limb] |= 1u64 << (bit % 64);
            }
        }
        Ok((q, r))
    }

    pub fn bit_len(self) -> u32 {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    /// Exact 512-bit schoolbook product (`self * rhs`), low limb first.
    fn mul_512(self, rhs: Self) -> [u64; 8] {
        let mut tmp = [0u64; 8];
        for i in 0..4 {
            if self.0[i] == 0 {
                continue;
            }
            let mut carry: u128 = 0;
            for j in 0..4 {
                let t = (self.0[i] as u128) * (rhs.0[j] as u128)
                    + (tmp[i + j] as u128)
                    + carry;
                tmp[i + j] = t as u64;
                carry = t >> 64;
            }
            let mut k = i + 4;
            while carry != 0 && k < 8 {
                let t = tmp[k] as u128 + carry;
                tmp[k] = t as u64;
                carry = t >> 64;
                k += 1;
            }
        }
        tmp
    }

    /// Exact binary long division of a 512-bit product by a 256-bit divisor.
    /// Returns an overflow error when the quotient does not fit in 256 bits
    /// (matching TVM `MULDIV` behavior for quotient overflow).
    fn div_rem_512_by_256(prod: [u64; 8], divisor: Self) -> CoreResult<(Self, Self)> {
        if divisor.is_zero() {
            return Err(CoreError::math("U256 mul_div_floor division by zero"));
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for bit in (0..512).rev() {
            let next_bit = ((prod[bit / 64] >> (bit % 64)) & 1) as u64;
            let overflow = (r.0[3] >> 63) != 0;
            r = r.shl1_wrapping().bitor_bit(next_bit);
            if overflow || r >= divisor {
                r = r.wrapping_sub(divisor);
                if bit >= 256 {
                    return Err(CoreError::overflow(
                        "U256 mul_div_floor quotient overflow",
                    ));
                }
                let limb = bit / 64;
                q.0[limb] |= 1u64 << (bit % 64);
            }
        }
        Ok((q, r))
    }

    /// Exact `floor(a * b / c)` for 256-bit values using a true 512-bit
    /// intermediate product (matches TVM `MULDIV`; no false overflow when
    /// `a * b >= 2^256` but the quotient fits in `U256`).
    pub fn mul_div_floor(self, b: Self, c: Self) -> CoreResult<Self> {
        if c.is_zero() {
            return Err(CoreError::math("U256 mul_div_floor division by zero"));
        }
        let prod = self.mul_512(b);
        let (q, _) = Self::div_rem_512_by_256(prod, c)?;
        Ok(q)
    }

    /// Exact `floor(self / 2)`.
    pub fn shr1(self) -> Self {
        Self([
            (self.0[0] >> 1) | ((self.0[1] & 1) << 63),
            (self.0[1] >> 1) | ((self.0[2] & 1) << 63),
            (self.0[2] >> 1) | ((self.0[3] & 1) << 63),
            self.0[3] >> 1,
        ])
    }

    pub fn to_hex_string(self) -> String {
        hex::encode(self.to_be_bytes())
    }

    pub fn to_decimal_string(self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut n = self;
        let mut digits = Vec::new();
        let ten = Self::from_u64(10);
        while !n.is_zero() {
            let Ok((q, r)) = n.div_rem(ten) else {
                break;
            };
            digits.push((b'0' + r.low_u64() as u8) as char);
            n = q;
        }
        digits.iter().rev().collect()
    }

    pub fn from_dec_str(s: &str) -> CoreResult<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(CoreError::invalid("empty integer"));
        }
        let bytes = trimmed.as_bytes();
        // Single validation pass: reject non-ASCII digits, strip leading zeros,
        // and bound the significant decimal length before touching bignum math.
        // U256::MAX has 78 decimal digits; anything longer is guaranteed to
        // overflow and must not drive per-digit arithmetic (e.g. multi-MB
        // "000...0" inputs).
        let mut first_nonzero: Option<usize> = None;
        for (idx, &byte) in bytes.iter().enumerate() {
            if !byte.is_ascii_digit() {
                return Err(CoreError::invalid("malformed decimal integer"));
            }
            if first_nonzero.is_none() && byte != b'0' {
                first_nonzero = Some(idx);
            }
        }
        let Some(start) = first_nonzero else {
            return Ok(Self::ZERO);
        };
        let significant = &bytes[start..];
        if significant.len() > 78 {
            return Err(CoreError::overflow(
                "decimal integer exceeds 78 significant digits (U256 max)",
            ));
        }
        let mut out = Self::ZERO;
        let ten = Self::from_u64(10);
        for &byte in significant {
            let d = u64::from(byte - b'0');
            out = out.checked_mul(ten)?.checked_add(Self::from_u64(d))?;
        }
        Ok(out)
    }

    pub fn from_hex_str(s: &str) -> CoreResult<Self> {
        let trimmed = s.trim();
        let hexpart = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if hexpart.is_empty() || hexpart.len() > 64 {
            return Err(CoreError::invalid("malformed hex integer"));
        }
        let mut out = Self::ZERO;
        let sixteen = Self::from_u64(16);
        for ch in hexpart.chars() {
            let d = ch
                .to_digit(16)
                .ok_or_else(|| CoreError::invalid("malformed hex integer"))?;
            out = out
                .checked_mul(sixteen)?
                .checked_add(Self::from_u64(d as u64))?;
        }
        Ok(out)
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "U256({})", self.to_decimal_string())
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_decimal_string())
    }
}

/// `floor(a * b / c)` for `u128` inputs with exact 256-bit intermediate.
pub fn mul_div_floor_u128(a: u128, b: u128, c: u128) -> CoreResult<u128> {
    if c == 0 {
        return Err(CoreError::math("mul_div_floor division by zero"));
    }
    let prod = U256::from_u128(a).checked_mul(U256::from_u128(b))?;
    let (q, _) = prod.div_rem(U256::from_u128(c))?;
    q.to_u128()
}

/// `ceil(a * b / c)` for `u128` inputs with exact 256-bit intermediate.
pub fn mul_div_ceil_u128(a: u128, b: u128, c: u128) -> CoreResult<u128> {
    if c == 0 {
        return Err(CoreError::math("mul_div_ceil division by zero"));
    }
    if a == 0 || b == 0 {
        return Ok(0);
    }
    let prod = U256::from_u128(a).checked_mul(U256::from_u128(b))?;
    let (mut q, r) = prod.div_rem(U256::from_u128(c))?;
    if !r.is_zero() {
        q = q.checked_add(U256::ONE)?;
    }
    q.to_u128()
}

/// `floor(a * b * c / d)` with exact 256-bit intermediate (saturating result
/// is returned as an error when it does not fit in `u128`).
pub fn mul3_div_floor_u128(a: u128, b: u128, c: u128, d: u128) -> CoreResult<u128> {
    if d == 0 {
        return Err(CoreError::math("mul3_div_floor division by zero"));
    }
    let prod = U256::from_u128(a)
        .checked_mul(U256::from_u128(b))?
        .checked_mul(U256::from_u128(c))?;
    let (q, _) = prod.div_rem(U256::from_u128(d))?;
    q.to_u128()
}

/// `floor(a * b / c)` where `a` is `u128` and `b`/`c` may exceed `u128`.
/// Uses a true 512-bit product and returns `None` when the quotient does not
/// fit in `u128` (including quotient overflow beyond 256 bits).
pub fn mul_div_floor_wide(a: u128, b: U256, c: U256) -> CoreResult<Option<u128>> {
    if c.is_zero() {
        return Err(CoreError::math("mul_div_floor_wide division by zero"));
    }
    let prod = U256::from_u128(a).mul_512(b);
    let (q, _) = match U256::div_rem_512_by_256(prod, c) {
        Ok(v) => v,
        Err(CoreError::Overflow(_)) => return Ok(None),
        Err(err) => return Err(err),
    };
    match q.to_u128() {
        Ok(v) => Ok(Some(v)),
        Err(_) => Ok(None),
    }
}

/// Clamp helper matching Tolk `clampInt`.
pub fn clamp_u128(x: u128, lo: u128, hi: u128) -> u128 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u256_roundtrips_be_bytes_and_decimal() {
        let v = U256::from_u128(u128::MAX);
        let bytes = v.to_be_bytes();
        assert_eq!(U256::from_be_bytes(bytes), v);
        assert_eq!(v.to_decimal_string(), u128::MAX.to_string());
        assert_eq!(U256::from_dec_str(&u128::MAX.to_string()).unwrap(), v);
        let max = U256::MAX;
        assert_eq!(max.to_decimal_string().len(), 78);
        assert_eq!(U256::from_dec_str(&max.to_decimal_string()).unwrap(), max);
        assert_eq!(max.to_hex_string().len(), 64);
        assert_eq!(U256::from_hex_str(&max.to_hex_string()).unwrap(), max);
    }

    #[test]
    fn from_dec_str_rejects_overflow_and_handles_100k_leading_zeros_fast() {
        let zeros = "0".repeat(100_000);
        let input = format!("{zeros}42");
        let start = std::time::Instant::now();
        assert_eq!(U256::from_dec_str(&input).unwrap(), U256::from_u64(42));
        assert_eq!(U256::from_dec_str(&zeros).unwrap(), U256::ZERO);
        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "100k leading zeros took too long: {:?}",
            start.elapsed()
        );

        // Significant digits beyond U256's 78-digit bound reject early even
        // with a huge leading-zero prefix.
        let mut too_long = zeros.clone();
        too_long.push_str(&"9".repeat(79));
        let start = std::time::Instant::now();
        assert!(U256::from_dec_str(&too_long).is_err());
        assert!(start.elapsed() < std::time::Duration::from_millis(500));

        // Leading zeros do not count against the 78 significant digit bound.
        let max_with_zeros = format!("{zeros}{}", U256::MAX.to_decimal_string());
        assert_eq!(U256::from_dec_str(&max_with_zeros).unwrap(), U256::MAX);
        assert!(U256::from_dec_str("12a").is_err());
        assert!(U256::from_dec_str("-1").is_err());
        assert!(U256::from_dec_str("  ").is_err());
    }

    #[test]
    fn u256_div_rem_matches_u128_and_large_values() {
        for &(a, b) in &[
            (0u128, 1u128),
            (1, 2),
            (u128::MAX, 1),
            (u128::MAX, 7),
            (u128::MAX, u128::MAX),
            (123456789012345678901234567890u128, 987654321u128),
        ] {
            let (q, r) = U256::from_u128(a).div_rem(U256::from_u128(b)).unwrap();
            assert_eq!(q.to_u128().unwrap(), a / b);
            assert_eq!(r.to_u128().unwrap(), a % b);
        }
        // 2^255 / 2^128 = 2^127
        let big = U256([0, 0, 0, 1u64 << 63]);
        let divisor = U256([0, 0, 1, 0]); // 2^128
        let (q, r) = big.div_rem(divisor).unwrap();
        assert_eq!(q.to_u128().unwrap(), 1u128 << 127);
        assert!(r.is_zero());
        // (2^256 - 1) / (2^128 - 1) = 2^128 + 1, remainder 0
        let (q, r) = U256::MAX.div_rem(U256::from_u128(u128::MAX)).unwrap();
        assert_eq!(r, U256::ZERO);
        assert_eq!(
            q,
            U256::from_u128(u128::MAX)
                .checked_add(U256::from_u64(2))
                .unwrap()
        );
        // max / 1 = max
        let (q, r) = U256::MAX.div_rem(U256::ONE).unwrap();
        assert_eq!(q, U256::MAX);
        assert_eq!(r, U256::ZERO);
        // divisor > dividend
        let (q, r) = U256::from_u64(5).div_rem(U256::from_u64(9)).unwrap();
        assert_eq!(q, U256::ZERO);
        assert_eq!(r, U256::from_u64(5));
        // high-bit divisor path
        let a = U256::MAX;
        let b = U256([0, 0, 0, 1u64 << 63]); // 2^255
        let (q, r) = a.div_rem(b).unwrap();
        assert_eq!(q, U256::from_u64(1));
        assert_eq!(r, b.checked_sub(U256::ONE).unwrap());
    }

    #[test]
    fn mul_div_helpers_use_exact_256bit_intermediate() {
        assert_eq!(
            mul_div_floor_u128(u128::MAX, u128::MAX, u128::MAX).unwrap(),
            u128::MAX
        );
        // (2^127 * 2) / 2 = 2^127
        assert_eq!(
            mul_div_floor_u128(1u128 << 127, 2, 2).unwrap(),
            1u128 << 127
        );
        assert_eq!(mul_div_ceil_u128(1, 1, 3).unwrap(), 1);
        assert_eq!(mul_div_ceil_u128(0, 5, 3).unwrap(), 0);
        assert_eq!(
            mul_div_floor_u128(10, 10, 0).unwrap_err().to_string(),
            "math error: mul_div_floor division by zero"
        );
        assert!(mul_div_floor_u128(u128::MAX, u128::MAX, 1).is_err());
        assert_eq!(
            mul3_div_floor_u128(1_000_000_000_000_000_000, 1_000_000_000, 60, 31_557_600).unwrap(),
            ((1_000_000_000_000_000_000u128 * 1_000_000_000u128 * 60u128) / 31_557_600u128)
        );
    }

    #[test]
    fn u256_arithmetic_overflow_is_checked() {
        assert!(U256::MAX.checked_add(U256::ONE).is_err());
        assert!(U256::ZERO.checked_sub(U256::ONE).is_err());
        assert!(U256::MAX.checked_mul(U256::from_u64(2)).is_err());
        assert!(U256::MAX.div_rem(U256::ZERO).is_err());
    }

    #[test]
    fn mul_div_floor_uses_true_512bit_product_without_false_overflow() {
        // Product is ~2^512 (> 2^256) but quotient fits in U256.
        assert_eq!(
            U256::MAX.mul_div_floor(U256::MAX, U256::MAX).unwrap(),
            U256::MAX
        );
        // (2^256 - 1) * 2 / 2 = 2^256 - 1.
        assert_eq!(
            U256::MAX
                .mul_div_floor(U256::from_u64(2), U256::from_u64(2))
                .unwrap(),
            U256::MAX
        );
        // Boundary quotient that fits vs overflows U256.
        let max = U256::MAX;
        let half = U256([0, 0, 0, 1u64 << 63]); // 2^255
        // max * max / max = max; max * (max-1) / max = max-1 exactly.
        let max_minus_1 = max.checked_sub(U256::ONE).unwrap();
        assert_eq!(
            max.mul_div_floor(max_minus_1, max).unwrap(),
            max_minus_1
        );
        // (2^256-1)^2 / 2 > U256::MAX => quotient overflow.
        assert!(max.mul_div_floor(max, U256::from_u64(2)).is_err());
        // High-bit cancellation: 2^255 * 2 / 2^255 = 2.
        assert_eq!(
            half.mul_div_floor(U256::from_u64(2), half).unwrap(),
            U256::from_u64(2)
        );
        // (2^200 * 2^200) / 2^200 = 2^200 with product > 2^256.
        let pow2_200 = U256([0, 0, 0, 1u64 << 8]);
        assert_eq!(
            pow2_200.mul_div_floor(pow2_200, pow2_200).unwrap(),
            pow2_200
        );
        // Quotient overflow is still rejected: max * max / 1.
        assert!(max.mul_div_floor(max, U256::ONE).is_err());
        // Quotient > U256::MAX: max * half / 1 overflows.
        assert!(max.mul_div_floor(half, U256::ONE).is_err());

        // Wide helper handles 512-bit product even when product >= 2^256.
        assert_eq!(
            mul_div_floor_wide(u128::MAX, U256::MAX, U256::MAX).unwrap(),
            Some(u128::MAX)
        );
        // Quotient fits U256 but not u128 => None.
        assert_eq!(
            mul_div_floor_wide(u128::MAX, U256::from_u64(2), U256::ONE).unwrap(),
            None
        );
        // Quotient exceeds U256 => None.
        assert_eq!(
            mul_div_floor_wide(u128::MAX, U256::MAX, U256::ONE).unwrap(),
            None
        );
    }
}
