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
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = (3 - i) * 8;
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[start..start + 8]);
            *limb = u64::from_be_bytes(chunk);
        }
        Self(limbs)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let start = (3 - i) * 8;
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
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
        for (i, slot) in out.iter_mut().enumerate() {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            *slot = sum as u64;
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
        for (i, slot) in out.iter_mut().enumerate() {
            let diff = self.0[i] as i128 - rhs.0[i] as i128 - borrow;
            if diff < 0 {
                *slot = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                *slot = diff as u64;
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
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = (self.0[i] << 1) | carry;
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
        for (i, slot) in out.iter_mut().enumerate() {
            let a = self.0[i] as u128;
            let b = rhs.0[i] as u128 + borrow;
            if a >= b {
                *slot = (a - b) as u64;
                borrow = 0;
            } else {
                *slot = ((1u128 << 64) + a - b) as u64;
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
            let next_bit = (self.0[bit / 64] >> (bit % 64)) & 1;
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
            let next_bit = (prod[bit / 64] >> (bit % 64)) & 1;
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

    /// Exact `(self / d, self % d)` for a non-zero 64-bit divisor.
    fn div_rem_u64(self, d: u64) -> (Self, u64) {
        let d128 = u128::from(d);
        let mut q = [0u64; 4];
        let mut rem = 0u128;
        for i in (0..4).rev() {
            let cur = (rem << 64) | u128::from(self.0[i]);
            q[i] = (cur / d128) as u64;
            rem = cur % d128;
        }
        (Self(q), rem as u64)
    }

    pub fn to_hex_string(self) -> String {
        hex::encode(self.to_be_bytes())
    }

    pub fn to_decimal_string(self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        const BASE: u64 = 10_000_000_000_000_000_000;
        let mut n = self;
        let mut chunks = [0u64; 5];
        let mut count = 0usize;
        while !n.is_zero() && count < chunks.len() {
            let (q, r) = n.div_rem_u64(BASE);
            chunks[count] = r;
            count += 1;
            n = q;
        }
        if count == 0 {
            return "0".to_string();
        }
        let mut out = String::with_capacity(78);
        push_decimal_u64(&mut out, chunks[count - 1], 0);
        for i in (0..count - 1).rev() {
            push_decimal_u64(&mut out, chunks[i], 19);
        }
        out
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
        // Base-10^19 chunk assembly. Digit validation / leading-zero strip /
        // 78-digit bound were already enforced in the single pass above.
        const BASE: u64 = 10_000_000_000_000_000_000;
        let first_len = {
            let rem = significant.len() % 19;
            if rem == 0 {
                19
            } else {
                rem
            }
        };
        let mut limbs = [0u64; 4];
        let mut first_chunk = 0u64;
        for &byte in &significant[..first_len] {
            first_chunk = first_chunk * 10 + u64::from(byte - b'0');
        }
        limbs[0] = first_chunk;
        let mut idx = first_len;
        while idx < significant.len() {
            let mut chunk = 0u64;
            for &byte in &significant[idx..idx + 19] {
                chunk = chunk * 10 + u64::from(byte - b'0');
            }
            let mut carry = u128::from(chunk);
            for limb in limbs.iter_mut() {
                let t = u128::from(*limb) * u128::from(BASE) + carry;
                *limb = t as u64;
                carry = t >> 64;
            }
            if carry != 0 {
                // <=78-digit value above U256::MAX: run the legacy checked
                // digit loop to reproduce the exact overflow error message.
                return from_dec_digits_checked_legacy(significant);
            }
            idx += 19;
        }
        Ok(Self(limbs))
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
        let bytes = hexpart.as_bytes();
        let mut limbs = [0u64; 4];
        let mut idx = bytes.len();
        let mut limb = 0usize;
        while idx > 0 {
            let start = idx.saturating_sub(16);
            let mut value = 0u64;
            for &byte in &bytes[start..idx] {
                let nibble = match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    b'A'..=b'F' => byte - b'A' + 10,
                    _ => return Err(CoreError::invalid("malformed hex integer")),
                };
                value = (value << 4) | u64::from(nibble);
            }
            if limb < limbs.len() {
                limbs[limb] = value;
            }
            limb += 1;
            idx = start;
        }
        Ok(Self(limbs))
    }
}

fn push_decimal_u64(out: &mut String, mut value: u64, width: usize) {
    let mut buf = [b'0'; 20];
    let mut pos = buf.len();
    if value == 0 {
        pos -= 1;
    } else {
        while value > 0 {
            pos -= 1;
            buf[pos] = b'0' + (value % 10) as u8;
            value /= 10;
        }
    }
    let digits = buf.len() - pos;
    for _ in digits..width {
        out.push('0');
    }
    for &b in &buf[pos..] {
        out.push(b as char);
    }
}

fn from_dec_digits_checked_legacy(significant: &[u8]) -> CoreResult<U256> {
    let mut out = U256::ZERO;
    let ten = U256::from_u64(10);
    for &byte in significant {
        let d = u64::from(byte - b'0');
        out = out.checked_mul(ten)?.checked_add(U256::from_u64(d))?;
    }
    Ok(out)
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

/// Exact `a * b` for `u128` inputs as four little-endian 64-bit limbs.
#[inline]
fn mul_u128_wide(a: u128, b: u128) -> [u64; 4] {
    let a0 = a as u64;
    let a1 = (a >> 64) as u64;
    let b0 = b as u64;
    let b1 = (b >> 64) as u64;

    let p00 = (a0 as u128) * (b0 as u128);
    let r0 = p00 as u64;
    let carry0 = p00 >> 64;

    let p01 = (a0 as u128) * (b1 as u128) + carry0;
    let r1 = p01 as u64;
    let r2 = (p01 >> 64) as u64;

    let p10 = (a1 as u128) * (b0 as u128) + (r1 as u128);
    let r1 = p10 as u64;
    let carry1 = p10 >> 64;

    let p11 = (a1 as u128) * (b1 as u128) + (r2 as u128) + carry1;
    let r2 = p11 as u64;
    let r3 = (p11 >> 64) as u64;
    [r0, r1, r2, r3]
}

/// Exact division of a 256-bit little-endian product by a non-zero `u128`
/// divisor where the quotient is known to fit in `u128`
/// (`product_high_u128 < divisor`).
///
/// Uses Knuth Algorithm D on two 64-bit divisor limbs after normalization,
/// with a simple 64-bit divisor fast path.
#[inline]
fn div_rem_u256_by_u128_in_range(prod: [u64; 4], divisor: u128) -> (u128, u128) {
    if divisor <= u64::MAX as u128 {
        let d = divisor as u64;
        let d128 = u128::from(d);
        let mut rem = 0u128;
        let mut q = [0u64; 4];
        for i in (0..4).rev() {
            let cur = (rem << 64) | u128::from(prod[i]);
            q[i] = (cur / d128) as u64;
            rem = cur % d128;
        }
        return (
            (q[0] as u128) | ((q[1] as u128) << 64),
            rem,
        );
    }

    let d0 = divisor as u64;
    let d1 = (divisor >> 64) as u64;
    const B: u128 = 1u128 << 64;
    let s = d1.leading_zeros();
    let (v0, v1) = if s == 0 {
        (d0, d1)
    } else {
        (d0 << s, (d1 << s) | (d0 >> (64 - s)))
    };
    let mut u = if s == 0 {
        [prod[0], prod[1], prod[2], prod[3]]
    } else {
        [
            prod[0] << s,
            (prod[1] << s) | (prod[0] >> (64 - s)),
            (prod[2] << s) | (prod[1] >> (64 - s)),
            (prod[3] << s) | (prod[2] >> (64 - s)),
        ]
    };
    let mut q = [0u64; 2];
    for j in (0..2).rev() {
        let numerator = (u128::from(u[j + 2]) << 64) | u128::from(u[j + 1]);
        let mut qhat = numerator / u128::from(v1);
        let mut rhat = numerator % u128::from(v1);
        loop {
            if qhat >= B
                || qhat * u128::from(v0) > (rhat << 64) + u128::from(u[j])
            {
                qhat -= 1;
                rhat += u128::from(v1);
                if rhat >= B {
                    break;
                }
            } else {
                break;
            }
        }

        let qd = qhat as u64;
        let p0 = u128::from(qd) * u128::from(v0);
        let p1 = u128::from(qd) * u128::from(v1);
        let m0 = p0 as u64;
        let mid = (p0 >> 64) + (p1 & 0xFFFF_FFFF_FFFF_FFFFu128);
        let m1 = mid as u64;
        let m2 = ((p1 >> 64) + (mid >> 64)) as u64;

        let (a0, b0) = u[j].overflowing_sub(m0);
        let (a1, b1) = u[j + 1].overflowing_sub(m1);
        let (a1, b2) = a1.overflowing_sub(b0 as u64);
        let borrow1 = b1 || b2;
        let (a2, b3) = u[j + 2].overflowing_sub(m2);
        let (a2, b4) = a2.overflowing_sub(borrow1 as u64);
        u[j] = a0;
        u[j + 1] = a1;
        u[j + 2] = a2;
        if b3 || b4 {
            qhat -= 1;
            let (s0, c0) = u[j].overflowing_add(v0);
            let (s1, c1) = u[j + 1].overflowing_add(v1);
            let (s1, c2) = s1.overflowing_add(c0 as u64);
            let (s2, _) = u[j + 2].overflowing_add((c1 || c2) as u64);
            u[j] = s0;
            u[j + 1] = s1;
            u[j + 2] = s2;
        }
        q[j] = qhat as u64;
    }

    let normalized_rem = u128::from(u[0]) | (u128::from(u[1]) << 64);
    let rem = if s == 0 {
        normalized_rem
    } else {
        normalized_rem >> s
    };
    let quot = u128::from(q[0]) | (u128::from(q[1]) << 64);
    (quot, rem)
}

fn mul_div_floor_u128_slow(a: u128, b: u128, c: u128) -> CoreResult<u128> {
    let prod = U256::from_u128(a).checked_mul(U256::from_u128(b))?;
    let (q, _) = prod.div_rem(U256::from_u128(c))?;
    q.to_u128()
}

fn mul_div_ceil_u128_slow(a: u128, b: u128, c: u128) -> CoreResult<u128> {
    let prod = U256::from_u128(a).checked_mul(U256::from_u128(b))?;
    let (mut q, r) = prod.div_rem(U256::from_u128(c))?;
    if !r.is_zero() {
        q = q.checked_add(U256::ONE)?;
    }
    q.to_u128()
}

/// `floor(a * b / c)` for `u128` inputs with exact 256-bit intermediate.
pub fn mul_div_floor_u128(a: u128, b: u128, c: u128) -> CoreResult<u128> {
    if c == 0 {
        return Err(CoreError::math("mul_div_floor division by zero"));
    }
    if a == 0 || b == 0 {
        return Ok(0);
    }
    if let Some(prod) = a.checked_mul(b) {
        return Ok(prod / c);
    }
    let prod = mul_u128_wide(a, b);
    let high = (u128::from(prod[3]) << 64) | u128::from(prod[2]);
    if high >= c {
        return mul_div_floor_u128_slow(a, b, c);
    }
    let (q, _) = div_rem_u256_by_u128_in_range(prod, c);
    Ok(q)
}

/// `ceil(a * b / c)` for `u128` inputs with exact 256-bit intermediate.
pub fn mul_div_ceil_u128(a: u128, b: u128, c: u128) -> CoreResult<u128> {
    if c == 0 {
        return Err(CoreError::math("mul_div_ceil division by zero"));
    }
    if a == 0 || b == 0 {
        return Ok(0);
    }
    if let Some(prod) = a.checked_mul(b) {
        let q = prod / c;
        if prod % c == 0 {
            return Ok(q);
        }
        if let Some(q1) = q.checked_add(1) {
            return Ok(q1);
        }
    }
    let prod = mul_u128_wide(a, b);
    let high = (u128::from(prod[3]) << 64) | u128::from(prod[2]);
    if high >= c {
        return mul_div_ceil_u128_slow(a, b, c);
    }
    let (q, r) = div_rem_u256_by_u128_in_range(prod, c);
    if r == 0 {
        return Ok(q);
    }
    match q.checked_add(1) {
        Some(q1) => Ok(q1),
        None => mul_div_ceil_u128_slow(a, b, c),
    }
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
    fn u128_mul_div_fast_paths_match_wide_reference() {
        fn floor_ref(a: u128, b: u128, c: u128) -> CoreResult<u128> {
            if c == 0 {
                return Err(CoreError::math("mul_div_floor division by zero"));
            }
            if a == 0 || b == 0 {
                return Ok(0);
            }
            if let Some(prod) = a.checked_mul(b) {
                return Ok(prod / c);
            }
            let prod = U256::from_u128(a).checked_mul(U256::from_u128(b))?;
            let (q, _) = prod.div_rem(U256::from_u128(c))?;
            q.to_u128()
        }
        fn ceil_ref(a: u128, b: u128, c: u128) -> CoreResult<u128> {
            if c == 0 {
                return Err(CoreError::math("mul_div_ceil division by zero"));
            }
            if a == 0 || b == 0 {
                return Ok(0);
            }
            if let Some(prod) = a.checked_mul(b) {
                let q = prod / c;
                if prod % c == 0 {
                    return Ok(q);
                }
                if let Some(q1) = q.checked_add(1) {
                    return Ok(q1);
                }
            }
            let prod = U256::from_u128(a).checked_mul(U256::from_u128(b))?;
            let (mut q, r) = prod.div_rem(U256::from_u128(c))?;
            if !r.is_zero() {
                q = q.checked_add(U256::ONE)?;
            }
            q.to_u128()
        }
        fn check(a: u128, b: u128, c: u128) {
            match (mul_div_floor_u128(a, b, c), floor_ref(a, b, c)) {
                (Ok(x), Ok(y)) => assert_eq!(x, y, "floor {a} * {b} / {c}"),
                (Err(x), Err(y)) => assert_eq!(x, y, "floor err {a} * {b} / {c}"),
                (x, y) => assert_eq!(format!("{x:?}"), format!("{y:?}"), "floor {a} * {b} / {c}"),
            }
            match (mul_div_ceil_u128(a, b, c), ceil_ref(a, b, c)) {
                (Ok(x), Ok(y)) => assert_eq!(x, y, "ceil {a} * {b} / {c}"),
                (Err(x), Err(y)) => assert_eq!(x, y, "ceil err {a} * {b} / {c}"),
                (x, y) => assert_eq!(format!("{x:?}"), format!("{y:?}"), "ceil {a} * {b} / {c}"),
            }
        }

        let edges = [
            0u128,
            1,
            2,
            3,
            u64::MAX as u128,
            u64::MAX as u128 + 1,
            1u128 << 64,
            1u128 << 127,
            1u128 << 127 | 1,
            u128::MAX - 1,
            u128::MAX,
        ];
        for &a in &edges {
            for &b in &edges {
                for &c in &edges {
                    check(a, b, c);
                }
            }
        }

        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let hi = (state as u128) << 64;
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            hi | state as u128
        };
        for _ in 0..4000 {
            let a = next();
            let b = next();
            let c = next();
            check(a, b, c);
            // Exercise short divisors and exact-normalization boundaries.
            check(a, b, 1 + (c % u128::from(u64::MAX)));
            let shift = (c % 127) as u32;
            check(a >> shift, b >> (shift % 64), 1 + (c >> (shift % 125)));
        }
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
