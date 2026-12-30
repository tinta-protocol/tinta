//! TON address parsing, CRC16 validation and strict Basechain (`wc = 0`)
//! canonicalization (`T-08`). Masterchain (`-1`), anycast and malformed
//! addresses are rejected wherever Basechain-only is required.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use std::fmt;

use crate::error::{CoreError, CoreResult};

pub type Hash32 = [u8; 32];

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn starts_with_ascii_case_insensitive(haystack: &str, prefix: &str) -> bool {
    let hay = haystack.as_bytes();
    let pre = prefix.as_bytes();
    hay.len() >= pre.len() && hay[..pre.len()].eq_ignore_ascii_case(pre)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TonAddress {
    pub workchain: i8,
    pub hash: Hash32,
}

impl TonAddress {
    pub fn new(workchain: i8, hash: Hash32) -> Self {
        Self { workchain, hash }
    }

    pub fn zero() -> Self {
        Self {
            workchain: 0,
            hash: [0u8; 32],
        }
    }

    pub fn is_basechain(&self) -> bool {
        self.workchain == 0
    }

    /// Parses raw (`wc:hex64`) or user-friendly (48-char base64url) TON
    /// addresses. Rejects embedded credentials, control characters, malformed
    /// hex/base64, bad CRC16, unknown flags and anycast/var address prefixes.
    pub fn parse(input: &str) -> CoreResult<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Address("empty TON address".to_string()));
        }
        if trimmed.len() > 128 {
            return Err(CoreError::Address(
                "TON address exceeds 128 chars".to_string(),
            ));
        }
        let trimmed_bytes = trimmed.as_bytes();
        let ascii_ws_or_ctl = trimmed_bytes
            .iter()
            .any(|&byte| byte.is_ascii_control() || byte == b' ');
        if ascii_ws_or_ctl
            || (!trimmed.is_ascii()
                && trimmed.chars().any(|c| c.is_control() || c.is_whitespace()))
        {
            return Err(CoreError::Address(
                "TON address contains whitespace/control characters".to_string(),
            ));
        }
        if ["anycast:", "addr_", "ton://", "mc:"]
            .iter()
            .any(|prefix| starts_with_ascii_case_insensitive(trimmed, prefix))
        {
            return Err(CoreError::Address(
                "unsupported or anycast TON address encoding".to_string(),
            ));
        }

        // Raw form: wc:hex64
        if let Some((wc_part, hash_part)) = trimmed.split_once(':') {
            if hash_part.len() != 64 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(CoreError::Address(
                    "raw TON address must be <wc>:<64 hex chars>".to_string(),
                ));
            }
            if wc_part.is_empty()
                || !wc_part
                    .bytes()
                    .enumerate()
                    .all(|(i, b)| b.is_ascii_digit() || (i == 0 && b == b'-'))
            {
                return Err(CoreError::Address("invalid raw workchain".to_string()));
            }
            let wc: i16 = wc_part
                .parse()
                .map_err(|_| CoreError::Address("invalid raw workchain".to_string()))?;
            if !(-128..=127).contains(&wc) {
                return Err(CoreError::Address(
                    "workchain out of int8 range".to_string(),
                ));
            }
            let mut hash = [0u8; 32];
            for (slot, pair) in hash
                .iter_mut()
                .zip(hash_part.as_bytes().as_chunks::<2>().0)
            {
                let hi = hex_nibble(pair[0])
                    .ok_or_else(|| CoreError::Address("invalid raw address hash".to_string()))?;
                let lo = hex_nibble(pair[1])
                    .ok_or_else(|| CoreError::Address("invalid raw address hash".to_string()))?;
                *slot = (hi << 4) | lo;
            }
            return Ok(Self {
                workchain: wc as i8,
                hash,
            });
        }

        // User-friendly form: exactly 48 base64/base64url chars => 36 bytes.
        if trimmed.len() != 48 {
            return Err(CoreError::Address(
                "TON address must be raw wc:hex64 or 48-char friendly form".to_string(),
            ));
        }
        let mut normalized = [0u8; 48];
        for (dst, &src) in normalized.iter_mut().zip(trimmed_bytes) {
            *dst = match src {
                b'-' => b'+',
                b'_' => b'/',
                other => other,
            };
        }
        let mut raw = [0u8; 36];
        let decoded_len = base64::engine::general_purpose::STANDARD
            .decode_slice(&normalized[..], &mut raw)
            .map_err(|_| CoreError::Address("malformed base64 TON address".to_string()))?;
        if decoded_len != 36 {
            return Err(CoreError::Address(format!(
                "friendly TON address must decode to 36 bytes, got {}",
                decoded_len
            )));
        }
        let expected_crc = crc16_ccitt(&raw[..34]);
        let actual_crc = u16::from_be_bytes([raw[34], raw[35]]);
        if expected_crc != actual_crc {
            return Err(CoreError::Address(
                "friendly TON address CRC16 mismatch".to_string(),
            ));
        }
        let tag = raw[0];
        let low_tag = tag & 0x7f;
        if low_tag != 0x11 && low_tag != 0x51 {
            return Err(CoreError::Address(
                "unsupported TON address tag (anycast/var not allowed)".to_string(),
            ));
        }
        let wc = raw[1] as i8;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&raw[2..34]);
        Ok(Self {
            workchain: wc,
            hash,
        })
    }

    /// Parses and requires Basechain (`wc = 0`), rejecting masterchain (`-1`)
    /// and every other workchain.
    pub fn parse_basechain(input: &str) -> CoreResult<Self> {
        let addr = Self::parse(input)?;
        if !addr.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                addr.workchain
            )));
        }
        Ok(addr)
    }

    /// Canonical raw string `<wc>:<lowercase 64-hex>`.
    pub fn to_raw_string(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(66);
        if self.workchain == 0 {
            out.push('0');
        } else {
            let _ = write!(out, "{}", self.workchain);
        }
        out.push(':');
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for &byte in &self.hash {
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        out
    }

    /// Canonical Basechain raw string; errors for non-Basechain addresses.
    pub fn to_basechain_raw(&self) -> CoreResult<String> {
        if !self.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                self.workchain
            )));
        }
        Ok(self.to_raw_string())
    }

    /// Encodes the 36-byte user-friendly representation.
    pub fn to_friendly(&self, bounceable: bool, testnet: bool) -> String {
        let mut tag = if bounceable { 0x11u8 } else { 0x51u8 };
        if testnet {
            tag |= 0x80;
        }
        let mut buf = [0u8; 36];
        buf[0] = tag;
        buf[1] = self.workchain as u8;
        buf[2..34].copy_from_slice(&self.hash);
        let crc = crc16_ccitt(&buf[..34]);
        buf[34..36].copy_from_slice(&crc.to_be_bytes());
        URL_SAFE_NO_PAD.encode(buf)
    }

    pub fn to_hex_hash(&self) -> String {
        hex::encode(self.hash)
    }
}

impl fmt::Debug for TonAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TonAddress({})", self.to_raw_string())
    }
}

impl fmt::Display for TonAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_raw_string())
    }
}

/// CRC16-CCITT (XModem style, poly 0x1021, init 0) used by TON friendly addresses.
pub fn crc16_ccitt(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in bytes {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Canonicalizes an address to raw `<wc>:<hex>` (without enforcing Basechain).
pub fn canonicalize_owner(owner: &str) -> CoreResult<String> {
    Ok(TonAddress::parse(owner)?.to_raw_string())
}

/// Strict Basechain (`wc = 0`) canonicalization used for dedup keys, payload
/// owners and indexer lookups (`T-08`).
pub fn canonicalize_basechain(owner: &str) -> CoreResult<String> {
    let bytes = owner.as_bytes();
    if bytes.len() == 66
        && bytes[0] == b'0'
        && bytes[1] == b':'
        && bytes[2..]
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Ok(owner.to_string());
    }
    Ok(TonAddress::parse_basechain(owner)?.to_raw_string())
}

/// Alias for `canonicalize_basechain` used by policy/indexer callers.
pub fn canonicalize_basechain_owner(owner: &str) -> CoreResult<String> {
    canonicalize_basechain(owner)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TON_MAINNET_ZERO: &str = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
    const USDT_MAINNET: &str = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
    const TSTON_MAINNET: &str = "EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav";

    #[test]
    fn parses_known_mainnet_friendly_addresses_to_basechain_raw() {
        let zero = TonAddress::parse_basechain(TON_MAINNET_ZERO).unwrap();
        assert_eq!(
            zero.to_raw_string(),
            "0:0000000000000000000000000000000000000000000000000000000000000000"
        );
        let usdt = TonAddress::parse_basechain(USDT_MAINNET).unwrap();
        assert_eq!(usdt.workchain, 0);
        assert_eq!(usdt.to_raw_string().len(), 66);
        let tston = TonAddress::parse_basechain(TSTON_MAINNET).unwrap();
        assert_eq!(tston.workchain, 0);
        // Roundtrip friendly encoding.
        assert_eq!(usdt.to_friendly(true, false), USDT_MAINNET);
        assert_eq!(tston.to_friendly(true, false), TSTON_MAINNET);
        let non_bounce = usdt.to_friendly(false, false);
        assert_eq!(TonAddress::parse(&non_bounce).unwrap(), usdt);
        let testnet = usdt.to_friendly(true, true);
        assert_eq!(TonAddress::parse(&testnet).unwrap(), usdt);
    }

    #[test]
    fn raw_and_friendly_forms_share_canonical_key() {
        let raw = "0:C1B8E9FF4A5C8C19C6F94A5A4A8B2C1D3E4F5061728394A5B6C7D8E9F0A1B2C3";
        let a = TonAddress::parse(raw).unwrap();
        let friendly = a.to_friendly(true, false);
        let b = TonAddress::parse(&friendly).unwrap();
        assert_eq!(a.to_raw_string(), raw.to_ascii_lowercase());
        assert_eq!(a, b);
        assert_eq!(
            canonicalize_basechain(&friendly).unwrap(),
            canonicalize_basechain(raw).unwrap()
        );
    }

    #[test]
    fn rejects_masterchain_where_basechain_required_t08() {
        let mc_raw = "-1:0000000000000000000000000000000000000000000000000000000000000001";
        let mc = TonAddress::parse(mc_raw).unwrap();
        assert_eq!(mc.workchain, -1);
        assert_eq!(mc.to_raw_string(), mc_raw);
        assert!(TonAddress::parse_basechain(mc_raw).is_err());
        let mc_friendly = mc.to_friendly(true, false);
        assert!(TonAddress::parse(&mc_friendly).is_ok());
        assert!(TonAddress::parse_basechain(&mc_friendly).is_err());
        assert!(canonicalize_basechain(mc_raw).is_err());
        // Other non-zero workchains also rejected.
        let wc2 = "2:0000000000000000000000000000000000000000000000000000000000000001";
        assert!(TonAddress::parse_basechain(wc2).is_err());
    }

    #[test]
    fn rejects_anycast_and_malformed_addresses() {
        for bad in [
            "",
            "not-an-address",
            "0:1234",
            "0:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "128:0000000000000000000000000000000000000000000000000000000000000000",
            "anycast:0:0000000000000000000000000000000000000000000000000000000000000000",
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9d", // bad CRC
            "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sD",  // 47 chars
            "0:0000000000000000000000000000000000000000000000000000000000000000 ",
        ] {
            // trailing space is trimmed and valid; skip that one from rejection
            if bad.ends_with(' ') {
                assert!(TonAddress::parse(bad).is_ok());
                continue;
            }
            assert!(
                TonAddress::parse(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        // Unsupported tag with valid CRC should be rejected.
        let mut buf = [0u8; 36];
        buf[0] = 0x71; // invalid tag low bits
        buf[1] = 0;
        let crc = crc16_ccitt(&buf[..34]);
        buf[34..36].copy_from_slice(&crc.to_be_bytes());
        let bad_tag = URL_SAFE_NO_PAD.encode(buf);
        assert!(TonAddress::parse(&bad_tag).is_err());
    }
}
