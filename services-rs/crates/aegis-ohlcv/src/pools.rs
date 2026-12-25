//! Canonical STON.fi pools and market orientation.
//!
//! All token addresses/orderings and decimals below were verified live against
//! `https://api.ston.fi/v1/pools/{pool}` and `https://api.ston.fi/v1/assets`
//! before being hardcoded. STON.fi's on-chain `token0`/`token1` ordering is
//! NOT the same across the five markets, so consumers must use
//! [`OhlcvPoolConfig::token0_is_base`] instead of assuming pool order equals
//! display pair order.
//!
//! Live-verified canonical pools (2026-12-25):
//! - market 0 `GRAM/USDT` (v2) `EQCGScrZe1xbyWqWDvdI6mzP-GAcAWFv6ZXuaJOuSqemxku4`
//!   token0 = USDT (6d) `EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs`,
//!   token1 = GRAM (9d) `EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c`;
//!   base = GRAM (token1), quote = USDT (token0) => `token0_is_base = false`.
//! - market 1 `tsTON/USDT` (v2) `EQAFtMZmka_ki1em2CeWcYKZiia5IHeHzs2c9ll4cmSAePdX`
//!   token0 = USDT (6d) `EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs`,
//!   token1 = tsTON (9d) `EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav`;
//!   base = tsTON (token1), quote = USDT (token0) => `token0_is_base = false`.
//! - market 2 `tsTON/GRAM` (v2) `EQBjiBVhFLQVCMS8mKMA3gS823m9Xeu9aXiZUYD4TP8GDvui`
//!   token0 = GRAM (9d) `EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c`,
//!   token1 = tsTON (9d) `EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav`;
//!   base = tsTON (token1), quote = GRAM (token0) => `token0_is_base = false`.
//! - market 3 `STON/USDT` (v2) `EQBbsMjyLRj-xJE4eqMbtgABvPq34TF_hwiAGEAUGUb5sNGO`
//!   token0 = STON (9d) `EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO`,
//!   token1 = USDT (6d) `EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs`;
//!   base = STON (token0), quote = USDT (token1) => `token0_is_base = true`.
//! - market 4 `STON/GRAM` (v1) `EQDtZHOtVWaf9UIU6rmjLPNLTGxNLNogvK5xUZlMRgZwQ4Gt`
//!   token0 = STON (9d) `EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO`,
//!   token1 = GRAM (9d) `EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c`;
//!   base = STON (token0), quote = GRAM (token1) => `token0_is_base = true`.

use serde::{Deserialize, Serialize};

/// Number of canonical Aegis OHLCV markets (`0..4`).
pub const CANONICAL_MARKET_COUNT: usize = 5;

/// Canonical mainnet jetton master of tsTON (base token for markets 1 and 2).
pub const TSTON_MASTER: &str = "EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav";
/// Canonical mainnet jetton master of STON (base token for markets 3 and 4).
pub const STON_MASTER: &str = "EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO";

/// Returns the canonical mainnet base-token jetton master for markets whose
/// historical charts are sourced from TonAPI (markets 1..=4).
pub fn base_token_master(market_id: u8) -> Option<&'static str> {
    match market_id {
        1 | 2 => Some(TSTON_MASTER),
        3 | 4 => Some(STON_MASTER),
        _ => None,
    }
}

/// STON.fi router/pool contract generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouterVersion {
    /// STON.fi v1 constant-product pool (`0x25938561` swap, `0xf93bb43f` payment request).
    V1,
    /// STON.fi v2 constant-product pool (`0x6664de2a` swap, `0x657b54f5` pay-to).
    V2,
}

impl RouterVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            RouterVersion::V1 => "v1",
            RouterVersion::V2 => "v2",
        }
    }
}

/// Static per-market configuration for a canonical STON.fi OHLCV pool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OhlcvPoolConfig {
    /// Aegis market id (`0..4`).
    pub market_id: u8,
    /// Display pair symbol in BASE/QUOTE order, e.g. `GRAM/USDT`.
    pub symbol: String,
    /// STON.fi pool contract address (user-friendly form).
    pub pool_address: String,
    /// Router/pool generation whose message layout is decoded.
    pub router_version: RouterVersion,
    /// `true` when the pool's on-chain `token0` is the display base asset,
    /// `false` when `token0` is the quote asset.
    pub token0_is_base: bool,
    /// Decimals of the display base asset.
    pub base_decimals: u8,
    /// Decimals of the display quote asset.
    pub quote_decimals: u8,
    /// `true` when the quote asset is a USD stablecoin (USDT).
    pub quote_is_usd: bool,
}

impl OhlcvPoolConfig {
    /// Convert raw base-token units to human float units.
    pub fn base_units_to_f64(&self, units: u128) -> f64 {
        units as f64 / 10f64.powi(self.base_decimals as i32)
    }

    /// Convert raw quote-token units to human float units.
    pub fn quote_units_to_f64(&self, units: u128) -> f64 {
        units as f64 / 10f64.powi(self.quote_decimals as i32)
    }

    /// Convert raw base-token units to human float units (checked scale helper).
    pub fn base_scale(&self) -> u128 {
        10u128.pow(self.base_decimals as u32)
    }

    /// Convert raw quote-token units to human float units (checked scale helper).
    pub fn quote_scale(&self) -> u128 {
        10u128.pow(self.quote_decimals as u32)
    }

    /// Minimum quote-token amount (in raw units) treated as non-dust: 0.001
    /// quote tokens (e.g. $0.001 for USDT with 6 decimals, 0.001 GRAM with 9).
    pub fn min_quote_units(&self) -> u128 {
        10u128.pow(self.quote_decimals.saturating_sub(3) as u32)
    }

    /// Minimum base-token amount (in raw units) treated as non-dust: 0.000001
    /// base tokens.
    pub fn min_base_units(&self) -> u128 {
        10u128.pow(self.base_decimals.saturating_sub(6) as u32)
    }
}

/// Live-verified canonical market configurations `0..4`.
pub fn canonical_pools() -> Vec<OhlcvPoolConfig> {
    vec![
        OhlcvPoolConfig {
            market_id: 0,
            symbol: "GRAM/USDT".to_string(),
            pool_address: "EQCGScrZe1xbyWqWDvdI6mzP-GAcAWFv6ZXuaJOuSqemxku4".to_string(),
            router_version: RouterVersion::V2,
            token0_is_base: false,
            base_decimals: 9,
            quote_decimals: 6,
            quote_is_usd: true,
        },
        OhlcvPoolConfig {
            market_id: 1,
            symbol: "tsTON/USDT".to_string(),
            pool_address: "EQAFtMZmka_ki1em2CeWcYKZiia5IHeHzs2c9ll4cmSAePdX".to_string(),
            router_version: RouterVersion::V2,
            token0_is_base: false,
            base_decimals: 9,
            quote_decimals: 6,
            quote_is_usd: true,
        },
        OhlcvPoolConfig {
            market_id: 2,
            symbol: "tsTON/GRAM".to_string(),
            pool_address: "EQBjiBVhFLQVCMS8mKMA3gS823m9Xeu9aXiZUYD4TP8GDvui".to_string(),
            router_version: RouterVersion::V2,
            token0_is_base: false,
            base_decimals: 9,
            quote_decimals: 9,
            quote_is_usd: false,
        },
        OhlcvPoolConfig {
            market_id: 3,
            symbol: "STON/USDT".to_string(),
            pool_address: "EQBbsMjyLRj-xJE4eqMbtgABvPq34TF_hwiAGEAUGUb5sNGO".to_string(),
            router_version: RouterVersion::V2,
            token0_is_base: true,
            base_decimals: 9,
            quote_decimals: 6,
            quote_is_usd: true,
        },
        OhlcvPoolConfig {
            market_id: 4,
            symbol: "STON/GRAM".to_string(),
            pool_address: "EQDtZHOtVWaf9UIU6rmjLPNLTGxNLNogvK5xUZlMRgZwQ4Gt".to_string(),
            router_version: RouterVersion::V1,
            token0_is_base: true,
            base_decimals: 9,
            quote_decimals: 9,
            quote_is_usd: false,
        },
    ]
}

/// Look up one canonical market by id.
pub fn pool_by_market_id(market_id: u8) -> Option<OhlcvPoolConfig> {
    canonical_pools()
        .into_iter()
        .find(|pool| pool.market_id == market_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_pools_match_live_verified_orientations() {
        let pools = canonical_pools();
        assert_eq!(pools.len(), CANONICAL_MARKET_COUNT);
        let expected = [
            (
                0,
                "GRAM/USDT",
                RouterVersion::V2,
                false,
                9,
                6,
                true,
                "EQCGScrZe1xbyWqWDvdI6mzP-GAcAWFv6ZXuaJOuSqemxku4",
            ),
            (
                1,
                "tsTON/USDT",
                RouterVersion::V2,
                false,
                9,
                6,
                true,
                "EQAFtMZmka_ki1em2CeWcYKZiia5IHeHzs2c9ll4cmSAePdX",
            ),
            (
                2,
                "tsTON/GRAM",
                RouterVersion::V2,
                false,
                9,
                9,
                false,
                "EQBjiBVhFLQVCMS8mKMA3gS823m9Xeu9aXiZUYD4TP8GDvui",
            ),
            (
                3,
                "STON/USDT",
                RouterVersion::V2,
                true,
                9,
                6,
                true,
                "EQBbsMjyLRj-xJE4eqMbtgABvPq34TF_hwiAGEAUGUb5sNGO",
            ),
            (
                4,
                "STON/GRAM",
                RouterVersion::V1,
                true,
                9,
                9,
                false,
                "EQDtZHOtVWaf9UIU6rmjLPNLTGxNLNogvK5xUZlMRgZwQ4Gt",
            ),
        ];
        for (idx, exp) in expected.iter().enumerate() {
            let p = &pools[idx];
            assert_eq!(p.market_id, exp.0);
            assert_eq!(p.symbol, exp.1);
            assert_eq!(p.router_version, exp.2);
            assert_eq!(p.token0_is_base, exp.3);
            assert_eq!(p.base_decimals, exp.4);
            assert_eq!(p.quote_decimals, exp.5);
            assert_eq!(p.quote_is_usd, exp.6);
            assert_eq!(p.pool_address, exp.7);
            assert_eq!(pool_by_market_id(exp.0).as_ref(), Some(p));
        }
        assert!(pool_by_market_id(5).is_none());
        // Canonical mainnet base-token masters for TonAPI historical charts
        // match the token addresses wired into the live-verified pool configs.
        assert_eq!(
            TSTON_MASTER,
            "EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav"
        );
        assert_eq!(
            STON_MASTER,
            "EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO"
        );
        assert_eq!(base_token_master(0), None);
        assert_eq!(base_token_master(1), Some(TSTON_MASTER));
        assert_eq!(base_token_master(2), Some(TSTON_MASTER));
        assert_eq!(base_token_master(3), Some(STON_MASTER));
        assert_eq!(base_token_master(4), Some(STON_MASTER));
    }

    #[test]
    fn unit_and_dust_helpers_are_market_aware() {
        let gram_usdt = pool_by_market_id(0).unwrap();
        assert_eq!(gram_usdt.quote_units_to_f64(1_000_000), 1.0);
        assert_eq!(gram_usdt.base_units_to_f64(1_000_000_000), 1.0);
        assert_eq!(gram_usdt.min_quote_units(), 1_000); // $0.001
        assert_eq!(gram_usdt.min_base_units(), 1_000); // 1e-6 GRAM
        let ston_gram = pool_by_market_id(4).unwrap();
        assert_eq!(ston_gram.min_quote_units(), 1_000_000); // 0.001 GRAM
    }
}
