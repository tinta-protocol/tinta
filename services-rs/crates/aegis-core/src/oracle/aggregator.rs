//! Byzantine multi-source price aggregator: median + MAD outlier rejection,
//! strict 2-source divergence rejection, sigma floor and conservative band.
//!
//! H-8 hardened defaults: `min_sources = 3` and strict pair divergence checks
//! when explicitly configured to allow two sources. No hardcoded peg fallback
//! exists anywhere (I-23).

use crate::error::{CoreError, CoreResult};
use crate::math::{compute_conservative_oracle_band, WAD};
use crate::u256::{mul_div_floor_u128, U256};

pub const FEED_ID_TON: u16 = 0;
pub const FEED_ID_USDT: u16 = 1;
pub const FEED_ID_TSTON: u16 = 2;
pub const FEED_ID_SENTINEL: u16 = 0xffff;
pub const CANONICAL_FEED_IDS: [u16; 3] = [FEED_ID_TON, FEED_ID_USDT, FEED_ID_TSTON];

pub fn feed_symbol(feed_id: u16) -> String {
    match feed_id {
        FEED_ID_TON => "TON/USD".to_string(),
        FEED_ID_USDT => "USDT/USD".to_string(),
        FEED_ID_TSTON => "tsTON/USD".to_string(),
        other => format!("FEED-{other}"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceQuote {
    pub source_id: String,
    pub price_wad: u128,
    pub sigma_wad: u128,
    pub sample_ts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregatorOptions {
    pub now_ts: u64,
    pub max_age_sec: u64,
    pub future_skew_sec: u64,
    pub sigma_floor_wad: u128,
    pub outlier_k: u128,
    pub gamma_oracle_wad: u128,
    pub alpha_wad: u128,
    pub min_sources: usize,
    /// Optional minimum number of surviving inliers after outlier filtering
    /// (defaults to `min_sources`). W1A F-01: must be >= `min_sources`; silently
    /// lowering it below `min_sources` enabled a 2-of-3 collusion bypass
    /// (`[2.00, 2.00, 2.10]` rejects the outlier and accepts the two colluders).
    pub min_inlier_sources: Option<usize>,
}

impl AggregatorOptions {
    pub fn new(now_ts: u64) -> Self {
        Self {
            now_ts,
            ..Self::default()
        }
    }
}

impl Default for AggregatorOptions {
    fn default() -> Self {
        Self {
            now_ts: 0,
            max_age_sec: 60,
            future_skew_sec: 5,
            sigma_floor_wad: 1_000_000_000_000_000, // 10 bps
            outlier_k: 3,
            gamma_oracle_wad: 250_000_000_000_000, // R-6: 0.00025 WAD/s per-second expansion
            alpha_wad: WAD,
            min_sources: 3, // H-8 hardened default
            min_inlier_sources: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregatedFeed {
    pub feed_id: u16,
    pub symbol: String,
    pub median_price_wad: u128,
    pub sigma_mad_wad: u128,
    pub sigma0_wad: u128,
    pub sample_ts: u32,
    pub used_sources: usize,
    pub rejected_sources: Vec<String>,
    pub p_col_low_wad: u128,
    pub p_debt_high_wad: u128,
    pub relative_spread_wad: u128,
}

fn bigint_median(values: &[u128]) -> CoreResult<u128> {
    if values.is_empty() {
        return Err(CoreError::invalid("Cannot take median of empty array"));
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() >> 1;
    if sorted.len() & 1 == 1 {
        Ok(sorted[mid])
    } else {
        let sum = U256::from_u128(sorted[mid - 1]).checked_add(U256::from_u128(sorted[mid]))?;
        sum.shr1().to_u128()
    }
}

fn abs_diff(a: u128, b: u128) -> u128 {
    if a >= b {
        a - b
    } else {
        b - a
    }
}

fn scale_outlier_k(k: u128, scale: u128) -> u128 {
    match U256::from_u128(k)
        .checked_mul(U256::from_u128(scale))
        .and_then(|v| v.to_u128().map_err(|_| CoreError::overflow("k")))
    {
        Ok(v) => v,
        Err(_) => u128::MAX,
    }
}

pub fn aggregate_feed(
    feed_id: u16,
    quotes: &[PriceQuote],
    opts: &AggregatorOptions,
) -> CoreResult<AggregatedFeed> {
    if feed_id == FEED_ID_SENTINEL {
        return Err(CoreError::invalid(
            "Feed 65535: reserved padding feedId 0xffff is not allowed",
        ));
    }
    if opts.max_age_sec > 86_400 * 365 {
        return Err(CoreError::invalid(format!(
            "Feed {feed_id}: invalid age limit"
        )));
    }
    if opts.future_skew_sec > 86_400 {
        return Err(CoreError::invalid(format!(
            "Feed {feed_id}: invalid future skew limit"
        )));
    }
    if opts.min_sources == 0 || opts.min_sources > 32 {
        return Err(CoreError::invalid(format!(
            "Feed {feed_id}: minSources must be in 1..=32"
        )));
    }
    let min_inliers = opts.min_inlier_sources.unwrap_or(opts.min_sources);
    if min_inliers < opts.min_sources {
        return Err(CoreError::invalid(format!(
            "Feed {feed_id}: minInlierSources ({min_inliers}) must be >= minSources ({})",
            opts.min_sources
        )));
    }
    if min_inliers == 0 || min_inliers > 32 {
        return Err(CoreError::invalid(format!(
            "Feed {feed_id}: minInlierSources must be in 1..=32"
        )));
    }
    if opts.outlier_k == 0 {
        return Err(CoreError::invalid(format!(
            "Feed {feed_id}: outlierK must be > 0"
        )));
    }
    let max_future_ts = opts
        .now_ts
        .checked_add(opts.future_skew_sec)
        .ok_or_else(|| CoreError::overflow("nowTs + futureSkew overflow"))?;

    let mut rejected_sources: Vec<String> = Vec::new();
    let mut seen_sources: Vec<String> = Vec::new();
    let mut fresh: Vec<PriceQuote> = Vec::new();

    for q in quotes {
        let norm_source = q.source_id.trim().to_ascii_lowercase();
        let invalid_source =
            norm_source.is_empty() || seen_sources.iter().any(|s| s == &norm_source);
        let invalid_price = q.price_wad == 0;
        let stale = (opts.now_ts as i128 - q.sample_ts as i128) > opts.max_age_sec as i128;
        let future = (q.sample_ts as u64) > max_future_ts;
        if invalid_source || invalid_price || stale || future {
            rejected_sources.push(q.source_id.clone());
        } else {
            seen_sources.push(norm_source);
            fresh.push(q.clone());
        }
    }

    if fresh.len() < opts.min_sources {
        return Err(CoreError::invalid(format!(
            "Feed {feed_id}: insufficient fresh quotes ({} < {})",
            fresh.len(),
            opts.min_sources
        )));
    }

    let fresh_prices: Vec<u128> = fresh.iter().map(|q| q.price_wad).collect();
    let raw_median = bigint_median(&fresh_prices)?;
    let abs_devs: Vec<u128> = fresh
        .iter()
        .map(|q| abs_diff(q.price_wad, raw_median))
        .collect();
    let mad_raw = bigint_median(&abs_devs)?;
    let sigma_mad = mul_div_floor_u128(14826, mad_raw, 10000)?;
    let sigma_floor_abs = mul_div_floor_u128(raw_median, opts.sigma_floor_wad, WAD)?;
    let outlier_scale = if sigma_mad > sigma_floor_abs {
        sigma_mad
    } else {
        sigma_floor_abs
    };
    let outlier_threshold = scale_outlier_k(opts.outlier_k, outlier_scale);

    let mut inliers: Vec<PriceQuote> = Vec::new();
    if fresh.len() >= 3 {
        for q in &fresh {
            if abs_diff(q.price_wad, raw_median) > outlier_threshold {
                rejected_sources.push(q.source_id.clone());
            } else {
                inliers.push(q.clone());
            }
        }
    } else if fresh.len() == 2 {
        // H-8/R2-M1: strict 2-source spread rejection. With two samples MAD
        // cannot identify which quote is Byzantine, so reject both when
        // divergence exceeds outlier_k * pair_floor_abs. Reported sigmas are
        // deliberately NOT consulted here: an inflated/adversarial sigma_wad
        // (e.g. >= price) must never widen the accepted pair spread.
        let diff = abs_diff(fresh[0].price_wad, fresh[1].price_wad);
        let pair_median = bigint_median(&[fresh[0].price_wad, fresh[1].price_wad])?;
        let pair_floor_abs = mul_div_floor_u128(pair_median, opts.sigma_floor_wad, WAD)?;
        let threshold = scale_outlier_k(opts.outlier_k, pair_floor_abs);
        if diff > threshold {
            rejected_sources.push(fresh[0].source_id.clone());
            rejected_sources.push(fresh[1].source_id.clone());
        } else {
            inliers.extend(fresh.iter().cloned());
        }
    } else {
        inliers.extend(fresh.iter().cloned());
    }

    // When MAD outlier rejection leaves exactly 2 inliers out of >= 3 fresh
    // quotes (reachable only for min_sources <= 2 after the F-01 hardening),
    // re-run the strict 2-source pair-divergence gate on those survivors so a
    // pair that only survived because the tighter 3-source MAD gate rejected
    // the third quote can never pass with an unbounded spread.
    if fresh.len() >= 3 && inliers.len() == 2 {
        let diff = abs_diff(inliers[0].price_wad, inliers[1].price_wad);
        let pair_median = bigint_median(&[inliers[0].price_wad, inliers[1].price_wad])?;
        let pair_floor_abs = mul_div_floor_u128(pair_median, opts.sigma_floor_wad, WAD)?;
        // R2-M1: cap at the configured sigma floor only. Unbounded reported
        // sigma_wad (e.g. >= price) must not widen the pair-divergence gate.
        let threshold = scale_outlier_k(opts.outlier_k, pair_floor_abs);
        if diff > threshold {
            rejected_sources.push(inliers[0].source_id.clone());
            rejected_sources.push(inliers[1].source_id.clone());
            inliers.clear();
        }
    }

    if inliers.len() < min_inliers {
        return Err(CoreError::invalid(format!(
            "Feed {feed_id}: insufficient inlier quotes after outlier filtering ({} < {})",
            inliers.len(),
            min_inliers
        )));
    }
    let active = inliers;
    let active_prices: Vec<u128> = active.iter().map(|q| q.price_wad).collect();
    let median_price = bigint_median(&active_prices)?;
    let inlier_devs: Vec<u128> = active
        .iter()
        .map(|q| abs_diff(q.price_wad, median_price))
        .collect();
    let inlier_mad_raw = bigint_median(&inlier_devs)?;
    let inlier_sigma_mad = mul_div_floor_u128(14826, inlier_mad_raw, 10000)?;
    let active_sigmas: Vec<u128> = active.iter().map(|q| q.sigma_wad).collect();
    let median_reported_sigma = bigint_median(&active_sigmas)?;
    let active_floor_abs = mul_div_floor_u128(median_price, opts.sigma_floor_wad, WAD)?;
    let sigma0 = median_reported_sigma
        .max(inlier_sigma_mad)
        .max(active_floor_abs);
    let sample_ts = active
        .iter()
        .map(|q| q.sample_ts)
        .min()
        .ok_or_else(|| CoreError::invalid("no active quotes"))?;
    let age_sec = opts.now_ts.saturating_sub(sample_ts as u64);
    let band = compute_conservative_oracle_band(
        median_price,
        sigma0,
        age_sec as i64,
        opts.gamma_oracle_wad,
        opts.alpha_wad,
    )?;
    Ok(AggregatedFeed {
        feed_id,
        symbol: feed_symbol(feed_id),
        median_price_wad: median_price,
        sigma_mad_wad: sigma_mad,
        sigma0_wad: sigma0,
        sample_ts,
        used_sources: active.len(),
        rejected_sources,
        p_col_low_wad: band.p_low_wad,
        p_debt_high_wad: band.p_high_wad,
        relative_spread_wad: band.rel_sigma_wad,
    })
}

fn validate_feed_coverage(
    feeds: &[AggregatedFeed],
    allowed_extra: Option<&[u16]>,
) -> CoreResult<()> {
    let mut seen = std::collections::BTreeSet::new();
    for f in feeds {
        if f.feed_id == FEED_ID_SENTINEL {
            return Err(CoreError::Protocol(format!(
                "unexpected non-canonical feed id {}",
                f.feed_id
            )));
        }
        if !seen.insert(f.feed_id) {
            return Err(CoreError::Protocol(format!(
                "duplicate feed id {} in epoch bundle",
                f.feed_id
            )));
        }
        let canonical = CANONICAL_FEED_IDS.contains(&f.feed_id);
        let extra_ok = match allowed_extra {
            Some(extra) => f.feed_id >= 3 && extra.contains(&f.feed_id),
            None => f.feed_id >= 3,
        };
        if !canonical && !extra_ok {
            return Err(CoreError::Protocol(format!(
                "unexpected non-canonical feed id {}",
                f.feed_id
            )));
        }
    }
    for expected in CANONICAL_FEED_IDS {
        if !seen.contains(&expected) {
            return Err(CoreError::Protocol(format!(
                "canonical feed {expected} coverage invalid (count=0)"
            )));
        }
    }
    Ok(())
}

/// Verifies all 3 canonical feeds (`TON/USD`, `USDT/USD`, `tsTON/USD`) are
/// present exactly once. Optional extra feed ids `>= 3` are allowed and must
/// be unique; sentinel feed id `0xffff` is always rejected.
pub fn verify_canonical_feed_coverage(feeds: &[AggregatedFeed]) -> CoreResult<()> {
    validate_feed_coverage(feeds, None)
}

/// Verifies canonical feeds 0..2 are present exactly once and that any extra
/// feed ids present are in the explicit optional allowlist (all `>= 3`).
pub fn verify_feed_coverage(
    feeds: &[AggregatedFeed],
    extra_feed_ids: &[u16],
) -> CoreResult<()> {
    let mut seen_extra = std::collections::BTreeSet::new();
    for &id in extra_feed_ids {
        if id == FEED_ID_SENTINEL || id < 3 {
            return Err(CoreError::Protocol(format!(
                "optional extra feed id {id} must be in 3..=65534"
            )));
        }
        if !seen_extra.insert(id) {
            return Err(CoreError::Protocol(format!(
                "duplicate optional extra feed id {id}"
            )));
        }
    }
    validate_feed_coverage(feeds, Some(extra_feed_ids))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(source: &str, price: u128, sigma: u128, ts: u32) -> PriceQuote {
        PriceQuote {
            source_id: source.to_string(),
            price_wad: price,
            sigma_wad: sigma,
            sample_ts: ts,
        }
    }

    fn opts(now: u64, min_sources: usize) -> AggregatorOptions {
        AggregatorOptions {
            now_ts: now,
            min_sources,
            ..AggregatorOptions::default()
        }
    }

    #[test]
    fn default_min_sources_is_three_and_one_source_is_rejected() {
        assert_eq!(AggregatorOptions::default().min_sources, 3);
        let quotes = vec![q("pyth", 2 * WAD, 0, 100)];
        let err = aggregate_feed(0, &quotes, &opts(100, 3)).unwrap_err();
        assert!(err
            .to_string()
            .contains("insufficient fresh quotes (1 < 3)"));
        // Explicit opt-in to single-source works but requires min_sources=1.
        let agg = aggregate_feed(0, &quotes, &opts(100, 1)).unwrap();
        assert_eq!(agg.median_price_wad, 2 * WAD);
        assert_eq!(agg.used_sources, 1);
    }

    #[test]
    fn two_source_divergence_is_strictly_rejected_when_two_allowed() {
        let close = vec![
            q("pyth", 2_000 * WAD / 1000, 0, 100),
            q("binance", 2_001 * WAD / 1000, 0, 100),
        ];
        let agg = aggregate_feed(0, &close, &opts(100, 2)).unwrap();
        assert_eq!(agg.used_sources, 2);
        // 1% divergence exceeds 3 * 10 bps floor => both rejected.
        let divergent = vec![
            q("pyth", 2_000 * WAD / 1000, 0, 100),
            q("binance", 2_100 * WAD / 1000, 0, 100),
        ];
        let err = aggregate_feed(0, &divergent, &opts(100, 2)).unwrap_err();
        assert!(err.to_string().contains("insufficient inlier quotes"));
        // With 3 sources, the divergent source is outlier-filtered.
        let three = vec![
            q("pyth", 2_000 * WAD / 1000, 0, 100),
            q("binance", 2_001 * WAD / 1000, 0, 100),
            q("okx", 2_002 * WAD / 1000, 0, 100),
        ];
        let agg3 = aggregate_feed(0, &three, &opts(100, 3)).unwrap();
        assert_eq!(agg3.used_sources, 3);
    }

    #[test]
    fn three_sources_with_outlier_needs_quorum_after_filtering() {
        let quotes = vec![
            q("pyth", 2 * WAD, 0, 100),
            q("binance", 2_001 * WAD / 1000, 0, 100),
            q("okx", 3 * WAD, 0, 100),
        ];
        // Default min_sources=3: one outlier leaves 2 inliers => rejected.
        let err = aggregate_feed(0, &quotes, &opts(100, 3)).unwrap_err();
        assert!(err.to_string().contains("(2 < 3)"));
        // min_sources=2: outlier rejected, median of inliers used.
        let agg = aggregate_feed(0, &quotes, &opts(100, 2)).unwrap();
        assert_eq!(agg.used_sources, 2);
        assert_eq!(agg.rejected_sources, vec!["okx".to_string()]);
        assert_eq!(agg.median_price_wad, (2 * WAD + 2_001 * WAD / 1000) / 2);
    }

    #[test]
    fn min_inlier_sources_split_enforces_pair_divergence_after_mad_filtering() {
        let o = |sigma_floor_wad: u128,
                 min_sources: usize,
                 min_inlier_sources: Option<usize>| AggregatorOptions {
            now_ts: 100,
            sigma_floor_wad,
            min_sources,
            min_inlier_sources,
            ..AggregatorOptions::default()
        };
        // Default minInlierSources = minSources=3: 3 fresh with 1 outlier leaves
        // 2 inliers and fails quorum.
        let quotes = vec![
            q("a", 2 * WAD, 0, 100),
            q("b", 2 * WAD + 1_000_000_000_000_000, 0, 100),
            q("evil", 100 * WAD, 0, 100),
        ];
        let err = aggregate_feed(
            0,
            &quotes,
            &o(1_000_000_000_000_000, 3, None),
        )
        .unwrap_err();
        assert!(err.to_string().contains("(2 < 3)"), "{err}");
        // Explicit below-min override is rejected (W1A F-01).
        let err = aggregate_feed(
            0,
            &quotes,
            &o(1_000_000_000_000_000, 3, Some(2)),
        )
        .unwrap_err();
        assert!(err.to_string().contains("minInlierSources"), "{err}");
        // With min_sources=2 (strict 2-source mode), the agreeing pair passes
        // the pair-divergence gate.
        let agg = aggregate_feed(
            0,
            &quotes,
            &o(1_000_000_000_000_000, 2, Some(2)),
        )
        .unwrap();
        assert_eq!(agg.used_sources, 2);
        assert_eq!(agg.rejected_sources, vec!["evil".to_string()]);

        // With a tiny sigma floor, two surviving inliers whose spread exceeds
        // the strict 2-source pair threshold must both be rejected even though
        // each passed the looser 3-source MAD gate.
        let divergent = vec![
            q("a", 5 * WAD, 0, 100),
            q("b", 5 * WAD + 1_000_000_000_000_000, 0, 100),
            q("evil", 100 * WAD, 0, 100),
        ];
        let err = aggregate_feed(
            0,
            &divergent,
            &o(10_000_000_000_000, 2, Some(2)),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("insufficient inlier quotes after outlier filtering (0 < 2)"),
            "{err}"
        );
        // Invalid min_inlier_sources bounds fail cleanly.
        assert!(aggregate_feed(0, &quotes, &o(1_000_000_000_000_000, 3, Some(0))).is_err());
        assert!(aggregate_feed(0, &quotes, &o(1_000_000_000_000_000, 3, Some(4))).is_err());
    }

    #[test]
    fn w1a_f01_two_of_three_collusion_fails_closed_with_min_sources_three() {
        let collusion = vec![
            q("colluder-a", 2 * WAD, 0, 100),
            q("colluder-b", 2 * WAD, 0, 100),
            q("honest-outlier", 2_100_000_000_000_000_000u128, 0, 100),
        ];
        let o = opts(100, 3);
        let err = aggregate_feed(0, &collusion, &o).unwrap_err();
        assert!(
            err.to_string().contains("insufficient inlier quotes after outlier filtering (2 < 3)"),
            "{err}"
        );
        // The silent min_inlier_sources=2 override is rejected at validation.
        let override_opts = AggregatorOptions {
            now_ts: 100,
            min_sources: 3,
            min_inlier_sources: Some(2),
            ..AggregatorOptions::default()
        };
        let err = aggregate_feed(0, &collusion, &override_opts).unwrap_err();
        assert!(err.to_string().contains("minInlierSources"), "{err}");

        // Valid 4-source and 5-source configs still tolerate one outlier:
        // 4 fresh -> 3 inliers >= 3; 5 fresh -> 4 inliers >= 3.
        let four = vec![
            q("a", 2 * WAD, 0, 100),
            q("b", 2 * WAD, 0, 100),
            q("c", 2 * WAD, 0, 100),
            q("evil", 10 * WAD, 0, 100),
        ];
        let agg4 = aggregate_feed(0, &four, &o).unwrap();
        assert_eq!(agg4.used_sources, 3);
        assert_eq!(agg4.rejected_sources, vec!["evil".to_string()]);
        let mut five = four.clone();
        five.push(q("d", 2 * WAD, 0, 100));
        let agg5 = aggregate_feed(0, &five, &o).unwrap();
        assert_eq!(agg5.used_sources, 4);
    }

    #[test]
    fn inflated_reported_sigma_does_not_widen_pair_divergence_gates() {
        // R2-M1: 2 fresh quotes with sigma_wad >= price_wad (Pyth 7.0 with
        // sigma 3.0 vs Binance 5.0). The pair gate uses only the configured
        // sigma floor, so the 2.0 spread must reject both quotes.
        let two = vec![
            q("pyth", 7 * WAD, 3 * WAD, 100),
            q("binance", 5 * WAD, 0, 100),
        ];
        let err = aggregate_feed(0, &two, &opts(100, 2)).unwrap_err();
        assert!(
            err.to_string()
                .contains("insufficient inlier quotes after outlier filtering (0 < 2)"),
            "{err}"
        );

        // 3 fresh quotes where MAD rejects OKX 100.0 and leaves the
        // adversarial pair Pyth 7.0 (sigma 3.0) vs Binance 5.0 (sigma 0).
        // The post-MAD 2-inlier gate must also reject the pair.
        let three = vec![
            q("pyth", 7 * WAD, 3 * WAD, 100),
            q("binance", 5 * WAD, 0, 100),
            q("okx", 100 * WAD, 0, 100),
        ];
        let o = AggregatorOptions {
            now_ts: 100,
            min_sources: 2,
            min_inlier_sources: Some(2),
            ..AggregatorOptions::default()
        };
        let err = aggregate_feed(0, &three, &o).unwrap_err();
        assert!(
            err.to_string()
                .contains("insufficient inlier quotes after outlier filtering (0 < 2)"),
            "{err}"
        );
        // Even with minInlierSources=1 (allowed only when minSources=1), the
        // adversarial pair must be rejected (leaving zero inliers) rather than
        // accepted at an unbounded spread.
        let o_one = AggregatorOptions {
            now_ts: 100,
            min_sources: 1,
            min_inlier_sources: Some(1),
            ..AggregatorOptions::default()
        };
        let err = aggregate_feed(0, &three, &o_one).unwrap_err();
        assert!(
            err.to_string()
                .contains("insufficient inlier quotes after outlier filtering (0 < 1)"),
            "{err}"
        );
    }

    #[test]
    fn five_sources_rejects_outlier_and_computes_sigma_floor() {
        let quotes = vec![
            q(
                "pyth",
                2_000_000_000_000_000_000,
                5_000_000_000_000_000,
                100,
            ),
            q("binance", 2_001_000_000_000_000_000, 0, 99),
            q("okx", 1_999_000_000_000_000_000, 0, 98),
            q("stonfi", 2_002_000_000_000_000_000, 0, 97),
            q("evil", 3_000_000_000_000_000_000, 0, 100),
        ];
        let agg = aggregate_feed(0, &quotes, &opts(100, 3)).unwrap();
        assert_eq!(agg.used_sources, 4);
        assert!(agg.rejected_sources.contains(&"evil".to_string()));
        assert_eq!(agg.sample_ts, 97);
        assert_eq!(agg.median_price_wad, 2_000_500_000_000_000_000);
        // sigma0 >= sigma floor (10 bps of median) and > 0
        assert!(
            agg.sigma0_wad
                >= mul_div_floor_u128(agg.median_price_wad, 1_000_000_000_000_000, WAD).unwrap()
        );
        assert!(agg.p_col_low_wad < agg.median_price_wad);
        assert!(agg.p_debt_high_wad > agg.median_price_wad);
        assert!(agg.relative_spread_wad >= 1_000_000_000_000_000);
    }

    #[test]
    fn rejects_stale_future_zero_duplicate_and_sentinel_feeds() {
        let now = 1_000u64;
        let o = opts(now, 3);
        // Stale quote
        let stale = vec![
            q("pyth", 2 * WAD, 0, 900),
            q("binance", 2 * WAD, 0, 999),
            q("okx", 2 * WAD, 0, 1000),
        ];
        assert!(aggregate_feed(0, &stale, &o).is_err());
        // Future quote beyond skew
        let future = vec![
            q("pyth", 2 * WAD, 0, 1006),
            q("binance", 2 * WAD, 0, 1000),
            q("okx", 2 * WAD, 0, 1000),
        ];
        assert!(aggregate_feed(0, &future, &o).is_err());
        // Zero price rejected
        let zero = vec![
            q("pyth", 0, 0, 1000),
            q("binance", 2 * WAD, 0, 1000),
            q("okx", 2 * WAD, 0, 1000),
        ];
        let err = aggregate_feed(0, &zero, &o).unwrap_err();
        assert!(err
            .to_string()
            .contains("insufficient fresh quotes (2 < 3)"));
        // Duplicate source id (case-insensitive) rejected
        let dup = vec![
            q("Pyth", 2 * WAD, 0, 1000),
            q("pyth", 2 * WAD, 0, 1000),
            q("binance", 2 * WAD, 0, 1000),
            q("okx", 2 * WAD, 0, 1000),
        ];
        let agg = aggregate_feed(0, &dup, &o).unwrap();
        assert_eq!(agg.used_sources, 3);
        assert_eq!(agg.rejected_sources, vec!["pyth".to_string()]);
        // Sentinel feed id 0xffff rejected
        assert!(aggregate_feed(0xffff, &dup, &o).is_err());
        // Empty source id rejected
        let empty_src = vec![
            q("  ", 2 * WAD, 0, 1000),
            q("binance", 2 * WAD, 0, 1000),
            q("okx", 2 * WAD, 0, 1000),
            q("stonfi", 2 * WAD, 0, 1000),
        ];
        assert_eq!(aggregate_feed(0, &empty_src, &o).unwrap().used_sources, 3);
    }

    #[test]
    fn canonical_feed_coverage_requires_all_three_once() {
        let mk = |id: u16| AggregatedFeed {
            feed_id: id,
            symbol: feed_symbol(id),
            median_price_wad: WAD,
            sigma_mad_wad: 0,
            sigma0_wad: WAD / 1000,
            sample_ts: 1,
            used_sources: 3,
            rejected_sources: vec![],
            p_col_low_wad: WAD,
            p_debt_high_wad: WAD,
            relative_spread_wad: 0,
        };
        let all = vec![mk(0), mk(1), mk(2)];
        assert!(verify_canonical_feed_coverage(&all).is_ok());
        assert!(verify_canonical_feed_coverage(&[mk(0), mk(1)]).is_err());
        assert!(verify_canonical_feed_coverage(&[mk(0), mk(1), mk(3)]).is_err());
        assert!(verify_canonical_feed_coverage(&[mk(0), mk(0), mk(2)]).is_err());
        assert!(verify_canonical_feed_coverage(&[mk(0), mk(1), mk(0xffff)]).is_err());
        // Optional extra feeds >= 3 are included in addition to all canonical feeds.
        let with_extra = vec![mk(0), mk(1), mk(2), mk(3)];
        assert!(verify_canonical_feed_coverage(&with_extra).is_ok());
        assert!(verify_feed_coverage(&with_extra, &[3]).is_ok());
        assert!(verify_feed_coverage(&all, &[3]).is_ok());
        assert!(verify_feed_coverage(&with_extra, &[]).is_err());
        assert!(verify_feed_coverage(&with_extra, &[3, 3]).is_err());
        assert!(verify_feed_coverage(&all, &[2]).is_err());
        assert!(verify_canonical_feed_coverage(&[mk(0), mk(1), mk(2), mk(0xffff)]).is_err());
        assert!(verify_canonical_feed_coverage(&[mk(0), mk(1), mk(2), mk(3), mk(3)]).is_err());
        // Extra-only epoch without canonical feeds is still rejected.
        assert!(verify_feed_coverage(&[mk(0), mk(1), mk(3)], &[3]).is_err());
    }
}
