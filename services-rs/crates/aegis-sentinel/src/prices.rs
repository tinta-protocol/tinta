//! Injectable price-feed snapshot providers for the sentinel oracle/depeg
//! monitor: static (tests), local feed bundle file (relayer checkpoint or
//! `{"feeds":[...]}`), and live multi-source HTTPS aggregation.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use aegis_core::error::{CoreError, CoreResult};
use aegis_core::http::{HttpTransport, UreqHttpTransport};
use aegis_core::liquidation::FeedSnapshot;
use aegis_core::oracle::aggregator::{
    aggregate_feed, AggregatorOptions, CANONICAL_FEED_IDS,
};
use aegis_core::oracle::bundle::load_feed_snapshots_from_file;
use aegis_core::oracle::sources::{
    collect_quotes, AdapterOptions, BinanceAdapter, BinancePriceField, OkxAdapter,
    PriceSourceAdapter, ProductPriceAdapter, PythHermesAdapter, StonFiSpotAdapter,
    TonstakersAdapter, DEFAULT_PYTH_TON_PRICE_ID, DEFAULT_PYTH_USDT_PRICE_ID,
};
use async_trait::async_trait;

pub const DEFAULT_TON_ASSET: &str = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
pub const DEFAULT_USDT_ASSET: &str = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
pub const DEFAULT_TSTON_ASSET: &str = "EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav";

#[async_trait]
pub trait SentinelPriceProvider: Send + Sync {
    async fn feed_snapshots(&self, now_ts: u64) -> CoreResult<Vec<FeedSnapshot>>;
}

/// Fixed snapshots for deterministic tests.
pub struct StaticPriceProvider {
    feeds: Vec<FeedSnapshot>,
}

impl StaticPriceProvider {
    pub fn new(feeds: Vec<FeedSnapshot>) -> Self {
        Self { feeds }
    }
}

#[async_trait]
impl SentinelPriceProvider for StaticPriceProvider {
    async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
        Ok(self.feeds.clone())
    }
}

/// Reads a local feed snapshot file (e.g. oracle relayer checkpoint or a
/// `{"feeds":[...]}` JSON document) with symlink/size validation.
pub struct FilePriceProvider {
    path: PathBuf,
}

impl FilePriceProvider {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

#[async_trait]
impl SentinelPriceProvider for FilePriceProvider {
    async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
        load_feed_snapshots_from_file(&self.path)
    }
}

/// Live independent multi-source aggregation (Pyth + Binance + OKX + STON.fi +
/// Tonstakers), matching the production relayer source set and H-8 aggregator
/// defaults (median/MAD with min_sources = 3).
pub struct LivePriceProvider {
    http: Arc<dyn HttpTransport>,
    min_sources: usize,
    max_source_age_sec: u64,
}

impl LivePriceProvider {
    pub fn new(http: Arc<dyn HttpTransport>) -> Self {
        Self {
            http,
            min_sources: 3,
            max_source_age_sec: 60,
        }
    }

    pub fn with_min_sources(mut self, min_sources: usize) -> Self {
        self.min_sources = min_sources.clamp(1, 32);
        self
    }

    fn opts(source_id: &str, now_ts: u64, max_age_sec: u64) -> AdapterOptions {
        AdapterOptions::new(source_id)
            .with_timeout_ms(5_000)
            .with_max_age_sec(max_age_sec)
            .with_future_skew_sec(5)
            .with_now_ts(now_ts)
    }

    fn build_adapters(
        &self,
        now_ts: u64,
    ) -> CoreResult<HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>>> {
        let opts =
            |id: &str| Self::opts(id, now_ts, self.max_source_age_sec);
        let pyth_ton: Arc<dyn PriceSourceAdapter> = Arc::new(PythHermesAdapter::new(
            self.http.clone(),
            opts("pyth-ton-usd"),
            DEFAULT_PYTH_TON_PRICE_ID,
            None,
            None,
        )?);
        let binance_ton: Arc<dyn PriceSourceAdapter> = Arc::new(BinanceAdapter::new(
            self.http.clone(),
            opts("binance-ton-usd"),
            "GRAMUSDT",
            None,
            BinancePriceField::LastPrice,
        )?);
        let okx_ton: Arc<dyn PriceSourceAdapter> = Arc::new(OkxAdapter::new(
            self.http.clone(),
            opts("okx-ton-usd"),
            "GRAM-USDT",
            None,
        )?);
        let stonfi_ton: Arc<dyn PriceSourceAdapter> = Arc::new(StonFiSpotAdapter::new(
            self.http.clone(),
            opts("stonfi-ton-usd"),
            DEFAULT_TON_ASSET,
            DEFAULT_USDT_ASSET,
            9,
            6,
            None,
            None,
        )?);
        let ton_adapters: Vec<Arc<dyn PriceSourceAdapter>> =
            vec![pyth_ton.clone(), binance_ton.clone(), okx_ton, stonfi_ton];

        let usdt_adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![
            Arc::new(PythHermesAdapter::new(
                self.http.clone(),
                opts("pyth-usdt-usd"),
                DEFAULT_PYTH_USDT_PRICE_ID,
                None,
                None,
            )?),
            Arc::new(BinanceAdapter::new(
                self.http.clone(),
                opts("binance-usdt-usd"),
                "USDCUSDT",
                None,
                BinancePriceField::LastPrice,
            )?),
            Arc::new(OkxAdapter::new(
                self.http.clone(),
                opts("okx-usdt-usd"),
                "USDT-USDC",
                None,
            )?),
        ];

        let tonstakers: Arc<dyn PriceSourceAdapter> = Arc::new(TonstakersAdapter::new(
            self.http.clone(),
            opts("tonstakers-tston-ton"),
            None,
        )?);
        let tston_adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![
            Arc::new(ProductPriceAdapter::new(
                "tonstakers-x-pyth-ton",
                tonstakers.clone(),
                pyth_ton.clone(),
                opts("tonstakers-x-pyth-ton"),
            )?),
            Arc::new(ProductPriceAdapter::new(
                "tonstakers-x-binance-ton",
                tonstakers,
                binance_ton,
                opts("tonstakers-x-binance-ton"),
            )?),
            Arc::new(StonFiSpotAdapter::new(
                self.http.clone(),
                opts("stonfi-tston-usd"),
                DEFAULT_TSTON_ASSET,
                DEFAULT_USDT_ASSET,
                9,
                6,
                None,
                None,
            )?),
        ];

        let mut map: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> = HashMap::new();
        map.insert(0, ton_adapters);
        map.insert(1, usdt_adapters);
        map.insert(2, tston_adapters);
        Ok(map)
    }
}

#[async_trait]
impl SentinelPriceProvider for LivePriceProvider {
    async fn feed_snapshots(&self, now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
        let adapters = self.build_adapters(now_ts)?;
        let mut out = Vec::with_capacity(CANONICAL_FEED_IDS.len());
        for feed_id in CANONICAL_FEED_IDS {
            let list = adapters.get(&feed_id).cloned().unwrap_or_default();
            if list.is_empty() {
                return Err(CoreError::Protocol(format!(
                    "sentinel live price provider has no adapters for feed {feed_id}"
                )));
            }
            let collection = collect_quotes(&list).await;
            let opts = AggregatorOptions {
                now_ts,
                max_age_sec: self.max_source_age_sec,
                future_skew_sec: 5,
                min_sources: self.min_sources,
                ..AggregatorOptions::default()
            };
            let agg = aggregate_feed(feed_id, &collection.quotes, &opts)?;
            out.push(FeedSnapshot {
                feed_id,
                price_wad: agg.median_price_wad,
                sigma0_wad: agg.sigma0_wad,
                sample_ts: agg.sample_ts,
            });
        }
        Ok(out)
    }
}

pub fn default_live_provider() -> Arc<dyn SentinelPriceProvider> {
    let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);
    Arc::new(LivePriceProvider::new(http))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::http::{HttpRequest, HttpResponse};
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingHttp {
        requests: Mutex<Vec<HttpRequest>>,
    }

    #[async_trait]
    impl HttpTransport for RecordingHttp {
        async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
            self.requests.lock().unwrap().push(request);
            Err(CoreError::Http("offline test".to_string()))
        }
    }

    #[tokio::test]
    async fn live_provider_defaults_use_gram_cex_tickers() {
        let http = Arc::new(RecordingHttp::default());
        let provider = LivePriceProvider::new(http.clone());
        let adapters = provider.build_adapters(1_700_000_010).unwrap();
        let col = collect_quotes(&adapters[&0]).await;
        assert!(!col.failures.is_empty());
        let urls: Vec<String> = http
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.url.clone())
            .collect();
        assert!(
            urls.iter()
                .any(|u| u.contains("api.binance.com/api/v3/ticker/24hr?symbol=GRAMUSDT")),
            "{urls:?}"
        );
        assert!(
            urls.iter().any(|u| {
                u.contains("www.okx.com/api/v5/market/ticker?instId=")
                    && (u.contains("GRAM-USDT") || u.contains("GRAM%2DUSDT"))
            }),
            "{urls:?}"
        );
        assert!(!urls
            .iter()
            .any(|u| u.contains("TONUSDT") || u.contains("TON-USDT")));
    }
}
