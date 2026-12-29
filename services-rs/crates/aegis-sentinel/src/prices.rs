//! Injectable price-feed snapshot providers for the sentinel oracle/depeg
//! monitor: static (tests), local feed bundle file (relayer checkpoint or
//! `{"feeds":[...]}`), and live multi-source HTTPS aggregation.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use aegis_core::daemon::log_warn;
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::http::{HttpTransport, UreqHttpTransport};
use aegis_core::liquidation::FeedSnapshot;
use aegis_core::math::WAD;
use aegis_core::oracle::aggregator::{
    aggregate_feed, AggregatedFeed, AggregatorOptions, PriceQuote, FEED_ID_TON, FEED_ID_TSTON,
    FEED_ID_USDT,
};
use aegis_core::oracle::bundle::load_feed_snapshots_from_file;
use aegis_core::oracle::sources::{
    collapse_correlated_usdc_crosses, collect_quotes, is_inverted_usdt_symbol,
    is_usdc_quoted_inst_id, is_usdt_quoted_inst_id, is_usdt_quoted_symbol, AdapterOptions,
    BinanceAdapter, BinancePriceField, CoinbaseAdapter, DefiLlamaAdapter, KrakenAdapter,
    OkxAdapter, PriceSourceAdapter, ProductPriceAdapter, PythHermesAdapter, QuoteCurrency,
    StonFiSpotAdapter, TonstakersAdapter, DEFAULT_COINBASE_USDT_PRODUCT_ID,
    DEFAULT_PYTH_TON_PRICE_ID, DEFAULT_PYTH_USDT_PRICE_ID,
};

/// DefiLlama DefiLlama coin ids for the three canonical Aegis price feeds.
pub const DEFILLAMA_TON_COIN_ID: &str = "coingecko:the-open-network";
pub const DEFILLAMA_USDT_COIN_ID: &str = "coingecko:tether";
pub const DEFILLAMA_TSTON_COIN_ID: &str = "coingecko:tonstakers";
use aegis_core::u256::mul_div_floor_u128;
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
/// Kraken + Coinbase + DefiLlama + Tonstakers), matching the production
/// relayer source set and H-8 aggregator defaults (median/MAD with
/// min_sources = 3).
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
        let binance_ton: Arc<dyn PriceSourceAdapter> = Arc::new(
            BinanceAdapter::new(
                self.http.clone(),
                opts("binance-ton-usd"),
                "GRAMUSDT",
                None,
                BinancePriceField::LastPrice,
            )?
            .with_quote_currency(if is_usdt_quoted_symbol("GRAMUSDT") {
                QuoteCurrency::Usdt
            } else {
                QuoteCurrency::Usd
            }),
        );
        let okx_ton: Arc<dyn PriceSourceAdapter> = Arc::new(
            OkxAdapter::new(
                self.http.clone(),
                opts("okx-ton-usd"),
                "GRAM-USDT",
                None,
            )?
            .with_quote_currency(if is_usdt_quoted_inst_id("GRAM-USDT") {
                QuoteCurrency::Usdt
            } else {
                QuoteCurrency::Usd
            }),
        );
        let stonfi_ton: Arc<dyn PriceSourceAdapter> = Arc::new(
            StonFiSpotAdapter::new(
                self.http.clone(),
                opts("stonfi-ton-usd"),
                DEFAULT_TON_ASSET,
                DEFAULT_USDT_ASSET,
                9,
                6,
                None,
                None,
            )?
            .with_quote_currency(QuoteCurrency::Usdt),
        );
        let kraken_ton: Arc<dyn PriceSourceAdapter> = Arc::new(KrakenAdapter::new(
            self.http.clone(),
            opts("kraken-ton-usd"),
            "TONUSD",
            None,
        )?);
        let coinbase_ton: Arc<dyn PriceSourceAdapter> = Arc::new(CoinbaseAdapter::new(
            self.http.clone(),
            opts("coinbase-ton-usd"),
            "TON-USD",
            None,
        )?);
        let defillama_ton: Arc<dyn PriceSourceAdapter> = Arc::new(DefiLlamaAdapter::new(
            self.http.clone(),
            opts("defillama-ton-usd"),
            DEFILLAMA_TON_COIN_ID,
            None,
        )?);
        let ton_adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![
            pyth_ton.clone(),
            binance_ton.clone(),
            okx_ton.clone(),
            stonfi_ton,
            kraken_ton.clone(),
            coinbase_ton.clone(),
            defillama_ton.clone(),
        ];

        let usdt_adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![
            Arc::new(PythHermesAdapter::new(
                self.http.clone(),
                opts("pyth-usdt-usd"),
                DEFAULT_PYTH_USDT_PRICE_ID,
                None,
                None,
            )?),
            Arc::new(
                BinanceAdapter::new(
                    self.http.clone(),
                    opts("binance-usdt-usd"),
                    "USDCUSDT",
                    None,
                    BinancePriceField::LastPrice,
                )?
                .with_invert(is_inverted_usdt_symbol("USDCUSDT"))
                .with_quote_currency(if is_inverted_usdt_symbol("USDCUSDT") {
                    QuoteCurrency::Usdc
                } else {
                    QuoteCurrency::Usd
                }),
            ),
            Arc::new(
                OkxAdapter::new(
                    self.http.clone(),
                    opts("okx-usdt-usd"),
                    "USDT-USDC",
                    None,
                )?
                .with_quote_currency(if is_usdc_quoted_inst_id("USDT-USDC") {
                    QuoteCurrency::Usdc
                } else {
                    QuoteCurrency::Usd
                }),
            ),
            Arc::new(KrakenAdapter::new(
                self.http.clone(),
                opts("kraken-usdt-usd"),
                "USDTUSD",
                None,
            )?),
            Arc::new(CoinbaseAdapter::new(
                self.http.clone(),
                opts("coinbase-usdt-usd"),
                DEFAULT_COINBASE_USDT_PRODUCT_ID,
                None,
            )?),
            Arc::new(DefiLlamaAdapter::new(
                self.http.clone(),
                opts("defillama-usdt-usd"),
                DEFILLAMA_USDT_COIN_ID,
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
                tonstakers.clone(),
                binance_ton,
                opts("tonstakers-x-binance-ton"),
            )?),
            Arc::new(
                StonFiSpotAdapter::new(
                    self.http.clone(),
                    opts("stonfi-tston-usd"),
                    DEFAULT_TSTON_ASSET,
                    DEFAULT_USDT_ASSET,
                    9,
                    6,
                    None,
                    None,
                )?
                .with_quote_currency(QuoteCurrency::Usdt),
            ),
            Arc::new(ProductPriceAdapter::new(
                "tonstakers-x-okx-ton",
                tonstakers.clone(),
                okx_ton,
                opts("tonstakers-x-okx-ton"),
            )?),
            Arc::new(ProductPriceAdapter::new(
                "tonstakers-x-kraken-ton",
                tonstakers.clone(),
                kraken_ton,
                opts("tonstakers-x-kraken-ton"),
            )?),
            Arc::new(ProductPriceAdapter::new(
                "tonstakers-x-coinbase-ton",
                tonstakers.clone(),
                coinbase_ton,
                opts("tonstakers-x-coinbase-ton"),
            )?),
            Arc::new(DefiLlamaAdapter::new(
                self.http.clone(),
                opts("defillama-tston-usd"),
                DEFILLAMA_TSTON_COIN_ID,
                None,
            )?),
        ];

        let mut map: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> = HashMap::new();
        map.insert(FEED_ID_TON, ton_adapters);
        map.insert(FEED_ID_USDT, usdt_adapters);
        map.insert(FEED_ID_TSTON, tston_adapters);
        Ok(map)
    }
}

fn normalize_usdt_quoted_quotes(
    feed_id: u16,
    adapters: &[Arc<dyn PriceSourceAdapter>],
    quotes: Vec<PriceQuote>,
    usdt_agg: &AggregatedFeed,
) -> Vec<PriceQuote> {
    let currencies: HashMap<String, QuoteCurrency> = adapters
        .iter()
        .map(|a| (a.source_id().to_string(), a.quote_currency()))
        .collect();
    let mut out = Vec::with_capacity(quotes.len());
    for q in quotes {
        let currency = currencies
            .get(&q.source_id)
            .copied()
            .unwrap_or(QuoteCurrency::Usd);
        if currency != QuoteCurrency::Usdt {
            out.push(q);
            continue;
        }
        let price_wad = match mul_div_floor_u128(q.price_wad, usdt_agg.median_price_wad, WAD) {
            Ok(v) if v > 0 => v,
            Ok(_) => {
                log_warn(
                    "aegis-sentinel",
                    &format!(
                        "feed {feed_id} source {} dropped: USDT-normalized price is zero",
                        q.source_id
                    ),
                );
                continue;
            }
            Err(err) => {
                log_warn(
                    "aegis-sentinel",
                    &format!(
                        "feed {feed_id} source {} dropped: USDT price normalization failed: {err}",
                        q.source_id
                    ),
                );
                continue;
            }
        };
        // R2-L6: propagate both quote uncertainty scaled by the USDT/USD
        // reference and the reference's own sigma contribution (product rule,
        // matching ProductPriceAdapter).
        let sigma_price = match mul_div_floor_u128(q.sigma_wad, usdt_agg.median_price_wad, WAD) {
            Ok(v) => v,
            Err(err) => {
                log_warn(
                    "aegis-sentinel",
                    &format!(
                        "feed {feed_id} source {} dropped: USDT sigma normalization failed: {err}",
                        q.source_id
                    ),
                );
                continue;
            }
        };
        let sigma_ref = match mul_div_floor_u128(q.price_wad, usdt_agg.sigma0_wad, WAD) {
            Ok(v) => v,
            Err(err) => {
                log_warn(
                    "aegis-sentinel",
                    &format!(
                        "feed {feed_id} source {} dropped: USDT reference sigma normalization failed: {err}",
                        q.source_id
                    ),
                );
                continue;
            }
        };
        let sigma_wad = sigma_price.saturating_add(sigma_ref);
        out.push(PriceQuote {
            source_id: q.source_id,
            price_wad,
            sigma_wad,
            sample_ts: q.sample_ts.min(usdt_agg.sample_ts),
        });
    }
    out
}

#[async_trait]
impl SentinelPriceProvider for LivePriceProvider {
    async fn feed_snapshots(&self, now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
        let adapters = self.build_adapters(now_ts)?;
        // W1A F-01: no below-min_sources min_inlier override; the aggregator
        // defaults to requiring min_sources surviving inliers.
        let mut aggs: Vec<AggregatedFeed> = Vec::with_capacity(3);
        let mut usdt_agg: Option<AggregatedFeed> = None;
        // Aggregate USDT/USD first so TON/USD and tsTON/USD quotes sourced in
        // USDT can be normalized to USD before aggregation (F-09).
        for feed_id in [FEED_ID_USDT, FEED_ID_TON, FEED_ID_TSTON] {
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
            let normalized_quotes = if feed_id == FEED_ID_USDT {
                collapse_correlated_usdc_crosses(
                    collection.quotes,
                    &list,
                    opts.sigma_floor_wad,
                    opts.outlier_k,
                )
            } else {
                let usdt = usdt_agg.as_ref().ok_or_else(|| {
                    CoreError::invalid("USDT/USD reference aggregate unavailable")
                })?;
                normalize_usdt_quoted_quotes(feed_id, &list, collection.quotes, usdt)
            };
            let agg = aggregate_feed(feed_id, &normalized_quotes, &opts)?;
            if feed_id == FEED_ID_USDT {
                usdt_agg = Some(agg.clone());
            }
            aggs.push(agg);
        }
        aggs.sort_by_key(|a| a.feed_id);
        Ok(aggs
            .into_iter()
            .map(|agg| FeedSnapshot {
                feed_id: agg.feed_id,
                price_wad: agg.median_price_wad,
                sigma0_wad: agg.sigma0_wad,
                sample_ts: agg.sample_ts,
            })
            .collect())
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

    #[tokio::test]
    async fn live_provider_uses_fourth_sources_and_marks_usdt_quotes() {
        let http = Arc::new(RecordingHttp::default());
        let provider = LivePriceProvider::new(http.clone());
        let adapters = provider.build_adapters(1_700_000_010).unwrap();
        assert_eq!(adapters[&FEED_ID_TON].len(), 7);
        assert_eq!(adapters[&FEED_ID_USDT].len(), 6);
        assert_eq!(adapters[&FEED_ID_TSTON].len(), 7);
        let ids = |feed: u16| -> Vec<String> {
            adapters[&feed]
                .iter()
                .map(|a| a.source_id().to_string())
                .collect()
        };
        assert_eq!(
            ids(FEED_ID_USDT),
            vec![
                "pyth-usdt-usd",
                "binance-usdt-usd",
                "okx-usdt-usd",
                "kraken-usdt-usd",
                "coinbase-usdt-usd",
                "defillama-usdt-usd"
            ]
        );
        let ton_ids = ids(FEED_ID_TON);
        for expected in [
            "kraken-ton-usd",
            "coinbase-ton-usd",
            "defillama-ton-usd",
        ] {
            assert!(ton_ids.contains(&expected.to_string()), "{ton_ids:?}");
        }
        let tston_ids = ids(FEED_ID_TSTON);
        for expected in [
            "tonstakers-x-okx-ton",
            "tonstakers-x-kraken-ton",
            "tonstakers-x-coinbase-ton",
            "defillama-tston-usd",
        ] {
            assert!(tston_ids.contains(&expected.to_string()), "{tston_ids:?}");
        }
        let currency = |feed: u16, id: &str| {
            adapters[&feed]
                .iter()
                .find(|a| a.source_id() == id)
                .unwrap()
                .quote_currency()
        };
        assert_eq!(currency(FEED_ID_TON, "pyth-ton-usd"), QuoteCurrency::Usd);
        assert_eq!(currency(FEED_ID_TON, "binance-ton-usd"), QuoteCurrency::Usdt);
        assert_eq!(currency(FEED_ID_TON, "okx-ton-usd"), QuoteCurrency::Usdt);
        assert_eq!(currency(FEED_ID_TON, "stonfi-ton-usd"), QuoteCurrency::Usdt);
        assert_eq!(currency(FEED_ID_USDT, "pyth-usdt-usd"), QuoteCurrency::Usd);
        assert_eq!(
            currency(FEED_ID_USDT, "kraken-usdt-usd"),
            QuoteCurrency::Usd
        );
        assert_eq!(
            currency(FEED_ID_USDT, "coinbase-usdt-usd"),
            QuoteCurrency::Usd
        );
        assert_eq!(
            currency(FEED_ID_USDT, "binance-usdt-usd"),
            QuoteCurrency::Usdc
        );
        assert_eq!(currency(FEED_ID_USDT, "okx-usdt-usd"), QuoteCurrency::Usdc);
        assert_eq!(currency(FEED_ID_TSTON, "tonstakers-x-pyth-ton"), QuoteCurrency::Usd);
        assert_eq!(
            currency(FEED_ID_TSTON, "tonstakers-x-binance-ton"),
            QuoteCurrency::Usdt
        );
        assert_eq!(
            currency(FEED_ID_TSTON, "tonstakers-x-okx-ton"),
            QuoteCurrency::Usdt
        );
        assert_eq!(
            currency(FEED_ID_TSTON, "stonfi-tston-usd"),
            QuoteCurrency::Usdt
        );
        assert_eq!(currency(FEED_ID_TON, "kraken-ton-usd"), QuoteCurrency::Usd);
        assert_eq!(
            currency(FEED_ID_TON, "coinbase-ton-usd"),
            QuoteCurrency::Usd
        );
        assert_eq!(
            currency(FEED_ID_TON, "defillama-ton-usd"),
            QuoteCurrency::Usd
        );
        assert_eq!(
            currency(FEED_ID_USDT, "defillama-usdt-usd"),
            QuoteCurrency::Usd
        );
        assert_eq!(
            currency(FEED_ID_TSTON, "defillama-tston-usd"),
            QuoteCurrency::Usd
        );
        for feed in [FEED_ID_TON, FEED_ID_USDT, FEED_ID_TSTON] {
            let _ = collect_quotes(&adapters[&feed]).await;
        }
        let urls: Vec<String> = http
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.url.clone())
            .collect();
        assert!(
            urls.iter()
                .any(|u| u == "https://api.kraken.com/0/public/Ticker?pair=USDTUSD"),
            "{urls:?}"
        );
        assert!(
            urls.iter()
                .any(|u| u == "https://api.kraken.com/0/public/Ticker?pair=TONUSD"),
            "{urls:?}"
        );
        assert!(
            urls.iter()
                .any(|u| u.ends_with("/products/TON-USD/ticker")),
            "{urls:?}"
        );
        for coin in [
            "coingecko%3Athe%2Dopen%2Dnetwork",
            "coingecko%3Atether",
            "coingecko%3Atonstakers",
        ] {
            assert!(
                urls.iter()
                    .any(|u| u.contains("coins.llama.fi/prices/current/") && u.ends_with(coin)),
                "missing DefiLlama URL for {coin}: {urls:?}"
            );
        }
    }

    #[derive(Clone, Copy)]
    struct LiveProviderScenario {
        usdt_usd: &'static str,
        usdc_usdt: &'static str,
        pyth_usdt_price: &'static str,
        pyth_ton_price: &'static str,
        ton_usdt: &'static str,
        tston_ton: &'static str,
        ton_usd: &'static str,
        ton_pool_usdt_reserve: &'static str,
        tston_pool_usdt_reserve: &'static str,
        expected_usdt_wad: u128,
        okx_usdt_usd: &'static str,
        offline_source: Option<&'static str>,
    }

    struct LiveProviderMockHttp {
        now_ts: u64,
        scenario: LiveProviderScenario,
    }

    #[async_trait]
    impl HttpTransport for LiveProviderMockHttp {
        async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
            let url = request.url.as_str();
            let s = &self.scenario;
            if matches!(s.offline_source, Some("kraken"))
                && url.contains("api.kraken.com")
            {
                return Err(CoreError::Http("kraken offline".to_string()));
            }
            if matches!(s.offline_source, Some("kraken-and-defillama"))
                && (url.contains("api.kraken.com") || url.contains("coins.llama.fi"))
            {
                return Err(CoreError::Http("anchor sources offline".to_string()));
            }
            let body = if url.contains("hermes.pyth.network") {
                let is_ton = url.contains(DEFAULT_PYTH_TON_PRICE_ID);
                let id = if is_ton {
                    DEFAULT_PYTH_TON_PRICE_ID
                } else {
                    DEFAULT_PYTH_USDT_PRICE_ID
                };
                serde_json::json!({
                    "parsed": [{
                        "id": id.trim_start_matches("0x"),
                        "price": {
                            "price": if is_ton { s.pyth_ton_price } else { s.pyth_usdt_price },
                            "conf": "100000",
                            "expo": -8,
                            "publish_time": self.now_ts - 1,
                        }
                    }]
                })
            } else if url.contains("api.binance.com") {
                let is_ton = url.contains("GRAMUSDT");
                serde_json::json!({
                    "symbol": if is_ton { "GRAMUSDT" } else { "USDCUSDT" },
                    "lastPrice": if is_ton { s.ton_usdt } else { s.usdc_usdt },
                    "closeTime": (self.now_ts - 2) * 1000,
                })
            } else if url.contains("www.okx.com") {
                let is_ton = url.contains("GRAM");
                serde_json::json!({
                    "code": "0",
                    "data": [{
                        "instId": if is_ton { "GRAM-USDT" } else { "USDT-USDC" },
                        "last": if is_ton { s.ton_usdt } else { s.okx_usdt_usd },
                        "ts": ((self.now_ts - 3) * 1000).to_string(),
                    }]
                })
            } else if url.contains("api.kraken.com") {
                if url.contains("pair=TONUSD") {
                    serde_json::json!({
                        "error": [],
                        "result": { "TONUSD": { "c": [s.ton_usd, s.ton_usd] } }
                    })
                } else {
                    serde_json::json!({
                        "error": [],
                        "result": { "USDTZUSD": { "c": [s.usdt_usd, s.usdt_usd] } }
                    })
                }
            } else if url.contains("api.exchange.coinbase.com/products/USDT-USD/ticker") {
                serde_json::json!({
                    "price": s.usdt_usd,
                    "time": "2023-11-14T22:13:28Z",
                })
            } else if url.contains("api.exchange.coinbase.com/products/TON-USD/ticker") {
                serde_json::json!({
                    "price": s.ton_usd,
                    "time": "2023-11-14T22:13:28Z",
                })
            } else if url.contains("coins.llama.fi/prices/current/") {
                let (coin_id, price) = if url.contains("tonstakers") {
                    let tston_usd = s.tston_ton.parse::<f64>().unwrap()
                        * s.ton_usd.parse::<f64>().unwrap();
                    ("coingecko:tonstakers", format!("{tston_usd:.8}"))
                } else if url.contains("tether") {
                    ("coingecko:tether", s.usdt_usd.to_string())
                } else {
                    ("coingecko:the-open-network", s.ton_usd.to_string())
                };
                let mut coins = serde_json::Map::new();
                coins.insert(
                    coin_id.to_string(),
                    serde_json::json!({
                        "price": price,
                        "timestamp": self.now_ts - 6,
                        "confidence": 0.99,
                    }),
                );
                serde_json::json!({ "coins": coins })
            } else if url.contains("api.tonstakers.com") {
                serde_json::json!({
                    "status": 0,
                    "data": {
                        "staking_data": { "tsTONPrice": s.tston_ton },
                        "fetched_at": { "staking_data": self.now_ts - 4 },
                    }
                })
            } else if url.contains("api.ston.fi") {
                let is_tston = url.contains("EQC98");
                serde_json::json!({
                    "pool_list": [{
                        "address": if is_tston { "tston-pool" } else { "ton-pool" },
                        "is_locked": false,
                        "deprecated": false,
                        "token0_address": DEFAULT_USDT_ASSET,
                        "token1_address": if is_tston { DEFAULT_TSTON_ASSET } else { DEFAULT_TON_ASSET },
                        "reserve0": if is_tston { s.tston_pool_usdt_reserve } else { s.ton_pool_usdt_reserve },
                        "reserve1": "1000000000000",
                        "timestamp": self.now_ts - 5,
                    }]
                })
            } else {
                return Err(CoreError::Http(format!("unexpected URL {url}")));
            };
            Ok(HttpResponse {
                status: 200,
                body: serde_json::to_vec(&body).unwrap(),
                headers: Vec::new(),
            })
        }
    }

    fn live_depeg_scenarios() -> [LiveProviderScenario; 2] {
        [
            LiveProviderScenario {
                usdt_usd: "0.998",
                usdc_usdt: "1.002004",
                pyth_usdt_price: "99800000",
                pyth_ton_price: "500000000",
                ton_usdt: "5.010020",
                tston_ton: "1.08",
                ton_usd: "5.00",
                ton_pool_usdt_reserve: "5010020000",
                tston_pool_usdt_reserve: "5410820000",
                expected_usdt_wad: 998_000_000_000_000_000u128,
                okx_usdt_usd: "0.998",
                offline_source: None,
            },
            LiveProviderScenario {
                usdt_usd: "0.900",
                usdc_usdt: "1.111111",
                pyth_usdt_price: "90000000",
                pyth_ton_price: "500000000",
                ton_usdt: "5.5556",
                tston_ton: "1.08",
                ton_usd: "5.00",
                ton_pool_usdt_reserve: "5555555556",
                tston_pool_usdt_reserve: "6000000000",
                expected_usdt_wad: 900_000_000_000_000_000u128,
                okx_usdt_usd: "0.900",
                offline_source: None,
            },
        ]
    }

    fn live_usdc_depeg_scenario() -> LiveProviderScenario {
        // USDC depegs to $0.87 while USDT remains $1.00:
        // - true-USD anchors (Pyth, Kraken, Coinbase) print 1.00
        // - Binance USDCUSDT = 0.87 USDT per USDC -> inverted = 1.149425
        // - OKX USDT-USDC = 1.149425 USDC per USDT
        // Both USDC crosses are correlated and must collapse to 1 vote.
        LiveProviderScenario {
            usdt_usd: "1.000",
            usdc_usdt: "0.870",
            pyth_usdt_price: "100000000",
            pyth_ton_price: "500000000",
            ton_usdt: "5.00",
            tston_ton: "1.08",
            ton_usd: "5.00",
            ton_pool_usdt_reserve: "5000000000",
            tston_pool_usdt_reserve: "5400000000",
            expected_usdt_wad: 1_000_000_000_000_000_000u128,
            okx_usdt_usd: "1.149425",
            offline_source: None,
        }
    }

    #[tokio::test]
    async fn live_provider_inverts_usdc_usdt_at_0_2_and_10_percent_depegs_without_stalling() {
        let now_ts = 1_700_000_010u64;
        for scenario in live_depeg_scenarios() {
            let http = Arc::new(LiveProviderMockHttp { now_ts, scenario });
            let provider = LivePriceProvider::new(http);
            let adapters = provider.build_adapters(now_ts).unwrap();
            let binance_usdt = adapters[&FEED_ID_USDT]
                .iter()
                .find(|a| a.source_id() == "binance-usdt-usd")
                .unwrap()
                .clone();
            let quote = binance_usdt.fetch_quote().await.unwrap();
            assert!(
                quote.price_wad.abs_diff(scenario.expected_usdt_wad)
                    <= 1_000_000_000_000_000u128,
                "binance-usdt-usd inversion mismatch at USDT={}: {} vs {}",
                scenario.usdt_usd,
                quote.price_wad,
                scenario.expected_usdt_wad
            );

            let snapshots = provider.feed_snapshots(now_ts).await.unwrap();
            assert_eq!(snapshots.len(), 3);
            let snap = |id: u16| snapshots.iter().find(|s| s.feed_id == id).unwrap();
            assert!(
                snap(FEED_ID_USDT)
                    .price_wad
                    .abs_diff(scenario.expected_usdt_wad)
                    <= 1_000_000_000_000_000u128,
                "USDT feed mismatch at {}: {}",
                scenario.usdt_usd,
                snap(FEED_ID_USDT).price_wad
            );
            assert!(
                snap(FEED_ID_TON).price_wad.abs_diff(5 * WAD) <= 100_000_000_000_000u128,
                "TON feed mismatch at {}: {}",
                scenario.usdt_usd,
                snap(FEED_ID_TON).price_wad
            );
        }
    }

    #[tokio::test]
    async fn live_provider_normalizes_5_usd_ton_and_5_40_tston_under_usdt_depeg() {
        let now_ts = 1_700_000_010u64;
        let scenario = live_depeg_scenarios()[1];
        assert_eq!(scenario.usdt_usd, "0.900");
        let http = Arc::new(LiveProviderMockHttp { now_ts, scenario });
        let provider = LivePriceProvider::new(http);

        // Confirm the raw USDT-quoted sources really carry the unnormalized
        // 5.5556 / 6.00 figures so the assertions below prove normalization.
        let adapters = provider.build_adapters(now_ts).unwrap();
        let find = |feed: u16, id: &str| {
            adapters[&feed]
                .iter()
                .find(|a| a.source_id() == id)
                .unwrap()
                .clone()
        };
        let raw_binance_ton = find(FEED_ID_TON, "binance-ton-usd");
        assert_eq!(raw_binance_ton.quote_currency(), QuoteCurrency::Usdt);
        assert!(
            raw_binance_ton
                .fetch_quote()
                .await
                .unwrap()
                .price_wad
                .abs_diff(5_555_600_000_000_000_000u128)
                <= 1_000_000_000_000_000u128
        );
        let raw_stonfi_tston = find(FEED_ID_TSTON, "stonfi-tston-usd");
        assert_eq!(raw_stonfi_tston.quote_currency(), QuoteCurrency::Usdt);
        assert_eq!(
            raw_stonfi_tston.fetch_quote().await.unwrap().price_wad,
            6_000_000_000_000_000_000u128
        );

        let snapshots = provider.feed_snapshots(now_ts).await.unwrap();
        assert_eq!(snapshots.len(), 3);
        let snap = |id: u16| snapshots.iter().find(|s| s.feed_id == id).unwrap();
        let usdt = snap(FEED_ID_USDT);
        assert!(usdt.price_wad.abs_diff(900_000_000_000_000_000u128) <= 1_000_000_000_000_000u128);

        // TON is $5.00 USD (5.5556 USDT) -> aggregate must stay ~$5.00, not ~$5.55.
        let ton = snap(FEED_ID_TON);
        assert!(
            ton.price_wad.abs_diff(5 * WAD) <= 100_000_000_000_000u128,
            "TON not normalized: {}",
            ton.price_wad
        );
        assert!(ton.price_wad < 5_100_000_000_000_000_000u128);

        // tsTON at 1.08 TON = $5.40 USD (6.00 USDT) -> aggregate must stay
        // ~$5.40, not ~$6.00.
        let tston = snap(FEED_ID_TSTON);
        assert!(
            tston
                .price_wad
                .abs_diff(5_400_000_000_000_000_000u128)
                <= 100_000_000_000_000u128,
            "tsTON not normalized: {}",
            tston.price_wad
        );
        assert!(tston.price_wad < 5_500_000_000_000_000_000u128);
    }

    #[tokio::test]
    async fn live_provider_collapses_correlated_usdc_crosses_during_usdc_depeg() {
        let now_ts = 1_700_000_010u64;
        for offline in [None, Some("kraken-and-defillama")] {
            let mut scenario = live_usdc_depeg_scenario();
            scenario.offline_source = offline;
            let http = Arc::new(LiveProviderMockHttp { now_ts, scenario });
            let provider = LivePriceProvider::new(http);
            let adapters = provider.build_adapters(now_ts).unwrap();
            if offline.is_some() {
                // With Kraken + DefiLlama offline, collapse leaves 3 effective
                // votes (2 true-USD + 1 depegged USDC composite). Rejecting
                // the composite leaves 2 inliers < min_sources=3 => fail
                // closed (W1A F-01; no 2-of-3 bypass).
                let err = provider.feed_snapshots(now_ts).await.unwrap_err();
                assert!(err.to_string().contains("(2 < 3)"), "{err}");

                // With explicit min_sources=2 (strict pair mode), collapse
                // still rejects the depegged composite and uses the 2 USD anchors.
                let list = &adapters[&FEED_ID_USDT];
                let col = collect_quotes(list).await;
                let opts = AggregatorOptions {
                    now_ts,
                    max_age_sec: 60,
                    future_skew_sec: 5,
                    min_sources: 2,
                    ..AggregatorOptions::default()
                };
                let collapsed = collapse_correlated_usdc_crosses(
                    col.quotes,
                    list,
                    opts.sigma_floor_wad,
                    opts.outlier_k,
                );
                let agg = aggregate_feed(FEED_ID_USDT, &collapsed, &opts).unwrap();
                assert_eq!(agg.median_price_wad, WAD);
                assert_eq!(agg.used_sources, 2);
                assert_eq!(
                    agg.rejected_sources,
                    vec!["usdc-cross-composite".to_string()]
                );
                continue;
            }
            let snapshots = provider.feed_snapshots(now_ts).await.unwrap();
            assert_eq!(snapshots.len(), 3);
            let snap = |id: u16| snapshots.iter().find(|s| s.feed_id == id).unwrap();
            assert!(
                snap(FEED_ID_USDT).price_wad.abs_diff(WAD) <= 1_000_000_000_000_000u128,
                "offline={offline:?} USDT/USD={}",
                snap(FEED_ID_USDT).price_wad
            );
            assert!(
                snap(FEED_ID_TON).price_wad.abs_diff(5 * WAD) <= 100_000_000_000_000u128,
                "offline={offline:?} TON/USD={}",
                snap(FEED_ID_TON).price_wad
            );
            assert!(
                snap(FEED_ID_TSTON)
                    .price_wad
                    .abs_diff(5_400_000_000_000_000_000u128)
                    <= 100_000_000_000_000u128,
                "offline={offline:?} tsTON/USD={}",
                snap(FEED_ID_TSTON).price_wad
            );

            // Verify correlated USDC crosses collapse into 1 composite vote:
            // 5/5 online leaves 3 true-USD inliers at $1.00.
            let list = &adapters[&FEED_ID_USDT];
            let col = collect_quotes(list).await;
            let opts = AggregatorOptions {
                now_ts,
                max_age_sec: 60,
                future_skew_sec: 5,
                min_sources: 3,
                ..AggregatorOptions::default()
            };
            let collapsed = collapse_correlated_usdc_crosses(
                col.quotes,
                list,
                opts.sigma_floor_wad,
                opts.outlier_k,
            );
            let agg = aggregate_feed(FEED_ID_USDT, &collapsed, &opts).unwrap();
            assert_eq!(agg.median_price_wad, WAD);
            assert_eq!(agg.used_sources, 4);
        }
    }

    #[tokio::test]
    async fn normalize_usdt_quoted_quotes_propagates_reference_sigma_uncertainty() {
        struct FixedCurrency {
            id: String,
            currency: QuoteCurrency,
        }
        #[async_trait]
        impl PriceSourceAdapter for FixedCurrency {
            fn source_id(&self) -> &str {
                &self.id
            }
            fn quote_currency(&self) -> QuoteCurrency {
                self.currency
            }
            async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
                Err(CoreError::invalid("unused"))
            }
        }
        let adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![Arc::new(FixedCurrency {
            id: "ton-usdt".to_string(),
            currency: QuoteCurrency::Usdt,
        })];
        let ts = 100u32;
        let usdt_quotes = vec![
            PriceQuote {
                source_id: "u-a".to_string(),
                price_wad: 900_000_000_000_000_000,
                sigma_wad: 1_000_000_000_000_000,
                sample_ts: ts,
            },
            PriceQuote {
                source_id: "u-b".to_string(),
                price_wad: 900_000_000_000_000_000,
                sigma_wad: 1_000_000_000_000_000,
                sample_ts: ts,
            },
            PriceQuote {
                source_id: "u-c".to_string(),
                price_wad: 900_000_000_000_000_000,
                sigma_wad: 1_000_000_000_000_000,
                sample_ts: ts,
            },
        ];
        let usdt_agg = aggregate_feed(
            FEED_ID_USDT,
            &usdt_quotes,
            &AggregatorOptions {
                now_ts: ts as u64,
                ..AggregatorOptions::default()
            },
        )
        .unwrap();
        assert!(usdt_agg.sigma0_wad > 0);
        let quotes = vec![PriceQuote {
            source_id: "ton-usdt".to_string(),
            price_wad: 10 * WAD,
            sigma_wad: 0,
            sample_ts: ts + 2,
        }];
        let normalized =
            normalize_usdt_quoted_quotes(FEED_ID_TON, &adapters, quotes, &usdt_agg);
        assert_eq!(normalized.len(), 1);
        assert_eq!(normalized[0].price_wad, 9 * WAD);
        let expected_sigma = mul_div_floor_u128(10 * WAD, usdt_agg.sigma0_wad, WAD).unwrap();
        assert!(expected_sigma > 0);
        assert_eq!(normalized[0].sigma_wad, expected_sigma);
        assert_eq!(normalized[0].sample_ts, ts);
    }

    #[tokio::test]
    async fn live_provider_2026_sources_healthy_and_aggregate_three_feeds() {
        let now_ts = 1_700_000_010u64;
        let scenario = live_depeg_scenarios()[0];
        let http = Arc::new(LiveProviderMockHttp { now_ts, scenario });
        let provider = LivePriceProvider::new(http);
        let adapters = provider.build_adapters(now_ts).unwrap();
        let find = |feed: u16, id: &str| {
            adapters[&feed]
                .iter()
                .find(|a| a.source_id() == id)
                .unwrap_or_else(|| panic!("missing adapter {id} on feed {feed}"))
                .clone()
        };
        assert_eq!(
            find(FEED_ID_TON, "kraken-ton-usd")
                .fetch_quote()
                .await
                .unwrap()
                .price_wad,
            5 * WAD
        );
        assert_eq!(
            find(FEED_ID_TON, "coinbase-ton-usd")
                .fetch_quote()
                .await
                .unwrap()
                .price_wad,
            5 * WAD
        );
        assert_eq!(
            find(FEED_ID_TON, "defillama-ton-usd")
                .fetch_quote()
                .await
                .unwrap()
                .price_wad,
            5 * WAD
        );
        assert_eq!(
            find(FEED_ID_USDT, "defillama-usdt-usd")
                .fetch_quote()
                .await
                .unwrap()
                .price_wad,
            998_000_000_000_000_000
        );
        assert_eq!(
            find(FEED_ID_TSTON, "defillama-tston-usd")
                .fetch_quote()
                .await
                .unwrap()
                .price_wad,
            5_400_000_000_000_000_000
        );
        // TonstakersAdapter returns the tsTON/TON rate (1.08) multiplied by
        // TON/USD through the ProductPriceAdapter (1.08 * 5.00 = 5.40).
        let tonstakers = find(FEED_ID_TSTON, "tonstakers-x-pyth-ton");
        assert_eq!(
            tonstakers.fetch_quote().await.unwrap().price_wad,
            5_400_000_000_000_000_000
        );

        let snapshots = provider.feed_snapshots(now_ts).await.unwrap();
        assert_eq!(snapshots.len(), 3);
        let snap = |id: u16| snapshots.iter().find(|s| s.feed_id == id).unwrap();
        assert_eq!(snap(0).price_wad, 5 * WAD);
        assert_eq!(snap(1).price_wad, 998_000_000_000_000_000);
        assert_eq!(snap(2).price_wad, 5_400_000_000_000_000_000);
    }
}
