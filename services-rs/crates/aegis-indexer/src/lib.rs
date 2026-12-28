//! `aegis-indexer`: hardened axum HTTP indexer, telemetry refresh daemon,
//! atomic checkpointing and alert dispatch.

pub mod daemon;
pub mod ohlcv;
pub mod server;
pub mod state;
pub mod ton_gateway;

pub use daemon::{
    build_daemon_from_env, load_indexer_config, run_from_env, run_indexer_daemon, EpochTelemetry,
    FileFeedProvider, IndexerConfig, IndexerDaemon, IndexerDaemonDeps, MarketPatch,
    OracleFeedProvider, RpcTelemetryFetcher, StaticFeedProvider, TelemetryBatch, TelemetryFetcher,
};
pub use ohlcv::{
    derive_ohlcv_candles, parse_binance_klines, parse_tonapi_rates_chart, HistoricalPricePoint,
    OhlcvPoint, OhlcvResponse, OhlcvRuntime, OhlcvRuntimeConfig,
};
pub use server::{
    build_router, CorsConfig, IndexerServerState, Metrics, RateLimitDecision, RateLimiter,
    CSP_HEADER, MAX_URL_LENGTH,
};
pub use state::{
    compute_market_irm_aprs, create_default_indexer_state, derive_indexer_alerts,
    validate_indexer_state, DeviceSlotTelemetry, IndexerState, MarketHistoryPoint,
    MarketTelemetry, PositionTelemetry, RegistryMarketTelemetry, RegistryTelemetry,
    UserAccountRecord, UserPositionRecord, HISTORY_DEDUP_WINDOW_SEC,
    HISTORY_HOUR_SEC, MAX_HISTORY_POINTS_PER_MARKET,
    MAX_HOURLY_HISTORY_POINTS_PER_MARKET,
};
pub use ton_gateway::{GatewayError, TonGatewayMetricsSnapshot, TonReadGateway};
