//! `aegis-indexer`: hardened axum HTTP indexer, telemetry refresh daemon,
//! atomic checkpointing and alert dispatch.

pub mod daemon;
pub mod server;
pub mod state;

pub use daemon::{
    build_daemon_from_env, load_indexer_config, run_from_env, run_indexer_daemon, EpochTelemetry,
    FileFeedProvider, IndexerConfig, IndexerDaemon, IndexerDaemonDeps, MarketPatch,
    OracleFeedProvider, RpcTelemetryFetcher, StaticFeedProvider, TelemetryBatch, TelemetryFetcher,
};
pub use server::{
    build_router, CorsConfig, IndexerServerState, Metrics, RateLimitDecision, RateLimiter,
    CSP_HEADER, MAX_URL_LENGTH,
};
pub use state::{
    create_default_indexer_state, derive_indexer_alerts, validate_indexer_state,
    DeviceSlotTelemetry, IndexerState, MarketTelemetry, PositionTelemetry, RegistryMarketTelemetry,
    RegistryTelemetry, UserAccountRecord, UserPositionRecord,
};
