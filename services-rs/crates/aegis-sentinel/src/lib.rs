//! `aegis-sentinel`: read-only 24/7 security invariant & anomaly watchdog for
//! Aegis TON-PQ lending markets (ProtocolRegistry active/sunset discovery,
//! accounting/solvency + wTON backing + oracle/depeg/price-jump monitors,
//! GuardianTimelock governance watchdog and fail-safe `OP_GOV_INSTANT_PAUSE`
//! incident bundles for offline Guardian PQ quorum cosigning).

pub mod config;
pub mod daemon;
pub mod evaluate;
pub mod gov;
pub mod prices;
pub mod state;

pub use config::{
    default_test_config, load_sentinel_config, PriceMode, SentinelConfig, DEFAULT_LST_DEPEG_BPS,
    DEFAULT_PRICE_JUMP_BPS, DEFAULT_STABLE_DEPEG_BPS,
};
pub use daemon::{
    build_price_provider_from_config, configured_targets, run_daemon_from_env, SentinelDaemon,
    SentinelTickReport,
};
pub use evaluate::{
    effective_price_jump_bps, effective_s_total_drop_bps, evaluate_oracle_staleness,
    evaluate_pool_accounting, evaluate_price_anomalies, evaluate_wton_backing, update_feed_prev,
    PoolObservation, SentinelFinding,
};
pub use gov::{
    decode_gov_body, fetch_gov_delay_sec, poll_gov_transactions, GovEvent, GovEventKind,
};
pub use prices::{
    default_live_provider, FilePriceProvider, LivePriceProvider, SentinelPriceProvider,
    StaticPriceProvider,
};
pub use state::{
    FeedPrevState, GovCursor, IncidentReason, IncidentRef, PoolPrevState, SentinelCheckpointV1,
    SentinelIncident, SENTINEL_CHECKPOINT_VERSION, SENTINEL_INCIDENT_FORMAT,
    SENTINEL_INCIDENT_VERSION,
};
