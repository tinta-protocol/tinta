//! Clean-room on-chain STON.fi v1/v2 OHLCV indexer for the five canonical
//! Aegis TON-PQ markets (`0..4`).
//!
//! Pipeline:
//! - [`pools`]: live-verified canonical pool configurations/orientations.
//! - [`decoder`]: raw TL-B/BOC decoding of STON.fi pool swap transactions
//!   (never trusting TonAPI's convenience `decoded_body` fields) with strict
//!   rejection of failed/aborted/bounced/refunded/zero/dust swaps.
//! - [`aggregator`]: deterministic 1m candle store with exact multi-timeframe
//!   rollups, carry-forward `prev_close`, long-horizon `1h`/`1d` retention,
//!   `(lt, tx_hash)` idempotency, persisted sync cursors, and bounded 64 MiB
//!   atomic JSON checkpoints.
//! - [`fetcher`]: async TonAPI paginated `before_lt` backfill and incremental
//!   `last_seen_lt` sync over [`aegis_core::http::HttpTransport`].
//! - [`adnl_fetcher`]: direct ADNL liteserver `(lt, hash)` cursor backfill and
//!   incremental sync over [`aegis_core::ton::lite::LiteClientTrait`].

pub mod adnl_fetcher;
pub mod aggregator;
pub mod decoder;
pub mod fetcher;
pub mod pools;
#[cfg(test)]
pub(crate) mod test_fixtures;

pub use adnl_fetcher::{
    tlb_tx_to_raw, AdnlBackfillOutcome, AdnlPoolFetcher, DEFAULT_ADNL_PAGE_LIMIT,
    MAX_ADNL_PAGE_LIMIT, MAX_ADNL_SYNC_PAGES,
};
pub use aggregator::{
    read_checkpoint_bounded, write_checkpoint_atomic, Candle, IngestOutcome, OhlcvAggregator,
    Timeframe, DEFAULT_MAX_CANDLES, DEFAULT_MAX_DAILY_CANDLES, DEFAULT_MAX_HOURLY_CANDLES,
    MAX_CHECKPOINT_JSON_BYTES,
};
pub use decoder::{
    decode_swap_tlb_transaction, decode_swap_transaction, decode_v1_payment_request,
    decode_v1_swap_body, decode_v2_pay_to, decode_v2_swap_body, DecodeError, DecodedSwap,
    RawActionPhase, RawComputePhase, RawTonMessage, RawTonTransaction, V1PaymentRequest,
    V1SwapBody, V2PayTo, V2SwapBody, OP_STONFI_PAYMENT_REQUEST_V1, OP_STONFI_PAY_TO_V2,
    OP_STONFI_PAY_VAULT_V2, OP_STONFI_SWAP_V1, OP_STONFI_SWAP_V2, STONFI_SUCCESS_EXIT_CODE,
};
pub use fetcher::{
    parse_toncenter_v3_transactions, BackfillOutcome, IncrementalOutcome, TonApiClient,
    TonApiFetcherConfig, TonApiPage, DEFAULT_MIN_REQUEST_SPACING_MS, DEFAULT_PAGE_LIMIT,
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BASE_DELAY_MS, DEFAULT_TIMEOUT_MS, TONAPI_BASE_URL,
    TONCENTER_BASE_URL,
};
pub use pools::{
    base_token_master, canonical_pools, pool_by_market_id, OhlcvPoolConfig, RouterVersion,
    CANONICAL_MARKET_COUNT, STON_MASTER, TSTON_MASTER,
};
