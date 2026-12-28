//! Live mainnet verification tests for the Level 2 direct ADNL LiteClient and
//! ADNL-vs-Toncenter-v3 swap decoding parity.
//!
//! Every test here is marked `#[ignore]` so offline CI never touches the
//! network. Run explicitly with:
//! `cargo test -p aegis-ohlcv --test adnl_live_mainnet -- --ignored --nocapture`

use std::time::{SystemTime, UNIX_EPOCH};

use aegis_core::http::UreqHttpTransport;
use aegis_core::ton::boc_proof::{AccountStatusKind, VerifiedAccountState};
use aegis_core::ton::lite::{GlobalConfig, LiteClientPool, LiteClientPoolConfig};
use aegis_core::{CoreError, CoreResult, TonAddress};
use aegis_ohlcv::decoder::{decode_swap_transaction, DecodedSwap};
use aegis_ohlcv::fetcher::{
    TonApiClient, TonApiFetcherConfig, DEFAULT_TIMEOUT_MS, TONCENTER_BASE_URL,
};
use aegis_ohlcv::pools::{canonical_pools, pool_by_market_id};
use aegis_ohlcv::AdnlPoolFetcher;

fn print_swap(label: &str, swap: &DecodedSwap) {
    println!(
        "{label}: market_id={} lt={} tx_hash={} utime={} base_units={} quote_units={} price={} volume_quote={} is_buy={}",
        swap.market_id,
        swap.lt,
        swap.tx_hash,
        swap.utime,
        swap.base_units,
        swap.quote_units,
        swap.price,
        swap.volume_quote,
        swap.is_buy
    );
}

fn unwrap_present_state(
    state: VerifiedAccountState,
    context: &str,
) -> (u64, [u8; 32], u128, AccountStatusKind) {
    match state {
        VerifiedAccountState::Present {
            last_trans_lt,
            last_trans_hash,
            balance_nano,
            status,
        } => (last_trans_lt, last_trans_hash, balance_nano, status),
        VerifiedAccountState::Absent => panic!("{context}: verified account state is Absent"),
    }
}

#[tokio::test]
#[ignore]
async fn live_mainnet_adnl_all_five_pools() {
    let config = GlobalConfig::default_mainnet();
    assert_eq!(
        config.liteservers.len(),
        18,
        "embedded mainnet global config must expose 18 liteservers"
    );
    println!(
        "LIVE config: liteservers={} first={}:{}",
        config.liteservers.len(),
        config.liteservers[0].ip,
        config.liteservers[0].port
    );

    // `LiteClientPool` is not `Clone` and `Arc<LiteClientPool>` does not
    // implement `LiteClientTrait`; move the pool into the fetcher and use
    // `fetcher.client()` for direct LiteClientTrait calls.
    let pool = LiteClientPool::new(config, LiteClientPoolConfig::default())
        .expect("LiteClientPool::new with default mainnet config");
    let fetcher = AdnlPoolFetcher::new(pool);

    let server_time = fetcher
        .client()
        .get_time()
        .await
        .expect("live liteserver get_time");
    let local_wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after unix epoch")
        .as_secs();
    let delta_secs = server_time as i64 - local_wall as i64;
    println!(
        "LIVE get_time: server_time={server_time} local_wall={local_wall} delta_secs={delta_secs}"
    );
    assert!(
        server_time > 1_700_000_000,
        "live liteserver time {server_time} is not a sane unix timestamp"
    );
    assert!(
        delta_secs.abs() <= 600,
        "live liteserver time {server_time} differs from local wall clock {local_wall} by {delta_secs}s (>600s)"
    );

    let mc = fetcher
        .client()
        .get_masterchain_info()
        .await
        .expect("live liteserver get_masterchain_info");
    println!(
        "LIVE masterchain_info: seqno={} workchain={} shard={} root_hash={} file_hash={} state_root_hash={}",
        mc.last.seqno,
        mc.last.workchain,
        mc.last.shard,
        hex::encode(mc.last.root_hash),
        hex::encode(mc.last.file_hash),
        hex::encode(mc.state_root_hash)
    );
    assert_eq!(
        mc.last.workchain, -1,
        "masterchain info last block must be workchain -1"
    );
    assert!(
        mc.last.seqno > 0,
        "masterchain info last.seqno must be positive, got {}",
        mc.last.seqno
    );
    assert_ne!(
        mc.last.root_hash, [0u8; 32],
        "masterchain info last.root_hash must be non-zero"
    );

    for market in canonical_pools() {
        println!(
            "LIVE market_begin market_id={} symbol={} router_version={} pool_address={}",
            market.market_id,
            market.symbol,
            market.router_version.as_str(),
            market.pool_address
        );
        let addr = TonAddress::parse_basechain(&market.pool_address).unwrap_or_else(|e| {
            panic!(
                "market {} ({}) invalid basechain pool address {}: {e}",
                market.market_id, market.symbol, market.pool_address
            )
        });

        // 1. Full cryptographic shard_proof + proof + Account Merkle proofs.
        let state = fetcher
            .client()
            .get_account_state(&mc.last, &addr)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) get_account_state failed at mc seqno {} root_hash {}: {e}",
                    market.market_id,
                    market.symbol,
                    mc.last.seqno,
                    hex::encode(mc.last.root_hash)
                )
            });
        let (last_trans_lt, last_trans_hash, balance_nano, status) =
            unwrap_present_state(state, &format!("market {} ({})", market.market_id, market.symbol));
        println!(
            "LIVE account_state: market_id={} symbol={} address={} status={status:?} last_trans_lt={last_trans_lt} last_trans_hash={} balance_nano={balance_nano}",
            market.market_id,
            market.symbol,
            market.pool_address,
            hex::encode(last_trans_hash)
        );
        assert!(
            last_trans_lt > 0,
            "market {} ({}) expected last_trans_lt > 0, got {last_trans_lt}",
            market.market_id,
            market.symbol
        );
        assert_ne!(
            last_trans_hash, [0u8; 32],
            "market {} ({}) expected non-zero last_trans_hash",
            market.market_id,
            market.symbol
        );

        // 2. Paginated backfill: 2 pages = up to 32 transactions.
        let outcome = fetcher
            .backfill_pool(&market, None, None, 2)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) backfill_pool(2 pages) failed: {e}",
                    market.market_id, market.symbol
                )
            });
        println!(
            "LIVE backfill: market_id={} symbol={} pages_fetched={} transactions_seen={} swaps_decoded={} rejected={} ignored_non_swap={} reject_reasons={:?} next_before_lt={:?} next_before_hash={:?} exhausted={} history_pruned={}",
            market.market_id,
            market.symbol,
            outcome.pages_fetched,
            outcome.transactions_seen,
            outcome.swaps_decoded,
            outcome.rejected,
            outcome.ignored_non_swap,
            outcome.reject_reasons,
            outcome.next_before_lt,
            outcome.next_before_hash,
            outcome.exhausted,
            outcome.history_pruned
        );
        if let Some(latest) = outcome.swaps.last() {
            print_swap("LIVE latest_swap", latest);
        } else {
            println!(
                "LIVE latest_swap: market_id={} symbol={} <none>",
                market.market_id, market.symbol
            );
        }

        assert!(
            outcome.pages_fetched >= 1,
            "market {} ({}) expected pages_fetched >= 1, got {}",
            market.market_id,
            market.symbol,
            outcome.pages_fetched
        );
        assert!(
            outcome.transactions_seen >= 1,
            "market {} ({}) expected transactions_seen >= 1, got {}",
            market.market_id,
            market.symbol,
            outcome.transactions_seen
        );
        if market.market_id == 0 || market.market_id == 1 {
            assert!(
                outcome.swaps_decoded >= 1,
                "market {} ({}) expected >= 1 decoded swap in newest 2 pages, got {} (transactions_seen={} rejected={} ignored_non_swap={} reject_reasons={:?})",
                market.market_id,
                market.symbol,
                outcome.swaps_decoded,
                outcome.transactions_seen,
                outcome.rejected,
                outcome.ignored_non_swap,
                outcome.reject_reasons
            );
            for swap in &outcome.swaps {
                assert!(
                    swap.price.is_finite() && swap.price > 0.0,
                    "market {} ({}) swap lt={} tx_hash={} has invalid price {}",
                    market.market_id,
                    market.symbol,
                    swap.lt,
                    swap.tx_hash,
                    swap.price
                );
            }
        }
        assert!(
            outcome.exhausted
                || (outcome.next_before_lt.is_some() && outcome.next_before_hash.is_some()),
            "market {} ({}) backfill must either exhaust history or return both cursor parts; next_before_lt={:?} next_before_hash={:?}",
            market.market_id,
            market.symbol,
            outcome.next_before_lt,
            outcome.next_before_hash
        );

        // 3. Incremental sync 0-tx fast path from a freshly verified tip.
        let pre_mc = fetcher
            .client()
            .get_masterchain_info()
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) pre-sync get_masterchain_info failed: {e}",
                    market.market_id, market.symbol
                )
            });
        let pre_state = fetcher
            .client()
            .get_account_state(&pre_mc.last, &addr)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) pre-sync get_account_state failed: {e}",
                    market.market_id, market.symbol
                )
            });
        let (pre_lt, _, _, _) = unwrap_present_state(
            pre_state,
            &format!("market {} ({}) pre-sync", market.market_id, market.symbol),
        );
        let sync = fetcher
            .sync_incremental_pool(&market, Some(pre_lt), 2)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) sync_incremental_pool failed: {e}",
                    market.market_id, market.symbol
                )
            });
        let post_mc = fetcher
            .client()
            .get_masterchain_info()
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) post-sync get_masterchain_info failed: {e}",
                    market.market_id, market.symbol
                )
            });
        let post_state = fetcher
            .client()
            .get_account_state(&post_mc.last, &addr)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) post-sync get_account_state failed: {e}",
                    market.market_id, market.symbol
                )
            });
        let (post_lt, _, _, _) = unwrap_present_state(
            post_state,
            &format!("market {} ({}) post-sync", market.market_id, market.symbol),
        );
        println!(
            "LIVE incremental_sync: market_id={} symbol={} cursor_lt={} pre_sync_tip_lt={} post_sync_tip_lt={} pages_fetched={} transactions_seen={} new_transactions={} swaps_decoded={} rejected={} ignored_non_swap={} last_seen_lt={:?} reached_previous_cursor={} exhausted={}",
            market.market_id,
            market.symbol,
            pre_lt,
            pre_lt,
            post_lt,
            sync.pages_fetched,
            sync.transactions_seen,
            sync.new_transactions,
            sync.swaps_decoded,
            sync.rejected,
            sync.ignored_non_swap,
            sync.last_seen_lt,
            sync.reached_previous_cursor,
            sync.exhausted
        );
        assert!(
            sync.reached_previous_cursor,
            "market {} ({}) incremental sync must reach previous cursor (pages_fetched={} last_seen_lt={:?})",
            market.market_id,
            market.symbol,
            sync.pages_fetched,
            sync.last_seen_lt
        );
        if post_lt == pre_lt {
            assert_eq!(
                sync.pages_fetched, 0,
                "market {} ({}) zero-tx fast path must not call getTransactions when the verified tip is unchanged (cursor_lt={} post_sync_tip_lt={})",
                market.market_id, market.symbol, pre_lt, post_lt
            );
        } else {
            println!(
                "LIVE incremental_sync: market_id={} symbol={} a new transaction landed during the sync window (cursor_lt={} post_sync_tip_lt={}); allowing pages_fetched={}",
                market.market_id, market.symbol, pre_lt, post_lt, sync.pages_fetched
            );
        }
    }

    let health = fetcher.client().health_snapshot();
    println!(
        "LIVE health_snapshot: total_nodes={} connected_nodes={} healthy_nodes={} cooldown_nodes={}",
        health.total_nodes, health.connected_nodes, health.healthy_nodes, health.cooldown_nodes
    );
    fetcher.client().close_all();
    println!("LIVE pool closed");
}

#[tokio::test]
#[ignore]
async fn live_adnl_vs_toncenter_v3_parity() -> CoreResult<()> {
    let market = pool_by_market_id(0).expect("canonical market 0 exists");
    assert_eq!(market.symbol, "GRAM/USDT");

    let config = GlobalConfig::default_mainnet();
    assert_eq!(config.liteservers.len(), 18);
    let pool = LiteClientPool::new(config, LiteClientPoolConfig::default())
        .expect("LiteClientPool::new with default mainnet config");
    let adnl_fetcher = AdnlPoolFetcher::new(pool);

    // Newest 2 pages of market 0 GRAM/USDT via direct ADNL.
    let adnl = adnl_fetcher
        .backfill_pool(&market, None, None, 2)
        .await
        .expect("ADNL backfill of market 0 newest 2 pages");
    println!(
        "LIVE parity ADNL: market_id={} symbol={} pages_fetched={} transactions_seen={} swaps_decoded={} rejected={} ignored_non_swap={}",
        market.market_id,
        market.symbol,
        adnl.pages_fetched,
        adnl.transactions_seen,
        adnl.swaps_decoded,
        adnl.rejected,
        adnl.ignored_non_swap
    );
    for swap in &adnl.swaps {
        print_swap("LIVE parity ADNL swap", swap);
    }
    assert!(
        !adnl.swaps.is_empty(),
        "ADNL must decode at least one GRAM/USDT swap for parity (transactions_seen={} rejected={} ignored_non_swap={})",
        adnl.transactions_seen,
        adnl.rejected,
        adnl.ignored_non_swap
    );

    // Best-effort newest page of market 0 GRAM/USDT via Toncenter v3.
    let tc_config = TonApiFetcherConfig {
        base_url: TONCENTER_BASE_URL.to_string(),
        api_key: None,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        page_limit: 16,
        min_request_spacing_ms: 0,
        retry_attempts: 1,
        retry_base_delay_ms: 0,
        toncenter_base_url: Some(TONCENTER_BASE_URL.to_string()),
        toncenter_api_key: None,
        prefer_toncenter_when_anonymous: true,
    };
    let mut toncenter = TonApiClient::with_config(UreqHttpTransport, tc_config);
    let page = match toncenter.fetch_page(&market.pool_address, None, 16).await {
        Ok(page) => page,
        Err(err)
            if matches!(
                err,
                CoreError::Http(_) | CoreError::Timeout(_) | CoreError::RateLimited { .. }
            ) =>
        {
            println!(
                "LIVE parity SKIP: Toncenter v3 HTTP/network unavailable (best-effort): {err}"
            );
            adnl_fetcher.client().close_all();
            return Ok(());
        }
        Err(err) => {
            adnl_fetcher.client().close_all();
            panic!("LIVE parity FAIL: Toncenter v3 returned a non-HTTP error: {err}");
        }
    };

    let mut tc_swaps = Vec::new();
    for tx in &page.transactions {
        match decode_swap_transaction(&market, tx) {
            Ok(swap) => tc_swaps.push(swap),
            Err(err) => println!(
                "LIVE parity Toncenter tx decode rejected: lt={} hash={} err={err}",
                tx.lt, tx.hash
            ),
        }
    }
    println!(
        "LIVE parity Toncenter: market_id={} symbol={} transactions_seen={} swaps_decoded={}",
        market.market_id,
        market.symbol,
        page.transactions.len(),
        tc_swaps.len()
    );
    for swap in &tc_swaps {
        print_swap("LIVE parity Toncenter swap", swap);
    }

    let mut matched = 0usize;
    for adnl_swap in &adnl.swaps {
        let Some(tc_swap) = tc_swaps
            .iter()
            .find(|candidate| candidate.lt == adnl_swap.lt || candidate.tx_hash == adnl_swap.tx_hash)
        else {
            continue;
        };
        assert_eq!(
            adnl_swap.market_id, tc_swap.market_id,
            "parity market_id mismatch at lt={}",
            adnl_swap.lt
        );
        assert_eq!(
            adnl_swap.lt, tc_swap.lt,
            "parity lt mismatch for tx_hash={}",
            adnl_swap.tx_hash
        );
        assert_eq!(
            adnl_swap.tx_hash, tc_swap.tx_hash,
            "parity tx_hash mismatch at lt={}",
            adnl_swap.lt
        );
        assert_eq!(
            adnl_swap.utime, tc_swap.utime,
            "parity utime mismatch at lt={} tx_hash={}",
            adnl_swap.lt, adnl_swap.tx_hash
        );
        assert_eq!(
            adnl_swap.base_units, tc_swap.base_units,
            "parity base_units mismatch at lt={} tx_hash={}",
            adnl_swap.lt, adnl_swap.tx_hash
        );
        assert_eq!(
            adnl_swap.quote_units, tc_swap.quote_units,
            "parity quote_units mismatch at lt={} tx_hash={}",
            adnl_swap.lt, adnl_swap.tx_hash
        );
        assert_eq!(
            adnl_swap.is_buy, tc_swap.is_buy,
            "parity is_buy mismatch at lt={} tx_hash={}",
            adnl_swap.lt, adnl_swap.tx_hash
        );
        let price_diff = (adnl_swap.price - tc_swap.price).abs();
        assert!(
            price_diff < 1e-12,
            "parity price mismatch at lt={} tx_hash={}: adnl={} toncenter={} diff={price_diff:e}",
            adnl_swap.lt,
            adnl_swap.tx_hash,
            adnl_swap.price,
            tc_swap.price
        );
        matched += 1;
        println!(
            "LIVE parity MATCH: lt={} tx_hash={} utime={} base_units={} quote_units={} is_buy={} price_diff={price_diff:e}",
            adnl_swap.lt,
            adnl_swap.tx_hash,
            adnl_swap.utime,
            adnl_swap.base_units,
            adnl_swap.quote_units,
            adnl_swap.is_buy
        );
    }
    println!(
        "LIVE parity result: matched_exact_swaps={matched} adnl_swaps={} toncenter_swaps={}",
        adnl.swaps.len(),
        tc_swaps.len()
    );

    adnl_fetcher.client().close_all();
    assert!(
        matched >= 1,
        "expected at least one overlapping GRAM/USDT swap between ADNL newest 2 pages ({} swaps) and Toncenter v3 newest page ({} swaps)",
        adnl.swaps.len(),
        tc_swaps.len()
    );
    Ok(())
}
