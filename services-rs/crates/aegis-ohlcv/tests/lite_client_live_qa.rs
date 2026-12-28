//! Live TON mainnet E2E and soak QA for the direct ADNL LiteClient and the
//! Aegis OHLCV ADNL-backed pipeline.
//!
//! Every test here is marked `#[ignore]` so offline CI never touches the
//! network. Run explicitly with:
//! `cargo test --release -p aegis-ohlcv --test lite_client_live_qa -- --ignored --nocapture`

use std::collections::BTreeSet;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use tokio::task::JoinSet;

use aegis_core::http::UreqHttpTransport;
use aegis_core::ton::adnl::AdnlTcpConnection;
use aegis_core::ton::boc_proof::{AccountStatusKind, VerifiedAccountState};
use aegis_core::ton::lite::{
    GlobalConfig, LiteClientPool, LiteClientPoolConfig, LiteServerEndpoint,
};
use aegis_core::ton::tl::{self, MasterchainInfo};
use aegis_core::{CoreError, CoreResult, TonAddress};
use aegis_ohlcv::decoder::{decode_swap_transaction, DecodedSwap};
use aegis_ohlcv::fetcher::{
    TonApiClient, TonApiFetcherConfig, DEFAULT_TIMEOUT_MS, TONCENTER_BASE_URL,
};
use aegis_ohlcv::pools::{canonical_pools, OhlcvPoolConfig};
use aegis_ohlcv::{
    AdnlPoolFetcher, Candle, IngestOutcome, OhlcvAggregator, Timeframe,
};

const OFFICIAL_MAINNET_ZERO_STATE_ROOT_B64: &str =
    "F6OpKZKqvqeFp6CQmFomXNMfMj2EnaUSOXN+Mh+wVWk=";
const OFFICIAL_MAINNET_ZERO_STATE_FILE_B64: &str =
    "XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24=";

fn decode_base64_hash32(label: &str, encoded: &str) -> [u8; 32] {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .unwrap_or_else(|e| panic!("{label}: invalid base64: {e}"));
    assert_eq!(bytes.len(), 32, "{label}: expected 32 bytes, got {}", bytes.len());
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Test-local SHA-256 implementation so the absent-address preimage is
/// exactly `Sha256("tinta-liteclient-absent-qa-2026")` without touching
/// production dependencies.
fn sha256_32(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
        0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

struct NodeProbeSuccess {
    ping_ms: f64,
    time_delta_s: i64,
    mc: MasterchainInfo,
}

async fn probe_liteserver(endpoint: LiteServerEndpoint) -> Result<NodeProbeSuccess, String> {
    let addr: SocketAddr = SocketAddr::V4(SocketAddrV4::new(endpoint.ip, endpoint.port));
    let timeout = Duration::from_secs(5);
    let fut = async {
        let conn = AdnlTcpConnection::connect(addr, endpoint.pubkey, timeout, timeout)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let ping_rtt = conn
            .ping(timeout)
            .await
            .map_err(|e| format!("ping: {e}"))?;
        let ping_ms = ping_rtt.as_secs_f64() * 1000.0;

        let time_raw = conn
            .query_lite(&tl::encode_get_time(), timeout)
            .await
            .map_err(|e| format!("get_time: {e}"))?;
        let server_time = match tl::decode_lite_response(
            &time_raw,
            tl::TL_LITESERVER_CURRENT_TIME,
            tl::decode_current_time,
        )
        .map_err(|e| format!("get_time decode: {e}"))?
        {
            tl::LiteResponse::Ok(value) => value,
            tl::LiteResponse::ServerError(err) => {
                return Err(format!("get_time liteServer error: {err}"));
            }
        };
        let local_wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("local clock: {e}"))?
            .as_secs() as i64;
        let time_delta_s = i64::from(server_time) - local_wall;

        let mc_raw = conn
            .query_lite(&tl::encode_get_masterchain_info(), timeout)
            .await
            .map_err(|e| format!("get_masterchain_info: {e}"))?;
        let mc = match tl::decode_lite_response(
            &mc_raw,
            tl::TL_LITESERVER_MASTERCHAIN_INFO,
            tl::decode_masterchain_info,
        )
        .map_err(|e| format!("get_masterchain_info decode: {e}"))?
        {
            tl::LiteResponse::Ok(info) => info,
            tl::LiteResponse::ServerError(err) => {
                return Err(format!("get_masterchain_info liteServer error: {err}"));
            }
        };
        conn.close();
        Ok(NodeProbeSuccess {
            ping_ms,
            time_delta_s,
            mc,
        })
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "per-node 5s timeout".to_string())?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn live_qa_probe_all_18_mainnet_liteservers() {
    let config = GlobalConfig::default_mainnet();
    assert_eq!(
        config.liteservers.len(),
        18,
        "embedded official mainnet config must contain 18 liteservers"
    );
    let mut unique_endpoints = BTreeSet::new();
    let mut unique_pubkeys = BTreeSet::new();
    for endpoint in &config.liteservers {
        unique_endpoints.insert((endpoint.ip, endpoint.port));
        unique_pubkeys.insert(endpoint.pubkey);
    }
    assert_eq!(
        unique_endpoints.len(),
        18,
        "official mainnet config must contain 18 unique ip:port endpoints"
    );
    assert_eq!(
        unique_pubkeys.len(),
        18,
        "official mainnet config must contain 18 unique liteserver pubkeys"
    );

    let pinned_zero = config
        .zero_state
        .clone()
        .expect("official mainnet config must pin validator.zero_state");
    let expected_root = decode_base64_hash32(
        "official mainnet zero_state.root_hash",
        OFFICIAL_MAINNET_ZERO_STATE_ROOT_B64,
    );
    let expected_file = decode_base64_hash32(
        "official mainnet zero_state.file_hash",
        OFFICIAL_MAINNET_ZERO_STATE_FILE_B64,
    );
    assert_eq!(pinned_zero.workchain, -1, "pinned zero_state workchain");
    assert_eq!(
        pinned_zero.root_hash, expected_root,
        "pinned zero_state root_hash must match official mainnet value"
    );
    assert_eq!(
        pinned_zero.file_hash, expected_file,
        "pinned zero_state file_hash must match official mainnet value"
    );
    println!(
        "LIVE probe config: liteservers={} unique_endpoints={} unique_pubkeys={} zero_state_root={} zero_state_file={}",
        config.liteservers.len(),
        unique_endpoints.len(),
        unique_pubkeys.len(),
        hex::encode(pinned_zero.root_hash),
        hex::encode(pinned_zero.file_hash)
    );

    // Probe every endpoint individually with bounded concurrency (6 at a time).
    const MAX_CONCURRENCY: usize = 6;
    let endpoints = config.liteservers.clone();
    let mut results: Vec<Option<Result<NodeProbeSuccess, String>>> =
        (0..endpoints.len()).map(|_| None).collect();
    let mut set = JoinSet::new();
    let mut next_idx = 0usize;
    while next_idx < endpoints.len() || !set.is_empty() {
        while set.len() < MAX_CONCURRENCY && next_idx < endpoints.len() {
            let idx = next_idx;
            let endpoint = endpoints[idx].clone();
            set.spawn(async move { (idx, probe_liteserver(endpoint).await) });
            next_idx += 1;
        }
        if let Some(joined) = set.join_next().await {
            let (idx, result) = joined.expect("liteserver probe task panicked");
            results[idx] = Some(result);
        }
    }

    println!();
    println!("idx | ip:port                 | status |  ping_ms | time_delta_s |   mc_seqno | err");
    println!("----+-------------------------+--------+----------+--------------+------------+----");
    let mut reachable: Vec<(usize, &LiteServerEndpoint, &NodeProbeSuccess)> = Vec::new();
    let mut failed_indices: Vec<usize> = Vec::new();
    for (idx, endpoint) in config.liteservers.iter().enumerate() {
        let addr_str = format!("{}:{}", endpoint.ip, endpoint.port);
        match results[idx].as_ref().expect("probe result collected") {
            Ok(probe) => {
                println!(
                    "{:>3} | {:<23} | {:<6} | {:>8.1} | {:>12} | {:>10} | {}",
                    idx, addr_str, "OK", probe.ping_ms, probe.time_delta_s, probe.mc.last.seqno, "-"
                );
                reachable.push((idx, endpoint, probe));
            }
            Err(err) => {
                println!(
                    "{:>3} | {:<23} | {:<6} | {:>8} | {:>12} | {:>10} | {}",
                    idx, addr_str, "FAIL", "-", "-", "-", err
                );
                failed_indices.push(idx);
            }
        }
    }
    println!();

    let healthy_count = reachable.len();
    let mut seqnos: Vec<i32> = Vec::with_capacity(healthy_count);
    for (idx, endpoint, probe) in &reachable {
        let context = format!("liteserver idx {idx} ({}:{})", endpoint.ip, endpoint.port);
        assert_eq!(
            probe.mc.init, pinned_zero,
            "{context}: masterchain info zero_state does not match pinned official mainnet zero_state"
        );
        assert_eq!(
            probe.mc.last.workchain, -1,
            "{context}: masterchain last.workchain must be -1"
        );
        assert_eq!(
            probe.mc.last.shard,
            i64::MIN,
            "{context}: masterchain last.shard must be i64::MIN"
        );
        assert!(
            probe.mc.last.seqno > 0,
            "{context}: masterchain last.seqno must be positive, got {}",
            probe.mc.last.seqno
        );
        assert_ne!(
            probe.mc.last.root_hash, [0u8; 32],
            "{context}: masterchain last.root_hash must be non-zero"
        );
        assert_ne!(
            probe.mc.last.file_hash, [0u8; 32],
            "{context}: masterchain last.file_hash must be non-zero"
        );
        assert_ne!(
            probe.mc.state_root_hash, [0u8; 32],
            "{context}: masterchain state_root_hash must be non-zero"
        );
        assert!(
            probe.time_delta_s.abs() <= 600,
            "{context}: clock delta {}s exceeds +/-600s",
            probe.time_delta_s
        );
        seqnos.push(probe.mc.last.seqno);
    }

    println!(
        "LIVE probe summary: healthy={healthy_count}/{} failed_indices={failed_indices:?}",
        config.liteservers.len()
    );
    let min_seqno = *seqnos.iter().min().expect("at least one reachable node");
    let max_seqno = *seqnos.iter().max().expect("at least one reachable node");
    let seqno_skew = i64::from(max_seqno) - i64::from(min_seqno);
    println!(
        "LIVE probe seqno spread: {min_seqno}..={max_seqno} (skew={seqno_skew} blocks)"
    );

    assert!(
        healthy_count >= 10,
        "expected at least 10 of 18 official mainnet liteservers healthy & reachable, got {healthy_count}"
    );
    assert!(
        seqno_skew <= 60,
        "masterchain seqno propagation skew {seqno_skew} blocks exceeds 60 ({min_seqno}..={max_seqno})"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn live_qa_masterchain_and_absent_account_proofs() {
    let config = GlobalConfig::default_mainnet();
    assert_eq!(config.liteservers.len(), 18);
    let pinned_zero = config
        .zero_state
        .clone()
        .expect("official mainnet config must pin zero_state");
    let pool = LiteClientPool::new(config, LiteClientPoolConfig::default())
        .expect("LiteClientPool::new with default mainnet config");

    let mc = pool
        .get_masterchain_info()
        .await
        .expect("quorum-verified get_masterchain_info");
    println!(
        "LIVE masterchain quorum info: mc_seqno={} root_hash={} file_hash={} state_root_hash={} init_root={} init_file={}",
        mc.last.seqno,
        hex::encode(mc.last.root_hash),
        hex::encode(mc.last.file_hash),
        hex::encode(mc.state_root_hash),
        hex::encode(mc.init.root_hash),
        hex::encode(mc.init.file_hash)
    );
    assert_eq!(
        mc.init, pinned_zero,
        "quorum-verified masterchain info init must match pinned official mainnet zero_state"
    );
    assert_eq!(mc.last.workchain, -1);
    assert_eq!(mc.last.shard, i64::MIN);
    assert!(mc.last.seqno > 0);
    assert_ne!(mc.state_root_hash, [0u8; 32]);

    let masterchain_accounts = [
        ("elector", TonAddress::new(-1, [0x33; 32])),
        ("config", TonAddress::new(-1, [0x55; 32])),
    ];
    for (label, addr) in masterchain_accounts {
        let state = pool
            .get_account_state(&mc.last, &addr)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "LIVE account proof {label} (wc={} hash={}) failed at mc seqno {}: {e}",
                    addr.workchain,
                    hex::encode(addr.hash),
                    mc.last.seqno
                )
            });
        match &state {
            VerifiedAccountState::Present {
                last_trans_lt,
                last_trans_hash,
                balance_nano,
                status,
            } => {
                println!(
                    "LIVE account proof {label}: status={status:?} balance_nano={balance_nano} last_trans_lt={last_trans_lt} last_trans_hash={}",
                    hex::encode(last_trans_hash)
                );
                assert_eq!(
                    *status,
                    AccountStatusKind::Active,
                    "{label}: expected AccountStatusKind::Active, got {status:?}"
                );
                assert!(
                    *balance_nano > 0,
                    "{label}: expected balance_nano > 0, got {balance_nano}"
                );
                assert!(
                    *last_trans_lt > 0,
                    "{label}: expected last_trans_lt > 0, got {last_trans_lt}"
                );
                assert_ne!(
                    *last_trans_hash, [0u8; 32],
                    "{label}: expected non-zero last_trans_hash"
                );
            }
            VerifiedAccountState::Absent => {
                panic!("{label}: masterchain system account unexpectedly verified as Absent");
            }
        }
    }

    let absent_preimage = b"tinta-liteclient-absent-qa-2026";
    let absent_hash = sha256_32(absent_preimage);
    assert_eq!(
        hex::encode(absent_hash),
        "3df297838c5686474f1f7de6895665ee0c4423f29bd2e78db1abc20fcca5e568",
        "test-local SHA-256 helper must match the deterministic absent-account preimage"
    );
    let absent_addr = TonAddress::new(0, absent_hash);
    let absent_state = pool
        .get_account_state(&mc.last, &absent_addr)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "LIVE absent-account proof for basechain 0:{} failed at mc seqno {}: {e}",
                hex::encode(absent_hash),
                mc.last.seqno
            )
        });
    println!(
        "LIVE absent-account proof: wc=0 hash={} state={absent_state:?}",
        hex::encode(absent_hash)
    );
    assert!(
        matches!(absent_state, VerifiedAccountState::Absent),
        "expected deterministic non-existent basechain address to verify as VerifiedAccountState::Absent, got {absent_state:?}"
    );

    let health = pool.health_snapshot();
    println!(
        "LIVE masterchain proofs health: total_nodes={} connected_nodes={} healthy_nodes={} cooldown_nodes={}",
        health.total_nodes, health.connected_nodes, health.healthy_nodes, health.cooldown_nodes
    );
    assert_eq!(
        health.cooldown_nodes, 0,
        "expected zero liteserver cooldown/Byzantine false bans after valid proofs, health={health:?}"
    );
    pool.close_all();
    let after_close = pool.health_snapshot();
    assert_eq!(
        after_close.connected_nodes, 0,
        "close_all() must close every active ADNL connection"
    );
}

fn assert_valid_swaps(market: &OhlcvPoolConfig, label: &str, swaps: &[DecodedSwap]) {
    for swap in swaps {
        assert_eq!(
            swap.market_id, market.market_id,
            "{label}: swap market_id mismatch at lt={}",
            swap.lt
        );
        assert!(
            swap.lt > 0,
            "{label}: swap lt must be positive, got {}",
            swap.lt
        );
        assert!(
            swap.tx_hash.len() == 64
                && swap
                    .tx_hash
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "{label}: swap tx_hash must be 64 lowercase hex chars, got {:?} at lt={}",
            swap.tx_hash,
            swap.lt
        );
        assert!(
            swap.utime > 0,
            "{label}: swap utime must be positive for lt={}",
            swap.lt
        );
        assert!(
            swap.base_units > 0 && swap.quote_units > 0,
            "{label}: swap amounts must be positive at lt={} (base={} quote={})",
            swap.lt,
            swap.base_units,
            swap.quote_units
        );
        assert!(
            swap.price.is_finite() && swap.price > 0.0,
            "{label}: swap price must be finite and positive at lt={}, got {}",
            swap.lt,
            swap.price
        );
        assert!(
            swap.volume_quote.is_finite() && swap.volume_quote > 0.0,
            "{label}: swap volume_quote must be finite and positive at lt={}, got {}",
            swap.lt,
            swap.volume_quote
        );
    }
}

fn assert_valid_candles(
    market: &OhlcvPoolConfig,
    timeframe: Timeframe,
    candles: &[Candle],
    label: &str,
) {
    let step = timeframe.seconds();
    let mut prev_open_time: Option<u64> = None;
    for candle in candles {
        assert_eq!(
            candle.open_time % step,
            0,
            "{label} {}: open_time {} not aligned to {step}s",
            market.market_id,
            candle.open_time
        );
        if let Some(prev) = prev_open_time {
            assert!(
                candle.open_time > prev,
                "{label} {}: candles must be strictly ascending (prev={prev}, current={})",
                market.market_id,
                candle.open_time
            );
        }
        prev_open_time = Some(candle.open_time);
        assert!(
            candle.open.is_finite() && candle.open > 0.0,
            "{label} {}: invalid open at open_time={}",
            market.market_id,
            candle.open_time
        );
        assert!(
            candle.high.is_finite()
                && candle.low.is_finite()
                && candle.close.is_finite()
                && candle.low > 0.0,
            "{label} {}: invalid OHLC at open_time={}",
            market.market_id,
            candle.open_time
        );
        assert!(
            candle.high >= candle.open.max(candle.close),
            "{label} {}: high {} < max(open {}, close {}) at open_time={}",
            market.market_id,
            candle.high,
            candle.open,
            candle.close,
            candle.open_time
        );
        assert!(
            candle.low <= candle.open.min(candle.close),
            "{label} {}: low {} > min(open {}, close {}) at open_time={}",
            market.market_id,
            candle.low,
            candle.open,
            candle.close,
            candle.open_time
        );
        assert!(
            candle.volume_quote.is_finite()
                && candle.volume_quote >= 0.0
                && candle.volume_base.is_finite()
                && candle.volume_base >= 0.0,
            "{label} {}: invalid volume at open_time={}",
            market.market_id,
            candle.open_time
        );
        assert!(
            candle.trade_count > 0,
            "{label} {}: non-empty candle must have trade_count > 0 at open_time={}",
            market.market_id,
            candle.open_time
        );
        assert_eq!(
            candle.buy_count + candle.sell_count,
            candle.trade_count,
            "{label} {}: buy+sell counts must equal trade_count at open_time={}",
            market.market_id,
            candle.open_time
        );
    }
}

fn compare_candle_series_exact(
    market: &OhlcvPoolConfig,
    timeframe: Timeframe,
    loaded: &[Candle],
    expected: &[Candle],
) -> Option<String> {
    if loaded.len() != expected.len() {
        return Some(format!(
            "market {} ({}) tf={} candle count loaded={} expected={}",
            market.market_id,
            market.symbol,
            timeframe.as_str(),
            loaded.len(),
            expected.len()
        ));
    }
    let mut differing_fields = 0usize;
    let mut max_abs_diff = 0.0f64;
    let mut first_diff: Option<String> = None;
    for (idx, (l, e)) in loaded.iter().zip(expected.iter()).enumerate() {
        if l.open_time != e.open_time
            || l.trade_count != e.trade_count
            || l.buy_count != e.buy_count
            || l.sell_count != e.sell_count
        {
            differing_fields += 1;
            if first_diff.is_none() {
                first_diff = Some(format!(
                    "structural idx={idx} loaded=(open_time={}, trades={}, buys={}, sells={}) expected=(open_time={}, trades={}, buys={}, sells={})",
                    l.open_time, l.trade_count, l.buy_count, l.sell_count,
                    e.open_time, e.trade_count, e.buy_count, e.sell_count
                ));
            }
        }
        for (name, lv, ev) in [
            ("open", l.open, e.open),
            ("high", l.high, e.high),
            ("low", l.low, e.low),
            ("close", l.close, e.close),
            ("volume_quote", l.volume_quote, e.volume_quote),
            ("volume_base", l.volume_base, e.volume_base),
        ] {
            if lv != ev {
                differing_fields += 1;
                let diff = (lv - ev).abs();
                if diff > max_abs_diff {
                    max_abs_diff = diff;
                }
                if first_diff.is_none() {
                    first_diff = Some(format!(
                        "idx={idx} open_time={} field={name} loaded={lv:?} expected={ev:?} abs_diff={diff:e}",
                        e.open_time
                    ));
                }
            }
        }
    }
    if differing_fields == 0 {
        None
    } else {
        Some(format!(
            "market {} ({}) tf={} checkpoint roundtrip differs: differing_fields={differing_fields} max_abs_diff={max_abs_diff:e} first_diff={}",
            market.market_id,
            market.symbol,
            timeframe.as_str(),
            first_diff.unwrap_or_else(|| "unknown".to_string())
        ))
    }
}

async fn check_toncenter_v3_parity(
    market: &OhlcvPoolConfig,
    adnl_swaps: &[DecodedSwap],
) -> CoreResult<()> {
    println!(
        "LIVE parity begin: market_id={} symbol={} router={} adnl_swaps={}",
        market.market_id,
        market.symbol,
        market.router_version.as_str(),
        adnl_swaps.len()
    );
    if adnl_swaps.is_empty() {
        println!(
            "LIVE parity SKIP: market_id={} symbol={} has zero ADNL swaps in the 5-page window",
            market.market_id, market.symbol
        );
        return Ok(());
    }
    let min_adnl_lt = adnl_swaps.iter().map(|s| s.lt).min().expect("non-empty");
    let max_adnl_lt = adnl_swaps.iter().map(|s| s.lt).max().expect("non-empty");

    // Anonymous Toncenter v3 is rate-limited; leave a polite gap before the
    // first request and between pages so the V1/V2 cross-checks are not
    // spuriously throttled.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let tc_config = TonApiFetcherConfig {
        base_url: TONCENTER_BASE_URL.to_string(),
        api_key: None,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        page_limit: 64,
        min_request_spacing_ms: 1_500,
        retry_attempts: 1,
        retry_base_delay_ms: 0,
        toncenter_base_url: Some(TONCENTER_BASE_URL.to_string()),
        toncenter_api_key: None,
        prefer_toncenter_when_anonymous: true,
    };
    let mut toncenter = TonApiClient::with_config(UreqHttpTransport, tc_config);

    let mut tc_swaps: Vec<DecodedSwap> = Vec::new();
    let mut tc_txs_seen = 0usize;
    let mut tc_pages = 0usize;
    let mut before_lt: Option<u64> = None;
    loop {
        let page = match toncenter
            .fetch_page(&market.pool_address, before_lt, 64)
            .await
        {
            Ok(page) => page,
            Err(err)
                if matches!(
                    err,
                    CoreError::Http(_) | CoreError::Timeout(_) | CoreError::RateLimited { .. }
                ) =>
            {
                println!(
                    "LIVE parity SKIP: market_id={} symbol={} Toncenter v3 HTTP/network unavailable (best-effort): {err}",
                    market.market_id, market.symbol
                );
                return Ok(());
            }
            Err(err) => {
                return Err(CoreError::protocol(format!(
                    "market {} ({}) Toncenter v3 returned a non-HTTP error: {err}",
                    market.market_id, market.symbol
                )));
            }
        };
        tc_pages += 1;
        tc_txs_seen += page.transactions.len();
        for tx in &page.transactions {
            match decode_swap_transaction(market, tx) {
                Ok(swap) => tc_swaps.push(swap),
                Err(err) => println!(
                    "LIVE parity Toncenter tx decode rejected: market_id={} lt={} hash={} err={err}",
                    market.market_id, tx.lt, tx.hash
                ),
            }
        }
        let page_oldest_lt = page.transactions.iter().map(|tx| tx.lt).min();
        let next_before = page.next_before_lt();
        if page.transactions.is_empty() {
            break;
        }
        if page_oldest_lt.is_some_and(|oldest| oldest <= min_adnl_lt) {
            break;
        }
        let Some(next_before) = next_before else {
            break;
        };
        if before_lt == Some(next_before) || tc_pages >= 12 {
            break;
        }
        before_lt = Some(next_before);
    }
    println!(
        "LIVE parity Toncenter: market_id={} symbol={} pages={} transactions_seen={} swaps_decoded={}",
        market.market_id,
        market.symbol,
        tc_pages,
        tc_txs_seen,
        tc_swaps.len()
    );

    let mut matched = 0usize;
    let mut unmatched_adnl = 0usize;
    for adnl_swap in adnl_swaps {
        let Some(tc_swap) = tc_swaps
            .iter()
            .find(|candidate| candidate.lt == adnl_swap.lt || candidate.tx_hash == adnl_swap.tx_hash)
        else {
            unmatched_adnl += 1;
            println!(
                "LIVE parity UNMATCHED ADNL swap: market_id={} lt={} tx_hash={} utime={}",
                market.market_id, adnl_swap.lt, adnl_swap.tx_hash, adnl_swap.utime
            );
            continue;
        };
        assert_eq!(
            adnl_swap.market_id, tc_swap.market_id,
            "parity market_id mismatch at lt={} tx_hash={}",
            adnl_swap.lt, adnl_swap.tx_hash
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
            "LIVE parity MATCH: market_id={} lt={} tx_hash={} utime={} base_units={} quote_units={} is_buy={} price_diff={price_diff:e}",
            market.market_id,
            adnl_swap.lt,
            adnl_swap.tx_hash,
            adnl_swap.utime,
            adnl_swap.base_units,
            adnl_swap.quote_units,
            adnl_swap.is_buy
        );
    }

    // Reverse check: Toncenter must not reveal a valid swap inside the ADNL
    // lt window that ADNL pagination/decoding silently missed.
    let mut missing_in_adnl = 0usize;
    for tc_swap in &tc_swaps {
        if tc_swap.lt < min_adnl_lt || tc_swap.lt > max_adnl_lt {
            continue;
        }
        let found = adnl_swaps
            .iter()
            .any(|candidate| candidate.lt == tc_swap.lt || candidate.tx_hash == tc_swap.tx_hash);
        if !found {
            missing_in_adnl += 1;
            println!(
                "LIVE parity MISSING IN ADNL: market_id={} lt={} tx_hash={} utime={} base_units={} quote_units={} is_buy={}",
                market.market_id,
                tc_swap.lt,
                tc_swap.tx_hash,
                tc_swap.utime,
                tc_swap.base_units,
                tc_swap.quote_units,
                tc_swap.is_buy
            );
        }
    }
    println!(
        "LIVE parity result: market_id={} symbol={} adnl_swaps={} toncenter_swaps={} matched_exact={} unmatched_adnl={} missing_in_adnl={}",
        market.market_id,
        market.symbol,
        adnl_swaps.len(),
        tc_swaps.len(),
        matched,
        unmatched_adnl,
        missing_in_adnl
    );
    assert!(
        matched >= 1,
        "market {} ({}): expected at least one overlapping swap for ADNL/Toncenter parity (adnl_swaps={} toncenter_swaps={})",
        market.market_id,
        market.symbol,
        adnl_swaps.len(),
        tc_swaps.len()
    );
    assert_eq!(
        unmatched_adnl, 0,
        "market {} ({}): ADNL swaps missing from Toncenter v3 backfill window (adnl_swaps={} matched={})",
        market.market_id,
        market.symbol,
        adnl_swaps.len(),
        matched
    );
    assert_eq!(
        missing_in_adnl, 0,
        "market {} ({}): Toncenter v3 swaps inside ADNL lt window {min_adnl_lt}..={max_adnl_lt} missing from ADNL backfill",
        market.market_id,
        market.symbol
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn live_qa_deep_backfill_aggregator_and_parity() {
    let markets = canonical_pools();
    assert_eq!(markets.len(), 5, "expected 5 canonical mainnet pools");
    let mut total_pages = 0usize;
    let mut total_txs = 0usize;
    let mut total_swaps = 0usize;
    let mut adnl_swaps_for_parity: Vec<(OhlcvPoolConfig, Vec<DecodedSwap>)> = Vec::new();
    let mut checkpoint_roundtrip_failures: Vec<String> = Vec::new();

    for market in &markets {
        let config = GlobalConfig::default_mainnet();
        assert_eq!(config.liteservers.len(), 18);
        let pool = LiteClientPool::new(config, LiteClientPoolConfig::default())
            .expect("LiteClientPool::new with default mainnet config");
        let fetcher = AdnlPoolFetcher::new(pool);

        // Step 1: newest 2 pages (~32 txs).
        let step1 = fetcher
            .backfill_pool(market, None, None, 2)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) step1 backfill_pool(2 pages) failed: {e}",
                    market.market_id, market.symbol
                )
            });
        println!(
            "LIVE deep_backfill step1: market_id={} symbol={} router={} pages_fetched={} transactions_seen={} swaps_decoded={} rejected={} ignored_non_swap={} reject_reasons={:?} next_before_lt={:?} exhausted={} history_pruned={}",
            market.market_id,
            market.symbol,
            market.router_version.as_str(),
            step1.pages_fetched,
            step1.transactions_seen,
            step1.swaps_decoded,
            step1.rejected,
            step1.ignored_non_swap,
            step1.reject_reasons,
            step1.next_before_lt,
            step1.exhausted,
            step1.history_pruned
        );
        assert!(
            step1.pages_fetched >= 1,
            "market {} ({}) step1 must fetch at least 1 page, got {}",
            market.market_id,
            market.symbol,
            step1.pages_fetched
        );
        assert!(
            step1.transactions_seen >= 1,
            "market {} ({}) step1 must observe at least 1 transaction, got {}",
            market.market_id,
            market.symbol,
            step1.transactions_seen
        );
        assert_valid_swaps(market, "step1", &step1.swaps);
        assert!(
            step1.exhausted
                || (step1.next_before_lt.is_some() && step1.next_before_hash.is_some()),
            "market {} ({}) step1 must either exhaust history or return both ADNL cursor parts; lt={:?} hash={:?}",
            market.market_id,
            market.symbol,
            step1.next_before_lt,
            step1.next_before_hash
        );

        // Step 2 (if not exhausted): resume from (next_before_lt, next_before_hash)
        // with 3 more pages (total up to 5 pages / ~80 txs per pool).
        let step2 = if step1.exhausted {
            println!(
                "LIVE deep_backfill step2: market_id={} symbol={} skipped (step1 exhausted/history_pruned={})",
                market.market_id, market.symbol, step1.history_pruned
            );
            None
        } else {
            let next_lt = step1
                .next_before_lt
                .expect("non-exhausted step1 must expose next_before_lt");
            let next_hash = step1
                .next_before_hash
                .as_deref()
                .expect("non-exhausted step1 must expose next_before_hash");
            assert!(
                next_lt > 0 && next_lt <= i64::MAX as u64,
                "market {} ({}) returned invalid ADNL resume cursor lt={next_lt}",
                market.market_id,
                market.symbol
            );
            let outcome = fetcher
                .backfill_pool(market, Some(next_lt), Some(next_hash), 3)
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "market {} ({}) step2 backfill_pool(lt={next_lt}, hash={next_hash}, 3 pages) failed: {e}",
                        market.market_id, market.symbol
                    )
                });
            println!(
                "LIVE deep_backfill step2: market_id={} symbol={} resume_lt={} resume_hash={} pages_fetched={} transactions_seen={} swaps_decoded={} rejected={} ignored_non_swap={} reject_reasons={:?} next_before_lt={:?} exhausted={} history_pruned={}",
                market.market_id,
                market.symbol,
                next_lt,
                next_hash,
                outcome.pages_fetched,
                outcome.transactions_seen,
                outcome.swaps_decoded,
                outcome.rejected,
                outcome.ignored_non_swap,
                outcome.reject_reasons,
                outcome.next_before_lt,
                outcome.exhausted,
                outcome.history_pruned
            );
            assert!(
                outcome.pages_fetched >= 1,
                "market {} ({}) step2 must fetch at least 1 resumed page, got {}",
                market.market_id,
                market.symbol,
                outcome.pages_fetched
            );
            assert!(
                outcome.exhausted
                    || (outcome.next_before_lt.is_some() && outcome.next_before_hash.is_some()),
                "market {} ({}) step2 must either exhaust history or return both cursor parts; lt={:?} hash={:?}",
                market.market_id,
                market.symbol,
                outcome.next_before_lt,
                outcome.next_before_hash
            );
            assert_valid_swaps(market, "step2", &outcome.swaps);
            Some(outcome)
        };

        // Dedup + strictly decreasing lt across the resume boundary.
        let mut seen_keys: BTreeSet<(u64, String)> = BTreeSet::new();
        let mut all_swaps: Vec<DecodedSwap> = Vec::new();
        for (step_label, swaps) in [
            ("step1", step1.swaps.as_slice()),
            (
                "step2",
                step2.as_ref().map_or(&[][..], |outcome| outcome.swaps.as_slice()),
            ),
        ] {
            for swap in swaps {
                assert!(
                    seen_keys.insert((swap.lt, swap.tx_hash.clone())),
                    "market {} ({}) duplicate (lt, tx_hash)=({}, {}) across {step_label} backfill",
                    market.market_id,
                    market.symbol,
                    swap.lt,
                    swap.tx_hash
                );
                all_swaps.push(swap.clone());
            }
        }
        if let Some(step2) = &step2 {
            if !step1.swaps.is_empty() && !step2.swaps.is_empty() {
                let step1_min_lt = step1.swaps.iter().map(|s| s.lt).min().expect("non-empty");
                let step2_max_lt = step2.swaps.iter().map(|s| s.lt).max().expect("non-empty");
                assert!(
                    step2_max_lt < step1_min_lt,
                    "market {} ({}) step2 lt must be strictly below step1: step1_min={step1_min_lt} step2_max={step2_max_lt}",
                    market.market_id,
                    market.symbol
                );
            }
            if let Some(resume_lt) = step1.next_before_lt {
                for swap in &step1.swaps {
                    assert!(
                        swap.lt > resume_lt,
                        "market {} ({}) step1 swap lt={} must be above resume cursor {resume_lt}",
                        market.market_id,
                        market.symbol,
                        swap.lt
                    );
                }
                for swap in &step2.swaps {
                    assert!(
                        swap.lt <= resume_lt,
                        "market {} ({}) step2 swap lt={} must be at/below inclusive resume cursor {resume_lt}",
                        market.market_id,
                        market.symbol,
                        swap.lt
                    );
                }
            }
        }

        let step1_txs = step1.transactions_seen;
        let step2_txs = step2.as_ref().map_or(0, |o| o.transactions_seen);
        let step1_pages = step1.pages_fetched;
        let step2_pages = step2.as_ref().map_or(0, |o| o.pages_fetched);
        total_pages += step1_pages + step2_pages;
        total_txs += step1_txs + step2_txs;
        total_swaps += all_swaps.len();
        println!(
            "LIVE deep_backfill summary: market_id={} symbol={} router={} pages_total={} (s1={}, s2={}) txs_total={} (s1={}, s2={}) unique_swaps={}",
            market.market_id,
            market.symbol,
            market.router_version.as_str(),
            step1_pages + step2_pages,
            step1_pages,
            step2_pages,
            step1_txs + step2_txs,
            step1_txs,
            step2_txs,
            all_swaps.len()
        );

        // Ingest all swaps into OhlcvAggregator and validate 1m/1h/1d candles.
        let mut aggregator = OhlcvAggregator::new(market.clone());
        let mut inserted = 0usize;
        let mut duplicates = 0usize;
        for swap in &all_swaps {
            match aggregator.ingest_swap(swap).unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) ingest_swap failed at lt={} tx_hash={}: {e}",
                    market.market_id, market.symbol, swap.lt, swap.tx_hash
                )
            }) {
                IngestOutcome::Inserted => inserted += 1,
                IngestOutcome::Duplicate => duplicates += 1,
            }
        }
        assert_eq!(
            duplicates, 0,
            "market {} ({}) freshly ingested unique swaps must not report Duplicate",
            market.market_id, market.symbol
        );
        assert_eq!(
            inserted,
            all_swaps.len(),
            "market {} ({}) inserted swap count mismatch",
            market.market_id,
            market.symbol
        );
        assert_eq!(
            aggregator.seen_count(),
            all_swaps.len(),
            "market {} ({}) aggregator seen_count mismatch",
            market.market_id,
            market.symbol
        );
        for timeframe in [Timeframe::M1, Timeframe::H1, Timeframe::D1] {
            let candles = aggregator.candles(timeframe);
            if !all_swaps.is_empty() {
                assert!(
                    !candles.is_empty(),
                    "market {} ({}) expected non-empty {} candles for {} swaps",
                    market.market_id,
                    market.symbol,
                    timeframe.as_str(),
                    all_swaps.len()
                );
            }
            assert_valid_candles(market, timeframe, &candles, "aggregator");
            println!(
                "LIVE deep_backfill candles: market_id={} symbol={} tf={} candles={} first_open={:?} last_open={:?}",
                market.market_id,
                market.symbol,
                timeframe.as_str(),
                candles.len(),
                candles.first().map(|c| c.open_time),
                candles.last().map(|c| c.open_time)
            );
        }

        // Persist and reload an atomic checkpoint in a tempdir and assert exact
        // roundtrip of candles, cursors, seen set and completion flag.
        let cursor_source = step2.as_ref().unwrap_or(&step1);
        aggregator.set_last_seen_lt(all_swaps.iter().map(|s| s.lt).max());
        match (
            cursor_source.next_before_lt,
            cursor_source.next_before_hash.clone(),
        ) {
            (Some(lt), Some(hash)) => {
                aggregator
                    .set_backfill_cursor(Some(lt), Some(hash), None)
                    .expect("set valid ADNL backfill cursor on aggregator");
            }
            (None, None) => {
                aggregator
                    .set_backfill_cursor(None, None, None)
                    .expect("clear ADNL backfill cursor on aggregator");
            }
            other => panic!(
                "market {} ({}) inconsistent cursor parts from final backfill: {other:?}",
                market.market_id, market.symbol
            ),
        }
        aggregator.set_backfill_complete(cursor_source.exhausted);

        let dir = tempfile::tempdir().expect("tempdir for checkpoint roundtrip");
        let checkpoint_path = dir
            .path()
            .join(format!("market_{}_ohlcv_checkpoint.json", market.market_id));
        aggregator
            .save_checkpoint(&checkpoint_path)
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) save_checkpoint failed: {e}",
                    market.market_id, market.symbol
                )
            });
        assert!(
            checkpoint_path.is_file(),
            "market {} ({}) checkpoint file missing after save",
            market.market_id,
            market.symbol
        );
        let dir_entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read tempdir")
            .map(|entry| entry.expect("dir entry").file_name())
            .collect();
        assert_eq!(
            dir_entries.len(),
            1,
            "market {} ({}) atomic save left stray temp files: {dir_entries:?}",
            market.market_id,
            market.symbol
        );
        let loaded = OhlcvAggregator::load_checkpoint(&checkpoint_path, market.clone())
            .unwrap_or_else(|e| {
                panic!(
                    "market {} ({}) load_checkpoint failed: {e}",
                    market.market_id, market.symbol
                )
            });
        for timeframe in [Timeframe::M1, Timeframe::H1, Timeframe::D1] {
            let loaded_candles = loaded.candles(timeframe);
            let expected_candles = aggregator.candles(timeframe);
            if let Some(mismatch) = compare_candle_series_exact(
                market,
                timeframe,
                &loaded_candles,
                &expected_candles,
            ) {
                println!("LIVE deep_backfill checkpoint DRIFT: {mismatch}");
                checkpoint_roundtrip_failures.push(mismatch);
            } else {
                println!(
                    "LIVE deep_backfill checkpoint exact roundtrip OK: market_id={} tf={} candles={}",
                    market.market_id,
                    timeframe.as_str(),
                    loaded_candles.len()
                );
            }
        }
        if loaded.base_candles() != aggregator.base_candles() {
            let msg = format!(
                "market {} ({}) checkpoint roundtrip base_candles mismatch",
                market.market_id, market.symbol
            );
            println!("LIVE deep_backfill checkpoint DRIFT: {msg}");
            checkpoint_roundtrip_failures.push(msg);
        }
        assert_eq!(loaded.seen_count(), aggregator.seen_count());
        assert_eq!(loaded.last_seen_lt(), aggregator.last_seen_lt());
        assert_eq!(
            loaded.backfill_before_lt(),
            aggregator.backfill_before_lt()
        );
        assert_eq!(
            loaded.backfill_before_hash(),
            aggregator.backfill_before_hash()
        );
        assert_eq!(
            loaded.backfill_complete(),
            aggregator.backfill_complete()
        );
        println!(
            "LIVE deep_backfill checkpoint: market_id={} symbol={} path={} bytes={} seen={} last_seen_lt={:?} cursor_lt={:?} complete={}",
            market.market_id,
            market.symbol,
            checkpoint_path.display(),
            std::fs::metadata(&checkpoint_path)
                .expect("checkpoint metadata")
                .len(),
            loaded.seen_count(),
            loaded.last_seen_lt(),
            loaded.backfill_before_lt(),
            loaded.backfill_complete()
        );

        if market.market_id == 0 || market.market_id == 4 {
            adnl_swaps_for_parity.push((market.clone(), all_swaps));
        }

        fetcher.client().close_all();
        let health = fetcher.client().health_snapshot();
        println!(
            "LIVE deep_backfill health: market_id={} total_nodes={} connected_nodes={} healthy_nodes={} cooldown_nodes={}",
            market.market_id,
            health.total_nodes,
            health.connected_nodes,
            health.healthy_nodes,
            health.cooldown_nodes
        );
        assert_eq!(
            health.cooldown_nodes, 0,
            "market {} ({}) unexpected liteserver cooldown/Byzantine ban during deep backfill: {health:?}",
            market.market_id, market.symbol
        );
    }

    println!(
        "LIVE deep_backfill TOTAL across 5 pools: pages={total_pages} transactions_seen={total_txs} unique_swaps={total_swaps}"
    );
    assert!(
        total_txs >= 100,
        "expected deep 5-pool backfill to fetch substantial live history, got only {total_txs} transactions across {total_pages} pages"
    );

    // Best-effort live Toncenter v3 cross-check on V2 (market 0 GRAM/USDT) and
    // V1 (market 4 STON/GRAM).
    assert_eq!(
        adnl_swaps_for_parity.len(),
        2,
        "must collect ADNL swap windows for both V2 market 0 and V1 market 4"
    );
    for (market, swaps) in &adnl_swaps_for_parity {
        check_toncenter_v3_parity(market, swaps)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "Toncenter v3 parity check failed for market {} ({}): {e}",
                    market.market_id, market.symbol
                )
            });
    }

    assert!(
        checkpoint_roundtrip_failures.is_empty(),
        "checkpoint save/reload roundtrip is not bit-exact:\n{}",
        checkpoint_roundtrip_failures.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn live_qa_multi_tick_soak() {
    let config = GlobalConfig::default_mainnet();
    assert_eq!(config.liteservers.len(), 18);
    let pool_config = LiteClientPoolConfig::default();
    assert_eq!(
        pool_config.mc_info_cache_ttl_ms, 2_000,
        "default LiteClientPoolConfig must use 2s masterchain info cache TTL"
    );
    let pool = LiteClientPool::new(config, pool_config)
        .expect("LiteClientPool::new with default mainnet config");
    let fetcher = AdnlPoolFetcher::new(pool);
    let markets = canonical_pools();
    assert_eq!(markets.len(), 5);

    // Fetch cryptographically verified tips for all 5 canonical pools.
    let mut cursors: Vec<u64> = Vec::with_capacity(markets.len());
    for market in &markets {
        let mc = fetcher
            .client()
            .get_masterchain_info()
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "soak tip get_masterchain_info failed for market {} ({}): {e}",
                    market.market_id, market.symbol
                )
            });
        let addr = TonAddress::parse_basechain(&market.pool_address)
            .unwrap_or_else(|e| panic!("invalid pool address {}: {e}", market.pool_address));
        let state = fetcher
            .client()
            .get_account_state(&mc.last, &addr)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "soak tip get_account_state failed for market {} ({}): {e}",
                    market.market_id, market.symbol
                )
            });
        let tip_lt = match state {
            VerifiedAccountState::Present { last_trans_lt, .. } => last_trans_lt,
            VerifiedAccountState::Absent => {
                panic!(
                    "soak tip market {} ({}) unexpectedly absent",
                    market.market_id, market.symbol
                )
            }
        };
        assert!(
            tip_lt > 0,
            "market {} ({}) verified tip last_trans_lt must be positive",
            market.market_id,
            market.symbol
        );
        println!(
            "LIVE soak tip: market_id={} symbol={} mc_seqno={} tip_lt={}",
            market.market_id, market.symbol, mc.last.seqno, tip_lt
        );
        cursors.push(tip_lt);
    }

    // 3 incremental sync ticks; tick 1 immediately reuses the warm mc_info cache
    // and hits the 0-tx fast path, ticks 2 & 3 run ~3s later after the 2s TTL
    // expires and therefore re-verify quorum MasterchainInfo + proofs.
    for tick in 1..=3u8 {
        if tick > 1 {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        let mut tick_pages = 0usize;
        let mut tick_new_transactions = 0usize;
        let mut tick_swaps = 0usize;
        for (idx, market) in markets.iter().enumerate() {
            let outcome = fetcher
                .sync_incremental_pool(market, Some(cursors[idx]), 2)
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "soak tick {tick} market {} ({}) sync_incremental_pool failed: {e}",
                        market.market_id, market.symbol
                    )
                });
            println!(
                "LIVE soak tick={tick} market_id={} symbol={} pages_fetched={} transactions_seen={} new_transactions={} swaps_decoded={} rejected={} ignored_non_swap={} reached_previous_cursor={} exhausted={} last_seen_lt={:?}",
                market.market_id,
                market.symbol,
                outcome.pages_fetched,
                outcome.transactions_seen,
                outcome.new_transactions,
                outcome.swaps_decoded,
                outcome.rejected,
                outcome.ignored_non_swap,
                outcome.reached_previous_cursor,
                outcome.exhausted,
                outcome.last_seen_lt
            );
            assert!(
                outcome.reached_previous_cursor,
                "soak tick {tick} market {} ({}): incremental sync must reach previous cursor (cursor={}, pages_fetched={}, last_seen_lt={:?})",
                market.market_id,
                market.symbol,
                cursors[idx],
                outcome.pages_fetched,
                outcome.last_seen_lt
            );
            tick_pages += outcome.pages_fetched;
            tick_new_transactions += outcome.new_transactions;
            tick_swaps += outcome.swaps_decoded;
            if let Some(new_cursor) = outcome.last_seen_lt {
                if new_cursor > cursors[idx] {
                    cursors[idx] = new_cursor;
                }
            }
        }
        let health = fetcher.client().health_snapshot();
        println!(
            "LIVE soak tick={tick} summary: pages_fetched={} new_transactions={} swaps_decoded={} connected_nodes={} healthy_nodes={} cooldown_nodes={} total_nodes={}",
            tick_pages,
            tick_new_transactions,
            tick_swaps,
            health.connected_nodes,
            health.healthy_nodes,
            health.cooldown_nodes,
            health.total_nodes
        );
        assert_eq!(
            health.cooldown_nodes, 0,
            "soak tick {tick}: spurious liteserver cooldown/Byzantine ban detected: {health:?}"
        );
    }

    let before_close = fetcher.client().health_snapshot();
    println!(
        "LIVE soak before close_all: total_nodes={} connected_nodes={} healthy_nodes={} cooldown_nodes={}",
        before_close.total_nodes,
        before_close.connected_nodes,
        before_close.healthy_nodes,
        before_close.cooldown_nodes
    );
    fetcher.client().close_all();
    let after_close = fetcher.client().health_snapshot();
    println!(
        "LIVE soak after close_all: total_nodes={} connected_nodes={} healthy_nodes={} cooldown_nodes={}",
        after_close.total_nodes,
        after_close.connected_nodes,
        after_close.healthy_nodes,
        after_close.cooldown_nodes
    );
    assert_eq!(
        after_close.connected_nodes, 0,
        "close_all() must leave zero connected nodes, got {after_close:?}"
    );
    assert_eq!(
        after_close.cooldown_nodes, 0,
        "close_all() must leave zero nodes in cooldown, got {after_close:?}"
    );
    assert_eq!(
        after_close.healthy_nodes, after_close.total_nodes,
        "close_all() must leave every node healthy (not in cooldown), got {after_close:?}"
    );
    assert_eq!(after_close.total_nodes, 18);
    println!(
        "LIVE soak final cursors: {:?}",
        markets
            .iter()
            .zip(cursors.iter())
            .map(|(m, lt)| (m.market_id, *lt))
            .collect::<Vec<_>>()
    );
}
