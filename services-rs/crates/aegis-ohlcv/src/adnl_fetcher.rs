//! Direct ADNL liteserver pool fetcher built on [`LiteClientTrait`].
//!
//! Unlike the HTTP TonAPI/Toncenter fetcher (which paginates with exclusive
//! `before_lt`), `liteServer.getTransactions` is keyed by an inclusive
//! `(lt, hash)` cursor. This module converts verified TL-B transactions into
//! the clean-room [`RawTonTransaction`] form, drives newest-first incremental
//! sync bounded by `last_seen_lt`, and walks older history with `(lt, hash)`
//! backfill cursors while preserving legacy HTTP-only `before_lt` checkpoints.

use std::collections::BTreeMap;

use aegis_core::ton::boc_proof::VerifiedAccountState;
use aegis_core::ton::lite::{LiteClientTrait, LiteTxResult, MAX_LITESERVER_TX_COUNT};
use aegis_core::ton::tlb_tx::{
    ParsedTlbActionPhase, ParsedTlbComputePhase, ParsedTlbMessage, ParsedTlbTransaction,
};
use aegis_core::{CoreError, CoreResult, TonAddress};

use crate::decoder::{
    decode_swap_tlb_transaction, DecodeError, DecodedSwap, RawActionPhase, RawComputePhase,
    RawTonMessage, RawTonTransaction,
};
use crate::fetcher::IncrementalOutcome;
use crate::pools::OhlcvPoolConfig;

/// Default number of transactions requested per `liteServer.getTransactions`.
pub const DEFAULT_ADNL_PAGE_LIMIT: usize = 16;
/// Hard upper bound per liteserver call (protocol `count` cap is 16).
pub const MAX_ADNL_PAGE_LIMIT: usize = MAX_LITESERVER_TX_COUNT as usize;
/// Hard bound on pages fetched in a single sync/backfill call.
pub const MAX_ADNL_SYNC_PAGES: usize = 1000;

fn tlb_message_to_raw(msg: &ParsedTlbMessage) -> RawTonMessage {
    RawTonMessage {
        msg_type: Some(msg.msg_type.to_string()),
        bounced: Some(msg.bounced),
        op_code: None,
        raw_body: if msg.body_boc.is_empty() {
            None
        } else {
            Some(hex::encode(&msg.body_boc))
        },
    }
}

/// Convert a cryptographically verified TL-B transaction into the
/// [`RawTonTransaction`] shape consumed by [`decode_swap_transaction`].
pub fn tlb_tx_to_raw(tx: &ParsedTlbTransaction) -> RawTonTransaction {
    RawTonTransaction {
        hash: hex::encode(tx.hash),
        lt: tx.lt,
        utime: tx.utime,
        success: Some(tx.success),
        aborted: Some(tx.aborted),
        orig_status: Some(tx.orig_status.to_string()),
        end_status: Some(tx.end_status.to_string()),
        compute_phase: tx
            .compute_phase
            .as_ref()
            .map(|phase: &ParsedTlbComputePhase| RawComputePhase {
                skipped: Some(phase.skipped),
                success: Some(phase.success),
                exit_code: phase.exit_code,
            }),
        action_phase: tx.action_phase.as_ref().map(
            |phase: &ParsedTlbActionPhase| RawActionPhase {
                success: Some(phase.success),
                result_code: Some(phase.result_code),
                skipped_actions: Some(phase.skipped_actions),
                total_actions: Some(phase.total_actions),
            },
        ),
        in_msg: tx.in_msg.as_ref().map(tlb_message_to_raw),
        out_msgs: tx.out_msgs.iter().map(tlb_message_to_raw).collect(),
    }
}

/// Result of a paginated ADNL `(lt, hash)` historical backfill.
#[derive(Clone, Debug, Default)]
pub struct AdnlBackfillOutcome {
    /// Decoded swaps sorted ascending by `(utime, lt, tx_hash)`.
    pub swaps: Vec<DecodedSwap>,
    pub pages_fetched: usize,
    pub transactions_seen: usize,
    pub swaps_decoded: usize,
    pub rejected: usize,
    pub ignored_non_swap: usize,
    pub reject_reasons: BTreeMap<String, usize>,
    /// Cursor `(lt, hash)` for resuming the next older page (`None` when
    /// history is exhausted).
    pub next_before_lt: Option<u64>,
    pub next_before_hash: Option<String>,
    /// Legacy HTTP `before_lt` bound still being skipped while migrating to
    /// ADNL `(lt, hash)` cursors (`None` once crossed below the bound).
    pub next_legacy_skip_lt: Option<u64>,
    /// `true` when the beginning of account history was reached within this call.
    pub exhausted: bool,
    /// `true` when liteserver history was pruned beyond retention.
    pub history_pruned: bool,
}

/// Direct ADNL pool fetcher generic over [`LiteClientTrait`].
#[derive(Clone, Debug)]
pub struct AdnlPoolFetcher<L: LiteClientTrait> {
    client: L,
    page_limit: usize,
}

impl<L: LiteClientTrait> AdnlPoolFetcher<L> {
    /// Create a fetcher with [`DEFAULT_ADNL_PAGE_LIMIT`].
    pub fn new(client: L) -> Self {
        Self {
            client,
            page_limit: DEFAULT_ADNL_PAGE_LIMIT,
        }
    }

    /// Create a fetcher with an explicit per-call transaction count.
    pub fn with_page_limit(client: L, page_limit: usize) -> CoreResult<Self> {
        if page_limit == 0 || page_limit > MAX_ADNL_PAGE_LIMIT {
            return Err(CoreError::invalid(format!(
                "ADNL page_limit must be in 1..={MAX_ADNL_PAGE_LIMIT}"
            )));
        }
        Ok(Self { client, page_limit })
    }

    pub fn client(&self) -> &L {
        &self.client
    }

    pub fn page_limit(&self) -> usize {
        self.page_limit
    }

    async fn account_tip(&self, addr: &TonAddress) -> CoreResult<Option<(u64, [u8; 32])>> {
        let mc = self.client.get_masterchain_info().await?;
        match self.client.get_account_state(&mc.last, addr).await? {
            VerifiedAccountState::Absent => Ok(None),
            VerifiedAccountState::Present {
                last_trans_lt,
                last_trans_hash,
                ..
            } => {
                if last_trans_lt == 0 {
                    Ok(None)
                } else {
                    Ok(Some((last_trans_lt, last_trans_hash)))
                }
            }
        }
    }

    /// Incremental newest-first sync bounded by `last_seen_lt`.
    ///
    /// Reads the verified account tip and returns immediately without any
    /// `getTransactions` call when the tip is at/below `last_seen_lt`.
    pub async fn sync_incremental_pool(
        &self,
        market: &OhlcvPoolConfig,
        last_seen_lt: Option<u64>,
        max_pages: usize,
    ) -> CoreResult<IncrementalOutcome> {
        let addr = TonAddress::parse_basechain(&market.pool_address)?;
        let mut outcome = IncrementalOutcome {
            last_seen_lt,
            ..Default::default()
        };
        if max_pages == 0 {
            return Ok(outcome);
        }
        let pages_to_fetch = max_pages.min(MAX_ADNL_SYNC_PAGES);
        let Some((tip_lt, tip_hash)) = self.account_tip(&addr).await? else {
            outcome.exhausted = true;
            outcome.reached_previous_cursor = last_seen_lt.is_some();
            return Ok(outcome);
        };
        // 0-tx-call fast path: nothing newer than the persisted cursor.
        if last_seen_lt.is_some_and(|cursor| tip_lt <= cursor) {
            outcome.reached_previous_cursor = true;
            return Ok(outcome);
        }
        let mut cur_lt = tip_lt;
        let mut cur_hash = tip_hash;
        let mut highest_seen: Option<u64> = None;
        for _ in 0..pages_to_fetch {
            let page = self
                .client
                .get_transactions(&addr, self.page_limit as u32, cur_lt, cur_hash)
                .await?;
            outcome.pages_fetched += 1;
            let txs = match page {
                LiteTxResult::Transactions(txs) => txs,
                LiteTxResult::HistoryPruned => {
                    outcome.exhausted = true;
                    if last_seen_lt.is_some() {
                        outcome.reached_previous_cursor = true;
                    }
                    break;
                }
            };
            if txs.is_empty() {
                outcome.exhausted = true;
                if last_seen_lt.is_some() {
                    outcome.reached_previous_cursor = true;
                }
                break;
            }
            outcome.transactions_seen += txs.len();
            if let Some(newest) = txs.iter().map(|tx| tx.lt).max() {
                highest_seen = Some(highest_seen.map_or(newest, |cur| cur.max(newest)));
            }
            let mut reached = false;
            for tx in &txs {
                if last_seen_lt.is_some_and(|cursor| tx.lt <= cursor) {
                    reached = true;
                    continue;
                }
                outcome.new_transactions += 1;
                record_decoding(
                    market,
                    tx,
                    &mut outcome.swaps,
                    &mut outcome.rejected,
                    &mut outcome.ignored_non_swap,
                    &mut outcome.reject_reasons,
                );
            }
            if reached {
                outcome.reached_previous_cursor = true;
                break;
            }
            let Some(oldest) = txs.last() else {
                outcome.exhausted = true;
                if last_seen_lt.is_some() {
                    outcome.reached_previous_cursor = true;
                }
                break;
            };
            if oldest.prev_trans_lt == 0 {
                outcome.exhausted = true;
                if last_seen_lt.is_some() {
                    outcome.reached_previous_cursor = true;
                }
                break;
            }
            if oldest.prev_trans_lt >= cur_lt {
                return Err(CoreError::protocol(format!(
                    "ADNL incremental cursor did not strictly decrease: prev_trans_lt {} >= current_lt {}",
                    oldest.prev_trans_lt, cur_lt
                )));
            }
            cur_lt = oldest.prev_trans_lt;
            cur_hash = oldest.prev_trans_hash;
        }
        // Only advance the persisted cursor when the walk reached the
        // previous cursor, exhausted history, or had no prior cursor. If the
        // page budget ran out mid-gap, keep `last_seen_lt` unchanged so the
        // unfetched middle transactions are never silently skipped.
        if let Some(highest) = highest_seen {
            if last_seen_lt.is_none()
                || outcome.reached_previous_cursor
                || outcome.exhausted
            {
                outcome.last_seen_lt = Some(
                    outcome
                        .last_seen_lt
                        .map_or(highest, |cursor| cursor.max(highest)),
                );
            }
        }
        outcome.swaps.sort_by(|a, b| {
            (a.utime, a.lt, a.tx_hash.as_str()).cmp(&(b.utime, b.lt, b.tx_hash.as_str()))
        });
        outcome.swaps_decoded = outcome.swaps.len();
        Ok(outcome)
    }

    /// Paginated historical backfill using inclusive `(lt, hash)` cursors.
    ///
    /// - `(None, None)` starts newest-first from the verified account tip.
    /// - `(Some(lt), Some(hash))` resumes inclusively at that transaction
    ///   cursor; the next persisted cursor is `(oldest.prev_trans_lt,
    ///   oldest.prev_trans_hash)`.
    /// - `(Some(legacy_lt), None)` migrates a legacy HTTP `before_lt`
    ///   checkpoint: walk from the tip skipping transactions with
    ///   `tx.lt >= legacy_lt` until crossing below the bound, then persist
    ///   real ADNL `(lt, hash)` cursors.
    /// - `(None, Some(_))` is rejected.
    pub async fn backfill_pool(
        &self,
        market: &OhlcvPoolConfig,
        before_lt: Option<u64>,
        before_hash: Option<&str>,
        max_pages: usize,
    ) -> CoreResult<AdnlBackfillOutcome> {
        let mut attempted = 0usize;
        self.backfill_pool_with_state(
            market,
            before_lt,
            before_hash,
            None,
            max_pages,
            &mut attempted,
        )
        .await
    }

    /// Paginated historical backfill with resumable legacy HTTP cursor
    /// migration state.
    ///
    /// `legacy_skip_lt` is persisted alongside a normal ADNL `(lt, hash)`
    /// cursor while a legacy `before_lt` bound still needs skipping; once the
    /// walk crosses below the bound it is cleared. Every `getTransactions`
    /// call is counted in `pages_attempted` before awaiting so mid-call errors
    /// report the true number of pages attempted.
    #[allow(clippy::too_many_arguments)]
    pub async fn backfill_pool_with_state(
        &self,
        market: &OhlcvPoolConfig,
        before_lt: Option<u64>,
        before_hash: Option<&str>,
        legacy_skip_lt: Option<u64>,
        max_pages: usize,
        pages_attempted: &mut usize,
    ) -> CoreResult<AdnlBackfillOutcome> {
        let addr = TonAddress::parse_basechain(&market.pool_address)?;
        if before_lt == Some(0) {
            if legacy_skip_lt.is_some() {
                return Err(CoreError::invalid(
                    "backfill_legacy_skip_lt cannot be paired with backfill_before_lt 0",
                ));
            }
            if before_hash.is_some() {
                return Err(CoreError::invalid(
                    "backfill_before_hash cannot be paired with backfill_before_lt 0",
                ));
            }
        }
        if legacy_skip_lt == Some(0) {
            return Err(CoreError::invalid(
                "backfill_legacy_skip_lt must be non-zero",
            ));
        }
        if before_lt.is_none() && before_hash.is_some() {
            return Err(CoreError::invalid(
                "backfill_before_hash requires backfill_before_lt",
            ));
        }
        if legacy_skip_lt.is_some() && before_lt.is_none() {
            return Err(CoreError::invalid(
                "backfill_legacy_skip_lt requires backfill_before_lt",
            ));
        }
        if legacy_skip_lt.is_some() && before_hash.is_none() {
            return Err(CoreError::invalid(
                "backfill_legacy_skip_lt requires a backfill_before_hash cursor",
            ));
        }
        let mut outcome = AdnlBackfillOutcome {
            next_before_lt: before_lt,
            next_before_hash: None,
            next_legacy_skip_lt: legacy_skip_lt,
            ..Default::default()
        };
        let validated_hash = match (before_lt, before_hash) {
            (Some(_), Some(hash_hex)) => {
                let hash = decode_cursor_hash(hash_hex)?;
                outcome.next_before_hash = Some(hex::encode(hash));
                Some(hash)
            }
            _ => None,
        };
        if before_lt == Some(0) {
            outcome.exhausted = true;
            outcome.next_before_lt = None;
            outcome.next_before_hash = None;
            outcome.next_legacy_skip_lt = None;
            return Ok(outcome);
        }
        if max_pages == 0 {
            return Ok(outcome);
        }
        let (mut cur_lt, mut cur_hash, skip_bound): (u64, [u8; 32], Option<u64>) =
            match (before_lt, before_hash, legacy_skip_lt) {
                (Some(lt), Some(_), skip) => {
                    let Some(hash) = validated_hash else {
                        return Err(CoreError::invalid(
                            "backfill_before_hash must be valid",
                        ));
                    };
                    (lt, hash, skip)
                }
                (Some(legacy_lt), None, None) => match self.account_tip(&addr).await? {
                    Some((tip_lt, tip_hash)) => (tip_lt, tip_hash, Some(legacy_lt)),
                    None => {
                        outcome.exhausted = true;
                        outcome.next_before_lt = None;
                        outcome.next_before_hash = None;
                        outcome.next_legacy_skip_lt = None;
                        return Ok(outcome);
                    }
                },
                (None, None, None) => match self.account_tip(&addr).await? {
                    Some((tip_lt, tip_hash)) => (tip_lt, tip_hash, None),
                    None => {
                        outcome.exhausted = true;
                        outcome.next_before_lt = None;
                        outcome.next_before_hash = None;
                        outcome.next_legacy_skip_lt = None;
                        return Ok(outcome);
                    }
                },
                _ => {
                    return Err(CoreError::invalid(
                        "invalid ADNL backfill cursor state",
                    ));
                }
            };
        let pages_to_fetch = max_pages.min(MAX_ADNL_SYNC_PAGES);
        for _ in 0..pages_to_fetch {
            *pages_attempted += 1;
            let page = self
                .client
                .get_transactions(&addr, self.page_limit as u32, cur_lt, cur_hash)
                .await?;
            outcome.pages_fetched += 1;
            let txs = match page {
                LiteTxResult::Transactions(txs) => txs,
                LiteTxResult::HistoryPruned => {
                    outcome.history_pruned = true;
                    outcome.exhausted = true;
                    outcome.next_legacy_skip_lt = None;
                    break;
                }
            };
            if txs.is_empty() {
                outcome.exhausted = true;
                outcome.next_legacy_skip_lt = None;
                break;
            }
            outcome.transactions_seen += txs.len();
            for tx in &txs {
                if skip_bound.is_some_and(|bound| tx.lt >= bound) {
                    continue;
                }
                record_decoding(
                    market,
                    tx,
                    &mut outcome.swaps,
                    &mut outcome.rejected,
                    &mut outcome.ignored_non_swap,
                    &mut outcome.reject_reasons,
                );
            }
            let Some(oldest) = txs.last() else {
                outcome.exhausted = true;
                outcome.next_legacy_skip_lt = None;
                break;
            };
            if oldest.prev_trans_lt == 0 {
                outcome.next_before_lt = None;
                outcome.next_before_hash = None;
                outcome.next_legacy_skip_lt = None;
                outcome.exhausted = true;
                break;
            }
            if oldest.prev_trans_lt >= cur_lt {
                return Err(CoreError::protocol(format!(
                    "ADNL backfill cursor did not strictly decrease: prev_trans_lt {} >= current_lt {}",
                    oldest.prev_trans_lt, cur_lt
                )));
            }
            cur_lt = oldest.prev_trans_lt;
            cur_hash = oldest.prev_trans_hash;
            outcome.next_before_lt = Some(cur_lt);
            outcome.next_before_hash = Some(hex::encode(cur_hash));
            outcome.next_legacy_skip_lt = skip_bound.filter(|&bound| cur_lt >= bound);
        }
        outcome.swaps.sort_by(|a, b| {
            (a.utime, a.lt, a.tx_hash.as_str()).cmp(&(b.utime, b.lt, b.tx_hash.as_str()))
        });
        outcome.swaps_decoded = outcome.swaps.len();
        Ok(outcome)
    }
}

fn decode_cursor_hash(hash_hex: &str) -> CoreResult<[u8; 32]> {
    if hash_hex.len() != 64 || !hash_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::invalid(
            "backfill_before_hash must be exactly 64 ASCII hex characters",
        ));
    }
    let bytes = hex::decode(hash_hex)
        .map_err(|_| CoreError::invalid("backfill_before_hash must be valid hex"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn record_decoding(
    market: &OhlcvPoolConfig,
    tx: &ParsedTlbTransaction,
    swaps: &mut Vec<DecodedSwap>,
    rejected: &mut usize,
    ignored_non_swap: &mut usize,
    reject_reasons: &mut BTreeMap<String, usize>,
) {
    match decode_swap_tlb_transaction(market, tx) {
        Ok(swap) => swaps.push(swap),
        Err(DecodeError::NotSwap) => *ignored_non_swap += 1,
        Err(err) => {
            *rejected += 1;
            *reject_reasons.entry(err.code().to_string()).or_insert(0) += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use async_trait::async_trait;

    use aegis_core::ton::boc_proof::AccountStatusKind;
    use aegis_core::ton::tl::{BlockIdExt, MasterchainInfo, ZeroStateIdExt};

    use crate::decoder::decode_swap_transaction;
    use crate::pools::pool_by_market_id;
    use crate::test_fixtures as common;

    fn mock_masterchain_info() -> MasterchainInfo {
        MasterchainInfo {
            last: BlockIdExt {
                workchain: -1,
                shard: i64::MIN,
                seqno: 123,
                root_hash: [0x11; 32],
                file_hash: [0x22; 32],
            },
            state_root_hash: [0x33; 32],
            init: ZeroStateIdExt {
                workchain: -1,
                root_hash: [0x44; 32],
                file_hash: [0x55; 32],
            },
        }
    }

    #[derive(Default)]
    struct CallCounts {
        masterchain_info: usize,
        account_state: usize,
    }

    struct MockLiteClient {
        state: VerifiedAccountState,
        chain_newest_first: Vec<ParsedTlbTransaction>,
        pages: Mutex<VecDeque<CoreResult<LiteTxResult>>>,
        tx_calls: Mutex<Vec<(u32, u64, [u8; 32])>>,
        calls: Mutex<CallCounts>,
    }

    impl MockLiteClient {
        fn new(state: VerifiedAccountState, chain_newest_first: Vec<ParsedTlbTransaction>) -> Self {
            Self {
                state,
                chain_newest_first,
                pages: Mutex::new(VecDeque::new()),
                tx_calls: Mutex::new(Vec::new()),
                calls: Mutex::new(CallCounts::default()),
            }
        }

        fn with_pages(state: VerifiedAccountState, pages: Vec<CoreResult<LiteTxResult>>) -> Self {
            let mock = Self::new(state, Vec::new());
            *mock.pages.lock().unwrap() = pages.into();
            mock
        }

        fn tx_calls(&self) -> Vec<(u32, u64, [u8; 32])> {
            self.tx_calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl LiteClientTrait for MockLiteClient {
        async fn get_time(&self) -> CoreResult<u32> {
            Ok(1_700_000_000)
        }

        async fn get_masterchain_info(&self) -> CoreResult<MasterchainInfo> {
            self.calls.lock().unwrap().masterchain_info += 1;
            Ok(mock_masterchain_info())
        }

        async fn get_account_state(
            &self,
            _block: &BlockIdExt,
            _account: &TonAddress,
        ) -> CoreResult<VerifiedAccountState> {
            self.calls.lock().unwrap().account_state += 1;
            Ok(self.state.clone())
        }

        async fn get_transactions(
            &self,
            _account: &TonAddress,
            count: u32,
            lt: u64,
            hash: [u8; 32],
        ) -> CoreResult<LiteTxResult> {
            self.tx_calls.lock().unwrap().push((count, lt, hash));
            if let Some(page) = self.pages.lock().unwrap().pop_front() {
                return page;
            }
            if self.chain_newest_first.is_empty() {
                return Err(CoreError::protocol("unexpected get_transactions call"));
            }
            let pos = self
                .chain_newest_first
                .iter()
                .position(|tx| tx.lt == lt && tx.hash == hash)
                .ok_or_else(|| {
                    CoreError::protocol(format!(
                        "mock chain missing cursor lt={lt} hash={}",
                        hex::encode(hash)
                    ))
                })?;
            let page = self
                .chain_newest_first
                .iter()
                .skip(pos)
                .take(count as usize)
                .cloned()
                .collect();
            Ok(LiteTxResult::Transactions(page))
        }
    }

    fn present_state(last_trans_lt: u64, last_trans_hash: [u8; 32]) -> VerifiedAccountState {
        VerifiedAccountState::Present {
            last_trans_lt,
            last_trans_hash,
            balance_nano: 1,
            status: AccountStatusKind::Active,
        }
    }

    fn parsed_fixture_tx(
        hash_hex: &str,
        lt: u64,
        utime: u64,
        in_raw: &str,
        out_raws: &[&str],
    ) -> ParsedTlbTransaction {
        let hash_bytes = hex::decode(hash_hex).unwrap();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&hash_bytes);
        ParsedTlbTransaction {
            hash,
            account_addr: [0xAB; 32],
            lt,
            prev_trans_hash: [0xCD; 32],
            prev_trans_lt: lt.saturating_sub(1),
            utime,
            outmsg_cnt: out_raws.len() as u16,
            orig_status: "active",
            end_status: "active",
            aborted: false,
            compute_phase: Some(ParsedTlbComputePhase {
                skipped: false,
                success: true,
                exit_code: Some(0),
            }),
            action_phase: Some(ParsedTlbActionPhase {
                success: true,
                result_code: 0,
                skipped_actions: 0,
                total_actions: out_raws.len() as u64,
            }),
            success: true,
            in_msg: Some(ParsedTlbMessage {
                msg_type: "int_msg",
                bounced: false,
                src: Some(TonAddress::new(0, [0x11; 32])),
                dest: Some(TonAddress::new(0, [0x22; 32])),
                created_lt: 1,
                body_boc: hex::decode(in_raw).unwrap(),
            }),
            out_msgs: out_raws
                .iter()
                .enumerate()
                .map(|(i, raw)| ParsedTlbMessage {
                    msg_type: "int_msg",
                    bounced: false,
                    src: Some(TonAddress::new(0, [0x22; 32])),
                    dest: Some(TonAddress::new(0, [0x33; 32])),
                    created_lt: 2 + i as u64,
                    body_boc: hex::decode(raw).unwrap(),
                })
                .collect(),
        }
    }

    fn raw_fixture_tx(
        hash: &str,
        lt: u64,
        utime: u64,
        in_raw: &str,
        out_raws: &[&str],
    ) -> RawTonTransaction {
        RawTonTransaction {
            hash: hash.to_string(),
            lt,
            utime,
            success: Some(true),
            aborted: Some(false),
            orig_status: Some("active".to_string()),
            end_status: Some("active".to_string()),
            compute_phase: Some(RawComputePhase {
                skipped: Some(false),
                success: Some(true),
                exit_code: Some(0),
            }),
            action_phase: Some(RawActionPhase {
                success: Some(true),
                result_code: Some(0),
                skipped_actions: Some(0),
                total_actions: Some(out_raws.len() as u64),
            }),
            in_msg: Some(RawTonMessage {
                msg_type: Some("int_msg".to_string()),
                bounced: Some(false),
                op_code: None,
                raw_body: Some(in_raw.to_string()),
            }),
            out_msgs: out_raws
                .iter()
                .map(|raw| RawTonMessage {
                    msg_type: Some("int_msg".to_string()),
                    bounced: Some(false),
                    op_code: None,
                    raw_body: Some((*raw).to_string()),
                })
                .collect(),
        }
    }

    fn assert_fixture_swap_parity(
        market: &OhlcvPoolConfig,
        hash: &str,
        lt: u64,
        utime: u64,
        in_raw: &str,
        out_raws: &[&str],
    ) -> DecodedSwap {
        let parsed = parsed_fixture_tx(hash, lt, utime, in_raw, out_raws);
        let raw = tlb_tx_to_raw(&parsed);
        let expected_raw = raw_fixture_tx(hash, lt, utime, in_raw, out_raws);
        assert_eq!(raw.hash, hash);
        assert_eq!(raw.lt, lt);
        assert_eq!(raw.utime, utime);
        assert_eq!(raw.success, Some(true));
        assert_eq!(raw.aborted, Some(false));
        assert_eq!(raw.orig_status.as_deref(), Some("active"));
        assert_eq!(raw.end_status.as_deref(), Some("active"));
        let compute = raw.compute_phase.as_ref().unwrap();
        assert_eq!(compute.skipped, Some(false));
        assert_eq!(compute.success, Some(true));
        assert_eq!(compute.exit_code, Some(0));
        let action = raw.action_phase.as_ref().unwrap();
        assert_eq!(action.success, Some(true));
        assert_eq!(action.result_code, Some(0));
        assert_eq!(action.skipped_actions, Some(0));
        assert_eq!(action.total_actions, Some(out_raws.len() as u64));
        let in_msg = raw.in_msg.as_ref().unwrap();
        assert_eq!(in_msg.msg_type.as_deref(), Some("int_msg"));
        assert_eq!(in_msg.bounced, Some(false));
        assert!(in_msg.op_code.is_none());
        assert_eq!(in_msg.raw_body.as_deref(), Some(in_raw));
        assert_eq!(raw.out_msgs.len(), out_raws.len());
        for (out, expected) in raw.out_msgs.iter().zip(out_raws) {
            assert_eq!(out.msg_type.as_deref(), Some("int_msg"));
            assert_eq!(out.bounced, Some(false));
            assert!(out.op_code.is_none());
            assert_eq!(out.raw_body.as_deref(), Some(*expected));
        }
        let expected = decode_swap_transaction(market, &expected_raw).unwrap();
        let actual = decode_swap_transaction(market, &raw).unwrap();
        assert_eq!(actual, expected);
        actual
    }

    fn build_chain_ascending(lts: &[u64]) -> Vec<ParsedTlbTransaction> {
        let mut out: Vec<ParsedTlbTransaction> = Vec::with_capacity(lts.len());
        for (i, &lt) in lts.iter().enumerate() {
            let hash = [(i as u8).wrapping_add(1).wrapping_mul(0x11); 32];
            let (prev_trans_lt, prev_trans_hash) = out
                .last()
                .map_or((0u64, [0u8; 32]), |prev| (prev.lt, prev.hash));
            let hash_hex = hex::encode(hash);
            let mut tx = parsed_fixture_tx(
                &hash_hex,
                lt,
                1_700_000_000 + lt,
                common::V2_BUY_GRAM_IN_RAW,
                &[common::V2_BUY_GRAM_PAY_TO_RAW],
            );
            tx.prev_trans_lt = prev_trans_lt;
            tx.prev_trans_hash = prev_trans_hash;
            out.push(tx);
        }
        out
    }

    fn chain_mock(lts: &[u64]) -> (MockLiteClient, Vec<ParsedTlbTransaction>) {
        let ascending = build_chain_ascending(lts);
        let newest = ascending.last().expect("non-empty chain");
        let state = present_state(newest.lt, newest.hash);
        let newest_first = ascending.iter().rev().cloned().collect();
        (MockLiteClient::new(state, newest_first), ascending)
    }

    #[test]
    fn tlb_tx_to_raw_matches_live_fixture_decoding_bit_exact() {
        let market0 = pool_by_market_id(0).unwrap();
        let market4 = pool_by_market_id(4).unwrap();

        let buy = assert_fixture_swap_parity(
            &market0,
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        assert_eq!(buy.lt, common::V2_BUY_GRAM_LT);
        assert_eq!(buy.tx_hash, common::V2_BUY_GRAM_TX_HASH);
        assert_eq!(buy.base_units, 992_907_486);
        assert_eq!(buy.quote_units, 739_069);
        assert!(buy.is_buy);

        let sell = assert_fixture_swap_parity(
            &market0,
            common::V2_SELL_GRAM_TX_HASH,
            common::V2_SELL_GRAM_LT,
            common::V2_SELL_GRAM_UTIME,
            common::V2_SELL_GRAM_IN_RAW,
            &[common::V2_SELL_GRAM_PAY_TO_RAW],
        );
        assert_eq!(sell.base_units, 406_790_714_672);
        assert_eq!(sell.quote_units, 298_223_893);
        assert!(!sell.is_buy);

        let custom = assert_fixture_swap_parity(
            &market0,
            common::V2_CUSTOM_PAYLOAD_TX_HASH,
            common::V2_CUSTOM_PAYLOAD_LT,
            common::V2_CUSTOM_PAYLOAD_UTIME,
            common::V2_CUSTOM_PAYLOAD_IN_RAW,
            &[common::V2_CUSTOM_PAYLOAD_PAY_TO_RAW],
        );
        assert_eq!(custom.quote_units, 1_571_916);
        assert_eq!(custom.base_units, 2_127_151_710);

        let v1_buy = assert_fixture_swap_parity(
            &market4,
            common::V1_BUY_STON_TX_HASH,
            common::V1_BUY_STON_LT,
            common::V1_BUY_STON_UTIME,
            common::V1_BUY_STON_IN_RAW,
            &[common::V1_BUY_STON_PAYMENT_REQUEST_RAW],
        );
        assert_eq!(v1_buy.base_units, 35_349_244_938);
        assert_eq!(v1_buy.quote_units, 14_149_200_730);
        assert!(v1_buy.is_buy);

        let v1_sell = assert_fixture_swap_parity(
            &market4,
            common::V1_SELL_STON_TX_HASH,
            common::V1_SELL_STON_LT,
            common::V1_SELL_STON_UTIME,
            common::V1_SELL_STON_IN_RAW,
            &[common::V1_SELL_STON_PAYMENT_REQUEST_RAW],
        );
        assert_eq!(v1_sell.base_units, 60_000_000_000);
        assert_eq!(v1_sell.quote_units, 23_753_767_258);
        assert!(!v1_sell.is_buy);

        let v1_referral = assert_fixture_swap_parity(
            &market4,
            common::V1_SELL_STON_REFERRAL_TX_HASH,
            common::V1_SELL_STON_REFERRAL_LT,
            common::V1_SELL_STON_REFERRAL_UTIME,
            common::V1_SELL_STON_REFERRAL_IN_RAW,
            &[
                common::V1_SELL_STON_REFERRAL_PAYMENT_0_RAW,
                common::V1_SELL_STON_REFERRAL_PAYMENT_1_RAW,
            ],
        );
        assert_eq!(v1_referral.base_units, 10_000_000_000);
        assert_eq!(v1_referral.quote_units, 3_948_529_864);
        assert!(!v1_referral.is_buy);

        for (market, hash, lt, utime, in_raw, out_raw, expected_exit) in [
            (
                &market0,
                common::V2_REFUND_GRAM_TX_HASH,
                common::V2_REFUND_GRAM_LT,
                common::V2_REFUND_GRAM_UTIME,
                common::V2_REFUND_GRAM_IN_RAW,
                common::V2_REFUND_GRAM_PAY_TO_RAW,
                0x3960_3190u32,
            ),
            (
                &market4,
                common::V1_REFUND_STON_TX_HASH,
                common::V1_REFUND_STON_LT,
                common::V1_REFUND_STON_UTIME,
                common::V1_REFUND_STON_IN_RAW,
                common::V1_REFUND_STON_PAYMENT_REQUEST_RAW,
                0x5ffe_1295u32,
            ),
        ] {
            let parsed = parsed_fixture_tx(hash, lt, utime, in_raw, &[out_raw]);
            let raw = tlb_tx_to_raw(&parsed);
            let expected_raw = raw_fixture_tx(hash, lt, utime, in_raw, &[out_raw]);
            let actual_err = decode_swap_transaction(market, &raw).unwrap_err();
            let expected_err = decode_swap_transaction(market, &expected_raw).unwrap_err();
            assert_eq!(actual_err, expected_err);
            assert_eq!(
                actual_err,
                DecodeError::NonSuccessExitCode {
                    exit_code: expected_exit
                }
            );
        }
    }

    #[test]
    fn tlb_tx_to_raw_maps_optional_fields_and_empty_bodies() {
        let mut parsed = parsed_fixture_tx(
            &"ab".repeat(32),
            7,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        parsed.hash = [0x0f; 32];
        parsed.compute_phase = None;
        parsed.action_phase = None;
        let raw = tlb_tx_to_raw(&parsed);
        assert_eq!(raw.hash, "0f".repeat(32));
        assert_eq!(raw.hash.len(), 64);
        assert!(raw.compute_phase.is_none());
        assert!(raw.action_phase.is_none());

        parsed.in_msg = Some(ParsedTlbMessage {
            msg_type: "ext_in_msg",
            bounced: true,
            src: None,
            dest: None,
            created_lt: 0,
            body_boc: Vec::new(),
        });
        parsed.out_msgs = vec![ParsedTlbMessage {
            msg_type: "ext_out_msg",
            bounced: false,
            src: None,
            dest: None,
            created_lt: 0,
            body_boc: Vec::new(),
        }];
        let raw = tlb_tx_to_raw(&parsed);
        let in_msg = raw.in_msg.unwrap();
        assert_eq!(in_msg.msg_type.as_deref(), Some("ext_in_msg"));
        assert_eq!(in_msg.bounced, Some(true));
        assert!(in_msg.op_code.is_none());
        assert!(in_msg.raw_body.is_none());
        assert_eq!(raw.out_msgs.len(), 1);
        assert_eq!(raw.out_msgs[0].msg_type.as_deref(), Some("ext_out_msg"));
        assert!(raw.out_msgs[0].raw_body.is_none());

        parsed.in_msg = None;
        let raw = tlb_tx_to_raw(&parsed);
        assert!(raw.in_msg.is_none());
    }

    #[test]
    fn page_limit_validation() {
        let state = present_state(100, [0xAA; 32]);
        assert!(AdnlPoolFetcher::with_page_limit(MockLiteClient::new(state.clone(), vec![]), 0).is_err());
        assert!(AdnlPoolFetcher::with_page_limit(
            MockLiteClient::new(state.clone(), vec![]),
            MAX_ADNL_PAGE_LIMIT + 1
        )
        .is_err());
        let fetcher =
            AdnlPoolFetcher::with_page_limit(MockLiteClient::new(state.clone(), vec![]), 1).unwrap();
        assert_eq!(fetcher.page_limit(), 1);
        let default_fetcher = AdnlPoolFetcher::new(MockLiteClient::new(state, vec![]));
        assert_eq!(default_fetcher.page_limit(), DEFAULT_ADNL_PAGE_LIMIT);
    }

    #[tokio::test]
    async fn sync_incremental_pool_zero_tx_call_fast_path_when_tip_at_or_below_cursor() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, _) = chain_mock(&[100, 200, 300]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let out = fetcher
            .sync_incremental_pool(&market, Some(300), 5)
            .await
            .unwrap();
        assert_eq!(out.pages_fetched, 0);
        assert_eq!(out.transactions_seen, 0);
        assert_eq!(out.swaps_decoded, 0);
        assert_eq!(out.last_seen_lt, Some(300));
        assert!(out.reached_previous_cursor);
        assert!(!out.exhausted);
        assert!(fetcher.client().tx_calls().is_empty());
        {
            let calls = fetcher.client().calls.lock().unwrap();
            assert_eq!(calls.masterchain_info, 1);
            assert_eq!(calls.account_state, 1);
        }

        // Cursor above tip also short-circuits without fetching transactions.
        let (mock, _) = chain_mock(&[100, 200, 300]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let out = fetcher
            .sync_incremental_pool(&market, Some(999), 5)
            .await
            .unwrap();
        assert_eq!(out.pages_fetched, 0);
        assert_eq!(out.last_seen_lt, Some(999));
        assert!(out.reached_previous_cursor);
        assert!(fetcher.client().tx_calls().is_empty());

        // Absent account reports exhausted with no transaction call.
        let state = VerifiedAccountState::Absent;
        let fetcher = AdnlPoolFetcher::new(MockLiteClient::new(state, vec![]));
        let out = fetcher
            .sync_incremental_pool(&market, Some(42), 5)
            .await
            .unwrap();
        assert!(out.exhausted);
        assert!(out.reached_previous_cursor);
        assert_eq!(out.last_seen_lt, Some(42));
        assert!(fetcher.client().tx_calls().is_empty());
    }

    #[tokio::test]
    async fn sync_incremental_pool_paginates_chain_and_stops_at_last_seen_lt() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, chain) = chain_mock(&[100, 200, 300, 400, 500]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let out = fetcher
            .sync_incremental_pool(&market, Some(200), 10)
            .await
            .unwrap();
        assert_eq!(out.pages_fetched, 2);
        assert_eq!(out.transactions_seen, 4);
        assert_eq!(out.new_transactions, 3);
        assert_eq!(out.swaps_decoded, 3);
        assert_eq!(out.rejected, 0);
        assert_eq!(out.ignored_non_swap, 0);
        assert_eq!(out.last_seen_lt, Some(500));
        assert!(out.reached_previous_cursor);
        assert!(!out.exhausted);
        let lts: Vec<u64> = out.swaps.iter().map(|s| s.lt).collect();
        assert_eq!(lts, vec![300, 400, 500]);
        let calls = fetcher.client().tx_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], (2, 500, chain[4].hash));
        assert_eq!(calls[1], (2, 300, chain[2].hash));
    }

    #[tokio::test]
    async fn sync_incremental_pool_exhausts_at_genesis_without_cursor() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, _) = chain_mock(&[100, 200]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let out = fetcher
            .sync_incremental_pool(&market, None, 5)
            .await
            .unwrap();
        assert_eq!(out.pages_fetched, 1);
        assert_eq!(out.swaps_decoded, 2);
        assert!(out.exhausted);
        assert_eq!(out.last_seen_lt, Some(200));
        assert!(!out.reached_previous_cursor);
    }

    #[tokio::test]
    async fn backfill_pool_from_none_none_and_resume_without_overlap() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, chain) = chain_mock(&[100, 200, 300, 400, 500]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();

        let first = fetcher
            .backfill_pool(&market, None, None, 1)
            .await
            .unwrap();
        assert_eq!(first.pages_fetched, 1);
        assert_eq!(first.transactions_seen, 2);
        assert_eq!(first.swaps_decoded, 2);
        assert!(!first.exhausted);
        assert!(!first.history_pruned);
        assert_eq!(
            first.swaps.iter().map(|s| s.lt).collect::<Vec<_>>(),
            vec![400, 500]
        );
        assert_eq!(first.next_before_lt, Some(300));
        assert_eq!(
            first.next_before_hash.as_deref(),
            Some(hex::encode(chain[2].hash).as_str())
        );

        let second = fetcher
            .backfill_pool(
                &market,
                first.next_before_lt,
                first.next_before_hash.as_deref(),
                2,
            )
            .await
            .unwrap();
        assert_eq!(second.pages_fetched, 2);
        assert_eq!(second.transactions_seen, 3);
        assert_eq!(second.swaps_decoded, 3);
        assert!(second.exhausted);
        assert!(!second.history_pruned);
        assert_eq!(
            second.swaps.iter().map(|s| s.lt).collect::<Vec<_>>(),
            vec![100, 200, 300]
        );
        assert_eq!(second.next_before_lt, None);
        assert_eq!(second.next_before_hash, None);

        // Combined resumed stream has zero duplicate overlap and full coverage.
        let mut all: Vec<u64> = first
            .swaps
            .iter()
            .chain(second.swaps.iter())
            .map(|s| s.lt)
            .collect();
        all.sort_unstable();
        assert_eq!(all, vec![100, 200, 300, 400, 500]);
        let calls = fetcher.client().tx_calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0], (2, 500, chain[4].hash));
        assert_eq!(calls[1], (2, 300, chain[2].hash));
        assert_eq!(calls[2], (2, 100, chain[0].hash));
    }

    #[tokio::test]
    async fn backfill_pool_legacy_cursor_skips_until_below_bound() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, chain) = chain_mock(&[100, 200, 300, 400, 500]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 1).unwrap();

        // Tip tx (500) is skipped; cursor advances to the real (lt, hash)
        // predecessor while still carrying the legacy skip bound.
        let preserved = fetcher
            .backfill_pool(&market, Some(350), None, 1)
            .await
            .unwrap();
        assert_eq!(preserved.pages_fetched, 1);
        assert_eq!(preserved.transactions_seen, 1);
        assert_eq!(preserved.swaps_decoded, 0);
        assert_eq!(preserved.next_before_lt, Some(400));
        assert_eq!(
            preserved.next_before_hash.as_deref(),
            Some(hex::encode(chain[3].hash).as_str())
        );
        assert_eq!(preserved.next_legacy_skip_lt, Some(350));
        assert!(!preserved.exhausted);

        // One page can cross the bound; subsequent pages decode below it.
        let (mock, chain) = chain_mock(&[100, 200, 300, 400, 500]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let first = fetcher
            .backfill_pool(&market, Some(350), None, 2)
            .await
            .unwrap();
        assert_eq!(first.pages_fetched, 2);
        assert_eq!(first.transactions_seen, 4);
        assert_eq!(first.swaps_decoded, 2);
        assert_eq!(
            first.swaps.iter().map(|s| s.lt).collect::<Vec<_>>(),
            vec![200, 300]
        );
        assert_eq!(first.next_before_lt, Some(100));
        assert_eq!(
            first.next_before_hash.as_deref(),
            Some(hex::encode(chain[0].hash).as_str())
        );
        assert!(!first.exhausted);

        let second = fetcher
            .backfill_pool(
                &market,
                first.next_before_lt,
                first.next_before_hash.as_deref(),
                1,
            )
            .await
            .unwrap();
        assert_eq!(second.pages_fetched, 1);
        assert_eq!(second.transactions_seen, 1);
        assert_eq!(second.swaps_decoded, 1);
        assert_eq!(
            second.swaps.iter().map(|s| s.lt).collect::<Vec<_>>(),
            vec![100]
        );
        assert_eq!(second.next_before_lt, None);
        assert_eq!(second.next_before_hash, None);
        assert!(second.exhausted);

        // Crossing the bound with a single skipped transaction updates cursor.
        let (mock, chain) = chain_mock(&[100, 200, 300, 400, 500]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 1).unwrap();
        let crossed = fetcher
            .backfill_pool(&market, Some(450), None, 1)
            .await
            .unwrap();
        assert_eq!(crossed.swaps_decoded, 0);
        assert_eq!(crossed.next_before_lt, Some(400));
        assert_eq!(
            crossed.next_before_hash.as_deref(),
            Some(hex::encode(chain[3].hash).as_str())
        );
    }

    #[tokio::test]
    async fn backfill_pool_history_pruned_terminates() {
        let market = pool_by_market_id(0).unwrap();
        let state = present_state(500, [0xAA; 32]);
        let mock = MockLiteClient::with_pages(
            state.clone(),
            vec![Ok(LiteTxResult::HistoryPruned)],
        );
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 4).unwrap();
        let out = fetcher
            .backfill_pool(&market, None, None, 5)
            .await
            .unwrap();
        assert!(out.history_pruned);
        assert!(out.exhausted);
        assert_eq!(out.pages_fetched, 1);
        assert_eq!(out.swaps_decoded, 0);
        assert_eq!(out.next_before_lt, None);
        assert_eq!(out.next_before_hash, None);

        let mock = MockLiteClient::with_pages(
            state,
            vec![Ok(LiteTxResult::HistoryPruned)],
        );
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 4).unwrap();
        let sync = fetcher
            .sync_incremental_pool(&market, Some(100), 5)
            .await
            .unwrap();
        assert!(sync.exhausted);
        assert!(sync.reached_previous_cursor);
        assert_eq!(sync.pages_fetched, 1);
        assert_eq!(sync.swaps_decoded, 0);
    }

    #[tokio::test]
    async fn prev_trans_lt_zero_exhausts_and_clears_backfill_cursor() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, chain) = chain_mock(&[100, 200]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 1).unwrap();
        let out = fetcher
            .backfill_pool(
                &market,
                Some(100),
                Some(&hex::encode(chain[0].hash)),
                1,
            )
            .await
            .unwrap();
        assert!(out.exhausted);
        assert_eq!(out.next_before_lt, None);
        assert_eq!(out.next_before_hash, None);
        assert_eq!(out.swaps_decoded, 1);

        let (mock, _) = chain_mock(&[100, 200]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let out = fetcher
            .backfill_pool(&market, None, None, 5)
            .await
            .unwrap();
        assert!(out.exhausted);
        assert_eq!(out.next_before_lt, None);
        assert_eq!(out.next_before_hash, None);
        assert_eq!(out.swaps_decoded, 2);
    }

    #[tokio::test]
    async fn non_decreasing_prev_trans_lt_is_rejected() {
        let market = pool_by_market_id(0).unwrap();
        let mut bad_tx = parsed_fixture_tx(
            &hex::encode([0xAA; 32]),
            500,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        bad_tx.prev_trans_lt = 500; // not strictly less than requested cursor
        let state = present_state(500, [0xAA; 32]);

        let mock = MockLiteClient::with_pages(
            state.clone(),
            vec![Ok(LiteTxResult::Transactions(vec![bad_tx.clone()]))],
        );
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 1).unwrap();
        let err = fetcher
            .backfill_pool(&market, None, None, 5)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not strictly decrease"), "{err}");

        let mock = MockLiteClient::with_pages(
            state,
            vec![Ok(LiteTxResult::Transactions(vec![bad_tx]))],
        );
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 1).unwrap();
        let err = fetcher
            .sync_incremental_pool(&market, None, 5)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not strictly decrease"), "{err}");
    }

    #[tokio::test]
    async fn backfill_pool_validates_cursor_inputs_and_preserves_zero() {
        let market = pool_by_market_id(0).unwrap();
        let valid_hash = "ab".repeat(32);

        // max_pages == 0 returns preserved cursors without any RPC calls.
        let (mock, _) = chain_mock(&[100, 200]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let zero_pages = fetcher
            .backfill_pool(
                &market,
                Some(123),
                Some(valid_hash.as_str()),
                0,
            )
            .await
            .unwrap();
        assert_eq!(zero_pages.next_before_lt, Some(123));
        assert_eq!(
            zero_pages.next_before_hash.as_deref(),
            Some(valid_hash.as_str())
        );
        assert_eq!(zero_pages.pages_fetched, 0);
        assert!(fetcher.client().tx_calls().is_empty());
        assert_eq!(fetcher.client().calls.lock().unwrap().masterchain_info, 0);

        // Malformed hashes are rejected before any transaction call.
        let (mock, _) = chain_mock(&[100, 200]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        for bad in [String::new(), "abcd".to_string(), "z".repeat(64), format!("{valid_hash}0")] {
            let err = fetcher
                .backfill_pool(&market, Some(100), Some(bad.as_str()), 1)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("backfill_before_hash"), "{err}");
        }
        assert!(fetcher.client().tx_calls().is_empty());

        // before_lt without hash migrates legacy HTTP cursor, but hash without
        // before_lt is rejected.
        let err = fetcher
            .backfill_pool(&market, None, Some(valid_hash.as_str()), 1)
            .await
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("backfill_before_hash requires backfill_before_lt"));

        // `before_lt == 0` is terminal only without an ADNL/legacy cursor;
        // inconsistent pairings are rejected before the early return.
        let err = fetcher
            .backfill_pool(&market, Some(0), Some(valid_hash.as_str()), 5)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("backfill_before_lt 0"),
            "{err}"
        );
        let mut attempted = 0usize;
        let err = fetcher
            .backfill_pool_with_state(
                &market,
                Some(0),
                Some(valid_hash.as_str()),
                Some(10),
                5,
                &mut attempted,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("backfill_before_lt 0"),
            "{err}"
        );
        let legacy_zero = fetcher
            .backfill_pool(&market, Some(0), None, 5)
            .await
            .unwrap();
        assert!(legacy_zero.exhausted);
        assert_eq!(legacy_zero.pages_fetched, 0);
        assert_eq!(legacy_zero.next_before_lt, None);
        assert_eq!(legacy_zero.next_before_hash, None);
        assert_eq!(legacy_zero.next_legacy_skip_lt, None);
        assert!(fetcher.client().tx_calls().is_empty());

        // Absent account from tip reports exhausted without tx calls.
        let fetcher = AdnlPoolFetcher::new(MockLiteClient::new(
            VerifiedAccountState::Absent,
            vec![],
        ));
        let absent = fetcher
            .backfill_pool(&market, None, None, 5)
            .await
            .unwrap();
        assert!(absent.exhausted);
        assert_eq!(absent.next_before_lt, None);
        assert_eq!(absent.next_before_hash, None);
        assert!(fetcher.client().tx_calls().is_empty());
    }

    #[tokio::test]
    async fn backfill_rejects_before_lt_zero_with_legacy_skip_cursor() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, _) = chain_mock(&[100, 200]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let mut attempted = 0usize;
        let err = fetcher
            .backfill_pool_with_state(
                &market,
                Some(0),
                None,
                Some(10),
                5,
                &mut attempted,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("backfill_legacy_skip_lt cannot be paired with backfill_before_lt 0"),
            "{err}"
        );
        assert_eq!(attempted, 0);
        assert!(fetcher.client().tx_calls().is_empty());
    }

    #[tokio::test]
    async fn sync_incremental_pool_keeps_last_seen_lt_when_page_budget_exhausted() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, _) = chain_mock(&[100, 200, 300, 400, 500]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        // One page sees lt 500/400 but never reaches the prior cursor 50.
        let out = fetcher
            .sync_incremental_pool(&market, Some(50), 1)
            .await
            .unwrap();
        assert_eq!(out.pages_fetched, 1);
        assert_eq!(out.new_transactions, 2);
        assert!(!out.reached_previous_cursor);
        assert!(!out.exhausted);
        assert_eq!(out.last_seen_lt, Some(50));
    }

    #[tokio::test]
    async fn backfill_legacy_multi_call_progresses_without_tip_requery() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, _) = chain_mock(&[100, 200, 300, 400, 500]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 1).unwrap();

        let mut before_lt = Some(350u64);
        let mut before_hash: Option<String> = None;
        let mut legacy_skip_lt: Option<u64> = None;
        let mut attempted = 0usize;
        let mut decoded_lts = Vec::new();
        let mut cursor_history = Vec::new();
        for _ in 0..10 {
            let out = fetcher
                .backfill_pool_with_state(
                    &market,
                    before_lt,
                    before_hash.as_deref(),
                    legacy_skip_lt,
                    1,
                    &mut attempted,
                )
                .await
                .unwrap();
            decoded_lts.extend(out.swaps.iter().map(|s| s.lt));
            cursor_history.push(out.next_before_lt);
            before_lt = out.next_before_lt;
            before_hash = out.next_before_hash;
            legacy_skip_lt = out.next_legacy_skip_lt;
            if out.exhausted {
                break;
            }
        }
        assert_eq!(attempted, 5);
        decoded_lts.sort_unstable();
        assert_eq!(decoded_lts, vec![100, 200, 300]);
        assert_eq!(
            cursor_history,
            vec![Some(400), Some(300), Some(200), Some(100), None]
        );
        assert!(legacy_skip_lt.is_none());
        // Resumed calls never re-query the account tip.
        let calls = fetcher.client().calls.lock().unwrap();
        assert_eq!(calls.masterchain_info, 1);
        assert_eq!(calls.account_state, 1);
        let tx_lts: Vec<u64> = fetcher
            .client()
            .tx_calls()
            .into_iter()
            .map(|(_, lt, _)| lt)
            .collect();
        assert_eq!(tx_lts, vec![500, 400, 300, 200, 100]);
    }

    #[tokio::test]
    async fn backfill_legacy_exact_bound_crosses_without_livelock() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, chain) = chain_mock(&[100, 200, 300, 400, 500]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();

        let mut attempted = 0usize;
        // Page boundary lands exactly on the legacy bound: persist
        // (300, prev_hash, Some(300)) and resume directly from it.
        let first = fetcher
            .backfill_pool_with_state(
                &market,
                Some(300),
                None,
                None,
                1,
                &mut attempted,
            )
            .await
            .unwrap();
        assert_eq!(first.pages_fetched, 1);
        assert_eq!(first.swaps_decoded, 0);
        assert_eq!(first.next_before_lt, Some(300));
        assert_eq!(
            first.next_before_hash.as_deref(),
            Some(hex::encode(chain[2].hash).as_str())
        );
        assert_eq!(first.next_legacy_skip_lt, Some(300));
        assert!(!first.exhausted);

        let second = fetcher
            .backfill_pool_with_state(
                &market,
                first.next_before_lt,
                first.next_before_hash.as_deref(),
                first.next_legacy_skip_lt,
                1,
                &mut attempted,
            )
            .await
            .unwrap();
        assert_eq!(second.pages_fetched, 1);
        assert_eq!(
            second.swaps.iter().map(|s| s.lt).collect::<Vec<_>>(),
            vec![200]
        );
        assert_eq!(second.next_before_lt, Some(100));
        assert_eq!(
            second.next_before_hash.as_deref(),
            Some(hex::encode(chain[0].hash).as_str())
        );
        assert_eq!(second.next_legacy_skip_lt, None);
        assert!(!second.exhausted);

        let third = fetcher
            .backfill_pool_with_state(
                &market,
                second.next_before_lt,
                second.next_before_hash.as_deref(),
                second.next_legacy_skip_lt,
                1,
                &mut attempted,
            )
            .await
            .unwrap();
        assert_eq!(third.swaps.iter().map(|s| s.lt).collect::<Vec<_>>(), vec![100]);
        assert!(third.exhausted);
        assert_eq!(third.next_before_lt, None);
        assert_eq!(third.next_before_hash, None);
        assert_eq!(third.next_legacy_skip_lt, None);

        let tx_calls = fetcher.client().tx_calls();
        let tx_lts: Vec<u64> = tx_calls.iter().map(|(_, lt, _)| *lt).collect();
        assert_eq!(tx_lts, vec![500, 300, 100]);
        let calls = fetcher.client().calls.lock().unwrap();
        assert_eq!(calls.masterchain_info, 1);
        assert_eq!(calls.account_state, 1);
    }

    #[tokio::test]
    async fn backfill_pool_with_state_counts_pages_attempted_on_mid_call_error() {
        let market = pool_by_market_id(0).unwrap();
        let (_, chain) = chain_mock(&[100, 200, 300, 400, 500]);
        let state = present_state(500, chain[4].hash);
        let pages = vec![
            Ok(LiteTxResult::Transactions(vec![
                chain[4].clone(),
                chain[3].clone(),
            ])),
            Ok(LiteTxResult::Transactions(vec![
                chain[2].clone(),
                chain[1].clone(),
            ])),
            Err(CoreError::Protocol("mock page 3 failure".to_string())),
        ];
        let mock = MockLiteClient::with_pages(state, pages);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let mut attempted = 0usize;
        let err = fetcher
            .backfill_pool_with_state(&market, None, None, None, 5, &mut attempted)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("mock page 3 failure"), "{err}");
        assert_eq!(attempted, 3);
    }

    #[tokio::test]
    async fn backfill_pool_with_state_rejects_invalid_legacy_state() {
        let market = pool_by_market_id(0).unwrap();
        let (mock, chain) = chain_mock(&[100, 200]);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 2).unwrap();
        let valid_hash = hex::encode(chain[1].hash);
        let mut attempted = 0usize;
        for (lt, hash, legacy) in [
            (Some(150u64), None, Some(150u64)),
            (None, None, Some(150u64)),
            (Some(150u64), Some(valid_hash.as_str()), Some(0u64)),
        ] {
            assert!(
                fetcher
                    .backfill_pool_with_state(&market, lt, hash, legacy, 1, &mut attempted)
                    .await
                    .is_err(),
                "invalid state ({lt:?}, {hash:?}, {legacy:?}) must be rejected"
            );
        }
        assert_eq!(attempted, 0);
        assert!(fetcher.client().tx_calls().is_empty());
        assert_eq!(fetcher.client().calls.lock().unwrap().masterchain_info, 0);
    }
}
