//! Incremental `GuardianTimelock` transaction watchdog: decodes
//! `OP_GOV_QUEUE`, `OP_GOV_EXECUTE` and `OP_GOV_INSTANT_PAUSE` bodies, computes
//! timelock ETA values and emits immediate CRITICAL alerts.

use std::collections::BTreeMap;
use std::sync::Arc;

use aegis_core::address::TonAddress;
use aegis_core::alerts::{AlertEvent, AlertKind, AlertSeverity};
use aegis_core::daemon::log_warn;
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::ton::cell::Cell;
use aegis_core::ton::registry::{
    compute_gov_instant_pause_payload_hash, compute_gov_pause_payload_hash, OP_GOV_CANCEL,
    OP_GOV_EXECUTE, OP_GOV_INSTANT_PAUSE, OP_GOV_QUEUE, OP_GOV_REGISTER_MARKET,
    OP_GOV_ROTATE_GUARDIAN, OP_GOV_UNPAUSE,
};
use aegis_core::ton::rpc::{TonMessage, TonRpcTransport};
use aegis_core::ton::stack::decode_gov_state;
use serde_json::json;

use crate::evaluate::{monitoring_degraded_finding, SentinelFinding};
use crate::state::GovCursor;

pub const DEFAULT_TIMELOCK_DELAY_SEC: u32 = 86_400;
pub const MAX_TIMELOCK_DELAY_SEC: u32 = 172_800;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovEventKind {
    Queue,
    Execute,
    InstantPause,
    Unpause,
    Cancel,
    RegisterMarket,
    RotateGuardian,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovEvent {
    pub kind: GovEventKind,
    pub op: u32,
    pub op_id: u64,
    pub tx_id: Option<u64>,
    pub target: Option<TonAddress>,
    pub value_coins: Option<u128>,
    pub delay_override: Option<u32>,
    pub delay_sec: Option<u32>,
    pub eta: Option<u32>,
    pub sig_count: Option<u8>,
    pub payload_hash: Option<[u8; 32]>,
    pub op_payload_hash: Option<[u8; 32]>,
    pub market_id: Option<u8>,
    pub sub_action: Option<u8>,
    pub tx_lt: u64,
    pub tx_hash: String,
    pub tx_now: u32,
}

fn read_u64(cell: &Cell, offset: usize, bits: usize) -> CoreResult<u64> {
    cell.read_uint_bits(offset, bits)?.to_u64()
}

/// Reads TON `Coins` varuint (4-bit byte length prefix + bytes) at a bit offset.
fn read_coins(cell: &Cell, offset: usize) -> CoreResult<(u128, usize)> {
    let len = read_u64(cell, offset, 4)? as usize;
    if len == 0 {
        return Ok((0, offset + 4));
    }
    if len > 15 {
        return Err(CoreError::Protocol(
            "Coins varuint length exceeds 15 bytes".to_string(),
        ));
    }
    let end = offset
        .checked_add(4 + len * 8)
        .ok_or_else(|| CoreError::overflow("coins offset overflow"))?;
    if end > cell.bit_len() {
        return Err(CoreError::Protocol("Coins field truncated".to_string()));
    }
    let amount = cell.read_uint_bits(offset + 4, len * 8)?.to_u128()?;
    Ok((amount, end))
}

/// Decodes a governance opcode message body. Returns `None` for unrelated
/// opcodes or malformed bodies (which are ignored, never panicking).
pub fn decode_gov_body(body: &Cell) -> Option<GovEvent> {
    if body.bit_len() < 96 {
        return None;
    }
    let op = read_u64(body, 0, 32).ok()? as u32;
    let op_id = read_u64(body, 32, 64).ok()?;
    match op {
        OP_GOV_QUEUE => {
            // op(32) | opId(64) | target(addr) | valueCoins | delayOverride(32) |
            // sigCount(8) | ref sigList | ref opPayload
            let target = body.parse_basechain_address_at(96).ok()?;
            let (value_coins, after_value) = read_coins(body, 96 + 267).ok()?;
            if body.bit_len() < after_value + 32 + 8 {
                return None;
            }
            let delay_override = read_u64(body, after_value, 32).ok()? as u32;
            let sig_count = read_u64(body, after_value + 32, 8).ok()? as u8;
            let op_payload_hash = body
                .refs()
                .get(1)
                .map(|c| c.hash());
            Some(GovEvent {
                kind: GovEventKind::Queue,
                op,
                op_id,
                tx_id: None,
                target: Some(target),
                value_coins: Some(value_coins),
                delay_override: Some(delay_override),
                delay_sec: None,
                eta: None,
                sig_count: Some(sig_count),
                payload_hash: None,
                op_payload_hash,
                market_id: None,
                sub_action: None,
                tx_lt: 0,
                tx_hash: String::new(),
                tx_now: 0,
            })
        }
        OP_GOV_EXECUTE => {
            // op(32) | opId(64) | txId(64)
            if body.bit_len() < 160 {
                return None;
            }
            let tx_id = read_u64(body, 96, 64).ok()?;
            Some(GovEvent {
                kind: GovEventKind::Execute,
                op,
                op_id,
                tx_id: Some(tx_id),
                target: None,
                value_coins: None,
                delay_override: None,
                delay_sec: None,
                eta: None,
                sig_count: None,
                payload_hash: None,
                op_payload_hash: None,
                market_id: None,
                sub_action: None,
                tx_lt: 0,
                tx_hash: String::new(),
                tx_now: 0,
            })
        }
        OP_GOV_INSTANT_PAUSE => {
            // op(32) | opId(64) | targetPool(address) | sigCount(8) | ref sigList
            let target = body.parse_basechain_address_at(96).ok()?;
            if body.bit_len() < 96 + 267 + 8 {
                return None;
            }
            let sig_count = read_u64(body, 96 + 267, 8).ok()? as u8;
            let payload_hash = compute_gov_instant_pause_payload_hash(op_id, &target).ok();
            Some(GovEvent {
                kind: GovEventKind::InstantPause,
                op,
                op_id,
                tx_id: None,
                target: Some(target),
                value_coins: None,
                delay_override: None,
                delay_sec: Some(0),
                eta: None,
                sig_count: Some(sig_count),
                payload_hash,
                op_payload_hash: None,
                market_id: None,
                sub_action: None,
                tx_lt: 0,
                tx_hash: String::new(),
                tx_now: 0,
            })
        }
        OP_GOV_UNPAUSE => {
            // op(32) | opId(64) | targetPool(address) | sigCount(8) | ref sigList
            let target = body.parse_basechain_address_at(96).ok()?;
            if body.bit_len() < 96 + 267 + 8 {
                return None;
            }
            let sig_count = read_u64(body, 96 + 267, 8).ok()? as u8;
            let payload_hash = compute_gov_pause_payload_hash(OP_GOV_UNPAUSE, op_id, &target).ok();
            Some(GovEvent {
                kind: GovEventKind::Unpause,
                op,
                op_id,
                tx_id: None,
                target: Some(target),
                value_coins: None,
                delay_override: None,
                delay_sec: None,
                eta: None,
                sig_count: Some(sig_count),
                payload_hash,
                op_payload_hash: None,
                market_id: None,
                sub_action: None,
                tx_lt: 0,
                tx_hash: String::new(),
                tx_now: 0,
            })
        }
        OP_GOV_CANCEL => {
            // op(32) | opId(64) | txId(64) | sigCount(8) | ref sigList
            if body.bit_len() < 96 + 64 + 8 {
                return None;
            }
            let tx_id = read_u64(body, 96, 64).ok()?;
            let sig_count = read_u64(body, 160, 8).ok()? as u8;
            Some(GovEvent {
                kind: GovEventKind::Cancel,
                op,
                op_id,
                tx_id: Some(tx_id),
                target: None,
                value_coins: None,
                delay_override: None,
                delay_sec: Some(0),
                eta: None,
                sig_count: Some(sig_count),
                payload_hash: None,
                op_payload_hash: None,
                market_id: None,
                sub_action: None,
                tx_lt: 0,
                tx_hash: String::new(),
                tx_now: 0,
            })
        }
        OP_GOV_REGISTER_MARKET => {
            // op(32) | opId(64) | marketId(8) | poolAddr(address) | sigCount(8) | ref sigList
            if body.bit_len() < 96 + 8 + 267 + 8 {
                return None;
            }
            let market_id = read_u64(body, 96, 8).ok()? as u8;
            let target = body.parse_basechain_address_at(104).ok()?;
            let sig_count = read_u64(body, 104 + 267, 8).ok()? as u8;
            Some(GovEvent {
                kind: GovEventKind::RegisterMarket,
                op,
                op_id,
                tx_id: None,
                target: Some(target),
                value_coins: None,
                delay_override: None,
                delay_sec: None,
                eta: None,
                sig_count: Some(sig_count),
                payload_hash: None,
                op_payload_hash: None,
                market_id: Some(market_id),
                sub_action: None,
                tx_lt: 0,
                tx_hash: String::new(),
                tx_now: 0,
            })
        }
        OP_GOV_ROTATE_GUARDIAN => {
            // op(32) | opId(64) | subAction(8) | sigCount(8) | ref sigList | ref actionPayload
            if body.bit_len() < 96 + 8 + 8 {
                return None;
            }
            let sub_action = read_u64(body, 96, 8).ok()? as u8;
            let sig_count = read_u64(body, 104, 8).ok()? as u8;
            let action_payload_hash = body.refs().get(1).map(|c| c.hash());
            Some(GovEvent {
                kind: GovEventKind::RotateGuardian,
                op,
                op_id,
                tx_id: None,
                target: None,
                value_coins: None,
                delay_override: None,
                delay_sec: None,
                eta: None,
                sig_count: Some(sig_count),
                payload_hash: None,
                op_payload_hash: action_payload_hash,
                market_id: None,
                sub_action: Some(sub_action),
                tx_lt: 0,
                tx_hash: String::new(),
                tx_now: 0,
            })
        }
        _ => None,
    }
}

fn decode_body_cell(bytes: &[u8]) -> Option<Cell> {
    if bytes.is_empty() {
        return None;
    }
    if let Ok(roots) = Cell::from_boc(bytes) {
        return roots.into_iter().next();
    }
    if bytes.len() <= 127 && bytes.first() != Some(&0xb5) {
        return Cell::new(bytes, bytes.len() * 8, Vec::new()).ok();
    }
    None
}

fn event_from_message(msg: &TonMessage, tx_success: bool, tx_aborted: bool) -> Option<GovEvent> {
    // W1A F-16: a rejected/aborted transaction (or bounced message) must never
    // produce Critical Gov* findings from its failed compute/action phase.
    if !tx_success || tx_aborted {
        return None;
    }
    let cell = decode_body_cell(&msg.body_boc)?;
    decode_gov_body(&cell)
}

fn event_finding(event: &GovEvent, now_ts: u64) -> SentinelFinding {
    let mut details = BTreeMap::new();
    details.insert("op".to_string(), json!(format!("0x{:08x}", event.op)));
    details.insert("opId".to_string(), json!(event.op_id.to_string()));
    details.insert("txLt".to_string(), json!(event.tx_lt));
    details.insert("txHash".to_string(), json!(event.tx_hash));
    details.insert("txNow".to_string(), json!(event.tx_now));
    if let Some(tx_id) = event.tx_id {
        details.insert("txId".to_string(), json!(tx_id.to_string()));
    }
    if let Some(target) = &event.target {
        details.insert("target".to_string(), json!(target.to_raw_string()));
    }
    if let Some(v) = event.value_coins {
        details.insert("valueCoins".to_string(), json!(v.to_string()));
    }
    if let Some(d) = event.delay_override {
        details.insert("delayOverride".to_string(), json!(d));
    }
    if let Some(d) = event.delay_sec {
        details.insert("delaySec".to_string(), json!(d));
    }
    if let Some(eta) = event.eta {
        details.insert("eta".to_string(), json!(eta));
    }
    if let Some(c) = event.sig_count {
        details.insert("sigCount".to_string(), json!(c));
    }
    if let Some(h) = &event.payload_hash {
        details.insert("payloadHashHex".to_string(), json!(hex::encode(h)));
    }
    if let Some(h) = &event.op_payload_hash {
        details.insert("opPayloadHashHex".to_string(), json!(hex::encode(h)));
    }
    if let Some(m) = event.market_id {
        details.insert("marketId".to_string(), json!(m));
    }
    if let Some(s) = event.sub_action {
        details.insert("subAction".to_string(), json!(s));
    }

    let (kind, key, message, pause_worthy) = match event.kind {
        GovEventKind::Queue => {
            let target = event
                .target
                .map(|t| t.to_raw_string())
                .unwrap_or_else(|| "unknown".to_string());
            let delay = event
                .delay_override
                .unwrap_or(0)
                .max(event.delay_sec.unwrap_or(0));
            (
                AlertKind::GovQueue,
                format!("gov-queue:{}:{}", event.op_id, event.tx_lt),
                format!(
                    "GuardianTimelock OP_GOV_QUEUE opId={} target={} value={} delay={}s eta={} — timelocked governance action detected with 24-48h notice before execution",
                    event.op_id,
                    target,
                    event.value_coins.unwrap_or(0),
                    delay,
                    event
                        .eta
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "pending".to_string())
                ),
                false,
            )
        }
        GovEventKind::Execute => (
            AlertKind::GovExecute,
            format!("gov-execute:{}:{}", event.tx_id.unwrap_or(0), event.tx_lt),
            format!(
                "GuardianTimelock OP_GOV_EXECUTE txId={} opId={} executed after timelock delay",
                event.tx_id.unwrap_or(0),
                event.op_id
            ),
            false,
        ),
        GovEventKind::InstantPause => {
            let target = event
                .target
                .map(|t| t.to_raw_string())
                .unwrap_or_else(|| "unknown".to_string());
            (
                AlertKind::GovInstantPause,
                format!("gov-instant-pause:{}:{}", event.op_id, event.tx_lt),
                format!(
                    "GuardianTimelock OP_GOV_INSTANT_PAUSE opId={} target={} sigCount={} — emergency zero-delay pause observed",
                    event.op_id,
                    target,
                    event.sig_count.unwrap_or(0)
                ),
                false,
            )
        }
        GovEventKind::Unpause => {
            let target = event
                .target
                .map(|t| t.to_raw_string())
                .unwrap_or_else(|| "unknown".to_string());
            (
                AlertKind::GovUnpause,
                format!("gov-unpause:{}:{}", event.op_id, event.tx_lt),
                format!(
                    "GuardianTimelock OP_GOV_UNPAUSE opId={} target={} sigCount={} — timelocked unpause queued",
                    event.op_id,
                    target,
                    event.sig_count.unwrap_or(0)
                ),
                false,
            )
        }
        GovEventKind::Cancel => (
            AlertKind::GovCancel,
            format!("gov-cancel:{}:{}", event.op_id, event.tx_lt),
            format!(
                "GuardianTimelock OP_GOV_CANCEL opId={} txId={} sigCount={} — queued governance action cancelled",
                event.op_id,
                event.tx_id.unwrap_or(0),
                event.sig_count.unwrap_or(0)
            ),
            false,
        ),
        GovEventKind::RegisterMarket => {
            let target = event
                .target
                .map(|t| t.to_raw_string())
                .unwrap_or_else(|| "unknown".to_string());
            (
                AlertKind::GovRegisterMarket,
                format!("gov-register-market:{}:{}", event.op_id, event.tx_lt),
                format!(
                    "GuardianTimelock OP_GOV_REGISTER_MARKET opId={} marketId={} pool={} sigCount={} — timelocked market registration observed",
                    event.op_id,
                    event.market_id.unwrap_or(0),
                    target,
                    event.sig_count.unwrap_or(0)
                ),
                false,
            )
        }
        GovEventKind::RotateGuardian => (
            AlertKind::GovRotateGuardian,
            format!("gov-rotate-guardian:{}:{}", event.op_id, event.tx_lt),
            format!(
                "GuardianTimelock OP_GOV_ROTATE_GUARDIAN opId={} subAction={} sigCount={} — timelocked guardian rotation observed",
                event.op_id,
                event.sub_action.unwrap_or(0),
                event.sig_count.unwrap_or(0)
            ),
            false,
        ),
    };

    SentinelFinding {
        alert: AlertEvent {
            key,
            kind,
            severity: AlertSeverity::Critical,
            message,
            timestamp: now_ts,
            market_id: None,
            details: Some(details),
        },
        target_pool: event.target,
        pause_worthy,
    }
}

/// Snapshot of `getGovState()` metadata used by governance polling and
/// incident bundle generation (`quorumThreshold`, SENT-15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GovStateSummary {
    pub delay_sec: u32,
    pub threshold: u8,
    pub signer_count: u8,
}

/// Fetches `getGovState()` (`delaySec`, `threshold`, `signerCount`); returns
/// `None` when the getter is unavailable so callers can fail safe.
pub async fn fetch_gov_state(
    transport: &Arc<dyn TonRpcTransport>,
    guardian: &TonAddress,
) -> Option<GovStateSummary> {
    match transport
        .run_get_method(guardian, "getGovState", Vec::new())
        .await
    {
        Ok(res) if res.exit_code == 0 => decode_gov_state(&res.stack).ok().map(|s| GovStateSummary {
            delay_sec: s.delay_sec,
            threshold: s.threshold,
            signer_count: s.signer_count,
        }),
        _ => None,
    }
}

/// Fetches `getGovState().delaySec` for default ETA computation; falls back to
/// `DEFAULT_TIMELOCK_DELAY_SEC` (24h) when unavailable so governance alerts
/// are never suppressed by a metadata getter failure.
pub async fn fetch_gov_delay_sec(
    transport: &Arc<dyn TonRpcTransport>,
    guardian: &TonAddress,
) -> u32 {
    fetch_gov_state(transport, guardian)
        .await
        .map(|s| s.delay_sec)
        .unwrap_or(DEFAULT_TIMELOCK_DELAY_SEC)
}

/// Incrementally polls GuardianTimelock transactions from the persisted
/// `(last_lt, last_hash)` cursor, decodes governance ops, and returns CRITICAL
/// findings plus the advanced cursor.
#[allow(clippy::too_many_arguments)]
pub async fn poll_gov_transactions(
    transport: &Arc<dyn TonRpcTransport>,
    guardian: &TonAddress,
    cursor: Option<&GovCursor>,
    gov_delay_sec: u32,
    page_size: usize,
    max_pages: usize,
    now_ts: u64,
) -> CoreResult<(Vec<SentinelFinding>, Option<GovCursor>)> {
    if !guardian.is_basechain() {
        return Err(CoreError::Address(
            "GuardianTimelock address must be Basechain (wc=0)".to_string(),
        ));
    }
    if page_size == 0 || page_size > 256 || max_pages == 0 || max_pages > 64 {
        return Err(CoreError::invalid(
            "invalid governance transaction polling bounds",
        ));
    }
    let mut working_cursor = cursor.cloned();
    let mut findings = Vec::new();
    let mut pages = 0usize;
    while pages < max_pages {
        let txs = if working_cursor.is_none() {
            // Fresh cursor: seed from the newest governance transactions
            // instead of crawling the guardian account from lt=0.
            transport
                .get_latest_transactions(guardian, page_size)
                .await?
        } else {
            let after_lt = working_cursor.as_ref().map(|c| c.last_lt);
            let after_hash = working_cursor.as_ref().map(|c| c.last_hash.clone());
            match transport
                .get_transactions(guardian, page_size, after_lt, after_hash.as_deref())
                .await
            {
                Ok(txs) => txs,
                Err(CoreError::CursorTooOld(reason)) => {
                    let message = format!(
                        "governance cursor too old for {} ({reason}); reseeded from latest transactions — governance history between the stale cursor and latest transaction gap was skipped",
                        guardian
                    );
                    log_warn("aegis-sentinel", &message);
                    // W1A F-10: skipped governance history must never be silent.
                    findings.push(monitoring_degraded_finding(
                        &format!("gov-cursor-reseed:{}", guardian.to_raw_string()),
                        message,
                        now_ts,
                        None,
                        None,
                    ));
                    working_cursor = None;
                    transport
                        .get_latest_transactions(guardian, page_size)
                        .await?
                }
                Err(err) => return Err(err),
            }
        };
        if txs.is_empty() {
            break;
        }
        let raw_len = txs.len();
        let mut sorted = txs;
        sorted.sort_by(|a, b| a.lt.cmp(&b.lt).then_with(|| a.hash.cmp(&b.hash)));
        let mut unique: BTreeMap<(u64, String), aegis_core::ton::rpc::TonTransaction> =
            BTreeMap::new();
        for tx in sorted {
            unique.entry((tx.lt, tx.hash.clone())).or_insert(tx);
        }
        let mut advanced = false;
        for ((lt, hash), tx) in unique {
            if let Some(c) = &working_cursor {
                if lt <= c.last_lt {
                    continue;
                }
            }
            if tx.account != *guardian {
                continue;
            }
            let messages: Vec<&TonMessage> = tx
                .in_msg
                .iter()
                .chain(tx.out_msgs.iter())
                .collect();
            for msg in messages {
                let Some(mut event) = event_from_message(msg, tx.success, tx.aborted) else {
                    continue;
                };
                event.tx_lt = tx.lt;
                event.tx_hash = tx.hash.clone();
                event.tx_now = tx.now;
                match event.kind {
                    GovEventKind::Queue => {
                        let effective_delay = if event.delay_override.unwrap_or(0) == 0 {
                            gov_delay_sec
                        } else {
                            event.delay_override.unwrap_or(0)
                        };
                        event.delay_sec = Some(effective_delay);
                        event.eta = Some(tx.now.saturating_add(effective_delay));
                    }
                    GovEventKind::Execute => {}
                    GovEventKind::InstantPause => {
                        event.delay_sec = Some(0);
                        event.eta = Some(tx.now);
                    }
                    GovEventKind::Unpause
                    | GovEventKind::RegisterMarket
                    | GovEventKind::RotateGuardian => {
                        event.delay_sec = Some(gov_delay_sec);
                        event.eta = Some(tx.now.saturating_add(gov_delay_sec));
                    }
                    GovEventKind::Cancel => {
                        event.delay_sec = Some(0);
                        event.eta = Some(tx.now);
                    }
                }
                findings.push(event_finding(&event, now_ts));
            }
            working_cursor = Some(GovCursor {
                last_lt: lt,
                last_hash: hash,
            });
            advanced = true;
        }
        if !advanced || raw_len < page_size {
            break;
        }
        pages += 1;
    }
    Ok((findings, working_cursor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::ton::cell::CellBuilder;
    use aegis_core::ton::rpc::{TonRpcTransport, TonTransaction};
    use aegis_core::ton::stack::{GetMethodResult, SendBocResult, StackValue};
    use async_trait::async_trait;
    use std::sync::Mutex;

    fn guardian() -> TonAddress {
        TonAddress::new(0, [0x77; 32])
    }

    fn pool() -> TonAddress {
        TonAddress::new(0, [0x44; 32])
    }

    fn queue_body(op_id: u64, target: &TonAddress, value: u128, delay_override: u32) -> Vec<u8> {
        let mut b = CellBuilder::new();
        b.store_uint_u64(OP_GOV_QUEUE as u64, 32).unwrap();
        b.store_uint_u64(op_id, 64).unwrap();
        b.store_address(target).unwrap();
        b.store_coins(value).unwrap();
        b.store_uint_u64(delay_override as u64, 32).unwrap();
        b.store_uint_u64(2, 8).unwrap(); // sigCount
        b.store_ref(CellBuilder::new().build().unwrap()).unwrap(); // sigList
        let payload = CellBuilder::new().store_uint_u64(1, 32).unwrap().build().unwrap();
        b.store_ref(payload).unwrap();
        b.build().unwrap().to_boc()
    }

    fn execute_body(op_id: u64, tx_id: u64) -> Vec<u8> {
        CellBuilder::new()
            .store_uint_u64(OP_GOV_EXECUTE as u64, 32)
            .unwrap()
            .store_uint_u64(op_id, 64)
            .unwrap()
            .store_uint_u64(tx_id, 64)
            .unwrap()
            .build()
            .unwrap()
            .to_boc()
    }

    fn pause_body(op_id: u64, target: &TonAddress, sig_count: u8) -> Vec<u8> {
        let mut b = CellBuilder::new();
        b.store_uint_u64(OP_GOV_INSTANT_PAUSE as u64, 32).unwrap();
        b.store_uint_u64(op_id, 64).unwrap();
        b.store_address(target).unwrap();
        b.store_uint_u64(sig_count as u64, 8).unwrap();
        b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
        b.build().unwrap().to_boc()
    }

    fn tx(lt: u64, now: u32, body: Vec<u8>) -> TonTransaction {
        TonTransaction {
            account: guardian(),
            lt,
            hash: format!("h{lt}"),
            now,
            in_msg: Some(TonMessage {
                source: Some(TonAddress::new(0, [0x99; 32])),
                destination: Some(guardian()),
                body_boc: body,
                created_lt: 1,
            }),
            out_msgs: Vec::new(),
            success: true,
            aborted: false,
        }
    }

    struct ScriptedGovTransport {
        pages: Mutex<std::collections::VecDeque<Vec<TonTransaction>>>,
        cursor_calls: Mutex<Vec<(Option<u64>, Option<String>)>>,
        latest_calls: Mutex<Vec<usize>>,
    }

    #[async_trait]
    impl TonRpcTransport for ScriptedGovTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            if method == "getGovState" {
                return Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        StackValue::int(2),
                        StackValue::int(3),
                        StackValue::int(86_400),
                        StackValue::int_u64(5),
                    ],
                    gas_used: None,
                });
            }
            Err(CoreError::RpcTransport("unknown method".to_string()))
        }
        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Err(CoreError::RpcTransport("read-only".to_string()))
        }
        async fn get_transactions(
            &self,
            _address: &TonAddress,
            _limit: usize,
            after_lt: Option<u64>,
            after_hash: Option<&str>,
        ) -> CoreResult<Vec<TonTransaction>> {
            self.cursor_calls
                .lock()
                .unwrap()
                .push((after_lt, after_hash.map(|s| s.to_string())));
            Ok(self
                .pages
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_default())
        }
        async fn get_latest_transactions(
            &self,
            _address: &TonAddress,
            limit: usize,
        ) -> CoreResult<Vec<TonTransaction>> {
            self.latest_calls.lock().unwrap().push(limit);
            Ok(self
                .pages
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_default())
        }
    }

    #[tokio::test]
    async fn detects_queue_execute_and_instant_pause_and_resumes_cursor() {
        let mock = Arc::new(ScriptedGovTransport {
            pages: Mutex::new(
                vec![
                    vec![
                        tx(100, 1_700_000_000, queue_body(7, &pool(), 500_000_000, 0)),
                        tx(101, 1_700_000_100, execute_body(7, 42)),
                    ],
                    vec![tx(102, 1_700_000_200, pause_body(9, &pool(), 3))],
                ]
                .into(),
            ),
            cursor_calls: Mutex::new(Vec::new()),
            latest_calls: Mutex::new(Vec::new()),
        });
        let transport: Arc<dyn TonRpcTransport> = mock.clone();
        let g = guardian();
        let delay = fetch_gov_delay_sec(&transport, &g).await;
        assert_eq!(delay, 86_400);
        let (findings, cursor) = poll_gov_transactions(
            &transport,
            &g,
            None,
            delay,
            10,
            4,
            1_700_000_300,
        )
        .await
        .unwrap();
        assert_eq!(findings.len(), 2);
        let queue = findings
            .iter()
            .find(|f| f.alert.kind == AlertKind::GovQueue)
            .unwrap();
        assert_eq!(queue.alert.severity, AlertSeverity::Critical);
        let qd = queue.alert.details.as_ref().unwrap();
        assert_eq!(qd["delaySec"], json!(86_400));
        assert_eq!(qd["eta"], json!(1_700_086_400u64));
        assert_eq!(qd["target"], json!(pool().to_raw_string()));
        assert_eq!(qd["valueCoins"], json!("500000000"));
        assert!(queue.alert.message.contains("24-48h"));
        let execute = findings
            .iter()
            .find(|f| f.alert.kind == AlertKind::GovExecute)
            .unwrap();
        assert_eq!(execute.alert.details.as_ref().unwrap()["txId"], json!("42"));
        let cursor = cursor.unwrap();
        assert_eq!(cursor.last_lt, 101);
        assert_eq!(cursor.last_hash, "h101");

        // Next poll resumes from cursor and detects the instant pause.
        let (findings2, cursor2) = poll_gov_transactions(
            &transport,
            &g,
            Some(&cursor),
            delay,
            10,
            4,
            1_700_000_300,
        )
        .await
        .unwrap();
        assert_eq!(findings2.len(), 1);
        let pause = &findings2[0];
        assert_eq!(pause.alert.kind, AlertKind::GovInstantPause);
        assert_eq!(pause.alert.severity, AlertSeverity::Critical);
        let pd = pause.alert.details.as_ref().unwrap();
        let expected_hash = compute_gov_instant_pause_payload_hash(9, &pool()).unwrap();
        assert_eq!(pd["payloadHashHex"], json!(hex::encode(expected_hash)));
        assert_eq!(cursor2.unwrap().last_lt, 102);
        // Fresh poll seeded via get_latest_transactions; resume passed the
        // persisted cursor (101, h101) to get_transactions.
        let calls = mock.cursor_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0], (Some(101), Some("h101".to_string())));
        assert_eq!(mock.latest_calls.lock().unwrap().as_slice(), &[10]);
    }

    #[tokio::test]
    async fn fresh_gov_cursor_seeds_via_get_latest_transactions_only() {
        let mock = Arc::new(ScriptedGovTransport {
            pages: Mutex::new(
                vec![vec![tx(200, 1_700_000_000, execute_body(11, 77))]].into(),
            ),
            cursor_calls: Mutex::new(Vec::new()),
            latest_calls: Mutex::new(Vec::new()),
        });
        let transport: Arc<dyn TonRpcTransport> = mock.clone();
        let g = guardian();
        let (findings, cursor) = poll_gov_transactions(
            &transport,
            &g,
            None,
            86_400,
            10,
            4,
            1_700_000_100,
        )
        .await
        .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].alert.kind, AlertKind::GovExecute);
        let cursor = cursor.unwrap();
        assert_eq!(cursor.last_lt, 200);
        assert_eq!(cursor.last_hash, "h200");
        assert!(mock.cursor_calls.lock().unwrap().is_empty());
        assert_eq!(mock.latest_calls.lock().unwrap().as_slice(), &[10]);
    }

    struct CursorTooOldGovTransport {
        get_transactions_calls: Mutex<Vec<(Option<u64>, Option<String>)>>,
        latest_calls: Mutex<usize>,
        latest_txs: Vec<TonTransaction>,
        reason: String,
    }

    #[async_trait]
    impl TonRpcTransport for CursorTooOldGovTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            _method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            Err(CoreError::RpcTransport("unused".to_string()))
        }
        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Err(CoreError::RpcTransport("unused".to_string()))
        }
        async fn get_transactions(
            &self,
            _address: &TonAddress,
            _limit: usize,
            after_lt: Option<u64>,
            after_hash: Option<&str>,
        ) -> CoreResult<Vec<TonTransaction>> {
            self.get_transactions_calls
                .lock()
                .unwrap()
                .push((after_lt, after_hash.map(str::to_string)));
            Err(CoreError::CursorTooOld(self.reason.clone()))
        }
        async fn get_latest_transactions(
            &self,
            _address: &TonAddress,
            _limit: usize,
        ) -> CoreResult<Vec<TonTransaction>> {
            *self.latest_calls.lock().unwrap() += 1;
            Ok(self.latest_txs.clone())
        }
    }

    #[tokio::test]
    async fn cursor_too_old_reseeds_via_latest_transactions_and_advances_cursor() {
        let g = guardian();
        let transport = Arc::new(CursorTooOldGovTransport {
            get_transactions_calls: Mutex::new(Vec::new()),
            latest_calls: Mutex::new(0),
            latest_txs: vec![tx(
                500,
                1_700_000_500,
                queue_body(9, &pool(), 1_000_000_000, 0),
            )],
            reason: "lt 10 pruned from archive".to_string(),
        });
        let transport_arc: Arc<dyn TonRpcTransport> = transport.clone();
        let stale_cursor = GovCursor {
            last_lt: 10,
            last_hash: "old-cursor".to_string(),
        };
        let (findings, cursor) = poll_gov_transactions(
            &transport_arc,
            &g,
            Some(&stale_cursor),
            86_400,
            10,
            4,
            1_700_000_600,
        )
        .await
        .unwrap();
        // W1A F-10: reseed emits a Critical MonitoringDegraded gap finding in
        // addition to the decoded GovQueue finding.
        assert_eq!(findings.len(), 2);
        let degraded = findings
            .iter()
            .find(|f| f.alert.kind == AlertKind::MonitoringDegraded)
            .expect("CursorTooOld reseed must emit MonitoringDegraded");
        assert_eq!(degraded.alert.severity, AlertSeverity::Critical);
        assert!(degraded.alert.key.contains("gov-cursor-reseed"));
        assert!(
            degraded.alert.message.contains("skipped"),
            "{}",
            degraded.alert.message
        );
        let queue = findings
            .iter()
            .find(|f| f.alert.kind == AlertKind::GovQueue)
            .unwrap();
        let details = queue.alert.details.as_ref().unwrap();
        assert_eq!(details["opId"], json!("9"));
        let cursor = cursor.unwrap();
        assert_eq!(cursor.last_lt, 500);
        assert_eq!(cursor.last_hash, "h500");
        let calls = transport.get_transactions_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, Some(10));
        assert_eq!(calls[0].1.as_deref(), Some("old-cursor"));
        assert_eq!(*transport.latest_calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn partial_prune_cursor_too_old_reseeds_and_emits_monitoring_degraded() {
        let g = guardian();
        let transport = Arc::new(CursorTooOldGovTransport {
            get_transactions_calls: Mutex::new(Vec::new()),
            latest_calls: Mutex::new(0),
            latest_txs: vec![tx(
                600,
                1_700_000_600,
                queue_body(11, &pool(), 2_000_000_000, 0),
            )],
            reason: "ADNL history pruned before reaching requested cursor lt 42 (partial pages discarded)"
                .to_string(),
        });
        let transport_arc: Arc<dyn TonRpcTransport> = transport.clone();
        let stale_cursor = GovCursor {
            last_lt: 42,
            last_hash: "stale-partial-hash".to_string(),
        };
        let (findings, cursor) = poll_gov_transactions(
            &transport_arc,
            &g,
            Some(&stale_cursor),
            86_400,
            10,
            4,
            1_700_000_700,
        )
        .await
        .unwrap();
        assert_eq!(findings.len(), 2);
        let degraded = findings
            .iter()
            .find(|f| f.alert.kind == AlertKind::MonitoringDegraded)
            .expect("partial prune reseed must emit MonitoringDegraded");
        assert_eq!(degraded.alert.severity, AlertSeverity::Critical);
        assert!(degraded.alert.key.contains("gov-cursor-reseed"));
        assert!(degraded.alert.message.contains("partial pages discarded"));
        assert!(degraded.alert.message.contains("skipped"));
        let cursor = cursor.unwrap();
        assert_eq!(cursor.last_lt, 600);
        assert_eq!(cursor.last_hash, "h600");
        let calls = transport.get_transactions_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, Some(42));
        assert_eq!(*transport.latest_calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn failed_or_aborted_transactions_never_emit_gov_alerts() {
        let mut failed_queue = tx(100, 1_700_000_000, queue_body(7, &pool(), 1, 0));
        failed_queue.success = false;
        let mut aborted_pause = tx(101, 1_700_000_010, pause_body(8, &pool(), 3));
        aborted_pause.aborted = true;
        let ok_queue = tx(102, 1_700_000_020, queue_body(9, &pool(), 2, 0));
        let mock = Arc::new(ScriptedGovTransport {
            pages: Mutex::new(
                vec![vec![failed_queue, aborted_pause, ok_queue]].into(),
            ),
            cursor_calls: Mutex::new(Vec::new()),
            latest_calls: Mutex::new(Vec::new()),
        });
        let transport: Arc<dyn TonRpcTransport> = mock;
        let (findings, cursor) = poll_gov_transactions(
            &transport,
            &guardian(),
            None,
            86_400,
            10,
            4,
            1_700_000_300,
        )
        .await
        .unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].alert.kind, AlertKind::GovQueue);
        assert!(findings[0].alert.message.contains("opId=9"));
        // Cursor still advances across the failed/aborted transactions.
        assert_eq!(cursor.unwrap().last_lt, 102);
    }

    #[test]
    fn decode_gov_body_handles_delay_override_eta_and_rejects_masterchain_target() {
        let body = Cell::from_boc(&queue_body(1, &pool(), 123, 172_800))
            .unwrap()
            .remove(0);
        let ev = decode_gov_body(&body).unwrap();
        assert_eq!(ev.kind, GovEventKind::Queue);
        assert_eq!(ev.delay_override, Some(172_800));
        assert_eq!(ev.value_coins, Some(123));
        assert!(ev.op_payload_hash.is_some());

        let mc = TonAddress::new(-1, [0x11; 32]);
        let mut b = CellBuilder::new();
        b.store_uint_u64(OP_GOV_QUEUE as u64, 32).unwrap();
        b.store_uint_u64(1, 64).unwrap();
        b.store_address(&mc).unwrap();
        b.store_coins(1).unwrap();
        b.store_uint_u64(0, 32).unwrap();
        b.store_uint_u64(0, 8).unwrap();
        b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
        b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
        assert!(decode_gov_body(&b.build().unwrap()).is_none());
    }

    #[tokio::test]
    async fn l3_decodes_all_guardian_timelock_governance_opcodes() {
        let g = guardian();
        let p = pool();
        let make_unpause = || {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_GOV_UNPAUSE as u64, 32).unwrap();
            b.store_uint_u64(5, 64).unwrap();
            b.store_address(&p).unwrap();
            b.store_uint_u64(2, 8).unwrap();
            b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
            b.build().unwrap().to_boc()
        };
        let make_cancel = || {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_GOV_CANCEL as u64, 32).unwrap();
            b.store_uint_u64(6, 64).unwrap();
            b.store_uint_u64(42, 64).unwrap();
            b.store_uint_u64(3, 8).unwrap();
            b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
            b.build().unwrap().to_boc()
        };
        let make_register = || {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_GOV_REGISTER_MARKET as u64, 32).unwrap();
            b.store_uint_u64(7, 64).unwrap();
            b.store_uint_u64(2, 8).unwrap();
            b.store_address(&p).unwrap();
            b.store_uint_u64(2, 8).unwrap();
            b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
            b.build().unwrap().to_boc()
        };
        let make_rotate = || {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_GOV_ROTATE_GUARDIAN as u64, 32).unwrap();
            b.store_uint_u64(8, 64).unwrap();
            b.store_uint_u64(1, 8).unwrap();
            b.store_uint_u64(2, 8).unwrap();
            b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
            let action = CellBuilder::new().store_uint_u64(0xabc, 16).unwrap().build().unwrap();
            b.store_ref(action).unwrap();
            b.build().unwrap().to_boc()
        };
        let tx = |lt: u64, now: u32, body: Vec<u8>| TonTransaction {
            account: g,
            lt,
            hash: format!("h{lt}"),
            now,
            in_msg: Some(TonMessage {
                source: Some(TonAddress::new(0, [0x99; 32])),
                destination: Some(g),
                body_boc: body,
                created_lt: 1,
            }),
            out_msgs: Vec::new(),
            success: true,
            aborted: false,
        };
        let unpause = decode_gov_body(&Cell::from_boc(&make_unpause()).unwrap()[0]).unwrap();
        assert_eq!(unpause.kind, GovEventKind::Unpause);
        assert_eq!(unpause.target, Some(p));
        assert_eq!(unpause.sig_count, Some(2));
        assert!(unpause.payload_hash.is_some());
        let cancel = decode_gov_body(&Cell::from_boc(&make_cancel()).unwrap()[0]).unwrap();
        assert_eq!(cancel.kind, GovEventKind::Cancel);
        assert_eq!(cancel.tx_id, Some(42));
        assert_eq!(cancel.sig_count, Some(3));
        let register = decode_gov_body(&Cell::from_boc(&make_register()).unwrap()[0]).unwrap();
        assert_eq!(register.kind, GovEventKind::RegisterMarket);
        assert_eq!(register.market_id, Some(2));
        assert_eq!(register.target, Some(p));
        let rotate = decode_gov_body(&Cell::from_boc(&make_rotate()).unwrap()[0]).unwrap();
        assert_eq!(rotate.kind, GovEventKind::RotateGuardian);
        assert_eq!(rotate.sub_action, Some(1));
        assert_eq!(rotate.sig_count, Some(2));
        assert!(rotate.op_payload_hash.is_some());

        let mock = Arc::new(ScriptedGovTransport {
            pages: Mutex::new(
                vec![vec![
                    tx(100, 1_700_000_000, make_unpause()),
                    tx(101, 1_700_000_010, make_cancel()),
                    tx(102, 1_700_000_020, make_register()),
                    tx(103, 1_700_000_030, make_rotate()),
                ]]
                .into(),
            ),
            cursor_calls: Mutex::new(Vec::new()),
            latest_calls: Mutex::new(Vec::new()),
        });
        let transport: Arc<dyn TonRpcTransport> = mock;
        let (findings, cursor) = poll_gov_transactions(
            &transport,
            &g,
            None,
            86_400,
            10,
            4,
            1_700_000_100,
        )
        .await
        .unwrap();
        assert_eq!(findings.len(), 4);
        assert_eq!(cursor.unwrap().last_lt, 103);
        for expected in [
            (AlertKind::GovUnpause, Some("target")),
            (AlertKind::GovCancel, Some("txId")),
            (AlertKind::GovRegisterMarket, Some("marketId")),
            (AlertKind::GovRotateGuardian, Some("subAction")),
        ] {
            let f = findings
                .iter()
                .find(|f| f.alert.kind == expected.0)
                .unwrap_or_else(|| panic!("missing {:?}", expected.0));
            assert_eq!(f.alert.severity, AlertSeverity::Critical);
            let details = f.alert.details.as_ref().unwrap();
            assert!(details.contains_key("op"));
            assert!(details.contains_key("opId"));
            if let Some(key) = expected.1 {
                assert!(details.contains_key(key), "missing detail {key}: {details:?}");
            }
        }
    }
}
