//! Incremental per-pool position discovery over Toncenter v3/v2 transaction
//! history.
//!
//! For each configured `IsolatedPool` we persist a `(last_lt, last_hash)`
//! cursor and extract interacting Basechain (`wc = 0`) `UserPosition` / owner
//! addresses from pool peer messages (`OP_CREDIT_*`, `OP_BRW_REQ`,
//! `OP_WD_*`, `OP_REP_EXEC`, `OP_LIQ_EXEC`, `OP_EMERGENCY_EXIT_REQ`).
//! Masterchain / malformed addresses are rejected (`T-08`), all collections
//! are deduplicated and page sizes / tracked positions are hard-bounded.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::address::TonAddress;
use crate::error::{CoreError, CoreResult};
use crate::ton::cell::Cell;
use crate::ton::rpc::{TonMessage, TonRpcTransport, TonTransaction, MAX_TRANSACTIONS_PAGE_SIZE};

// Canonical Aegis opcodes (contracts/contracts/common/opcodes.tolk).
pub const OP_CREDIT_SUP: u32 = 0xae20_0001;
pub const OP_CREDIT_COL: u32 = 0xae20_0002;
pub const OP_CREDIT_ACK: u32 = 0xae20_0003;
pub const OP_WD_COL_REQ: u32 = 0xae20_0010;
pub const OP_WD_SUP_REQ: u32 = 0xae20_0011;
pub const OP_WD_ACK: u32 = 0xae20_0012;
pub const OP_WD_NACK: u32 = 0xae20_0013;
pub const OP_BRW_REQ: u32 = 0xae20_0020;
pub const OP_REP_EXEC: u32 = 0xae20_0030;
pub const OP_LIQ_EXEC: u32 = 0xae20_0040;
pub const OP_EMERGENCY_EXIT_REQ: u32 = 0xae20_0060;

pub const TRACKED_DISCOVERY_OPS: [u32; 11] = [
    OP_CREDIT_SUP,
    OP_CREDIT_COL,
    OP_CREDIT_ACK,
    OP_WD_COL_REQ,
    OP_WD_SUP_REQ,
    OP_WD_ACK,
    OP_WD_NACK,
    OP_BRW_REQ,
    OP_REP_EXEC,
    OP_LIQ_EXEC,
    OP_EMERGENCY_EXIT_REQ,
];

pub const DEFAULT_DISCOVERY_PAGE_SIZE: usize = 100;
pub const DEFAULT_MAX_TRACKED_POSITIONS: usize = 10_000;
pub const DEFAULT_MAX_PAGES_PER_POLL: usize = 4;
pub const HARD_MAX_TRACKED_POSITIONS: usize = 100_000;
const MAX_PAGES_HARD_CAP: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolSubscription {
    pub market_id: u16,
    pub pool_address: TonAddress,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryConfig {
    pub page_size: usize,
    pub max_tracked_positions: usize,
    pub max_pages_per_poll: usize,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            page_size: DEFAULT_DISCOVERY_PAGE_SIZE,
            max_tracked_positions: DEFAULT_MAX_TRACKED_POSITIONS,
            max_pages_per_poll: DEFAULT_MAX_PAGES_PER_POLL,
        }
    }
}

impl DiscoveryConfig {
    pub fn new(page_size: usize, max_tracked_positions: usize) -> Self {
        Self {
            page_size,
            max_tracked_positions,
            max_pages_per_poll: DEFAULT_MAX_PAGES_PER_POLL,
        }
    }

    pub fn validate(&self) -> CoreResult<()> {
        if self.page_size == 0 || self.page_size > MAX_TRANSACTIONS_PAGE_SIZE {
            return Err(CoreError::invalid(format!(
                "discovery pageSize must be in 1..={MAX_TRANSACTIONS_PAGE_SIZE}"
            )));
        }
        if self.max_tracked_positions == 0
            || self.max_tracked_positions > HARD_MAX_TRACKED_POSITIONS
        {
            return Err(CoreError::invalid(format!(
                "discovery maxTrackedPositions must be in 1..={HARD_MAX_TRACKED_POSITIONS}"
            )));
        }
        if self.max_pages_per_poll == 0 || self.max_pages_per_poll > MAX_PAGES_HARD_CAP {
            return Err(CoreError::invalid(format!(
                "discovery maxPagesPerPoll must be in 1..={MAX_PAGES_HARD_CAP}"
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryCursor {
    pub last_lt: u64,
    #[serde(default)]
    pub last_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPosition {
    pub market_id: u16,
    /// Canonical Basechain raw address (`0:<hex>`) of the UserPosition contract.
    pub position_address: String,
    /// Canonical Basechain raw address of the pool that discovered this
    /// position (active V2 or sunset V1 pool). Empty for legacy/static records.
    #[serde(default)]
    pub pool_address: String,
    /// Canonical Basechain raw owner address when derivable from message data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default)]
    pub last_seen_lt: u64,
    #[serde(default)]
    pub first_seen_ts: u64,
    #[serde(default)]
    pub last_seen_ts: u64,
}

impl DiscoveredPosition {
    pub fn position_ton_address(&self) -> CoreResult<TonAddress> {
        TonAddress::parse_basechain(&self.position_address)
    }

    pub fn owner_ton_address(&self) -> CoreResult<Option<TonAddress>> {
        match &self.owner {
            Some(o) => Ok(Some(TonAddress::parse_basechain(o)?)),
            None => Ok(None),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryState {
    /// Cursor keyed by canonical pool raw address (`0:<hex>`).
    #[serde(default)]
    pub cursors: BTreeMap<String, DiscoveryCursor>,
    #[serde(default)]
    pub positions: Vec<DiscoveredPosition>,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryPollResult {
    pub scanned_transactions: usize,
    pub new_positions: usize,
    pub updated_owners: usize,
    pub rejected_messages: usize,
    pub truncated: bool,
}

pub struct PositionDiscovery {
    transport: Arc<dyn TonRpcTransport>,
    pools: Vec<PoolSubscription>,
    config: DiscoveryConfig,
    state: DiscoveryState,
}

impl PositionDiscovery {
    pub fn new(
        transport: Arc<dyn TonRpcTransport>,
        pools: Vec<PoolSubscription>,
        config: DiscoveryConfig,
    ) -> CoreResult<Self> {
        config.validate()?;
        if pools.is_empty() {
            return Ok(Self {
                transport,
                pools,
                config,
                state: DiscoveryState::default(),
            });
        }
        for p in &pools {
            if !p.pool_address.is_basechain() {
                return Err(CoreError::Address(
                    "discovery pool address must be Basechain (wc=0)".to_string(),
                ));
            }
        }
        let mut pools = pools;
        pools.sort_by_key(|p| (p.market_id, p.pool_address.to_raw_string()));
        Ok(Self {
            transport,
            pools,
            config,
            state: DiscoveryState::default(),
        })
    }

    pub fn config(&self) -> &DiscoveryConfig {
        &self.config
    }

    pub fn pools(&self) -> &[PoolSubscription] {
        &self.pools
    }

    /// Replaces the subscribed pool set (used by `ProtocolRegistry`
    /// auto-discovery when active/sunset pools are refreshed) while preserving
    /// persisted cursors/positions for still-tracked pools. Validates strict
    /// Basechain addresses (T-08).
    pub fn set_pools(&mut self, mut pools: Vec<PoolSubscription>) -> CoreResult<()> {
        for p in &pools {
            if !p.pool_address.is_basechain() {
                return Err(CoreError::Address(
                    "discovery pool address must be Basechain (wc=0)".to_string(),
                ));
            }
        }
        pools.sort_by_key(|p| (p.market_id, p.pool_address.to_raw_string()));
        pools.dedup_by_key(|p| (p.market_id, p.pool_address.to_raw_string()));
        if pools != self.pools {
            self.pools = pools;
        }
        let known: BTreeSet<String> = self
            .pools
            .iter()
            .map(|p| p.pool_address.to_raw_string())
            .collect();
        // Only prune when the registry/subscription set is non-empty; an empty
        // set must preserve checkpointed discovery state (backward compat).
        if !known.is_empty() {
            self.state.cursors.retain(|k, _| known.contains(k));
            // Pool-redeploy hygiene: drop positions discovered on pools that
            // are no longer active/sunset. Legacy/static records with an empty
            // pool_address are preserved.
            self.state.positions.retain(|p| {
                p.pool_address.trim().is_empty() || known.contains(p.pool_address.as_str())
            });
        }
        Ok(())
    }

    pub fn state(&self) -> &DiscoveryState {
        &self.state
    }

    pub fn export_state(&self) -> DiscoveryState {
        self.state.clone()
    }

    /// Restores persisted checkpoint state with strict validation and capacity
    /// bounding (checkpoint files are treated as untrusted input).
    pub fn restore_state(&mut self, state: DiscoveryState) -> CoreResult<()> {
        let known_pools: std::collections::BTreeSet<String> = self
            .pools
            .iter()
            .map(|p| p.pool_address.to_raw_string())
            .collect();
        let mut cursors = BTreeMap::new();
        for (k, v) in state.cursors {
            if known_pools.is_empty() || known_pools.contains(&k) {
                cursors.insert(k, v);
            }
        }
        let mut dedup: BTreeMap<(u16, String), DiscoveredPosition> = BTreeMap::new();
        for mut pos in state.positions {
            let Ok(addr) = TonAddress::parse_basechain(&pos.position_address) else {
                continue;
            };
            pos.position_address = addr.to_raw_string();
            if !pos.pool_address.trim().is_empty() {
                match TonAddress::parse_basechain(&pos.pool_address) {
                    Ok(pool) => pos.pool_address = pool.to_raw_string(),
                    Err(_) => continue,
                }
            } else {
                pos.pool_address.clear();
            }
            pos.owner = match &pos.owner {
                Some(o) => match TonAddress::parse_basechain(o) {
                    Ok(a) => Some(a.to_raw_string()),
                    Err(_) => None,
                },
                None => None,
            };
            let key = (pos.market_id, pos.position_address.clone());
            match dedup.get(&key) {
                Some(existing) if existing.last_seen_lt >= pos.last_seen_lt => {}
                _ => {
                    dedup.insert(key, pos);
                }
            }
        }
        let mut positions: Vec<DiscoveredPosition> = dedup.into_values().collect();
        // Prune restored positions discovered on pools that are not part of the
        // current active/sunset subscription set. Empty known_pools keeps the
        // restored positions untouched; legacy records with empty pool_address
        // are kept for backward compatibility.
        if !known_pools.is_empty() {
            positions.retain(|p| {
                p.pool_address.trim().is_empty()
                    || known_pools.contains(p.pool_address.as_str())
            });
        }
        positions.sort_by(|a, b| {
            b.last_seen_lt
                .cmp(&a.last_seen_lt)
                .then_with(|| a.market_id.cmp(&b.market_id))
                .then_with(|| a.position_address.cmp(&b.position_address))
        });
        positions.truncate(self.config.max_tracked_positions);
        positions.sort_by(|a, b| {
            a.market_id
                .cmp(&b.market_id)
                .then_with(|| a.position_address.cmp(&b.position_address))
        });
        self.state = DiscoveryState {
            cursors,
            positions,
            updated_at: state.updated_at,
        };
        Ok(())
    }

    pub fn positions(&self) -> &[DiscoveredPosition] {
        &self.state.positions
    }

    pub fn market_positions(&self, market_id: u16) -> Vec<DiscoveredPosition> {
        self.state
            .positions
            .iter()
            .filter(|p| p.market_id == market_id)
            .cloned()
            .collect()
    }

    pub fn cursor_for_pool(&self, pool: &TonAddress) -> Option<&DiscoveryCursor> {
        self.state.cursors.get(&pool.to_raw_string())
    }

    pub fn cursor_for_market(&self, market_id: u16) -> Option<&DiscoveryCursor> {
        self.pools
            .iter()
            .find(|p| p.market_id == market_id)
            .and_then(|p| self.cursor_for_pool(&p.pool_address))
    }

    /// Merges optional static watchlist entries into the tracked set, applying
    /// the same Basechain validation and max-capacity bound.
    pub fn merge_static_positions(&mut self, entries: &[DiscoveredPosition]) -> usize {
        let mut added = 0usize;
        for entry in entries {
            let Ok(addr) = TonAddress::parse_basechain(&entry.position_address) else {
                continue;
            };
            let owner = entry
                .owner
                .as_deref()
                .and_then(|o| TonAddress::parse_basechain(o).ok());
            let mut ignored_new = 0usize;
            let mut ignored_updated = 0usize;
            if self.upsert_position(
                entry.market_id,
                addr,
                if entry.pool_address.trim().is_empty() {
                    None
                } else {
                    TonAddress::parse_basechain(&entry.pool_address).ok()
                },
                owner,
                entry.last_seen_lt,
                entry.first_seen_ts,
                entry.last_seen_ts,
                &mut ignored_new,
                &mut ignored_updated,
            ) {
                added += 1;
            }
        }
        self.sort_positions();
        added
    }

    pub async fn poll_once(&mut self, now_ts: u64) -> CoreResult<DiscoveryPollResult> {
        let mut result = DiscoveryPollResult::default();
        let pools = self.pools.clone();
        let mut state_changed = false;
        for pool in pools {
            let key = pool.pool_address.to_raw_string();
            let mut cursor = self.state.cursors.get(&key).cloned();
            let mut pages = 0usize;
            while pages < self.config.max_pages_per_poll {
                let txs = if cursor.is_none() {
                    // Fresh cursor: seed from the newest transactions so new
                    // deployments immediately observe recent positions instead
                    // of crawling from lt=0 (AUD2-M5).
                    self.transport
                        .get_latest_transactions(&pool.pool_address, self.config.page_size)
                        .await?
                } else {
                    let after_lt = cursor.as_ref().map(|c| c.last_lt);
                    let after_hash = cursor.as_ref().map(|c| c.last_hash.clone());
                    match self
                        .transport
                        .get_transactions(
                            &pool.pool_address,
                            self.config.page_size,
                            after_lt,
                            after_hash.as_deref(),
                        )
                        .await
                    {
                        Ok(txs) => txs,
                        Err(CoreError::CursorTooOld(reason)) => {
                            crate::daemon::log_warn(
                                "discovery",
                                &format!(
                                    "transaction cursor too old for pool {key} ({reason}); reseeding from latest transactions"
                                ),
                            );
                            cursor = None;
                            if self.state.cursors.remove(&key).is_some() {
                                state_changed = true;
                            }
                            self.transport
                                .get_latest_transactions(
                                    &pool.pool_address,
                                    self.config.page_size,
                                )
                                .await?
                        }
                        Err(err) => return Err(err),
                    }
                };
                if txs.is_empty() {
                    break;
                }
                let raw_page_len = txs.len();
                let mut sorted: Vec<TonTransaction> = txs;
                sorted.sort_by(|a, b| a.lt.cmp(&b.lt).then_with(|| a.hash.cmp(&b.hash)));
                let mut advanced = false;
                for tx in sorted {
                    if let Some(c) = &cursor {
                        if tx.lt <= c.last_lt {
                            continue;
                        }
                    }
                    if tx.account != pool.pool_address {
                        continue;
                    }
                    let (candidates, rejected) = extract_transaction_candidates(
                        pool.market_id,
                        &pool.pool_address,
                        &tx,
                    );
                    result.rejected_messages += rejected;
                    for (market_id, pos_addr, owner, lt) in candidates {
                        self.upsert_position(
                            market_id,
                            pos_addr,
                            Some(pool.pool_address),
                            owner,
                            lt,
                            now_ts,
                            now_ts,
                            &mut result.new_positions,
                            &mut result.updated_owners,
                        );
                    }
                    result.scanned_transactions += 1;
                    cursor = Some(DiscoveryCursor {
                        last_lt: tx.lt,
                        last_hash: tx.hash.clone(),
                    });
                    advanced = true;
                }
                if let Some(c) = &cursor {
                    let changed = self
                        .state
                        .cursors
                        .get(&key)
                        .map(|prev| prev != c)
                        .unwrap_or(true);
                    if changed {
                        self.state.cursors.insert(key.clone(), c.clone());
                        state_changed = true;
                    }
                }
                if !advanced {
                    break;
                }
                pages += 1;
                if raw_page_len < self.config.page_size {
                    break;
                }
                if pages >= self.config.max_pages_per_poll {
                    result.truncated = true;
                }
            }
        }
        if state_changed || result.new_positions > 0 || result.updated_owners > 0 {
            self.state.updated_at = now_ts;
        }
        if result.new_positions > 0 {
            self.sort_positions();
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_position(
        &mut self,
        market_id: u16,
        position: TonAddress,
        pool_address: Option<TonAddress>,
        owner: Option<TonAddress>,
        lt: u64,
        first_ts: u64,
        last_ts: u64,
        new_counter: &mut usize,
        updated_counter: &mut usize,
    ) -> bool {
        let pos_raw = position.to_raw_string();
        let pool_raw = pool_address.map(|a| a.to_raw_string());
        let owner_raw = owner.map(|a| a.to_raw_string());
        if let Some(existing) = self
            .state
            .positions
            .iter_mut()
            .find(|p| p.market_id == market_id && p.position_address == pos_raw)
        {
            if let Some(p) = &pool_raw {
                if existing.pool_address != *p {
                    existing.pool_address = p.clone();
                    *updated_counter += 1;
                }
            }
            if let Some(o) = owner_raw {
                if existing.owner.as_deref() != Some(o.as_str()) {
                    existing.owner = Some(o);
                    *updated_counter += 1;
                }
            }
            if lt > existing.last_seen_lt {
                existing.last_seen_lt = lt;
            }
            if last_ts > existing.last_seen_ts {
                existing.last_seen_ts = last_ts;
            }
            if existing.first_seen_ts == 0 && first_ts > 0 {
                existing.first_seen_ts = first_ts;
            }
            return false;
        }
        if self.state.positions.len() >= self.config.max_tracked_positions {
            if let Some((idx, _)) = self
                .state
                .positions
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| (p.last_seen_lt, p.last_seen_ts, p.position_address.clone()))
            {
                self.state.positions.remove(idx);
            } else {
                return false;
            }
        }
        self.state.positions.push(DiscoveredPosition {
            market_id,
            position_address: pos_raw,
            pool_address: pool_raw.unwrap_or_default(),
            owner: owner_raw,
            last_seen_lt: lt,
            first_seen_ts: first_ts,
            last_seen_ts: last_ts,
        });
        *new_counter += 1;
        true
    }

    fn sort_positions(&mut self) {
        self.state.positions.sort_by(|a, b| {
            a.market_id
                .cmp(&b.market_id)
                .then_with(|| a.position_address.cmp(&b.position_address))
        });
    }
}

pub fn is_tracked_discovery_op(op: u32) -> bool {
    TRACKED_DISCOVERY_OPS.contains(&op)
}

fn decode_body_cell(bytes: &[u8]) -> Option<Cell> {
    if bytes.is_empty() {
        return None;
    }
    if let Ok(roots) = Cell::from_boc(bytes) {
        return roots.into_iter().next();
    }
    // Tolerate raw non-BOC test fixtures / minimal bodies (<=127 bytes).
    if bytes.len() <= 127 && bytes.first() != Some(&0xb5) {
        return Cell::new(bytes, bytes.len() * 8, Vec::new()).ok();
    }
    None
}

fn read_op(cell: &Cell) -> Option<u32> {
    if cell.bit_len() < 32 {
        return None;
    }
    let v = cell.read_uint_bits(0, 32).ok()?.low_u64();
    u32::try_from(v).ok()
}

fn parse_basechain_address_at(cell: &Cell, bit_offset: usize) -> CoreResult<TonAddress> {
    if cell.bit_len() < bit_offset + 267 {
        return Err(CoreError::Address(
            "address field shorter than 267 bits".to_string(),
        ));
    }
    let tag = cell.read_uint_bits(bit_offset, 2)?.low_u64();
    if tag != 2 {
        return Err(CoreError::Address(
            "expected addr_std internal address (tag 10)".to_string(),
        ));
    }
    let anycast = cell.read_uint_bits(bit_offset + 2, 1)?.low_u64();
    if anycast != 0 {
        return Err(CoreError::Address(
            "anycast address is not allowed".to_string(),
        ));
    }
    let wc = cell.read_uint_bits(bit_offset + 3, 8)?.low_u64() as u8 as i8;
    if wc != 0 {
        return Err(CoreError::Address(format!(
            "Basechain-only (wc=0) required; rejected workchain {wc}"
        )));
    }
    let hash = cell.read_uint_bits(bit_offset + 11, 256)?.to_be_bytes();
    Ok(TonAddress::new(0, hash))
}

fn read_owner_hash_at(cell: &Cell, bit_offset: usize) -> CoreResult<TonAddress> {
    if cell.bit_len() < bit_offset + 256 {
        return Err(CoreError::Protocol(
            "message body shorter than ownerHash field".to_string(),
        ));
    }
    let bytes = cell.read_uint_bits(bit_offset, 256)?.to_be_bytes();
    Ok(TonAddress::new(0, bytes))
}

fn parse_optional_ref_address(cell: &Cell) -> CoreResult<Option<TonAddress>> {
    match cell.refs().first() {
        Some(det) => {
            if det.bit_len() < 267 {
                return Ok(None);
            }
            parse_basechain_address_at(det, 0).map(Some)
        }
        None => Ok(None),
    }
}

fn extract_owner_and_validate_body(
    op: u32,
    cell: &Cell,
) -> CoreResult<Option<TonAddress>> {
    match op {
        OP_CREDIT_SUP | OP_CREDIT_COL => {
            if cell.bit_len() < 480 {
                return Err(CoreError::Protocol(
                    "OP_CREDIT_* body missing ownerHash".to_string(),
                ));
            }
            Ok(Some(read_owner_hash_at(cell, 224)?))
        }
        OP_CREDIT_ACK => {
            if cell.bit_len() < 352 {
                return Err(CoreError::Protocol(
                    "OP_CREDIT_ACK body missing ownerHash".to_string(),
                ));
            }
            Ok(Some(read_owner_hash_at(cell, 96)?))
        }
        OP_BRW_REQ => {
            if cell.bit_len() < 352 {
                return Err(CoreError::Protocol(
                    "OP_BRW_REQ body missing ownerHash".to_string(),
                ));
            }
            let owner = read_owner_hash_at(cell, 96)?;
            // Validate embedded recipient address if present (T-08).
            let _ = parse_optional_ref_address(cell)?;
            Ok(Some(owner))
        }
        OP_WD_COL_REQ | OP_WD_SUP_REQ | OP_EMERGENCY_EXIT_REQ => {
            if cell.bit_len() < 352 {
                return Err(CoreError::Protocol(
                    "OP_WD_* body missing ownerHash".to_string(),
                ));
            }
            let owner = read_owner_hash_at(cell, 96)?;
            let _ = parse_optional_ref_address(cell)?;
            Ok(Some(owner))
        }
        OP_REP_EXEC | OP_LIQ_EXEC => Ok(None),
        OP_WD_ACK | OP_WD_NACK => Ok(None),
        _ => Ok(None),
    }
}

fn message_counterparty(pool: &TonAddress, msg: &TonMessage) -> (Option<TonAddress>, bool) {
    match (msg.source, msg.destination) {
        (Some(src), Some(dst)) if dst == *pool && src != *pool => (Some(src), true),
        (Some(src), Some(dst)) if src == *pool && dst != *pool => (Some(dst), false),
        _ => (None, false),
    }
}

fn extract_transaction_candidates(
    market_id: u16,
    pool: &TonAddress,
    tx: &TonTransaction,
) -> (Vec<(u16, TonAddress, Option<TonAddress>, u64)>, usize) {
    let mut out = Vec::new();
    let mut rejected = 0usize;
    let messages: Vec<&TonMessage> = tx
        .in_msg
        .iter()
        .chain(tx.out_msgs.iter())
        .collect();
    for msg in messages {
        let Some(cell) = decode_body_cell(&msg.body_boc) else {
            continue;
        };
        let Some(op) = read_op(&cell) else {
            continue;
        };
        if !is_tracked_discovery_op(op) {
            continue;
        }
        let (counterparty, _inbound) = message_counterparty(pool, msg);
        let Some(counterparty) = counterparty else {
            rejected += 1;
            continue;
        };
        if !counterparty.is_basechain() {
            rejected += 1;
            continue;
        }
        match extract_owner_and_validate_body(op, &cell) {
            Ok(owner) => out.push((market_id, counterparty, owner, tx.lt)),
            Err(_) => rejected += 1,
        }
    }
    (out, rejected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ton::cell::CellBuilder;
    use crate::ton::rpc::TonMessage;
    use crate::ton::stack::SendBocResult;
    use crate::ton::stack::{GetMethodResult, StackValue};
    use async_trait::async_trait;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    fn pool_addr() -> TonAddress {
        TonAddress::new(0, [0x11u8; 32])
    }

    fn user_pos(i: u8) -> TonAddress {
        TonAddress::new(0, [0x20 + i; 32])
    }

    fn owner_for_pos(i: u8) -> TonAddress {
        TonAddress::new(0, [0x40 + i; 32])
    }

    fn body_boc(op: u32, owner: Option<TonAddress>) -> Vec<u8> {
        let mut b = CellBuilder::new();
        b.store_uint_u64(op as u64, 32).unwrap();
        b.store_uint_u64(1, 64).unwrap();
        match op {
            OP_CREDIT_SUP | OP_CREDIT_COL => {
                b.store_uint_u64(10, 128).unwrap();
                if let Some(o) = owner {
                    b.store_bytes(&o.hash).unwrap();
                } else {
                    b.store_bytes(&[0u8; 32]).unwrap();
                }
            }
            OP_BRW_REQ => {
                if let Some(o) = owner {
                    b.store_bytes(&o.hash).unwrap();
                } else {
                    b.store_bytes(&[0u8; 32]).unwrap();
                }
                b.store_uint_u64(1, 128).unwrap();
                b.store_uint_u64(1, 128).unwrap();
                b.store_uint_u64(1, 128).unwrap();
                let det = CellBuilder::new()
                    .store_address(&TonAddress::new(0, [0x99u8; 32]))
                    .unwrap()
                    .build()
                    .unwrap();
                b.store_ref(det).unwrap();
            }
            OP_CREDIT_ACK | OP_WD_COL_REQ | OP_WD_SUP_REQ | OP_EMERGENCY_EXIT_REQ => {
                if let Some(o) = owner {
                    b.store_bytes(&o.hash).unwrap();
                } else {
                    b.store_bytes(&[0u8; 32]).unwrap();
                }
            }
            OP_WD_ACK | OP_WD_NACK => {
                b.store_bit(false).unwrap();
                b.store_uint_u64(1, 128).unwrap();
            }
            OP_REP_EXEC => {
                b.store_uint_u64(1, 128).unwrap();
                b.store_uint_u64(1, 128).unwrap();
                b.store_uint_u64(1, 128).unwrap();
            }
            _ => {
                b.store_uint_u64(1, 128).unwrap();
            }
        }
        b.build().unwrap().to_boc()
    }

    fn tx(
        pool: TonAddress,
        lt: u64,
        in_msg: Option<TonMessage>,
        out_msgs: Vec<TonMessage>,
    ) -> TonTransaction {
        TonTransaction {
            account: pool,
            lt,
            hash: format!("hash-{lt}"),
            now: 1_700_000_000,
            in_msg,
            out_msgs,
            success: true,
            aborted: false,
        }
    }

    fn msg(source: Option<TonAddress>, dst: Option<TonAddress>, body: Vec<u8>) -> TonMessage {
        TonMessage {
            source,
            destination: dst,
            body_boc: body,
            created_lt: 1,
        }
    }

    struct ScriptedTransport {
        responses: Mutex<VecDeque<CoreResult<Vec<TonTransaction>>>>,
        calls: Mutex<Vec<(TonAddress, usize, Option<u64>, Option<String>)>>,
    }

    impl ScriptedTransport {
        fn new(responses: Vec<Vec<TonTransaction>>) -> Self {
            Self {
                responses: Mutex::new(responses.into_iter().map(Ok).collect()),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl TonRpcTransport for ScriptedTransport {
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
            address: &TonAddress,
            limit: usize,
            after_lt: Option<u64>,
            after_hash: Option<&str>,
        ) -> CoreResult<Vec<TonTransaction>> {
            self.calls.lock().unwrap().push((
                *address,
                limit,
                after_lt,
                after_hash.map(|s| s.to_string()),
            ));
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Ok(Vec::new()))
        }
    }

    #[tokio::test]
    async fn discovery_extracts_credit_borrow_withdraw_and_liq_ops_and_rejects_t08() {
        let pool = pool_addr();
        let pos1 = user_pos(1);
        let owner1 = owner_for_pos(1);
        let pos2 = user_pos(2);
        let owner2 = owner_for_pos(2);
        // Messages: outbound OP_CREDIT_SUP to pos1; inbound OP_BRW_REQ from pos2;
        // outbound OP_LIQ_EXEC to pos3 (owner derived later); masterchain inbound rejected.
        let master = TonAddress::new(-1, [0x77u8; 32]);
        let tx1 = tx(
            pool,
            10,
            Some(msg(Some(master), Some(pool), body_boc(OP_EMERGENCY_EXIT_REQ, Some(owner1)))),
            vec![
                msg(Some(pool), Some(pos1), body_boc(OP_CREDIT_SUP, Some(owner1))),
                msg(Some(pos2), Some(pool), body_boc(OP_BRW_REQ, Some(owner2))),
                msg(Some(pool), Some(user_pos(3)), body_boc(OP_LIQ_EXEC, None)),
            ],
        );
        let transport = Arc::new(ScriptedTransport::new(vec![vec![tx1.clone()]]));
        let mut disc = PositionDiscovery::new(
            transport.clone(),
            vec![PoolSubscription {
                market_id: 0,
                pool_address: pool,
            }],
            DiscoveryConfig {
                page_size: 50,
                max_tracked_positions: 10,
                max_pages_per_poll: 2,
            },
        )
        .unwrap();
        let res = disc.poll_once(1_700_000_000).await.unwrap();
        assert_eq!(res.scanned_transactions, 1);
        assert_eq!(res.new_positions, 3);
        assert_eq!(res.rejected_messages, 1);
        let positions = disc.positions();
        assert_eq!(positions.len(), 3);
        let p1 = positions
            .iter()
            .find(|p| p.position_address == pos1.to_raw_string())
            .unwrap();
        assert_eq!(p1.owner.as_deref(), Some(owner1.to_raw_string().as_str()));
        let p2 = positions
            .iter()
            .find(|p| p.position_address == pos2.to_raw_string())
            .unwrap();
        assert_eq!(p2.owner.as_deref(), Some(owner2.to_raw_string().as_str()));
        let p3 = positions
            .iter()
            .find(|p| p.position_address == user_pos(3).to_raw_string())
            .unwrap();
        assert_eq!(p3.owner, None);
        assert_eq!(
            disc.cursor_for_pool(&pool).unwrap(),
            &DiscoveryCursor {
                last_lt: 10,
                last_hash: "hash-10".to_string()
            }
        );
        // Deduplicate same positions on repeat poll with same tx should not grow.
        let calls = transport.calls.lock().unwrap();
        assert_eq!(calls[0].0, pool);
        assert_eq!(calls[0].1, 50);
        assert_eq!(calls[0].2, None);
    }

    #[tokio::test]
    async fn discovery_persists_cursor_and_resumes_without_duplicates_and_caps_positions() {
        let pool = pool_addr();
        let tx_a = tx(
            pool,
            100,
            None,
            vec![msg(
                Some(pool),
                Some(user_pos(1)),
                body_boc(OP_CREDIT_SUP, Some(owner_for_pos(1))),
            )],
        );
        let tx_b = tx(
            pool,
            101,
            Some(msg(
                Some(user_pos(2)),
                Some(pool),
                body_boc(OP_WD_COL_REQ, Some(owner_for_pos(2))),
            )),
            vec![],
        );
        // Page 1 returns tx_a, page 2 returns duplicate tx_a + tx_b, then empty.
        let transport = Arc::new(ScriptedTransport::new(vec![
            vec![tx_a.clone()],
            vec![tx_a.clone(), tx_b.clone()],
            vec![],
        ]));
        let mut disc = PositionDiscovery::new(
            transport.clone(),
            vec![PoolSubscription {
                market_id: 0,
                pool_address: pool,
            }],
            DiscoveryConfig {
                page_size: 1,
                max_tracked_positions: 1,
                max_pages_per_poll: 3,
            },
        )
        .unwrap();
        let res = disc.poll_once(1000).await.unwrap();
        assert_eq!(res.scanned_transactions, 2);
        // capacity=1 evicts oldest tx (lt 100) and keeps newest (lt 101).
        assert_eq!(disc.positions().len(), 1);
        assert_eq!(
            disc.positions()[0].position_address,
            user_pos(2).to_raw_string()
        );
        assert_eq!(disc.cursor_for_pool(&pool).unwrap().last_lt, 101);
        // Export/restore and resume: cursor passed to transport on next poll.
        let state = disc.export_state();
        let mut restored = PositionDiscovery::new(
            transport.clone(),
            vec![PoolSubscription {
                market_id: 0,
                pool_address: pool,
            }],
            DiscoveryConfig {
                page_size: 1,
                max_tracked_positions: 1,
                max_pages_per_poll: 3,
            },
        )
        .unwrap();
        restored.restore_state(state).unwrap();
        assert_eq!(restored.positions().len(), 1);
        let _ = restored.poll_once(2000).await.unwrap();
        let calls = transport.calls.lock().unwrap();
        let last = calls.last().unwrap();
        assert_eq!(last.2, Some(101));
        assert_eq!(last.3.as_deref(), Some("hash-101"));
    }

    struct FreshSeedTransport {
        latest_calls: Mutex<usize>,
        txs: Vec<TonTransaction>,
    }

    #[async_trait]
    impl TonRpcTransport for FreshSeedTransport {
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
            limit: usize,
            after_lt: Option<u64>,
            _after_hash: Option<&str>,
        ) -> CoreResult<Vec<TonTransaction>> {
            if after_lt.is_none() {
                return Err(CoreError::invalid(
                    "fresh discovery poll must seed via get_latest_transactions (newest-first)",
                ));
            }
            let _ = limit;
            Ok(Vec::new())
        }
        async fn get_latest_transactions(
            &self,
            address: &TonAddress,
            limit: usize,
        ) -> CoreResult<Vec<TonTransaction>> {
            if !address.is_basechain() || limit == 0 {
                return Err(CoreError::invalid("bad latest seed request"));
            }
            *self.latest_calls.lock().unwrap() += 1;
            Ok(self.txs.clone())
        }
    }

    #[tokio::test]
    async fn fresh_discovery_poll_uses_newest_first_latest_seed_then_resumes_cursor() {
        let pool = pool_addr();
        let pos = user_pos(1);
        let owner = owner_for_pos(1);
        let tx_a = tx(
            pool,
            100,
            None,
            vec![msg(Some(pool), Some(pos), body_boc(OP_CREDIT_SUP, Some(owner)))],
        );
        let transport = Arc::new(FreshSeedTransport {
            latest_calls: Mutex::new(0),
            txs: vec![tx_a],
        });
        let mut disc = PositionDiscovery::new(
            transport.clone(),
            vec![PoolSubscription {
                market_id: 0,
                pool_address: pool,
            }],
            DiscoveryConfig {
                page_size: 10,
                max_tracked_positions: 10,
                max_pages_per_poll: 1,
            },
        )
        .unwrap();
        let res = disc.poll_once(1000).await.unwrap();
        assert_eq!(res.scanned_transactions, 1);
        assert_eq!(*transport.latest_calls.lock().unwrap(), 1);
        assert_eq!(disc.positions().len(), 1);
        assert_eq!(disc.cursor_for_pool(&pool).unwrap().last_lt, 100);
        // Cursor exists on next poll -> incremental get_transactions path.
        let _ = disc.poll_once(2000).await.unwrap();
        assert_eq!(*transport.latest_calls.lock().unwrap(), 1);
    }

    struct CursorTooOldReseedTransport {
        get_transactions_calls: Mutex<Vec<(Option<u64>, Option<String>)>>,
        latest_calls: Mutex<usize>,
        latest_txs: Vec<TonTransaction>,
    }

    #[async_trait]
    impl TonRpcTransport for CursorTooOldReseedTransport {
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
            Err(CoreError::CursorTooOld(
                "lt 10 pruned from archive".to_string(),
            ))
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
    async fn cursor_too_old_reseeds_advances_cursor_and_discovers_positions() {
        let pool = pool_addr();
        let pos = user_pos(4);
        let owner = owner_for_pos(4);
        let tx_new = tx(
            pool,
            500,
            None,
            vec![msg(Some(pool), Some(pos), body_boc(OP_CREDIT_SUP, Some(owner)))],
        );
        let transport = Arc::new(CursorTooOldReseedTransport {
            get_transactions_calls: Mutex::new(Vec::new()),
            latest_calls: Mutex::new(0),
            latest_txs: vec![tx_new],
        });
        let mut disc = PositionDiscovery::new(
            transport.clone(),
            vec![PoolSubscription {
                market_id: 0,
                pool_address: pool,
            }],
            DiscoveryConfig {
                page_size: 10,
                max_tracked_positions: 10,
                max_pages_per_poll: 2,
            },
        )
        .unwrap();
        let mut initial = DiscoveryState::default();
        initial.cursors.insert(
            pool.to_raw_string(),
            DiscoveryCursor {
                last_lt: 10,
                last_hash: "old-cursor".to_string(),
            },
        );
        disc.restore_state(initial).unwrap();

        let res = disc.poll_once(1234).await.unwrap();
        assert_eq!(res.scanned_transactions, 1);
        assert_eq!(res.new_positions, 1);
        assert_eq!(disc.positions().len(), 1);
        assert_eq!(disc.positions()[0].position_address, pos.to_raw_string());
        let cursor = disc.cursor_for_pool(&pool).unwrap();
        assert_eq!(cursor.last_lt, 500);
        assert_eq!(cursor.last_hash, "hash-500");
        let exported = disc.export_state();
        assert_eq!(
            exported
                .cursors
                .get(&pool.to_raw_string())
                .unwrap()
                .last_lt,
            500
        );
        assert_eq!(exported.updated_at, 1234);
        let tx_calls = transport.get_transactions_calls.lock().unwrap();
        assert_eq!(tx_calls.len(), 1);
        assert_eq!(tx_calls[0].0, Some(10));
        assert_eq!(tx_calls[0].1.as_deref(), Some("old-cursor"));
        assert_eq!(*transport.latest_calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn static_merge_deduplicates_and_rejects_non_basechain() {
        let pool = pool_addr();
        let transport = Arc::new(ScriptedTransport::new(vec![]));
        let mut disc = PositionDiscovery::new(
            transport,
            vec![PoolSubscription {
                market_id: 0,
                pool_address: pool,
            }],
            DiscoveryConfig::new(10, 5),
        )
        .unwrap();
        let good = DiscoveredPosition {
            market_id: 0,
            position_address: user_pos(1).to_raw_string(),
            pool_address: pool.to_raw_string(),
            owner: Some(owner_for_pos(1).to_raw_string()),
            last_seen_lt: 5,
            first_seen_ts: 0,
            last_seen_ts: 0,
        };
        let dup = good.clone();
        let bad = DiscoveredPosition {
            market_id: 0,
            position_address: format!("-1:{}", "11".repeat(32)),
            pool_address: pool.to_raw_string(),
            owner: None,
            last_seen_lt: 1,
            first_seen_ts: 0,
            last_seen_ts: 0,
        };
        let added = disc.merge_static_positions(&[good, dup, bad]);
        assert_eq!(added, 1);
        assert_eq!(disc.positions().len(), 1);
    }

    #[tokio::test]
    async fn transport_page_bounds_and_invalid_limit_are_enforced() {
        let transport = Arc::new(ScriptedTransport::new(vec![]));
        // We test PositionDiscovery config validation directly.
        assert!(DiscoveryConfig {
            page_size: 0,
            ..DiscoveryConfig::default()
        }
        .validate()
        .is_err());
        assert!(DiscoveryConfig {
            page_size: MAX_TRANSACTIONS_PAGE_SIZE + 1,
            ..DiscoveryConfig::default()
        }
        .validate()
        .is_err());
        assert!(DiscoveryConfig {
            max_tracked_positions: 0,
            ..DiscoveryConfig::default()
        }
        .validate()
        .is_err());
        let disc = PositionDiscovery::new(
            transport,
            vec![PoolSubscription {
                market_id: 0,
                pool_address: pool_addr(),
            }],
            DiscoveryConfig::default(),
        )
        .unwrap();
        assert_eq!(disc.pools().len(), 1);
    }

    fn rediscovered(
        market_id: u16,
        pool: TonAddress,
        pos: TonAddress,
        lt: u64,
    ) -> DiscoveredPosition {
        DiscoveredPosition {
            market_id,
            position_address: pos.to_raw_string(),
            pool_address: pool.to_raw_string(),
            owner: Some(owner_for_pos(1).to_raw_string()),
            last_seen_lt: lt,
            first_seen_ts: 0,
            last_seen_ts: 0,
        }
    }

    #[tokio::test]
    async fn pool_redeploy_prunes_old_positions_from_set_pools_and_restore_state() {
        let old_pool = TonAddress::new(0, [0xa1u8; 32]);
        let sunset_pool = TonAddress::new(0, [0xa2u8; 32]);
        let active_pool = TonAddress::new(0, [0xa3u8; 32]);
        let old_pos = user_pos(1);
        let sunset_pos = user_pos(2);
        let active_pos = user_pos(3);
        let legacy_pos = user_pos(4);
        let legacy_missing_pool: DiscoveredPosition = serde_json::from_value(serde_json::json!({
            "market_id": 0,
            "position_address": legacy_pos.to_raw_string(),
            "owner": owner_for_pos(1).to_raw_string(),
            "last_seen_lt": 5,
            "first_seen_ts": 0,
            "last_seen_ts": 0
        }))
        .unwrap();
        assert!(legacy_missing_pool.pool_address.is_empty());

        let persisted = DiscoveryState {
            cursors: [
                (old_pool.to_raw_string(), DiscoveryCursor { last_lt: 1, last_hash: "a".into() }),
                (active_pool.to_raw_string(), DiscoveryCursor { last_lt: 2, last_hash: "b".into() }),
            ]
            .into_iter()
            .collect(),
            positions: vec![
                rediscovered(0, old_pool, old_pos, 10),
                rediscovered(0, sunset_pool, sunset_pos, 11),
                rediscovered(0, active_pool, active_pos, 12),
                legacy_missing_pool,
            ],
            updated_at: 100,
        };

        // Subscriptions currently include only the new active + sunset pools.
        let current = vec![
            PoolSubscription { market_id: 0, pool_address: active_pool },
            PoolSubscription { market_id: 0, pool_address: sunset_pool },
        ];
        let transport = Arc::new(ScriptedTransport::new(vec![]));
        let mut disc = PositionDiscovery::new(
            transport.clone(),
            current.clone(),
            DiscoveryConfig::new(10, 10),
        )
        .unwrap();
        disc.restore_state(persisted.clone()).unwrap();
        let positions = disc.positions();
        assert_eq!(positions.len(), 3);
        assert!(positions.iter().all(|p| p.position_address != old_pos.to_raw_string()));
        assert!(positions.iter().any(|p| p.position_address == active_pos.to_raw_string()));
        assert!(positions.iter().any(|p| p.position_address == sunset_pos.to_raw_string()));
        assert!(positions.iter().any(|p| p.position_address == legacy_pos.to_raw_string()));
        assert!(disc.cursor_for_pool(&old_pool).is_none());
        assert!(disc.cursor_for_pool(&active_pool).is_some());

        // set_pools also prunes in-memory tracked positions/cursors on redeploy.
        let mut disc2 = PositionDiscovery::new(
            transport.clone(),
            vec![
                PoolSubscription { market_id: 0, pool_address: old_pool },
                PoolSubscription { market_id: 0, pool_address: active_pool },
                PoolSubscription { market_id: 0, pool_address: sunset_pool },
            ],
            DiscoveryConfig::new(10, 10),
        )
        .unwrap();
        disc2.restore_state(persisted.clone()).unwrap();
        assert_eq!(disc2.positions().len(), 4);
        // Re-apply the current registry pool set: old-pool entry must vanish.
        disc2.set_pools(current).unwrap();
        assert_eq!(disc2.positions().len(), 3);
        assert!(disc2.positions().iter().all(|p| p.position_address != old_pos.to_raw_string()));
        assert!(disc2.cursor_for_pool(&old_pool).is_none());

        // An empty pool set must never wipe persisted discovery state.
        let mut disc3 = PositionDiscovery::new(
            transport.clone(),
            vec![PoolSubscription { market_id: 0, pool_address: active_pool }],
            DiscoveryConfig::new(10, 10),
        )
        .unwrap();
        disc3.restore_state(persisted).unwrap();
        assert_eq!(disc3.positions().len(), 2); // active + legacy empty-pool record
        disc3.set_pools(Vec::new()).unwrap();
        assert_eq!(disc3.positions().len(), 2);
        assert!(disc3.cursor_for_pool(&active_pool).is_some());
    }
}
