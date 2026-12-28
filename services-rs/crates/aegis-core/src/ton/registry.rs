//! `ProtocolRegistry` / `SecurityGuards` / TEP-74 `wTON` typed stack decoders,
//! RPC client helpers and `OP_GOV_INSTANT_PAUSE` emergency pause proposal
//! builders.
//!
//! The pause payload hash layout matches `contracts/contracts/guardian_timelock.tolk`
//! (`OP_GOV_PAUSE_NOW` / `OP_GOV_INSTANT_PAUSE`):
//!
//! ```text
//! SHA256(DOM_GOV[64] || opcode[32] || opId[64] || targetWc[int8] || targetHash[256])
//! ```
//!
//! All address fields are strictly validated as Basechain (`wc = 0`) per T-08;
//! `addr_none` is permitted ONLY for optional empty `successorAddr` /
//! `sunsetPoolAddr` (and the TEP-74 optional `adminAddr`).

use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::address::{Hash32, TonAddress};
use crate::daemon::log_warn;
use crate::error::{CoreError, CoreResult};
use crate::ton::boc_proof::{CellType, ProofCell};
use crate::ton::cell::{Cell, CellBuilder};
use crate::ton::payloads::{pack_quorum_sig_list_cell, QuorumSigEntry};
use crate::ton::rpc::TonRpcTransport;
use crate::ton::stack::{validate_ordinary_or_library_subtree, StackValue, TonInt};
use crate::u256::U256;

// ============================================================================
// Governance constants (contracts/contracts/common/opcodes.tolk)
// ============================================================================

pub const DOM_GOV: [u8; 8] = *b"AEGISGOV"; // 0x4145474953474f56

/// Emergency instant pause opcode. On-chain `guardian_timelock.tolk` names this
/// handler `OP_GOV_PAUSE_NOW` with the exact same opcode and hash layout.
pub const OP_GOV_INSTANT_PAUSE: u32 = 0xae50_0001;
pub const OP_GOV_PAUSE_NOW: u32 = OP_GOV_INSTANT_PAUSE;
pub const OP_GOV_UNPAUSE: u32 = 0xae50_0002;
pub const OP_GOV_QUEUE: u32 = 0xae50_0003;
pub const OP_GOV_EXECUTE: u32 = 0xae50_0004;
pub const OP_GOV_CANCEL: u32 = 0xae50_0005;
pub const OP_GOV_REGISTER_MARKET: u32 = 0xae50_0006;
pub const OP_GOV_ROTATE_GUARDIAN: u32 = 0xae50_0007;

// ============================================================================
// Pinned ABI status enum (u8): 0 = Active, 1 = Sunset, 2 = Deprecated
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarketStatus {
    Active,
    Sunset,
    Deprecated,
}

impl MarketStatus {
    pub fn from_u8(v: u8) -> CoreResult<Self> {
        match v {
            0 => Ok(MarketStatus::Active),
            1 => Ok(MarketStatus::Sunset),
            2 => Ok(MarketStatus::Deprecated),
            other => Err(CoreError::Protocol(format!(
                "ProtocolRegistry: invalid market status {other}"
            ))),
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            MarketStatus::Active => 0,
            MarketStatus::Sunset => 1,
            MarketStatus::Deprecated => 2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            MarketStatus::Active => "ACTIVE",
            MarketStatus::Sunset => "SUNSET",
            MarketStatus::Deprecated => "DEPRECATED",
        }
    }
}

// ============================================================================
// Decoded getter structs
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryInfo {
    pub protocol_version: u32,
    pub min_client_version: u32,
    pub guardian_addr: TonAddress,
    pub oracle_addr: TonAddress,
    pub wton_master_addr: TonAddress,
    pub entry_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketVersion {
    pub market_id: u16,
    pub version: u16,
    pub found: bool,
    pub pool_addr: TonAddress,
    pub status: MarketStatus,
    pub successor_addr: Option<TonAddress>,
    pub code_hash: U256,
    pub deployed_at: u32,
    pub migration_deadline: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatestMarketVersion {
    pub market_id: u16,
    pub found: bool,
    pub active_version: u16,
    pub active_pool_addr: TonAddress,
    pub sunset_version: u16,
    pub sunset_pool_addr: Option<TonAddress>,
    pub migration_deadline: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityGuards {
    pub max_price_jump_bps: u16,
    pub anchor_col_price_wad: u128,
    pub anchor_loan_price_wad: u128,
    pub max_single_borrow: u128,
    pub max_single_withdraw: u128,
    pub bad_debt_auto_pause_bps: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JettonData {
    pub total_supply: u128,
    pub mintable: bool,
    pub admin_addr: Option<TonAddress>,
    pub content: Cell,
    pub wallet_code: Option<Cell>,
    pub wallet_code_boc: Vec<u8>,
    pub wallet_code_hash: Hash32,
    pub wallet_code_is_library: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedMarket {
    pub market_id: u16,
    pub latest: LatestMarketVersion,
    pub active: MarketVersion,
    pub sunset: Option<MarketVersion>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryPool {
    pub market_id: u16,
    pub version: u16,
    pub pool_addr: TonAddress,
    pub status: MarketStatus,
    pub is_sunset: bool,
    pub successor_addr: Option<TonAddress>,
    pub code_hash: U256,
    pub deployed_at: u32,
    pub migration_deadline: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrySnapshot {
    pub info: RegistryInfo,
    pub markets: Vec<ResolvedMarket>,
}

impl RegistrySnapshot {
    /// All active pools followed by all sunset pools in market order.
    pub fn pools(&self) -> Vec<RegistryPool> {
        let mut out = Vec::new();
        for m in &self.markets {
            out.push(pool_from_market_version(&m.active, false, m.latest.migration_deadline));
        }
        for m in &self.markets {
            if let Some(sunset) = &m.sunset {
                out.push(pool_from_market_version(
                    sunset,
                    true,
                    m.latest.migration_deadline,
                ));
            }
        }
        out
    }

    pub fn active_pools(&self) -> Vec<RegistryPool> {
        self.markets
            .iter()
            .map(|m| pool_from_market_version(&m.active, false, m.latest.migration_deadline))
            .collect()
    }

    pub fn sunset_pools(&self) -> Vec<RegistryPool> {
        self.markets
            .iter()
            .filter_map(|m| {
                m.sunset
                    .as_ref()
                    .map(|s| pool_from_market_version(s, true, m.latest.migration_deadline))
            })
            .collect()
    }
}

fn pool_from_market_version(
    mv: &MarketVersion,
    is_sunset: bool,
    migration_deadline: u32,
) -> RegistryPool {
    RegistryPool {
        market_id: mv.market_id,
        version: mv.version,
        pool_addr: mv.pool_addr,
        status: mv.status,
        is_sunset,
        successor_addr: mv.successor_addr,
        code_hash: mv.code_hash,
        deployed_at: mv.deployed_at,
        migration_deadline: mv.migration_deadline.max(migration_deadline),
    }
}

// ============================================================================
// Stack decoding helpers
// ============================================================================

struct RegistryCursor<'a> {
    items: &'a [StackValue],
    pos: usize,
    name: &'a str,
}

impl<'a> RegistryCursor<'a> {
    fn new(name: &'a str, items: &'a [StackValue]) -> Self {
        Self {
            items,
            pos: 0,
            name,
        }
    }

    fn next(&mut self) -> CoreResult<&'a StackValue> {
        let v = self.items.get(self.pos).ok_or_else(|| {
            CoreError::Protocol(format!(
                "TON getter {}: stack underflow at item {}",
                self.name, self.pos
            ))
        })?;
        self.pos += 1;
        Ok(v)
    }

    fn int(&mut self) -> CoreResult<&'a TonInt> {
        match self.next()? {
            StackValue::Int(v) => Ok(v),
            other => Err(CoreError::Protocol(format!(
                "TON getter {}: expected int at item {}, got {other:?}",
                self.name,
                self.pos - 1
            ))),
        }
    }

    fn u8(&mut self) -> CoreResult<u8> {
        self.int()?.to_u8()
    }

    fn u16(&mut self) -> CoreResult<u16> {
        self.int()?.to_u16()
    }

    fn u32(&mut self) -> CoreResult<u32> {
        self.int()?.to_u32()
    }

    fn u128(&mut self) -> CoreResult<u128> {
        self.int()?.to_u128()
    }

    fn u256(&mut self) -> CoreResult<U256> {
        self.int()?.to_u256()
    }

    /// Accepts TON booleans (`Bool(true/false)` or integer `0/1`; also accepts
    /// TVM `-1` truth encoding for getters declared as `bool`).
    fn bool_flexible(&mut self) -> CoreResult<bool> {
        match self.next()? {
            StackValue::Bool(b) => Ok(*b),
            StackValue::Int(v) => Ok(!v.is_zero()),
            other => Err(CoreError::Protocol(format!(
                "TON getter {}: expected bool at item {}, got {other:?}",
                self.name,
                self.pos - 1
            ))),
        }
    }

    fn mintable(&mut self) -> CoreResult<bool> {
        match self.next()? {
            StackValue::Bool(b) => Ok(*b),
            StackValue::Int(v) => {
                if v.is_negative() {
                    Ok(true) // TEP-74 uses -1 for true
                } else {
                    Ok(!v.to_u256()?.is_zero())
                }
            }
            other => Err(CoreError::Protocol(format!(
                "TON getter {}: expected bool/int at item {}, got {other:?}",
                self.name,
                self.pos - 1
            ))),
        }
    }

    fn address(&mut self) -> CoreResult<TonAddress> {
        let v = self.next()?;
        decode_address_value(v, false, self.name)
            .and_then(|a| a.ok_or_else(|| CoreError::Address("missing required address".to_string())))
    }

    fn optional_address(&mut self) -> CoreResult<Option<TonAddress>> {
        let v = self.next()?;
        decode_address_value(v, true, self.name)
    }

    fn cell(&mut self) -> CoreResult<Cell> {
        let v = self.next()?;
        match v {
            StackValue::Cell(boc) | StackValue::Slice(boc) => {
                let roots = Cell::from_boc(boc)?;
                if roots.len() != 1 {
                    return Err(CoreError::Protocol(format!(
                        "TON getter {}: cell BOC must contain exactly 1 root, got {}",
                        self.name,
                        roots.len()
                    )));
                }
                roots.into_iter().next().ok_or_else(|| {
                    CoreError::Protocol(format!("TON getter {}: empty cell", self.name))
                })
            }
            other => Err(CoreError::Protocol(format!(
                "TON getter {}: expected cell at item {}, got {other:?}",
                self.name,
                self.pos - 1
            ))),
        }
    }

    fn wallet_code(&mut self) -> CoreResult<(Option<Cell>, Vec<u8>, Hash32, bool)> {
        let v = self.next()?;
        let boc = match v {
            StackValue::Cell(boc) | StackValue::Slice(boc) => boc,
            other => {
                return Err(CoreError::Protocol(format!(
                    "TON getter {}: expected cell at item {}, got {other:?}",
                    self.name,
                    self.pos - 1
                )));
            }
        };
        let roots = ProofCell::from_boc(boc)?;
        if roots.len() != 1 {
            return Err(CoreError::Protocol(format!(
                "TON getter {}: wallet_code BOC must contain exactly 1 root, got {}",
                self.name,
                roots.len()
            )));
        }
        let root = &roots[0];
        let mut cell_budget = 0usize;
        let has_library = validate_ordinary_or_library_subtree(
            root,
            &format!("TON getter {} wallet_code", self.name),
            &mut cell_budget,
        )?;
        let wallet_code_hash = root.hash(0);
        let wallet_code_is_library = root.cell_type() == CellType::Library;
        let wallet_code = if has_library {
            None
        } else {
            let mut ordinary_roots = Cell::from_boc(boc)?;
            if ordinary_roots.len() != 1 {
                return Err(CoreError::Protocol(format!(
                    "TON getter {}: wallet_code ordinary BOC must contain exactly 1 root, got {}",
                    self.name,
                    ordinary_roots.len()
                )));
            }
            Some(ordinary_roots.pop().ok_or_else(|| {
                CoreError::Protocol(format!("TON getter {}: empty wallet_code cell", self.name))
            })?)
        };
        Ok((
            wallet_code,
            boc.to_vec(),
            wallet_code_hash,
            wallet_code_is_library,
        ))
    }

    fn finish(self) -> CoreResult<()> {
        if self.pos != self.items.len() {
            return Err(CoreError::Protocol(format!(
                "TON getter {}: unexpected trailing stack items ({})",
                self.name,
                self.items.len() - self.pos
            )));
        }
        Ok(())
    }
}

fn decode_address_value(
    v: &StackValue,
    optional: bool,
    getter: &str,
) -> CoreResult<Option<TonAddress>> {
    match v {
        StackValue::Null => {
            if optional {
                Ok(None)
            } else {
                Err(CoreError::Address(format!(
                    "TON getter {getter}: required address is null"
                )))
            }
        }
        StackValue::Slice(boc) | StackValue::Cell(boc) => {
            let roots = Cell::from_boc(boc)?;
            if roots.len() != 1 {
                return Err(CoreError::Protocol(format!(
                    "TON getter {getter}: address BOC must contain exactly 1 root, got {}",
                    roots.len()
                )));
            }
            let cell = roots.first().ok_or_else(|| {
                CoreError::Protocol(format!("TON getter {getter}: empty address cell"))
            })?;
            if optional {
                cell.parse_optional_basechain_address_at(0)
            } else {
                cell.parse_basechain_address_at(0).map(Some)
            }
        }
        other => Err(CoreError::Protocol(format!(
            "TON getter {getter}: expected address slice, got {other:?}"
        ))),
    }
}

// ============================================================================
// Typed decoders (ProtocolRegistry / SecurityGuards / TEP-74 get_jetton_data)
// ============================================================================

pub fn decode_registry_info(stack: &[StackValue]) -> CoreResult<RegistryInfo> {
    let mut r = RegistryCursor::new("getRegistryInfo", stack);
    let info = RegistryInfo {
        protocol_version: r.u32()?,
        min_client_version: r.u32()?,
        guardian_addr: r.address()?,
        oracle_addr: r.address()?,
        wton_master_addr: r.address()?,
        entry_count: r.u32()?,
    };
    r.finish()?;
    Ok(info)
}

pub fn decode_market_version(
    market_id: u16,
    version: u16,
    stack: &[StackValue],
) -> CoreResult<MarketVersion> {
    let mut r = RegistryCursor::new("getMarketVersion", stack);
    let found = r.bool_flexible()?;
    let pool_addr = r.address()?;
    let status = MarketStatus::from_u8(r.u8()?)?;
    let successor_addr = r.optional_address()?;
    let code_hash = r.u256()?;
    let deployed_at = r.u32()?;
    let migration_deadline = r.u32()?;
    r.finish()?;
    Ok(MarketVersion {
        market_id,
        version,
        found,
        pool_addr,
        status,
        successor_addr,
        code_hash,
        deployed_at,
        migration_deadline,
    })
}

pub fn decode_latest_market_version(
    market_id: u16,
    stack: &[StackValue],
) -> CoreResult<LatestMarketVersion> {
    let mut r = RegistryCursor::new("getLatestMarketVersion", stack);
    let found = r.bool_flexible()?;
    let active_version = r.u16()?;
    let active_pool_addr = r.address()?;
    let sunset_version = r.u16()?;
    let sunset_pool_addr = r.optional_address()?;
    let migration_deadline = r.u32()?;
    r.finish()?;
    Ok(LatestMarketVersion {
        market_id,
        found,
        active_version,
        active_pool_addr,
        sunset_version,
        sunset_pool_addr,
        migration_deadline,
    })
}

pub fn decode_security_guards(stack: &[StackValue]) -> CoreResult<SecurityGuards> {
    let mut r = RegistryCursor::new("getSecurityGuards", stack);
    let guards = SecurityGuards {
        max_price_jump_bps: r.u16()?,
        anchor_col_price_wad: r.u128()?,
        anchor_loan_price_wad: r.u128()?,
        max_single_borrow: r.u128()?,
        max_single_withdraw: r.u128()?,
        bad_debt_auto_pause_bps: r.u16()?,
    };
    r.finish()?;
    Ok(guards)
}

/// TEP-74 `get_jetton_data()` ->
/// `(totalSupply: u128, mintable: bool/int, adminAddr: slice, content: cell, walletCode: cell)`.
/// `adminAddr` may be `addr_none` (immutable), otherwise must be Basechain.
pub fn decode_jetton_data(stack: &[StackValue]) -> CoreResult<JettonData> {
    let mut r = RegistryCursor::new("get_jetton_data", stack);
    let total_supply = r.u128()?;
    let mintable = r.mintable()?;
    let admin_addr = r.optional_address()?;
    let content = r.cell()?;
    let (wallet_code, wallet_code_boc, wallet_code_hash, wallet_code_is_library) =
        r.wallet_code()?;
    r.finish()?;
    Ok(JettonData {
        total_supply,
        mintable,
        admin_addr,
        content,
        wallet_code,
        wallet_code_boc,
        wallet_code_hash,
        wallet_code_is_library,
    })
}

// ============================================================================
// RPC client for ProtocolRegistry
// ============================================================================

#[derive(Clone)]
pub struct ProtocolRegistryClient {
    transport: Arc<dyn TonRpcTransport>,
    registry_address: TonAddress,
}

impl std::fmt::Debug for ProtocolRegistryClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolRegistryClient")
            .field("registry_address", &self.registry_address)
            .finish_non_exhaustive()
    }
}

impl ProtocolRegistryClient {
    pub fn new(
        transport: Arc<dyn TonRpcTransport>,
        registry_address: TonAddress,
    ) -> CoreResult<Self> {
        if !registry_address.is_basechain() {
            return Err(CoreError::Address(format!(
                "ProtocolRegistry address must be Basechain (wc=0), got wc={}",
                registry_address.workchain
            )));
        }
        Ok(Self {
            transport,
            registry_address,
        })
    }

    pub fn registry_address(&self) -> &TonAddress {
        &self.registry_address
    }

    pub fn transport(&self) -> Arc<dyn TonRpcTransport> {
        self.transport.clone()
    }

    async fn call(&self, method: &str, stack: Vec<StackValue>) -> CoreResult<Vec<StackValue>> {
        if !self.registry_address.is_basechain() {
            return Err(CoreError::Address(
                "Basechain-only (wc=0) required for ProtocolRegistry calls".to_string(),
            ));
        }
        let res = self
            .transport
            .run_get_method(&self.registry_address, method, stack)
            .await?;
        if res.exit_code != 0 {
            return Err(CoreError::Rpc {
                method: method.to_string(),
                exit_code: res.exit_code,
            });
        }
        Ok(res.stack)
    }

    pub async fn get_registry_info(&self) -> CoreResult<RegistryInfo> {
        decode_registry_info(&self.call("getRegistryInfo", Vec::new()).await?)
    }

    pub async fn get_market_version(
        &self,
        market_id: u16,
        version: u16,
    ) -> CoreResult<MarketVersion> {
        let stack = vec![
            StackValue::int(market_id as u128),
            StackValue::int(version as u128),
        ];
        decode_market_version(
            market_id,
            version,
            &self.call("getMarketVersion", stack).await?,
        )
    }

    pub async fn get_latest_market_version(
        &self,
        market_id: u16,
    ) -> CoreResult<LatestMarketVersion> {
        let stack = vec![StackValue::int(market_id as u128)];
        decode_latest_market_version(
            market_id,
            &self.call("getLatestMarketVersion", stack).await?,
        )
    }

    /// Resolves both the ACTIVE (V2) and optional SUNSET (V1) market versions
    /// for `market_id`, cross-checking pool addresses against the latest getter.
    pub async fn resolve_market(&self, market_id: u16) -> CoreResult<ResolvedMarket> {
        let latest = self.get_latest_market_version(market_id).await?;
        if !latest.found {
            return Err(CoreError::NotFound(format!(
                "ProtocolRegistry: market {market_id} not found"
            )));
        }
        let active = self
            .get_market_version(market_id, latest.active_version)
            .await?;
        if !active.found {
            return Err(CoreError::Protocol(format!(
                "ProtocolRegistry: latest active version {} for market {market_id} has no entry",
                latest.active_version
            )));
        }
        if active.pool_addr != latest.active_pool_addr {
            return Err(CoreError::Protocol(format!(
                "ProtocolRegistry: active pool mismatch for market {market_id} (latest={}, version={})",
                latest.active_pool_addr, active.pool_addr
            )));
        }
        let sunset = if let Some(sunset_pool) = latest.sunset_pool_addr {
            if latest.sunset_version == 0 {
                return Err(CoreError::Protocol(format!(
                    "ProtocolRegistry: sunset pool present with version 0 for market {market_id}"
                )));
            }
            let s = self
                .get_market_version(market_id, latest.sunset_version)
                .await?;
            if !s.found {
                return Err(CoreError::Protocol(format!(
                    "ProtocolRegistry: sunset version {} for market {market_id} has no entry",
                    latest.sunset_version
                )));
            }
            if s.pool_addr != sunset_pool {
                return Err(CoreError::Protocol(format!(
                    "ProtocolRegistry: sunset pool mismatch for market {market_id} (latest={}, version={})",
                    sunset_pool, s.pool_addr
                )));
            }
            Some(s)
        } else {
            None
        };
        Ok(ResolvedMarket {
            market_id,
            latest,
            active,
            sunset,
        })
    }

    pub async fn resolve_markets(&self, market_ids: &[u16]) -> CoreResult<RegistrySnapshot> {
        let info = self.get_registry_info().await?;
        let mut markets = Vec::with_capacity(market_ids.len());
        for &market_id in market_ids {
            markets.push(self.resolve_market(market_id).await?);
        }
        Ok(RegistrySnapshot { info, markets })
    }
}

/// Maximum supported off-chain market id + 1 (`0..=31`).
pub const MAX_REGISTRY_MARKETS: u16 = 32;
/// Canonical protocol markets always resolved via `ProtocolRegistry`.
pub const CANONICAL_MARKET_IDS: [u16; 3] = [0, 1, 2];

/// Resolves canonical markets `0..=2` plus only the explicitly configured
/// optional markets (`3..=31`). This prevents the 3-market Testnet registry
/// from being polled for all 32 market ids on every tick (29x `NotFound` RPC
/// storm, M1).
///
/// RPC errors on optional markets `>= 3` are logged as degraded and skipped so
/// canonical markets `0..=2` keep operating. Errors resolving canonical markets
/// (including `NotFound`) fail closed and are propagated as errors.
pub async fn resolve_registry_markets_selected<I>(
    client: &ProtocolRegistryClient,
    optional_market_ids: I,
    service: &str,
) -> CoreResult<RegistrySnapshot>
where
    I: IntoIterator<Item = u16>,
{
    let info = client.get_registry_info().await?;
    let mut ids: Vec<u16> = CANONICAL_MARKET_IDS.to_vec();
    for market_id in optional_market_ids {
        if (3..MAX_REGISTRY_MARKETS).contains(&market_id) && !ids.contains(&market_id) {
            ids.push(market_id);
        }
    }
    ids.sort_unstable();
    let mut markets = Vec::with_capacity(ids.len());
    for market_id in ids {
        match client.resolve_market(market_id).await {
            Ok(market) => markets.push(market),
            Err(CoreError::NotFound(_)) if market_id >= 3 => continue,
            Err(err) if market_id >= 3 => {
                log_warn(
                    service,
                    &format!(
                        "optional market {market_id} registry resolution degraded: {err} — skipping optional market"
                    ),
                );
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(RegistrySnapshot { info, markets })
}

// ============================================================================
// OP_GOV_INSTANT_PAUSE payload hash + unsigned BOC proposal builder
// ============================================================================

/// Builds the exact 53-byte cell whose bit-for-bit SHA-256 is the Guardian
/// quorum payload hash in `guardian_timelock.tolk`:
/// `DOM_GOV[64] || op[32] || opId[64] || wc[int8] || targetHash[256]`.
pub fn build_gov_pause_preimage_cell(
    opcode: u32,
    op_id: u64,
    target_pool: &TonAddress,
) -> CoreResult<Cell> {
    if !target_pool.is_basechain() {
        return Err(CoreError::Address(format!(
            "OP_GOV_INSTANT_PAUSE targetPool must be Basechain (wc=0), got wc={}",
            target_pool.workchain
        )));
    }
    let mut b = CellBuilder::new();
    b.store_uint_u64(u64::from_be_bytes(DOM_GOV), 64)?;
    b.store_uint_u64(opcode as u64, 32)?;
    b.store_uint_u64(op_id, 64)?;
    b.store_int_i64(target_pool.workchain as i64, 8)?;
    b.store_bytes(&target_pool.hash)?;
    let cell = b.build()?;
    if cell.bit_len() != 64 + 32 + 64 + 8 + 256 {
        return Err(CoreError::Protocol(
            "OP_GOV_INSTANT_PAUSE preimage has unexpected bit length".to_string(),
        ));
    }
    // 424 bits is byte-aligned (53 bytes) so the cell data equals the exact
    // preimage bytes hashed by Tolk `sha256_1b_u(beginCell()...)`.
    if cell.data().len() != 53 {
        return Err(CoreError::Protocol(
            "OP_GOV_INSTANT_PAUSE preimage is not 53 bytes".to_string(),
        ));
    }
    Ok(cell)
}

/// Computes `SHA256(DOM_GOV || opcode[32] || opId[64] || wc[int8] || targetHash[256])`.
pub fn compute_gov_pause_payload_hash(
    opcode: u32,
    op_id: u64,
    target_pool: &TonAddress,
) -> CoreResult<Hash32> {
    let preimage = build_gov_pause_preimage_cell(opcode, op_id, target_pool)?;
    let digest: Hash32 = Sha256::digest(preimage.data()).into();
    Ok(digest)
}

/// Exact `OP_GOV_INSTANT_PAUSE` / `OP_GOV_PAUSE_NOW` payload hash.
pub fn compute_gov_instant_pause_payload_hash(
    op_id: u64,
    target_pool: &TonAddress,
) -> CoreResult<Hash32> {
    compute_gov_pause_payload_hash(OP_GOV_INSTANT_PAUSE, op_id, target_pool)
}

/// Alias matching the current on-chain `OP_GOV_PAUSE_NOW` name.
pub fn compute_gov_pause_now_payload_hash(
    op_id: u64,
    target_pool: &TonAddress,
) -> CoreResult<Hash32> {
    compute_gov_pause_payload_hash(OP_GOV_PAUSE_NOW, op_id, target_pool)
}

/// Unsigned `OP_GOV_INSTANT_PAUSE` message body template matching
/// `guardian_timelock.tolk`:
/// `op(32) | opId(64) | targetPool(address) | sigCount(8)=0 | ref emptySigList`.
/// Offline Guardian cosigning fills the quorum signature list and sigCount.
pub fn build_gov_instant_pause_unsigned_body(
    op_id: u64,
    target_pool: &TonAddress,
) -> CoreResult<Cell> {
    if !target_pool.is_basechain() {
        return Err(CoreError::Address(format!(
            "OP_GOV_INSTANT_PAUSE targetPool must be Basechain (wc=0), got wc={}",
            target_pool.workchain
        )));
    }
    let empty_sig_list = CellBuilder::new().build()?;
    let mut b = CellBuilder::new();
    b.store_uint_u64(OP_GOV_INSTANT_PAUSE as u64, 32)?;
    b.store_uint_u64(op_id, 64)?;
    b.store_address(target_pool)?;
    b.store_uint_u64(0, 8)?;
    b.store_ref(empty_sig_list)?;
    b.build()
}

/// Builds the fully signed `OP_GOV_INSTANT_PAUSE` body once a quorum has
/// cosigned the payload hash offline.
pub fn build_gov_instant_pause_body(
    op_id: u64,
    target_pool: &TonAddress,
    sigs: &[QuorumSigEntry],
) -> CoreResult<Cell> {
    if !target_pool.is_basechain() {
        return Err(CoreError::Address(format!(
            "OP_GOV_INSTANT_PAUSE targetPool must be Basechain (wc=0), got wc={}",
            target_pool.workchain
        )));
    }
    let sig_list = pack_quorum_sig_list_cell(sigs)?;
    let mut b = CellBuilder::new();
    b.store_uint_u64(OP_GOV_INSTANT_PAUSE as u64, 32)?;
    b.store_uint_u64(op_id, 64)?;
    b.store_address(target_pool)?;
    b.store_uint_u64(sigs.len() as u64, 8)?;
    b.store_ref(sig_list)?;
    b.build()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstantPauseProposal {
    pub op_id: u64,
    pub opcode: u32,
    pub target_pool: TonAddress,
    pub payload_hash: Hash32,
    pub preimage_cell: Cell,
    pub unsigned_body: Cell,
    pub unsigned_body_boc: Vec<u8>,
    pub preimage_boc: Vec<u8>,
}

/// Complete ready-to-cosign emergency pause proposal for a single target pool.
pub fn build_gov_instant_pause_proposal(
    op_id: u64,
    target_pool: &TonAddress,
) -> CoreResult<InstantPauseProposal> {
    let preimage_cell =
        build_gov_pause_preimage_cell(OP_GOV_INSTANT_PAUSE, op_id, target_pool)?;
    let payload_hash: Hash32 = Sha256::digest(preimage_cell.data()).into();
    let unsigned_body = build_gov_instant_pause_unsigned_body(op_id, target_pool)?;
    Ok(InstantPauseProposal {
        op_id,
        opcode: OP_GOV_INSTANT_PAUSE,
        target_pool: *target_pool,
        payload_hash,
        unsigned_body_boc: unsigned_body.to_boc(),
        preimage_boc: preimage_cell.to_boc(),
        preimage_cell,
        unsigned_body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ton::cell::CellBuilder;
    use crate::ton::stack::{GetMethodResult, SendBocResult};
    use async_trait::async_trait;

    fn addr(byte: u8) -> TonAddress {
        TonAddress::new(0, [byte; 32])
    }

    fn address_slice_boc(a: &TonAddress) -> Vec<u8> {
        CellBuilder::new()
            .store_address(a)
            .unwrap()
            .build()
            .unwrap()
            .to_boc()
    }

    fn addr_none_boc() -> Vec<u8> {
        CellBuilder::new()
            .store_uint_u64(0, 2)
            .unwrap()
            .build()
            .unwrap()
            .to_boc()
    }

    #[test]
    fn registry_info_and_market_version_decode_active_and_sunset_with_addr_none() {
        let guardian = addr(0x11);
        let oracle = addr(0x22);
        let wton = addr(0x33);
        let info = decode_registry_info(&[
            StackValue::int(2),
            StackValue::int(1),
            StackValue::Slice(address_slice_boc(&guardian)),
            StackValue::Slice(address_slice_boc(&oracle)),
            StackValue::Slice(address_slice_boc(&wton)),
            StackValue::int(6),
        ])
        .unwrap();
        assert_eq!(info.protocol_version, 2);
        assert_eq!(info.min_client_version, 1);
        assert_eq!(info.guardian_addr, guardian);
        assert_eq!(info.oracle_addr, oracle);
        assert_eq!(info.wton_master_addr, wton);
        assert_eq!(info.entry_count, 6);

        let pool = addr(0x44);
        let mv = decode_market_version(
            0,
            2,
            &[
                StackValue::bool(true),
                StackValue::Slice(address_slice_boc(&pool)),
                StackValue::int(0),
                StackValue::Slice(addr_none_boc()),
                StackValue::Int(TonInt::from_u256(U256::from_u64(0xabc))),
                StackValue::int(1_700_000_000),
                StackValue::int(0),
            ],
        )
        .unwrap();
        assert!(mv.found);
        assert_eq!(mv.pool_addr, pool);
        assert_eq!(mv.status, MarketStatus::Active);
        assert_eq!(mv.successor_addr, None);
        assert_eq!(mv.code_hash, U256::from_u64(0xabc));
        assert_eq!(mv.deployed_at, 1_700_000_000);

        let sunset_pool = addr(0x55);
        let latest = decode_latest_market_version(
            1,
            &[
                StackValue::int(1),
                StackValue::int(2),
                StackValue::Slice(address_slice_boc(&pool)),
                StackValue::int(1),
                StackValue::Slice(address_slice_boc(&sunset_pool)),
                StackValue::int(1_800_000_000),
            ],
        )
        .unwrap();
        assert!(latest.found);
        assert_eq!(latest.active_version, 2);
        assert_eq!(latest.active_pool_addr, pool);
        assert_eq!(latest.sunset_version, 1);
        assert_eq!(latest.sunset_pool_addr, Some(sunset_pool));
        assert_eq!(latest.migration_deadline, 1_800_000_000);

        // Sunset poolAddr with addr_none allowed only for optional sunset field.
        let latest_no_sunset = decode_latest_market_version(
            2,
            &[
                StackValue::bool(true),
                StackValue::int(2),
                StackValue::Slice(address_slice_boc(&pool)),
                StackValue::int(0),
                StackValue::Slice(addr_none_boc()),
                StackValue::int(0),
            ],
        )
        .unwrap();
        assert_eq!(latest_no_sunset.sunset_pool_addr, None);

        // Required poolAddr rejects addr_none.
        let mut bad_required = vec![
            StackValue::bool(true),
            StackValue::Slice(addr_none_boc()),
        ];
        bad_required.extend([
            StackValue::int(0),
            StackValue::Null,
            StackValue::int(1),
            StackValue::int(1),
            StackValue::int(1),
        ]);
        assert!(decode_market_version(0, 1, &bad_required).is_err());
    }

    #[test]
    fn registry_decoders_reject_masterchain_pool_and_successor_t08() {
        let mc = TonAddress::new(-1, [0x77; 32]);
        let mc_boc = address_slice_boc(&mc);
        let pool = addr(0x44);
        // Masterchain poolAddr.
        let err = decode_latest_market_version(
            0,
            &[
                StackValue::bool(true),
                StackValue::int(2),
                StackValue::Slice(mc_boc.clone()),
                StackValue::int(0),
                StackValue::Slice(addr_none_boc()),
                StackValue::int(0),
            ],
        )
        .unwrap_err();
        assert!(err.to_string().contains("Basechain") || err.to_string().contains("workchain"));
        // Masterchain successorAddr (not addr_none) must be rejected.
        let err = decode_market_version(
            0,
            2,
            &[
                StackValue::bool(true),
                StackValue::Slice(address_slice_boc(&pool)),
                StackValue::int(0),
                StackValue::Slice(mc_boc.clone()),
                StackValue::int(1),
                StackValue::int(1),
                StackValue::int(1),
            ],
        )
        .unwrap_err();
        assert!(err.to_string().contains("Basechain") || err.to_string().contains("workchain"));
        // Masterchain sunsetPoolAddr must be rejected too.
        assert!(decode_latest_market_version(
            0,
            &[
                StackValue::bool(true),
                StackValue::int(2),
                StackValue::Slice(address_slice_boc(&pool)),
                StackValue::int(1),
                StackValue::Slice(mc_boc),
                StackValue::int(0),
            ],
        )
        .is_err());
        // addr_none for a required registry info address rejected.
        assert!(decode_registry_info(&[
            StackValue::int(2),
            StackValue::int(1),
            StackValue::Slice(addr_none_boc()),
            StackValue::Slice(address_slice_boc(&pool)),
            StackValue::Slice(address_slice_boc(&pool)),
            StackValue::int(1),
        ])
        .is_err());
    }

    #[test]
    fn security_guards_decode_strict_with_trailing_check() {
        let stack = vec![
            StackValue::int(1500),
            StackValue::int(1_000_000_000_000_000_000),
            StackValue::int(2_500_000_000_000_000_000),
            StackValue::int(100_000),
            StackValue::int(200_000),
            StackValue::int(500),
        ];
        let guards = decode_security_guards(&stack).unwrap();
        assert_eq!(guards.max_price_jump_bps, 1500);
        assert_eq!(guards.anchor_col_price_wad, 1_000_000_000_000_000_000);
        assert_eq!(guards.anchor_loan_price_wad, 2_500_000_000_000_000_000);
        assert_eq!(guards.max_single_borrow, 100_000);
        assert_eq!(guards.max_single_withdraw, 200_000);
        assert_eq!(guards.bad_debt_auto_pause_bps, 500);
        assert!(decode_security_guards(&stack[..5])
            .unwrap_err()
            .to_string()
            .contains("underflow"));
        let mut trailing = stack.clone();
        trailing.push(StackValue::int(1));
        assert!(decode_security_guards(&trailing).is_err());
    }

    #[test]
    fn jetton_data_decodes_total_supply_mintable_and_cells() {
        let admin = addr(0x99);
        let content = CellBuilder::new().store_uint_u64(7, 8).unwrap().build().unwrap();
        let wallet = CellBuilder::new().store_uint_u64(9, 8).unwrap().build().unwrap();
        let data = decode_jetton_data(&[
            StackValue::int(5_000_000_000),
            StackValue::Int(TonInt::from_i64(-1)),
            StackValue::Slice(address_slice_boc(&admin)),
            StackValue::Cell(content.to_boc()),
            StackValue::Cell(wallet.to_boc()),
        ])
        .unwrap();
        assert_eq!(data.total_supply, 5_000_000_000);
        assert!(data.mintable);
        assert_eq!(data.admin_addr, Some(admin));
        assert_eq!(data.content, content);
        assert_eq!(data.wallet_code.as_ref(), Some(&wallet));
        assert_eq!(data.wallet_code_boc, wallet.to_boc());
        assert_eq!(data.wallet_code_hash, wallet.hash());
        assert!(!data.wallet_code_is_library);
        // addr_none admin accepted (immutable jetton).
        let data2 = decode_jetton_data(&[
            StackValue::int(0),
            StackValue::bool(false),
            StackValue::Slice(addr_none_boc()),
            StackValue::Cell(content.to_boc()),
            StackValue::Cell(wallet.to_boc()),
        ])
        .unwrap();
        assert!(!data2.mintable);
        assert_eq!(data2.admin_addr, None);
        // Masterchain admin rejected.
        let mc = TonAddress::new(-1, [1u8; 32]);
        assert!(decode_jetton_data(&[
            StackValue::int(0),
            StackValue::bool(false),
            StackValue::Slice(address_slice_boc(&mc)),
            StackValue::Cell(content.to_boc()),
            StackValue::Cell(wallet.to_boc()),
        ])
        .is_err());
    }

    fn build_raw_boc_for_test(cells: &[(u8, u8, &[u8], &[usize])]) -> Vec<u8> {
        build_raw_boc_for_test_with_roots(cells, &[0])
    }

    fn build_raw_boc_for_test_with_roots(
        cells: &[(u8, u8, &[u8], &[usize])],
        roots: &[usize],
    ) -> Vec<u8> {
        let mut total_cell_size = 0usize;
        for &(_, _, data, refs) in cells {
            total_cell_size += 2 + data.len() + refs.len();
        }
        let mut out = Vec::new();
        out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
        out.push(0x41); // crc32c=1, size_bytes=1
        out.push(0x01); // offset_bytes=1
        out.push(cells.len() as u8);
        out.push(roots.len() as u8);
        out.push(0); // absent
        out.push(total_cell_size as u8);
        for &root in roots {
            out.push(root as u8);
        }
        for &(d1, d2, data, refs) in cells {
            out.push(d1);
            out.push(d2);
            out.extend_from_slice(data);
            for &r in refs {
                out.push(r as u8);
            }
        }
        let crc = crate::ton::cell::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    #[test]
    fn multi_root_boc_rejected_by_registry_decoders() {
        let multi_root_boc = build_raw_boc_for_test_with_roots(
            &[(0x00, 0x00, &[], &[]), (0x00, 0x00, &[], &[])],
            &[0, 1],
        );
        let err = decode_registry_info(&[
            StackValue::int(2),
            StackValue::int(1),
            StackValue::Slice(multi_root_boc.clone()),
        ])
        .unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("exactly 1 root")),
            "expected multi-root address rejection, got {err:?}"
        );

        let wallet = CellBuilder::new()
            .store_uint_u64(2, 8)
            .unwrap()
            .build()
            .unwrap();
        let err = decode_jetton_data(&[
            StackValue::int(1),
            StackValue::bool(true),
            StackValue::Slice(addr_none_boc()),
            StackValue::Cell(multi_root_boc),
            StackValue::Cell(wallet.to_boc()),
        ])
        .unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("exactly 1 root")),
            "expected multi-root cell rejection, got {err:?}"
        );
    }

    #[test]
    fn jetton_data_accepts_library_wallet_code_and_rejects_pruned_branch() {
        let content = CellBuilder::new().store_uint_u64(7, 8).unwrap().build().unwrap();
        let mut lib_data = vec![0x02u8];
        lib_data.extend_from_slice(&[0x42; 32]);
        let lib_boc = build_raw_boc_for_test(&[(0x08, 66, &lib_data, &[])]);
        let expected_lib_hash = ProofCell::from_boc(&lib_boc).unwrap()[0].hash(0);

        let data = decode_jetton_data(&[
            StackValue::int(1_234_567),
            StackValue::bool(true),
            StackValue::Slice(addr_none_boc()),
            StackValue::Cell(content.to_boc()),
            StackValue::Cell(lib_boc.clone()),
        ])
        .unwrap();
        assert!(data.wallet_code.is_none());
        assert!(data.wallet_code_is_library);
        assert_eq!(data.wallet_code_hash, expected_lib_hash);
        assert!(!data.wallet_code_boc.is_empty());
        assert_eq!(data.wallet_code_boc, lib_boc);

        // Ordinary root referencing a Library child keeps wallet_code=None and is_library=false.
        let parent_boc = build_raw_boc_for_test(&[
            (0x01, 2, &[0xab], &[1]),
            (0x08, 66, &lib_data, &[]),
        ]);
        let expected_parent_hash = ProofCell::from_boc(&parent_boc).unwrap()[0].hash(0);
        let parent_data = decode_jetton_data(&[
            StackValue::int(1),
            StackValue::bool(false),
            StackValue::Slice(addr_none_boc()),
            StackValue::Cell(content.to_boc()),
            StackValue::Cell(parent_boc.clone()),
        ])
        .unwrap();
        assert!(parent_data.wallet_code.is_none());
        assert!(!parent_data.wallet_code_is_library);
        assert_eq!(parent_data.wallet_code_hash, expected_parent_hash);
        assert_eq!(parent_data.wallet_code_boc, parent_boc);

        // PrunedBranch wallet_code must be rejected with CoreError::Protocol.
        let mut pruned_data = vec![1u8, 1u8];
        pruned_data.extend_from_slice(&[0xaa; 32]);
        pruned_data.extend_from_slice(&0u16.to_be_bytes());
        let pruned_boc = build_raw_boc_for_test(&[(0x08 | (1u8 << 5), 72, &pruned_data, &[])]);
        let err = decode_jetton_data(&[
            StackValue::int(1),
            StackValue::bool(false),
            StackValue::Slice(addr_none_boc()),
            StackValue::Cell(content.to_boc()),
            StackValue::Cell(pruned_boc),
        ])
        .unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)), "expected Protocol error, got {err:?}");
    }

    #[test]
    fn instant_pause_payload_hash_matches_tolk_layout_byte_for_byte() {
        let pool = addr(0x44);
        let op_id = 0x0102_0304_0506_0708u64;
        let preimage = build_gov_pause_preimage_cell(OP_GOV_INSTANT_PAUSE, op_id, &pool).unwrap();
        // Independent concatenation reference for guardian_timelock.tolk:
        // storeUint(DOM_GOV,64).storeUint(OP_GOV_PAUSE_NOW,32).storeUint(opId,64)
        // .storeInt(tWc,8).storeUint(tHash,256)
        let mut expected_bytes = Vec::new();
        expected_bytes.extend_from_slice(b"AEGISGOV");
        expected_bytes.extend_from_slice(&OP_GOV_PAUSE_NOW.to_be_bytes());
        expected_bytes.extend_from_slice(&op_id.to_be_bytes());
        expected_bytes.push(0u8); // target workchain 0 as int8
        expected_bytes.extend_from_slice(&pool.hash);
        assert_eq!(expected_bytes.len(), 53);
        assert_eq!(preimage.data(), expected_bytes.as_slice());
        let expected: Hash32 = Sha256::digest(&expected_bytes).into();
        assert_eq!(
            compute_gov_instant_pause_payload_hash(op_id, &pool).unwrap(),
            expected
        );
        assert_eq!(
            compute_gov_pause_now_payload_hash(op_id, &pool).unwrap(),
            expected
        );

        // Proposal unsigned body matches buildGovPauseNowBody(... sigs=[]):
        // op(32) | opId(64) | address | sigCount(8)=0 | ref sigList.
        let proposal = build_gov_instant_pause_proposal(op_id, &pool).unwrap();
        assert_eq!(proposal.payload_hash, expected);
        assert_eq!(proposal.unsigned_body.bit_len(), 32 + 64 + 267 + 8);
        assert_eq!(proposal.unsigned_body.refs().len(), 1);
        assert_eq!(proposal.unsigned_body.read_uint_bits(0, 32).unwrap().low_u64(), 0xae50_0001);
        assert_eq!(proposal.unsigned_body.read_uint_bits(32, 64).unwrap().low_u64(), op_id);
        assert_eq!(
            proposal.unsigned_body.read_uint_bits(96 + 267, 8).unwrap().low_u64(),
            0
        );
        assert_eq!(
            proposal.unsigned_body.refs()[0].bit_len(),
            0
        );
        // BOC roundtrip preserves canonical hash.
        let parsed = Cell::from_boc(&proposal.unsigned_body_boc).unwrap();
        assert_eq!(parsed[0].hash(), proposal.unsigned_body.hash());
        // Preimage BOC roundtrip preserves canonical hash.
        let parsed_pre = Cell::from_boc(&proposal.preimage_boc).unwrap();
        assert_eq!(parsed_pre[0].hash(), preimage.hash());
        // Masterchain target rejected (T-08).
        assert!(compute_gov_instant_pause_payload_hash(op_id, &TonAddress::new(-1, [0u8; 32])).is_err());
        assert!(build_gov_instant_pause_unsigned_body(op_id, &TonAddress::new(-1, [0u8; 32])).is_err());
    }

    #[tokio::test]
    async fn resolve_registry_markets_selected_fails_closed_on_canonical_not_found_and_skips_optional() {
        struct SelectedRegistryTransport {
            missing_market: Option<u16>,
        }
        #[async_trait]
        impl TonRpcTransport for SelectedRegistryTransport {
            async fn run_get_method(
                &self,
                _address: &TonAddress,
                method: &str,
                stack: Vec<StackValue>,
            ) -> CoreResult<GetMethodResult> {
                match method {
                    "getRegistryInfo" => Ok(GetMethodResult {
                        exit_code: 0,
                        gas_used: None,
                        stack: vec![
                            StackValue::int(2),
                            StackValue::int(1),
                            StackValue::Slice(address_slice_boc(&addr(0xa1))),
                            StackValue::Slice(address_slice_boc(&addr(0xa2))),
                            StackValue::Slice(address_slice_boc(&addr(0xa3))),
                            StackValue::int(6),
                        ],
                    }),
                    "getLatestMarketVersion" => {
                        let market_id = match &stack[0] {
                            StackValue::Int(i) => i.to_u16().unwrap(),
                            _ => panic!("expected int market id"),
                        };
                        if self.missing_market == Some(market_id) || market_id >= 3 {
                            return Ok(GetMethodResult {
                                exit_code: 0,
                                gas_used: None,
                                stack: vec![
                                    StackValue::bool(false),
                                    StackValue::int(0),
                                    StackValue::Slice(address_slice_boc(&TonAddress::zero())),
                                    StackValue::int(0),
                                    StackValue::Slice(addr_none_boc()),
                                    StackValue::int(0),
                                ],
                            });
                        }
                        let pool = addr(0x10 + market_id as u8);
                        Ok(GetMethodResult {
                            exit_code: 0,
                            gas_used: None,
                            stack: vec![
                                StackValue::bool(true),
                                StackValue::int(2),
                                StackValue::Slice(address_slice_boc(&pool)),
                                StackValue::int(0),
                                StackValue::Null,
                                StackValue::int(0),
                            ],
                        })
                    }
                    "getMarketVersion" => {
                        let market_id = match &stack[0] {
                            StackValue::Int(i) => i.to_u16().unwrap(),
                            _ => panic!("expected int market id"),
                        };
                        let pool = addr(0x10 + market_id as u8);
                        Ok(GetMethodResult {
                            exit_code: 0,
                            gas_used: None,
                            stack: vec![
                                StackValue::bool(true),
                                StackValue::Slice(address_slice_boc(&pool)),
                                StackValue::int(0),
                                StackValue::Slice(addr_none_boc()),
                                StackValue::int(0xaa),
                                StackValue::int(1_700_000_000),
                                StackValue::int(1_800_000_000),
                            ],
                        })
                    }
                    other => Err(CoreError::Protocol(format!("unexpected {other}"))),
                }
            }
            async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
                Ok(SendBocResult {
                    accepted: true,
                    hash: None,
                })
            }
        }

        // Canonical market 1 missing -> CoreError::NotFound must propagate (fail closed).
        let client_missing = ProtocolRegistryClient::new(
            Arc::new(SelectedRegistryTransport {
                missing_market: Some(1),
            }),
            addr(0x99),
        )
        .unwrap();
        let err = resolve_registry_markets_selected(&client_missing, [3u16], "test")
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)), "expected NotFound, got {err:?}");

        // Canonical 0..=2 present, optional market 3 missing -> skipped cleanly.
        let client_ok = ProtocolRegistryClient::new(
            Arc::new(SelectedRegistryTransport {
                missing_market: None,
            }),
            addr(0x99),
        )
        .unwrap();
        let snap = resolve_registry_markets_selected(&client_ok, [3u16], "test")
            .await
            .unwrap();
        let ids: Vec<u16> = snap.markets.iter().map(|m| m.market_id).collect();
        assert_eq!(ids, vec![0, 1, 2]);
    }
}
