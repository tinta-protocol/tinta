//! Typed TON stack values and strict decoders for all 9 Aegis contract getters.

use base64::Engine;
use serde_json::Value;

use crate::address::TonAddress;
use crate::error::{CoreError, CoreResult};
use crate::ton::cell::Cell;
use crate::u256::U256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TonInt {
    negative: bool,
    mag: U256,
}

impl TonInt {
    pub fn zero() -> Self {
        Self {
            negative: false,
            mag: U256::ZERO,
        }
    }

    pub fn from_u64(v: u64) -> Self {
        Self {
            negative: false,
            mag: U256::from_u64(v),
        }
    }

    pub fn from_u128(v: u128) -> Self {
        Self {
            negative: false,
            mag: U256::from_u128(v),
        }
    }

    pub fn from_u256(v: U256) -> Self {
        Self {
            negative: false,
            mag: v,
        }
    }

    pub fn from_i64(v: i64) -> Self {
        if v < 0 {
            Self {
                negative: true,
                mag: U256::from_u64(v.unsigned_abs()),
            }
        } else {
            Self {
                negative: false,
                mag: U256::from_u64(v as u64),
            }
        }
    }

    pub fn from_i32(v: i32) -> Self {
        Self::from_i64(v as i64)
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(CoreError::Protocol("empty stack integer".to_string()));
        }
        let (negative, rest) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        if rest.is_empty() {
            return Err(CoreError::Protocol("malformed stack integer".to_string()));
        }
        let mag = if rest.starts_with("0x") || rest.starts_with("0X") {
            U256::from_hex_str(rest)?
        } else if rest.chars().all(|c| c.is_ascii_digit()) {
            U256::from_dec_str(rest)?
        } else {
            return Err(CoreError::Protocol(format!(
                "malformed stack integer {raw:?}"
            )));
        };
        Ok(Self { negative, mag })
    }

    pub fn is_negative(&self) -> bool {
        self.negative
    }

    pub fn is_zero(&self) -> bool {
        self.mag.is_zero()
    }

    pub fn to_u256(&self) -> CoreResult<U256> {
        if self.negative {
            return Err(CoreError::Protocol(
                "expected unsigned stack integer, got negative".to_string(),
            ));
        }
        Ok(self.mag)
    }

    pub fn to_u128(&self) -> CoreResult<u128> {
        self.to_u256()?.to_u128()
    }

    pub fn to_u64(&self) -> CoreResult<u64> {
        self.to_u256()?.to_u64()
    }

    pub fn to_bounded_u64(&self, max: u64, label: &str) -> CoreResult<u64> {
        let v = self.to_u64()?;
        if v > max {
            return Err(CoreError::Protocol(format!(
                "{label} out of range: {v} > {max}"
            )));
        }
        Ok(v)
    }

    pub fn to_u32(&self) -> CoreResult<u32> {
        let v = self.to_bounded_u64(u32::MAX as u64, "uint32")?;
        Ok(v as u32)
    }

    pub fn to_u16(&self) -> CoreResult<u16> {
        let v = self.to_bounded_u64(u16::MAX as u64, "uint16")?;
        Ok(v as u16)
    }

    pub fn to_u8(&self) -> CoreResult<u8> {
        let v = self.to_bounded_u64(u8::MAX as u64, "uint8")?;
        Ok(v as u8)
    }

    /// Accepts native TVM booleans: `0` is false and any non-zero integer
    /// (notably TVM `-1` true) is true.
    pub fn to_bool(&self) -> CoreResult<bool> {
        Ok(!self.mag.is_zero())
    }

    pub fn to_i32(&self) -> CoreResult<i32> {
        if self.negative {
            let m = self.mag.to_u128()?;
            if m > (i32::MAX as u128) + 1 {
                return Err(CoreError::Protocol(
                    "signed stack integer does not fit in int32".to_string(),
                ));
            }
            let v = -(m as i64);
            return Ok(v as i32);
        }
        if self.mag.bit_len() <= 31 {
            return Ok(self.mag.low_u64() as i32);
        }
        // Toncenter may encode negative int32 as 256-bit two's complement.
        let limbs = self.mag.0;
        let low32 = limbs[0] as u32;
        let sign_extended = (low32 & 0x8000_0000) != 0
            && (limbs[0] >> 32) == 0xFFFF_FFFF
            && limbs[1] == u64::MAX
            && limbs[2] == u64::MAX
            && limbs[3] == u64::MAX;
        if sign_extended {
            Ok(low32 as i32)
        } else {
            Err(CoreError::Protocol(
                "signed stack integer does not fit in int32".to_string(),
            ))
        }
    }

    pub fn to_hex_string(&self) -> String {
        if self.negative {
            format!("-{}", self.mag.to_hex_string())
        } else {
            self.mag.to_hex_string()
        }
    }
}

impl std::fmt::Display for TonInt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.negative {
            write!(f, "-{}", self.mag)
        } else {
            write!(f, "{}", self.mag)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StackValue {
    Int(TonInt),
    Bool(bool),
    Null,
    Cell(Vec<u8>),
    Slice(Vec<u8>),
    Tuple(Vec<StackValue>),
}

impl StackValue {
    pub fn int(v: u128) -> Self {
        Self::Int(TonInt::from_u128(v))
    }
    pub fn int_u64(v: u64) -> Self {
        Self::Int(TonInt::from_u64(v))
    }
    pub fn int_i64(v: i64) -> Self {
        Self::Int(TonInt::from_i64(v))
    }
    pub fn bool(v: bool) -> Self {
        Self::Bool(v)
    }

    pub fn to_request_json(&self) -> Value {
        match self {
            StackValue::Int(v) => serde_json::json!(["num", v.to_string()]),
            StackValue::Bool(b) => serde_json::json!(["bool", b]),
            StackValue::Null => serde_json::json!(["null"]),
            StackValue::Cell(_) | StackValue::Slice(_) => {
                // Request stacks for Aegis getters are empty; cell inputs are
                // not used by any of the 9 getters.
                serde_json::json!(["null"])
            }
            StackValue::Tuple(items) => serde_json::json!([
                "tuple",
                {"elements": items.iter().map(StackValue::to_request_json).collect::<Vec<_>>()}
            ]),
        }
    }
}

fn decode_boc_base64(b64: &str) -> CoreResult<Vec<u8>> {
    let trimmed = b64.trim();
    base64::engine::general_purpose::STANDARD
        .decode(trimmed.as_bytes())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed.as_bytes()))
        .map_err(|_| CoreError::Protocol("invalid base64 BOC in stack value".to_string()))
}

fn parse_boc_value(v: &Value) -> CoreResult<Vec<u8>> {
    if let Some(s) = v.as_str() {
        return decode_boc_base64(s);
    }
    if let Some(obj) = v.as_object() {
        if let Some(bytes) = obj.get("bytes").and_then(|x| x.as_str()) {
            return decode_boc_base64(bytes);
        }
    }
    Err(CoreError::Protocol(
        "cell/slice stack value missing base64 bytes".to_string(),
    ))
}

/// Parses both toncenter v2 array-encoded stack entries and v3 `@type`-tagged
/// stack objects into typed [`StackValue`]s.
pub fn parse_stack_json(value: &Value) -> CoreResult<StackValue> {
    if let Some(arr) = value.as_array() {
        if arr.is_empty() {
            return Err(CoreError::Protocol("empty stack entry array".to_string()));
        }
        let tag = arr[0]
            .as_str()
            .ok_or_else(|| CoreError::Protocol("stack entry tag must be a string".to_string()))?;
        let payload = arr.get(1);
        return match tag {
            "num" | "int" => {
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("num entry missing value".to_string()))?;
                let s = match v {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    _ => return Err(CoreError::Protocol("invalid num stack entry".to_string())),
                };
                Ok(StackValue::Int(TonInt::parse(&s)?))
            }
            "null" => Ok(StackValue::Null),
            "bool" => {
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("bool entry missing value".to_string()))?;
                if let Some(b) = v.as_bool() {
                    Ok(StackValue::Bool(b))
                } else if let Some(n) = v.as_i64() {
                    // TVM truthiness: 0 is false, -1 / any non-zero is true.
                    Ok(StackValue::Bool(n != 0))
                } else {
                    Err(CoreError::Protocol("invalid bool stack entry".to_string()))
                }
            }
            "cell" | "builder" => {
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("cell entry missing value".to_string()))?;
                Ok(StackValue::Cell(parse_boc_value(v)?))
            }
            "slice" => {
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("slice entry missing value".to_string()))?;
                Ok(StackValue::Slice(parse_boc_value(v)?))
            }
            "tuple" | "list" => {
                let v = payload
                    .ok_or_else(|| CoreError::Protocol("tuple entry missing value".to_string()))?;
                let elements = if let Some(obj) = v.as_object() {
                    obj.get("elements")
                        .and_then(|x| x.as_array())
                        .ok_or_else(|| CoreError::Protocol("tuple missing elements".to_string()))?
                } else if let Some(a) = v.as_array() {
                    a
                } else {
                    return Err(CoreError::Protocol("invalid tuple stack entry".to_string()));
                };
                let mut out = Vec::with_capacity(elements.len());
                for e in elements {
                    out.push(parse_stack_json(e)?);
                }
                Ok(StackValue::Tuple(out))
            }
            other => Err(CoreError::Protocol(format!(
                "unsupported stack entry type {other:?}"
            ))),
        };
    }
    if let Some(obj) = value.as_object() {
        let ty = obj.get("@type").and_then(|v| v.as_str()).unwrap_or("");
        return match ty {
            "tvm.stackEntryNumber" => {
                let inner = obj.get("number").ok_or_else(|| {
                    CoreError::Protocol("stackEntryNumber missing number".to_string())
                })?;
                parse_stack_json(inner)
            }
            "tvm.numberDecimal" => {
                let s = obj.get("number").and_then(|v| v.as_str()).ok_or_else(|| {
                    CoreError::Protocol("numberDecimal missing number".to_string())
                })?;
                Ok(StackValue::Int(TonInt::parse(s)?))
            }
            "tvm.stackEntryCell" => {
                let inner = obj.get("cell").ok_or_else(|| {
                    CoreError::Protocol("stackEntryCell missing cell".to_string())
                })?;
                parse_stack_json(inner)
            }
            "tvm.cell" => {
                let b = obj
                    .get("bytes")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| CoreError::Protocol("tvm.cell missing bytes".to_string()))?;
                Ok(StackValue::Cell(decode_boc_base64(b)?))
            }
            "tvm.stackEntrySlice" => {
                let inner = obj.get("slice").ok_or_else(|| {
                    CoreError::Protocol("stackEntrySlice missing slice".to_string())
                })?;
                parse_stack_json(inner)
            }
            "tvm.slice" => {
                let b = obj
                    .get("bytes")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| CoreError::Protocol("tvm.slice missing bytes".to_string()))?;
                Ok(StackValue::Slice(decode_boc_base64(b)?))
            }
            "tvm.stackEntryTuple" => {
                let inner = obj.get("tuple").ok_or_else(|| {
                    CoreError::Protocol("stackEntryTuple missing tuple".to_string())
                })?;
                parse_stack_json(inner)
            }
            "tvm.stackEntryList" => {
                let inner = obj.get("list").ok_or_else(|| {
                    CoreError::Protocol("stackEntryList missing list".to_string())
                })?;
                parse_stack_json(inner)
            }
            "tvm.tuple" | "tvm.list" => {
                let elements = obj
                    .get("elements")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| CoreError::Protocol("tuple missing elements".to_string()))?;
                let mut out = Vec::with_capacity(elements.len());
                for e in elements {
                    out.push(parse_stack_json(e)?);
                }
                Ok(StackValue::Tuple(out))
            }
            other => Err(CoreError::Protocol(format!(
                "unsupported @type stack object {other:?}"
            ))),
        };
    }
    Err(CoreError::Protocol(
        "unsupported stack value JSON shape".to_string(),
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetMethodResult {
    pub exit_code: i64,
    pub stack: Vec<StackValue>,
    pub gas_used: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendBocResult {
    pub accepted: bool,
    pub hash: Option<String>,
}

// ============================================================================
// Decoded getter structs (1:1 with wrappers)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolState {
    pub market_id: u16,
    pub paused: bool,
    pub halted_insolvent: bool,
    pub s_total: u128,
    pub s_shares: u128,
    pub b_total: u128,
    pub b_shares: u128,
    pub r_reserve: u128,
    pub bad_debt_socialized: u128,
    pub c_total: u128,
    pub c_shares: u128,
    pub accounted_l_extra: u128,
    pub accounted_c_extra: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolOracleState {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub epoch_price_root: U256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolIrmState {
    pub last_accrual_ts: u32,
    pub r_star_wad: u128,
    pub reserve_factor_wad: u128,
    pub utilization_wad: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolCircuitBreakerState {
    pub outflow_ewma: u128,
    pub tvl_ref_ema: u128,
    pub last_cb_ts: u32,
    pub cb_gamma_wad: u128,
    pub cb_window_sec: u32,
    pub cb_beta_in_wad: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolEscrowCounts {
    pub escrow_in: u64,
    pub escrow_out: u64,
    pub escrow_liq: u64,
    pub quarantine: u64,
    pub processed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionState {
    pub initialized: bool,
    pub pool_addr: TonAddress,
    pub owner_hash: U256,
    pub sup_shares: u128,
    pub col_shares: u128,
    pub debt_shares: u128,
    pub pending_wd_col: u128,
    pub pending_wd_sup: u128,
    pub active_op_id: u64,
    pub active_op_kind: u8,
    pub active_op_deadline: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapState {
    pub max_supply_cap: u128,
    pub max_col_cap: u128,
    pub sunset_mode: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotStateView {
    pub next_leaf: u16,
    pub bitmap: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqState {
    pub xmss_root: U256,
    pub pk_seed: U256,
    pub xmss_height: u8,
    pub network_id: i32,
    pub tep911_backup_hash: U256,
    pub slots: [SlotStateView; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochState {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub epoch_price_root: U256,
    pub threshold: u8,
    pub signer_count: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovState {
    pub threshold: u8,
    pub signer_count: u8,
    pub delay_sec: u32,
    pub next_tx_id: u64,
}

struct StackCursor<'a> {
    items: &'a [StackValue],
    pos: usize,
    name: &'a str,
}

impl<'a> StackCursor<'a> {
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
    fn bool(&mut self) -> CoreResult<bool> {
        match self.next()? {
            StackValue::Bool(b) => Ok(*b),
            StackValue::Int(v) => v.to_bool(),
            other => Err(CoreError::Protocol(format!(
                "TON getter {}: expected bool at item {}, got {other:?}",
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
    fn u64(&mut self) -> CoreResult<u64> {
        self.int()?.to_u64()
    }
    fn u128(&mut self) -> CoreResult<u128> {
        self.int()?.to_u128()
    }
    fn u256(&mut self) -> CoreResult<U256> {
        self.int()?.to_u256()
    }
    fn i32(&mut self) -> CoreResult<i32> {
        self.int()?.to_i32()
    }
    fn address(&mut self) -> CoreResult<TonAddress> {
        let v = self.next()?;
        let boc = match v {
            StackValue::Slice(b) | StackValue::Cell(b) => b,
            other => {
                return Err(CoreError::Protocol(format!(
                    "TON getter {}: expected address slice at item {}, got {other:?}",
                    self.name,
                    self.pos - 1
                )))
            }
        };
        let roots = Cell::from_boc(boc)?;
        let cell = roots.first().ok_or_else(|| {
            CoreError::Protocol(format!("TON getter {}: empty address cell", self.name))
        })?;
        cell.parse_basechain_address_slice()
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

pub fn decode_pool_state(stack: &[StackValue]) -> CoreResult<PoolState> {
    let mut r = StackCursor::new("getPoolState", stack);
    let state = PoolState {
        market_id: r.u16()?,
        paused: r.bool()?,
        halted_insolvent: r.bool()?,
        s_total: r.u128()?,
        s_shares: r.u128()?,
        b_total: r.u128()?,
        b_shares: r.u128()?,
        r_reserve: r.u128()?,
        bad_debt_socialized: r.u128()?,
        c_total: r.u128()?,
        c_shares: r.u128()?,
        accounted_l_extra: r.u128()?,
        accounted_c_extra: r.u128()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_oracle_state(stack: &[StackValue]) -> CoreResult<PoolOracleState> {
    let mut r = StackCursor::new("getOracleState", stack);
    let state = PoolOracleState {
        epoch_id: r.u64()?,
        epoch_ts: r.u32()?,
        epoch_price_root: r.u256()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_irm_state(stack: &[StackValue]) -> CoreResult<PoolIrmState> {
    let mut r = StackCursor::new("getIrmState", stack);
    let state = PoolIrmState {
        last_accrual_ts: r.u32()?,
        r_star_wad: r.u128()?,
        reserve_factor_wad: r.u128()?,
        utilization_wad: r.u128()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_circuit_breaker_state(stack: &[StackValue]) -> CoreResult<PoolCircuitBreakerState> {
    let mut r = StackCursor::new("getCircuitBreakerState", stack);
    let state = PoolCircuitBreakerState {
        outflow_ewma: r.u128()?,
        tvl_ref_ema: r.u128()?,
        last_cb_ts: r.u32()?,
        cb_gamma_wad: r.u128()?,
        cb_window_sec: r.u32()?,
        cb_beta_in_wad: r.u128()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_escrow_counts(stack: &[StackValue]) -> CoreResult<PoolEscrowCounts> {
    let mut r = StackCursor::new("getEscrowCounts", stack);
    let state = PoolEscrowCounts {
        escrow_in: r.u64()?,
        escrow_out: r.u64()?,
        escrow_liq: r.u64()?,
        quarantine: r.u64()?,
        processed: r.u64()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_position_state(stack: &[StackValue]) -> CoreResult<PositionState> {
    let mut r = StackCursor::new("getPositionState", stack);
    let state = PositionState {
        initialized: r.bool()?,
        pool_addr: r.address()?,
        owner_hash: r.u256()?,
        sup_shares: r.u128()?,
        col_shares: r.u128()?,
        debt_shares: r.u128()?,
        pending_wd_col: r.u128()?,
        pending_wd_sup: r.u128()?,
        active_op_id: r.u64()?,
        active_op_kind: r.u8()?,
        active_op_deadline: r.u32()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_cap_state(stack: &[StackValue]) -> CoreResult<CapState> {
    let mut r = StackCursor::new("getCapState", stack);
    let state = CapState {
        max_supply_cap: r.u128()?,
        max_col_cap: r.u128()?,
        sunset_mode: r.bool()?,
    };
    r.finish()?;
    Ok(state)
}

/// Decodes `getRefundBalances(ownerHash) -> (refundL, refundC)`.
pub fn decode_refund_balances(stack: &[StackValue]) -> CoreResult<(u128, u128)> {
    let mut r = StackCursor::new("getRefundBalances", stack);
    let refund_l = r.u128()?;
    let refund_c = r.u128()?;
    r.finish()?;
    Ok((refund_l, refund_c))
}

pub fn decode_pq_state(stack: &[StackValue]) -> CoreResult<PqState> {
    let mut r = StackCursor::new("getPqState", stack);
    let xmss_root = r.u256()?;
    let pk_seed = r.u256()?;
    let xmss_height = r.u8()?;
    let network_id = r.i32()?;
    let tep911_backup_hash = r.u256()?;
    let mut slots = [SlotStateView {
        next_leaf: 0,
        bitmap: 0,
    }; 4];
    for slot in slots.iter_mut() {
        slot.next_leaf = r.u16()?;
        slot.bitmap = r.u64()?;
    }
    r.finish()?;
    Ok(PqState {
        xmss_root,
        pk_seed,
        xmss_height,
        network_id,
        tep911_backup_hash,
        slots,
    })
}

pub fn decode_epoch_state(stack: &[StackValue]) -> CoreResult<EpochState> {
    let mut r = StackCursor::new("getEpochState", stack);
    let state = EpochState {
        epoch_id: r.u64()?,
        epoch_ts: r.u32()?,
        epoch_price_root: r.u256()?,
        threshold: r.u8()?,
        signer_count: r.u8()?,
    };
    r.finish()?;
    Ok(state)
}

pub fn decode_gov_state(stack: &[StackValue]) -> CoreResult<GovState> {
    let mut r = StackCursor::new("getGovState", stack);
    let state = GovState {
        threshold: r.u8()?,
        signer_count: r.u8()?,
        delay_sec: r.u32()?,
        next_tx_id: r.u64()?,
    };
    r.finish()?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::TonAddress;
    use crate::ton::cell::CellBuilder;

    fn address_slice_boc(addr: &TonAddress) -> Vec<u8> {
        CellBuilder::new()
            .store_address(addr)
            .unwrap()
            .build()
            .unwrap()
            .to_boc()
    }

    #[test]
    fn ton_int_parses_decimal_hex_negative_and_two_complement() {
        assert_eq!(TonInt::parse("0x10").unwrap().to_u64().unwrap(), 16);
        assert_eq!(
            TonInt::parse("123456789012345678901234567890")
                .unwrap()
                .to_u128()
                .unwrap(),
            123456789012345678901234567890
        );
        assert_eq!(TonInt::parse("-0x2").unwrap().to_i32().unwrap(), -2);
        assert_eq!(TonInt::parse("-239").unwrap().to_i32().unwrap(), -239);
        let two_comp = format!("0x{}", "f".repeat(62) + "11"); // -239 as int256
        assert_eq!(TonInt::parse(&two_comp).unwrap().to_i32().unwrap(), -239);
        assert!(TonInt::parse("-1").unwrap().to_u128().is_err());
        assert!(TonInt::parse("0x1ffffffff").unwrap().to_u32().is_err());
        assert!(TonInt::parse("abc").is_err());
    }

    #[test]
    fn decodes_all_nine_getters_with_strict_trailing_check() {
        let pool_stack = vec![
            StackValue::int(0),
            StackValue::bool(false),
            StackValue::bool(false),
            StackValue::int(1_000),
            StackValue::int(2_000),
            StackValue::int(300),
            StackValue::int(400),
            StackValue::int(50),
            StackValue::int(0),
            StackValue::int(5_000),
            StackValue::int(6_000),
            StackValue::int(70),
            StackValue::int(80),
        ];
        let pool = decode_pool_state(&pool_stack).unwrap();
        assert_eq!(pool.market_id, 0);
        assert_eq!(pool.s_total, 1_000);
        assert_eq!(pool.c_shares, 6_000);
        assert_eq!(pool.accounted_c_extra, 80);
        assert!(decode_pool_state(&pool_stack[..12]).is_err());
        let mut trailing = pool_stack.clone();
        trailing.push(StackValue::int(1));
        assert!(decode_pool_state(&trailing).is_err());

        let oracle = decode_oracle_state(&[
            StackValue::int_u64(1042),
            StackValue::int(1_700_000_000),
            StackValue::Int(TonInt::from_u256(U256::from_u64(0xabc))),
        ])
        .unwrap();
        assert_eq!(oracle.epoch_id, 1042);
        assert_eq!(oracle.epoch_price_root, U256::from_u64(0xabc));

        let irm = decode_irm_state(&[
            StackValue::int(1_700_000_000),
            StackValue::int(50_000_000_000_000_000),
            StackValue::int(100_000_000_000_000_000),
            StackValue::int(740_000_000_000_000_000),
        ])
        .unwrap();
        assert_eq!(irm.last_accrual_ts, 1_700_000_000);
        assert_eq!(irm.utilization_wad, 740_000_000_000_000_000);

        let cb = decode_circuit_breaker_state(&[
            StackValue::int(1),
            StackValue::int(2),
            StackValue::int(3),
            StackValue::int(4),
            StackValue::int(3600),
            StackValue::int(5),
        ])
        .unwrap();
        assert_eq!(cb.cb_window_sec, 3600);

        let esc = decode_escrow_counts(&[
            StackValue::int(1),
            StackValue::int(2),
            StackValue::int(3),
            StackValue::int(4),
            StackValue::int(5),
        ])
        .unwrap();
        assert_eq!(esc.quarantine, 4);
        assert_eq!(esc.processed, 5);

        let owner_addr =
            TonAddress::parse_basechain("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c")
                .unwrap();
        let pos = decode_position_state(&[
            StackValue::bool(true),
            StackValue::Slice(address_slice_boc(&owner_addr)),
            StackValue::Int(TonInt::from_u256(U256::from_u64(0x1234))),
            StackValue::int(1),
            StackValue::int(2),
            StackValue::int(3),
            StackValue::int(4),
            StackValue::int(5),
            StackValue::int_u64(6),
            StackValue::int(3),
            StackValue::int(1_700_000_100),
        ])
        .unwrap();
        assert!(pos.initialized);
        assert_eq!(pos.pool_addr, owner_addr);
        assert_eq!(pos.pending_wd_col, 4);
        assert_eq!(pos.active_op_kind, 3);

        let pq = decode_pq_state(&[
            StackValue::Int(TonInt::from_u256(U256::from_u64(1))),
            StackValue::Int(TonInt::from_u256(U256::from_u64(2))),
            StackValue::int(12),
            StackValue::int_i64(-239),
            StackValue::Int(TonInt::from_u256(U256::from_u64(3))),
            StackValue::int(14),
            StackValue::Int(TonInt::from_u256(U256::from_u64(0xff))),
            StackValue::int(3),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
        ])
        .unwrap();
        assert_eq!(pq.xmss_height, 12);
        assert_eq!(pq.network_id, -239);
        assert_eq!(pq.slots[0].next_leaf, 14);
        assert_eq!(pq.slots[0].bitmap, 0xff);
        assert_eq!(pq.slots[3].bitmap, 0);

        let epoch = decode_epoch_state(&[
            StackValue::int_u64(1042),
            StackValue::int(1_700_000_000),
            StackValue::Int(TonInt::from_u256(U256::from_u64(9))),
            StackValue::int(3),
            StackValue::int(5),
        ])
        .unwrap();
        assert_eq!(epoch.threshold, 3);
        assert_eq!(epoch.signer_count, 5);

        let gov = decode_gov_state(&[
            StackValue::int(3),
            StackValue::int(5),
            StackValue::int(86400),
            StackValue::int_u64(17),
        ])
        .unwrap();
        assert_eq!(gov.delay_sec, 86400);
        assert_eq!(gov.next_tx_id, 17);
    }

    #[test]
    fn ton_int_bool_accepts_authentic_tvm_minus_one_and_nonzero() {
        assert!(!TonInt::parse("0").unwrap().to_bool().unwrap());
        assert!(TonInt::parse("-1").unwrap().to_bool().unwrap());
        assert!(TonInt::parse("1").unwrap().to_bool().unwrap());
        assert!(TonInt::parse("42").unwrap().to_bool().unwrap());
        assert!(TonInt::parse("-2").unwrap().to_bool().unwrap());
        // StackCursor::bool goes through TonInt::to_bool for raw TVM int stacks.
        let pos = decode_position_state(&[
            StackValue::Int(TonInt::parse("-1").unwrap()),
            StackValue::Slice(address_slice_boc(&TonAddress::zero())),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int_u64(0),
            StackValue::int(0),
            StackValue::int(0),
        ])
        .unwrap();
        assert!(pos.initialized);
        let mut pool_stack = vec![
            StackValue::int(0),
            StackValue::Int(TonInt::parse("-1").unwrap()),
            StackValue::Int(TonInt::parse("-1").unwrap()),
        ];
        for _ in 0..10 {
            pool_stack.push(StackValue::int(0));
        }
        let pool = decode_pool_state(&pool_stack).unwrap();
        assert!(pool.paused);
        assert!(pool.halted_insolvent);
        let cap = decode_cap_state(&[
            StackValue::int(10),
            StackValue::int(20),
            StackValue::Int(TonInt::parse("-1").unwrap()),
        ])
        .unwrap();
        assert_eq!(cap.max_supply_cap, 10);
        assert_eq!(cap.max_col_cap, 20);
        assert!(cap.sunset_mode);
    }

    #[test]
    fn rejects_masterchain_address_and_bad_bounds() {
        let mc = TonAddress::new(-1, [0u8; 32]);
        let boc = CellBuilder::new()
            .store_address(&mc)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let mut stack = vec![StackValue::bool(true), StackValue::Slice(boc)];
        for _ in 0..9 {
            stack.push(StackValue::int(0));
        }
        assert!(decode_position_state(&stack).is_err());
        // marketId > u16 max rejected
        let mut pool_stack = vec![StackValue::int(70_000)];
        for _ in 0..12 {
            pool_stack.push(StackValue::int(0));
        }
        assert!(decode_pool_state(&pool_stack).is_err());
    }

    #[test]
    fn parses_toncenter_v2_and_v3_stack_json() {
        let v2 = serde_json::json!([["num", "0x10"], ["num", "-0x2"], ["null"], ["bool", true]]);
        let arr = v2.as_array().unwrap();
        assert_eq!(parse_stack_json(&arr[0]).unwrap(), StackValue::int(16));
        assert_eq!(
            parse_stack_json(&arr[1]).unwrap(),
            StackValue::Int(TonInt::parse("-2").unwrap())
        );
        assert_eq!(parse_stack_json(&arr[2]).unwrap(), StackValue::Null);
        assert_eq!(parse_stack_json(&arr[3]).unwrap(), StackValue::Bool(true));

        let empty_cell = CellBuilder::new().build().unwrap();
        let b64 = empty_cell.to_boc_base64();
        let v2_slice = serde_json::json!(["slice", {"bytes": b64}]);
        assert_eq!(
            parse_stack_json(&v2_slice).unwrap(),
            StackValue::Slice(empty_cell.to_boc())
        );
        let v3 = serde_json::json!({
            "@type": "tvm.stackEntryNumber",
            "number": {"@type": "tvm.numberDecimal", "number": "12345"}
        });
        assert_eq!(parse_stack_json(&v3).unwrap(), StackValue::int(12_345));
        let v3_slice = serde_json::json!({
            "@type": "tvm.stackEntrySlice",
            "slice": {"@type": "tvm.slice", "bytes": b64}
        });
        assert_eq!(
            parse_stack_json(&v3_slice).unwrap(),
            StackValue::Slice(empty_cell.to_boc())
        );
    }
}
