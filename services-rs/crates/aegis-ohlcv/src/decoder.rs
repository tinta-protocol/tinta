//! Clean-room TL-B/BOC decoder for STON.fi v1/v2 pool swap transactions.
//!
//! The decoder parses raw message bodies (`in_msg.raw_body` and
//! `out_msgs[*].raw_body`) directly from their BOC cells and intentionally
//! never trusts TonAPI's `decoded_body` / `decoded_op_name` convenience
//! fields.
//!
//! On-chain message layouts (verified live against TonAPI raw bodies):
//!
//! **v2 pool swap** (`in_msg` op `0x6664de2a`):
//! ```text
//! stonfi_swap_v2#6664de2a query_id:uint64 from_user:MsgAddress
//!     left_amount:Coins right_amount:Coins dex_payload:^DexPayloadV2
//! dex_payload: transferred_op:uint32 token_wallet1:MsgAddress
//!     refund_address:MsgAddress excesses_address:MsgAddress
//!     tx_deadline:uint64 swap_body:^SwapBodyV2
//! swap_body: min_out:Coins receiver:MsgAddress fwd_gas:Coins
//!     custom_payload:(Maybe ^Cell) refund_fwd_gas:Coins
//!     refund_payload:(Maybe ^Cell) ref_fee:uint16 ref_address:MsgAddress
//! ```
//!
//! **v2 pay-to** (`out_msgs` op `0x657b54f5`):
//! ```text
//! stonfi_pay_to_v2#657b54f5 query_id:uint64 to_address:MsgAddress
//!     excesses_address:MsgAddress original_caller:MsgAddress
//!     exit_code:uint32 custom_payload:(Maybe ^Cell)
//!     additional_info:^AdditionalInfo
//! additional_info: fwd_ton_amount:Coins amount0_out:Coins
//!     token0_address:MsgAddress amount1_out:Coins token1_address:MsgAddress
//! ```
//! (`additional_info` is ref #1 when `custom_payload` is present, else ref #0.)
//!
//! **v1 pool swap** (`in_msg` op `0x25938561`):
//! ```text
//! stonfi_swap#25938561 query_id:uint64 to_address:MsgAddress
//!     sender_address:MsgAddress jetton_amount:Coins min_out:Coins
//!     has_ref_address:(bool) addrs:^Addrs
//! ```
//!
//! **v1 payment request** (`out_msgs` op `0xf93bb43f`):
//! ```text
//! stonfi_payment_request#f93bb43f query_id:uint64 owner:MsgAddress
//!     exit_code:uint32 is_right:(bool) value:^Value
//! value: amount0_out:Coins token0_address:MsgAddress
//!     amount1_out:Coins token1_address:MsgAddress
//! ```

use std::fmt;

use aegis_core::ton::boc_proof::{CellType, ProofCell};
use aegis_core::ton::cell::Cell;
use aegis_core::ton::tlb_tx::{ParsedTlbMessage, ParsedTlbTransaction};
use serde::Deserialize;

use crate::pools::{OhlcvPoolConfig, RouterVersion};

/// STON.fi v1 pool swap opcode.
pub const OP_STONFI_SWAP_V1: u32 = 0x2593_8561;
/// STON.fi v1 payment request opcode (`out_msgs`).
pub const OP_STONFI_PAYMENT_REQUEST_V1: u32 = 0xf93b_b43f;
/// STON.fi v2 pool swap opcode.
pub const OP_STONFI_SWAP_V2: u32 = 0x6664_de2a;
/// STON.fi v2 pay-to opcode (`out_msgs`, user payout / refund payload).
pub const OP_STONFI_PAY_TO_V2: u32 = 0x657b_54f5;
/// STON.fi v2 pay-vault opcode (`out_msgs`, LP/protocol fee payout).
pub const OP_STONFI_PAY_VAULT_V2: u32 = 0x6338_1632;
/// STON.fi custom success exit code carried in successful pay-to /
/// payment-request payloads (`0xc64370e5`). Refunded swaps carry a different
/// exit code (observed live: `0x39603190`, `0x5ffe1295`, `0x45078540`).
pub const STONFI_SUCCESS_EXIT_CODE: u32 = 0xc643_70e5;

/// Result of clean-room swap decoding.
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedSwap {
    pub market_id: u8,
    /// Logical time of the pool transaction that executed the swap.
    pub lt: u64,
    /// Pool transaction hash (lowercase hex).
    pub tx_hash: String,
    /// Transaction unix timestamp in seconds.
    pub utime: u64,
    /// Raw base-token amount exchanged (human decimals `base_decimals`).
    pub base_units: u128,
    /// Raw quote-token amount exchanged (human decimals `quote_decimals`).
    pub quote_units: u128,
    /// Execution price in quote tokens per 1 base token.
    pub price: f64,
    /// Quote-token volume in human units (`quote_units / 10^quote_decimals`).
    pub volume_quote: f64,
    /// `true` when the swap bought base (quote in, base out), `false` when it
    /// sold base (base in, quote out).
    pub is_buy: bool,
}

/// Decoder rejection reasons. `NotSwap` means the pool transaction was a
/// non-swap operation (e.g. LP mint/burn) and can be ignored by indexers; all
/// other variants reject a swap-shaped transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Transaction's `in_msg` opcode is not a swap opcode for this router.
    NotSwap,
    /// `in_msg` is missing or has an empty `raw_body`.
    MissingBody,
    /// `raw_body` is not valid hex.
    InvalidBodyHex,
    /// `raw_body` is not a valid single-root BOC cell tree.
    InvalidBoc(String),
    /// On-chain body failed TL-B structural parsing.
    MalformedBody(&'static str),
    /// Transaction has no `in_msg`.
    MissingInMsg,
    /// Transaction `success` flag is not `true`.
    FailedTransaction,
    /// Transaction `aborted` flag is `true`.
    Aborted,
    /// Inbound message was bounced.
    Bounced,
    /// Compute phase failed / was skipped / had non-zero exit code.
    ComputePhaseFailed,
    /// Action phase failed / had non-zero result code / skipped actions.
    ActionPhaseFailed,
    /// Swap transaction has no matching payout/refund out message.
    MissingPaymentOut,
    /// More than one matching payout/refund out message was found.
    MultiplePaymentOuts,
    /// Payment payload carried a non-success exit code (refund/failed swap).
    NonSuccessExitCode { exit_code: u32 },
    /// Input or output token amount is zero.
    ZeroAmount,
    /// Direction could not be determined unambiguously.
    AmbiguousDirection,
    /// Output token/direction payload disagrees with the input direction
    /// (e.g. a same-token refund disguised as a payout).
    DirectionMismatch,
    /// Successful payout output is below the swap's encoded `min_out`.
    BelowMinOut { min_out: u128, output: u128 },
    /// Amounts are below the dust thresholds.
    Dust,
    /// Price/volume arithmetic produced a non-finite or non-positive value.
    NonFinitePrice,
    /// Transaction hash is empty.
    InvalidHash,
    /// Transaction `utime` or `lt` is zero.
    InvalidTime,
    /// Decoded swap belonged to a different market than the aggregator.
    MarketMismatch,
    /// Integer sum overflow.
    Overflow,
}

impl DecodeError {
    /// Stable short label used in diagnostics.
    pub fn code(&self) -> &'static str {
        match self {
            DecodeError::NotSwap => "not_swap",
            DecodeError::MissingBody => "missing_body",
            DecodeError::InvalidBodyHex => "invalid_body_hex",
            DecodeError::InvalidBoc(_) => "invalid_boc",
            DecodeError::MalformedBody(_) => "malformed_body",
            DecodeError::MissingInMsg => "missing_in_msg",
            DecodeError::FailedTransaction => "failed_tx",
            DecodeError::Aborted => "aborted_tx",
            DecodeError::Bounced => "bounced",
            DecodeError::ComputePhaseFailed => "compute_failed",
            DecodeError::ActionPhaseFailed => "action_failed",
            DecodeError::MissingPaymentOut => "missing_payment_out",
            DecodeError::MultiplePaymentOuts => "multiple_payment_outs",
            DecodeError::NonSuccessExitCode { .. } => "non_success_exit_code",
            DecodeError::ZeroAmount => "zero_amount",
            DecodeError::AmbiguousDirection => "ambiguous_direction",
            DecodeError::DirectionMismatch => "direction_mismatch",
            DecodeError::BelowMinOut { .. } => "below_min_out",
            DecodeError::Dust => "dust",
            DecodeError::NonFinitePrice => "non_finite_price",
            DecodeError::InvalidHash => "invalid_hash",
            DecodeError::InvalidTime => "invalid_time",
            DecodeError::MarketMismatch => "market_mismatch",
            DecodeError::Overflow => "overflow",
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::NotSwap => write!(f, "not a swap transaction"),
            DecodeError::MissingBody => write!(f, "missing message raw_body"),
            DecodeError::InvalidBodyHex => write!(f, "raw_body is not valid hex"),
            DecodeError::InvalidBoc(e) => write!(f, "invalid BOC: {e}"),
            DecodeError::MalformedBody(e) => write!(f, "malformed swap body: {e}"),
            DecodeError::MissingInMsg => write!(f, "transaction has no in_msg"),
            DecodeError::FailedTransaction => write!(f, "transaction failed"),
            DecodeError::Aborted => write!(f, "transaction was aborted"),
            DecodeError::Bounced => write!(f, "inbound message was bounced"),
            DecodeError::ComputePhaseFailed => write!(f, "compute phase failed"),
            DecodeError::ActionPhaseFailed => write!(f, "action phase failed"),
            DecodeError::MissingPaymentOut => write!(f, "missing payout/refund out message"),
            DecodeError::MultiplePaymentOuts => write!(f, "multiple payout/refund out messages"),
            DecodeError::NonSuccessExitCode { exit_code } => {
                write!(f, "non-success payout exit code {exit_code:#x}")
            }
            DecodeError::ZeroAmount => write!(f, "zero swap amount"),
            DecodeError::AmbiguousDirection => write!(f, "ambiguous swap direction"),
            DecodeError::DirectionMismatch => write!(f, "payout direction does not match input"),
            DecodeError::BelowMinOut { min_out, output } => {
                write!(f, "payout {output} below min_out {min_out}")
            }
            DecodeError::Dust => write!(f, "swap amount is below dust threshold"),
            DecodeError::NonFinitePrice => write!(f, "non-finite or non-positive price/volume"),
            DecodeError::InvalidHash => write!(f, "transaction hash is empty"),
            DecodeError::InvalidTime => write!(f, "transaction utime/lt is zero"),
            DecodeError::MarketMismatch => write!(f, "decoded swap market mismatch"),
            DecodeError::Overflow => write!(f, "integer overflow"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Compute-phase subset of a TonAPI transaction.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct RawComputePhase {
    #[serde(default)]
    pub skipped: Option<bool>,
    #[serde(default)]
    pub success: Option<bool>,
    #[serde(default)]
    pub exit_code: Option<i64>,
}

/// Action-phase subset of a TonAPI transaction.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct RawActionPhase {
    #[serde(default)]
    pub success: Option<bool>,
    #[serde(default)]
    pub result_code: Option<i64>,
    #[serde(default)]
    pub skipped_actions: Option<u64>,
    #[serde(default)]
    pub total_actions: Option<u64>,
}

/// Message subset used by the clean-room decoder.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct RawTonMessage {
    #[serde(default)]
    pub msg_type: Option<String>,
    #[serde(default)]
    pub bounced: Option<bool>,
    #[serde(default)]
    pub op_code: Option<String>,
    /// Hex-encoded BOC body (TonAPI returns hex for raw bodies).
    #[serde(default)]
    pub raw_body: Option<String>,
}

/// Transaction subset needed by the decoder/fetcher. Unknown TonAPI fields
/// (including `decoded_body`) are ignored by serde.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct RawTonTransaction {
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub lt: u64,
    #[serde(default)]
    pub utime: u64,
    #[serde(default)]
    pub success: Option<bool>,
    #[serde(default)]
    pub aborted: Option<bool>,
    #[serde(default)]
    pub orig_status: Option<String>,
    #[serde(default)]
    pub end_status: Option<String>,
    #[serde(default)]
    pub compute_phase: Option<RawComputePhase>,
    #[serde(default)]
    pub action_phase: Option<RawActionPhase>,
    #[serde(default)]
    pub in_msg: Option<RawTonMessage>,
    #[serde(default)]
    pub out_msgs: Vec<RawTonMessage>,
}

/// Parsed v2 `stonfi_swap_v2` inbound body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V2SwapBody {
    pub query_id: u64,
    /// Amount deposited in pool token0 (quote for markets 0/1/2, base for 3).
    pub left_amount: u128,
    /// Amount deposited in pool token1 (base for markets 0/1/2, quote for 3).
    pub right_amount: u128,
    /// Minimum output amount encoded in `dex_payload.swap_body`.
    pub min_out: u128,
}

/// Parsed v2 `stonfi_pay_to_v2` payout body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V2PayTo {
    pub query_id: u64,
    pub exit_code: u32,
    pub amount0_out: u128,
    pub amount1_out: u128,
    pub has_custom_payload: bool,
}

/// Parsed v1 `stonfi_swap` inbound body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V1SwapBody {
    pub query_id: u64,
    /// Input amount in the sold token's raw units.
    pub jetton_amount: u128,
    /// Minimum output amount encoded in the swap body.
    pub min_out: u128,
    pub has_ref_address: bool,
}

/// Parsed v1 `stonfi_payment_request` payout body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V1PaymentRequest {
    pub query_id: u64,
    pub exit_code: u32,
    pub is_right: bool,
    pub amount0_out: u128,
    pub amount1_out: u128,
}

trait BodyCell {
    fn data(&self) -> &[u8];
    fn bit_len(&self) -> usize;
    fn ref_at(&self, index: usize) -> Option<&Self>;
}

impl BodyCell for Cell {
    fn data(&self) -> &[u8] {
        Cell::data(self)
    }

    fn bit_len(&self) -> usize {
        Cell::bit_len(self)
    }

    fn ref_at(&self, index: usize) -> Option<&Self> {
        Cell::refs(self).get(index)
    }
}

impl BodyCell for ProofCell {
    fn data(&self) -> &[u8] {
        ProofCell::data(self)
    }

    fn bit_len(&self) -> usize {
        ProofCell::bit_len(self)
    }

    fn ref_at(&self, index: usize) -> Option<&Self> {
        ProofCell::refs(self).get(index)
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_len: usize,
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn new<C: BodyCell>(cell: &'a C) -> Self {
        Self {
            data: cell.data(),
            bit_len: cell.bit_len(),
            pos: 0,
        }
    }

    fn read_uint(&mut self, bits: usize) -> Result<u128, DecodeError> {
        if bits > 128 {
            return Err(DecodeError::MalformedBody("uint wider than 128 bits"));
        }
        let end = self
            .pos
            .checked_add(bits)
            .ok_or(DecodeError::MalformedBody("bit offset overflow"))?;
        if end > self.bit_len {
            return Err(DecodeError::MalformedBody("body truncated"));
        }
        if bits == 0 {
            return Ok(0);
        }
        let data = self.data;
        let mut pos = self.pos;
        let mut remaining = bits;
        let mut out = 0u128;
        let bit_off = pos & 7;
        if bit_off != 0 {
            let take = remaining.min(8 - bit_off);
            let byte = data[pos >> 3];
            let shift = 8 - bit_off - take;
            let mask = ((1u16 << take) - 1) as u8;
            out = ((byte >> shift) & mask) as u128;
            pos += take;
            remaining -= take;
        }
        while remaining >= 8 {
            out = (out << 8) | data[pos >> 3] as u128;
            pos += 8;
            remaining -= 8;
        }
        if remaining > 0 {
            let byte = data[pos >> 3];
            out = (out << remaining) | (byte >> (8 - remaining)) as u128;
        }
        self.pos = end;
        Ok(out)
    }

    fn read_u32(&mut self) -> Result<u32, DecodeError> {
        Ok(self.read_uint(32)? as u32)
    }

    fn read_u64(&mut self) -> Result<u64, DecodeError> {
        Ok(self.read_uint(64)? as u64)
    }

    fn read_bool(&mut self) -> Result<bool, DecodeError> {
        Ok(self.read_uint(1)? != 0)
    }

    /// TL-B `Coins` / `VarUInteger 16`: 4-bit byte length + big-endian bytes.
    fn read_coins(&mut self) -> Result<u128, DecodeError> {
        let len_bytes = self.read_uint(4)? as usize;
        if len_bytes == 0 {
            return Ok(0);
        }
        self.read_uint(len_bytes * 8)
    }

    fn skip_bits(&mut self, bits: usize) -> Result<(), DecodeError> {
        let end = self
            .pos
            .checked_add(bits)
            .ok_or(DecodeError::MalformedBody("bit offset overflow"))?;
        if end > self.bit_len {
            return Err(DecodeError::MalformedBody("body truncated"));
        }
        self.pos = end;
        Ok(())
    }

    /// Skips a TL-B `MsgAddress` (`addr_none`, `addr_std`, `addr_extern`,
    /// `addr_var`), validating bounds.
    fn skip_address(&mut self) -> Result<(), DecodeError> {
        let tag = self.read_uint(2)? as u8;
        match tag {
            0b00 => Ok(()),
            0b01 => {
                // addr_extern$01 len:(## 9) external_address:(bits len)
                let len = self.read_uint(9)? as usize;
                self.skip_bits(len)
            }
            0b10 => {
                // addr_std$10 anycast:(Maybe Anycast) workchain_id:int8 addr:bits256
                self.skip_anycast()?;
                self.skip_bits(8)?;
                self.skip_bits(256)
            }
            0b11 => {
                // addr_var$11 anycast:(Maybe Anycast) addr_len:(## 9)
                // workchain_id:int32 address:(bits addr_len)
                self.skip_anycast()?;
                let len = self.read_uint(9)? as usize;
                self.skip_bits(32)?;
                self.skip_bits(len)
            }
            _ => Err(DecodeError::MalformedBody("invalid address tag")),
        }
    }

    fn skip_anycast(&mut self) -> Result<(), DecodeError> {
        if self.read_bool()? {
            // Anycast: depth:(## 5) rewrite_pfx:(bits depth)
            let depth = self.read_uint(5)? as usize;
            self.skip_bits(depth)?;
        }
        Ok(())
    }
}

fn decode_boc_root_bytes(bytes: &[u8]) -> Result<Cell, DecodeError> {
    let mut roots = Cell::from_boc(bytes).map_err(|e| DecodeError::InvalidBoc(e.to_string()))?;
    if roots.len() != 1 {
        return Err(DecodeError::MalformedBody("expected single-root BOC"));
    }
    roots
        .pop()
        .ok_or(DecodeError::MalformedBody("empty BOC roots"))
}

fn proof_cell_tree_is_ordinary(cell: &ProofCell) -> bool {
    cell.cell_type() == CellType::Ordinary
        && cell.level_mask().0 == 0
        && cell.refs().iter().all(proof_cell_tree_is_ordinary)
}

enum DecodedRoot {
    Proof(ProofCell),
    Cell(Cell),
}

impl DecodedRoot {
    fn root_opcode(&self) -> Result<u32, DecodeError> {
        match self {
            DecodedRoot::Proof(cell) => root_opcode(cell),
            DecodedRoot::Cell(cell) => root_opcode(cell),
        }
    }

    fn parse_v2_swap_root(&self) -> Result<V2SwapBody, DecodeError> {
        match self {
            DecodedRoot::Proof(cell) => parse_v2_swap_root(cell),
            DecodedRoot::Cell(cell) => parse_v2_swap_root(cell),
        }
    }

    fn parse_v2_pay_to_root(&self) -> Result<V2PayTo, DecodeError> {
        match self {
            DecodedRoot::Proof(cell) => parse_v2_pay_to_root(cell),
            DecodedRoot::Cell(cell) => parse_v2_pay_to_root(cell),
        }
    }

    fn parse_v1_swap_root(&self) -> Result<V1SwapBody, DecodeError> {
        match self {
            DecodedRoot::Proof(cell) => parse_v1_swap_root(cell),
            DecodedRoot::Cell(cell) => parse_v1_swap_root(cell),
        }
    }

    fn parse_v1_payment_request_root(&self) -> Result<V1PaymentRequest, DecodeError> {
        match self {
            DecodedRoot::Proof(cell) => parse_v1_payment_request_root(cell),
            DecodedRoot::Cell(cell) => parse_v1_payment_request_root(cell),
        }
    }
}

/// Decode one single-root body BOC. Tries the faster ordinary-cell
/// `ProofCell::from_boc` parser first (fast CRC32C, shared backing) and falls
/// back to `Cell::from_boc` on any parse error, non-single-root, or exotic /
/// multi-level cell so exact legacy error variants and messages are preserved.
fn decode_boc_root_tlb(bytes: &[u8]) -> Result<DecodedRoot, DecodeError> {
    let fast = ProofCell::from_boc(bytes).ok().and_then(|roots| {
        if roots.len() != 1 {
            return None;
        }
        let ordinary = roots
            .first()
            .map(proof_cell_tree_is_ordinary)
            .unwrap_or(false);
        if !ordinary {
            return None;
        }
        roots.into_iter().next()
    });
    if let Some(root) = fast {
        return Ok(DecodedRoot::Proof(root));
    }
    decode_boc_root_bytes(bytes).map(DecodedRoot::Cell)
}

fn decode_boc_root(hex_body: &str) -> Result<Cell, DecodeError> {
    let trimmed = hex_body.trim();
    if trimmed.is_empty() {
        return Err(DecodeError::MissingBody);
    }
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(raw).map_err(|_| DecodeError::InvalidBodyHex)?;
    decode_boc_root_bytes(&bytes)
}

fn root_opcode<C: BodyCell>(cell: &C) -> Result<u32, DecodeError> {
    if cell.bit_len() < 32 {
        return Err(DecodeError::MalformedBody("body truncated"));
    }
    let bytes = cell
        .data()
        .get(..4)
        .ok_or(DecodeError::MalformedBody("body truncated"))?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn parse_v2_swap_root<C: BodyCell>(cell: &C) -> Result<V2SwapBody, DecodeError> {
    let mut reader = BitReader::new(cell);
    let op = reader.read_u32()?;
    if op != OP_STONFI_SWAP_V2 {
        return Err(DecodeError::MalformedBody("unexpected v2 swap opcode"));
    }
    let query_id = reader.read_u64()?;
    reader.skip_address()?; // from_user
    let left_amount = reader.read_coins()?;
    let right_amount = reader.read_coins()?;
    // dex_payload ref -> swap_body ref -> min_out (first Coins field)
    let dex_payload = cell
        .ref_at(0)
        .ok_or(DecodeError::MalformedBody("missing v2 dex_payload ref"))?;
    let mut dex_reader = BitReader::new(dex_payload);
    let _transferred_op = dex_reader.read_u32()?;
    dex_reader.skip_address()?; // token_wallet1
    dex_reader.skip_address()?; // refund_address
    dex_reader.skip_address()?; // excesses_address
    let _tx_deadline = dex_reader.read_u64()?;
    let swap_body = dex_payload
        .ref_at(0)
        .ok_or(DecodeError::MalformedBody("missing v2 swap_body ref"))?;
    let mut swap_reader = BitReader::new(swap_body);
    let min_out = swap_reader.read_coins()?;
    Ok(V2SwapBody {
        query_id,
        left_amount,
        right_amount,
        min_out,
    })
}

fn parse_v2_pay_to_root<C: BodyCell>(cell: &C) -> Result<V2PayTo, DecodeError> {
    let mut reader = BitReader::new(cell);
    let op = reader.read_u32()?;
    if op != OP_STONFI_PAY_TO_V2 {
        return Err(DecodeError::MalformedBody("unexpected v2 pay-to opcode"));
    }
    let query_id = reader.read_u64()?;
    reader.skip_address()?; // to_address
    reader.skip_address()?; // excesses_address
    reader.skip_address()?; // original_caller
    let exit_code = reader.read_u32()?;
    let has_custom_payload = reader.read_bool()?;
    let ref_idx = if has_custom_payload { 1 } else { 0 };
    let additional_info = cell
        .ref_at(ref_idx)
        .ok_or(DecodeError::MalformedBody("missing v2 additional_info ref"))?;
    let mut info_reader = BitReader::new(additional_info);
    let _fwd_ton_amount = info_reader.read_coins()?;
    let amount0_out = info_reader.read_coins()?;
    info_reader.skip_address()?; // token0_address
    let amount1_out = info_reader.read_coins()?;
    info_reader.skip_address()?; // token1_address
    Ok(V2PayTo {
        query_id,
        exit_code,
        amount0_out,
        amount1_out,
        has_custom_payload,
    })
}

fn parse_v1_swap_root<C: BodyCell>(cell: &C) -> Result<V1SwapBody, DecodeError> {
    let mut reader = BitReader::new(cell);
    let op = reader.read_u32()?;
    if op != OP_STONFI_SWAP_V1 {
        return Err(DecodeError::MalformedBody("unexpected v1 swap opcode"));
    }
    let query_id = reader.read_u64()?;
    reader.skip_address()?; // to_address
    reader.skip_address()?; // sender_address
    let jetton_amount = reader.read_coins()?;
    let min_out = reader.read_coins()?;
    let has_ref_address = reader.read_bool()?;
    // The `addrs` ref is optional only for the legacy synthetic shape with
    // `has_ref_address = false`; when present validate its address payload,
    // and when a ref address is declared the ref must exist and carry both the
    // recipient and referral address entries.
    match cell.ref_at(0) {
        Some(addrs) => {
            let mut addrs_reader = BitReader::new(addrs);
            addrs_reader.skip_address()?;
            if has_ref_address {
                addrs_reader.skip_address()?;
            }
        }
        None if has_ref_address => {
            return Err(DecodeError::MalformedBody("missing v1 addrs ref"));
        }
        None => {}
    }
    Ok(V1SwapBody {
        query_id,
        jetton_amount,
        min_out,
        has_ref_address,
    })
}

fn parse_v1_payment_request_root<C: BodyCell>(cell: &C) -> Result<V1PaymentRequest, DecodeError> {
    let mut reader = BitReader::new(cell);
    let op = reader.read_u32()?;
    if op != OP_STONFI_PAYMENT_REQUEST_V1 {
        return Err(DecodeError::MalformedBody(
            "unexpected v1 payment request opcode",
        ));
    }
    let query_id = reader.read_u64()?;
    reader.skip_address()?; // owner
    let exit_code = reader.read_u32()?;
    let is_right = reader.read_bool()?;
    let value = cell
        .ref_at(0)
        .ok_or(DecodeError::MalformedBody("missing v1 payment value ref"))?;
    let mut value_reader = BitReader::new(value);
    let amount0_out = value_reader.read_coins()?;
    value_reader.skip_address()?; // token0_address
    let amount1_out = value_reader.read_coins()?;
    value_reader.skip_address()?; // token1_address
    Ok(V1PaymentRequest {
        query_id,
        exit_code,
        is_right,
        amount0_out,
        amount1_out,
    })
}

/// Decode a raw v2 swap inbound body (hex BOC).
pub fn decode_v2_swap_body(raw_body_hex: &str) -> Result<V2SwapBody, DecodeError> {
    let root = decode_boc_root(raw_body_hex)?;
    parse_v2_swap_root(&root)
}

/// Decode a raw v2 pay-to payout body (hex BOC).
pub fn decode_v2_pay_to(raw_body_hex: &str) -> Result<V2PayTo, DecodeError> {
    let root = decode_boc_root(raw_body_hex)?;
    parse_v2_pay_to_root(&root)
}

/// Decode a raw v1 swap inbound body (hex BOC).
pub fn decode_v1_swap_body(raw_body_hex: &str) -> Result<V1SwapBody, DecodeError> {
    let root = decode_boc_root(raw_body_hex)?;
    parse_v1_swap_root(&root)
}

/// Decode a raw v1 payment request payout body (hex BOC).
pub fn decode_v1_payment_request(raw_body_hex: &str) -> Result<V1PaymentRequest, DecodeError> {
    let root = decode_boc_root(raw_body_hex)?;
    parse_v1_payment_request_root(&root)
}

fn message_root(msg: &RawTonMessage) -> Option<Result<Cell, DecodeError>> {
    msg.raw_body.as_deref().map(decode_boc_root)
}

fn read_boc_be(bytes: &[u8], pos: &mut usize, len: usize) -> Option<usize> {
    if len == 0 || len > 8 {
        return None;
    }
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    let mut value = 0usize;
    for &b in slice {
        value = (value << 8) | b as usize;
    }
    *pos = end;
    Some(value)
}

/// Conservative BOC root-opcode prefilter for out-message bodies.
///
/// Returns `false` only when the BOC's single ordinary root cell can be read
/// cheaply and its opcode provably differs from `expected_op` (or the root has
/// fewer than 32 bits, in which case the full decoder would skip it anyway).
/// Any parse anomaly returns `None`, so callers fall back to the full checked
/// `decode_boc_root_bytes` path. Matching roots are always fully decoded and
/// validated; non-matching roots were skipped before and are skipped now.
fn root_data_opcode_match(data: &[u8], d2: u8, expected_op: u32) -> Option<bool> {
    let data_bytesize = data.len();
    let bit_len = if data_bytesize == 0 {
        0
    } else if (d2 & 1) != 0 {
        let mut computed = 0usize;
        for i in (0..data.len()).rev() {
            let byte = data[i];
            if byte != 0 {
                let lowbit = byte.isolate_lowest_one();
                let bit_pos = if (lowbit & 1) == 0 {
                    lowbit.trailing_zeros() as usize + 1
                } else {
                    1
                };
                computed = i * 8 + (8 - bit_pos);
                break;
            }
        }
        computed
    } else {
        data_bytesize * 8
    };
    if bit_len < 32 {
        return Some(false);
    }
    let op_bytes = data.get(..4)?;
    let op = u32::from_be_bytes([op_bytes[0], op_bytes[1], op_bytes[2], op_bytes[3]]);
    Some(op == expected_op)
}

fn inspect_boc_root_opcode(bytes: &[u8], expected_op: u32) -> Option<bool> {
    if bytes.get(..4)? != 0xb5ee_9c72u32.to_be_bytes() {
        return None;
    }
    // Fast path for the canonical body BOC layout emitted by the TLB body
    // serializer: CRC on, no idx/cache, 1-byte size/offset fields, single root
    // at index 0. Any other layout falls through to the generic parser below.
    if bytes.get(4) == Some(&0x41)
        && bytes.get(5) == Some(&1)
        && bytes.get(6).copied().unwrap_or(0) != 0
        && bytes.get(7) == Some(&1)
        && bytes.get(10) == Some(&0)
    {
        let total_cell_size = *bytes.get(9)? as usize;
        let body_end = 11usize.checked_add(total_cell_size)?;
        if body_end.checked_add(4) != Some(bytes.len()) {
            return None;
        }
        let d1 = *bytes.get(11)?;
        let d2 = *bytes.get(12)?;
        if (d1 & 0x08) != 0 || (d1 & 0x07) > 4 {
            return None;
        }
        let mut cursor = 13usize;
        if (d1 & 0x10) != 0 {
            let skip = ((d1 >> 5).count_ones() as usize + 1).checked_mul(34)?;
            cursor = cursor.checked_add(skip)?;
            if cursor > body_end {
                return None;
            }
        }
        let data_bytesize = (d2 as usize).div_ceil(2);
        let data_end = cursor.checked_add(data_bytesize)?;
        if data_end > body_end {
            return None;
        }
        let data = bytes.get(cursor..data_end)?;
        return root_data_opcode_match(data, d2, expected_op);
    }
    let mut pos = 4usize;
    let flags = *bytes.get(pos)?;
    pos += 1;
    let has_idx = (flags & 0x80) != 0;
    let has_crc32c = (flags & 0x40) != 0;
    let has_cache_bits = (flags & 0x20) != 0;
    let flag_bits = (flags >> 3) & 0x03;
    if has_cache_bits || flag_bits != 0 {
        return None;
    }
    let size_bytes = (flags & 0x07) as usize;
    if size_bytes == 0 || size_bytes > 4 {
        return None;
    }
    let offset_bytes = *bytes.get(pos)? as usize;
    pos += 1;
    if offset_bytes == 0 || offset_bytes > 8 {
        return None;
    }
    let cells_num = read_boc_be(bytes, &mut pos, size_bytes)?;
    let roots_num = read_boc_be(bytes, &mut pos, size_bytes)?;
    let _absent = read_boc_be(bytes, &mut pos, size_bytes)?;
    let total_cell_size = read_boc_be(bytes, &mut pos, offset_bytes)?;
    if roots_num != 1 || cells_num == 0 {
        return None;
    }
    let root_idx = read_boc_be(bytes, &mut pos, size_bytes)?;
    if root_idx >= cells_num {
        return None;
    }
    if has_idx {
        let skip = cells_num.checked_mul(offset_bytes)?;
        pos = pos.checked_add(skip)?;
    }
    let body_end = pos.checked_add(total_cell_size)?;
    if body_end > bytes.len() {
        return None;
    }
    if has_crc32c && body_end.checked_add(4) != Some(bytes.len()) {
        return None;
    }
    let mut cursor = pos;
    for cell_idx in 0..=root_idx {
        let d1 = *bytes.get(cursor)?;
        let d2 = *bytes.get(cursor.checked_add(1)?)?;
        cursor = cursor.checked_add(2)?;
        let refs_count = (d1 & 0x07) as usize;
        let exotic = (d1 & 0x08) != 0;
        let has_hashes = (d1 & 0x10) != 0;
        let level_mask = d1 >> 5;
        if refs_count > 4 || exotic {
            return None;
        }
        if has_hashes {
            let skip = (level_mask.count_ones() as usize + 1).checked_mul(34)?;
            cursor = cursor.checked_add(skip)?;
            if cursor > body_end {
                return None;
            }
        }
        let data_bytesize = (d2 as usize).div_ceil(2);
        let data_end = cursor.checked_add(data_bytesize)?;
        if data_end > body_end {
            return None;
        }
        let data = bytes.get(cursor..data_end)?;
        if cell_idx == root_idx {
            return root_data_opcode_match(data, d2, expected_op);
        }
        cursor = data_end;
        let refs_bytes = refs_count.checked_mul(size_bytes)?;
        cursor = cursor.checked_add(refs_bytes)?;
        if cursor > body_end {
            return None;
        }
    }
    None
}

fn boc_root_opcode_maybe_matches(bytes: &[u8], expected_op: u32) -> bool {
    inspect_boc_root_opcode(bytes, expected_op).unwrap_or(true)
}

fn find_matching_out_root_from_roots(
    expected_op: u32,
    roots: impl Iterator<Item = Option<Result<Cell, DecodeError>>>,
) -> Result<Cell, DecodeError> {
    let mut found: Option<Cell> = None;
    for root_result in roots {
        let Some(root_result) = root_result else {
            continue;
        };
        let root = match root_result {
            Ok(cell) => cell,
            Err(_) => continue,
        };
        let Ok(op) = root_opcode(&root) else {
            continue;
        };
        if op != expected_op {
            continue;
        }
        if found.is_some() {
            return Err(DecodeError::MultiplePaymentOuts);
        }
        found = Some(root);
    }
    found.ok_or(DecodeError::MissingPaymentOut)
}

fn find_matching_out_root(tx: &RawTonTransaction, expected_op: u32) -> Result<Cell, DecodeError> {
    find_matching_out_root_from_roots(expected_op, tx.out_msgs.iter().map(message_root))
}

fn find_matching_out_root_tlb(
    tx: &ParsedTlbTransaction,
    expected_op: u32,
) -> Result<DecodedRoot, DecodeError> {
    let mut found: Option<DecodedRoot> = None;
    for msg in &tx.out_msgs {
        if msg.body_boc.is_empty() {
            continue;
        }
        if !boc_root_opcode_maybe_matches(&msg.body_boc, expected_op) {
            continue;
        }
        let root = match decode_boc_root_tlb(&msg.body_boc) {
            Ok(cell) => cell,
            Err(_) => continue,
        };
        let Ok(op) = root.root_opcode() else {
            continue;
        };
        if op != expected_op {
            continue;
        }
        if found.is_some() {
            return Err(DecodeError::MultiplePaymentOuts);
        }
        found = Some(root);
    }
    found.ok_or(DecodeError::MissingPaymentOut)
}

fn validate_envelope(tx: &RawTonTransaction) -> Result<(), DecodeError> {
    if tx.success != Some(true) {
        return Err(DecodeError::FailedTransaction);
    }
    if tx.aborted == Some(true) {
        return Err(DecodeError::Aborted);
    }
    let compute = tx
        .compute_phase
        .as_ref()
        .ok_or(DecodeError::ComputePhaseFailed)?;
    if compute.skipped == Some(true)
        || compute.success != Some(true)
        || compute.exit_code != Some(0)
    {
        return Err(DecodeError::ComputePhaseFailed);
    }
    let action = tx
        .action_phase
        .as_ref()
        .ok_or(DecodeError::ActionPhaseFailed)?;
    if action.success != Some(true)
        || action.result_code != Some(0)
        || action.skipped_actions.unwrap_or(0) != 0
    {
        return Err(DecodeError::ActionPhaseFailed);
    }
    let in_msg = tx.in_msg.as_ref().ok_or(DecodeError::MissingInMsg)?;
    if in_msg.bounced == Some(true) {
        return Err(DecodeError::Bounced);
    }
    if let Some(msg_type) = in_msg.msg_type.as_deref() {
        if msg_type != "int_msg" {
            return Err(DecodeError::MalformedBody(
                "in_msg is not an internal message",
            ));
        }
    }
    Ok(())
}

fn validate_tlb_envelope(tx: &ParsedTlbTransaction) -> Result<&ParsedTlbMessage, DecodeError> {
    if !tx.success {
        return Err(DecodeError::FailedTransaction);
    }
    if tx.aborted {
        return Err(DecodeError::Aborted);
    }
    let compute = tx
        .compute_phase
        .as_ref()
        .ok_or(DecodeError::ComputePhaseFailed)?;
    if compute.skipped || !compute.success || compute.exit_code != Some(0) {
        return Err(DecodeError::ComputePhaseFailed);
    }
    let action = tx
        .action_phase
        .as_ref()
        .ok_or(DecodeError::ActionPhaseFailed)?;
    if !action.success || action.result_code != 0 || action.skipped_actions != 0 {
        return Err(DecodeError::ActionPhaseFailed);
    }
    let in_msg = tx.in_msg.as_ref().ok_or(DecodeError::MissingInMsg)?;
    if in_msg.bounced {
        return Err(DecodeError::Bounced);
    }
    if in_msg.msg_type != "int_msg" {
        return Err(DecodeError::MalformedBody(
            "in_msg is not an internal message",
        ));
    }
    Ok(in_msg)
}

struct SwapMath {
    base_units: u128,
    quote_units: u128,
    price: f64,
    volume_quote: f64,
    is_buy: bool,
}

fn compute_swap_math(
    market: &OhlcvPoolConfig,
    token0_in: u128,
    token0_out: u128,
    token1_in: u128,
    token1_out: u128,
) -> Result<SwapMath, DecodeError> {
    if (token0_in > 0) == (token1_in > 0) {
        return Err(DecodeError::ZeroAmount);
    }
    let (base_units, quote_units, is_buy) = if token0_in > 0 {
        if token0_out > 0 || token1_in > 0 || token1_out == 0 {
            return Err(DecodeError::DirectionMismatch);
        }
        if market.token0_is_base {
            // token0 is base: selling base token0 for quote token1.
            (token0_in, token1_out, false)
        } else {
            // token0 is quote: buying base token1 with quote token0.
            (token1_out, token0_in, true)
        }
    } else {
        if token1_out > 0 || token0_in > 0 || token0_out == 0 {
            return Err(DecodeError::DirectionMismatch);
        }
        if market.token0_is_base {
            // token1 is quote: buying base token0 with quote token1.
            (token0_out, token1_in, true)
        } else {
            // token1 is base: selling base token1 for quote token0.
            (token1_in, token0_out, false)
        }
    };
    if base_units == 0 || quote_units == 0 {
        return Err(DecodeError::ZeroAmount);
    }
    if base_units < market.min_base_units() || quote_units < market.min_quote_units() {
        return Err(DecodeError::Dust);
    }
    let base_human = market.base_units_to_f64(base_units);
    let quote_human = market.quote_units_to_f64(quote_units);
    if !base_human.is_finite()
        || base_human <= 0.0
        || !quote_human.is_finite()
        || quote_human <= 0.0
    {
        return Err(DecodeError::NonFinitePrice);
    }
    let price = quote_human / base_human;
    if !price.is_finite() || price <= 0.0 {
        return Err(DecodeError::NonFinitePrice);
    }
    Ok(SwapMath {
        base_units,
        quote_units,
        price,
        volume_quote: quote_human,
        is_buy,
    })
}

fn finish_decoded_swap_raw(
    market: &OhlcvPoolConfig,
    tx: &RawTonTransaction,
    math: SwapMath,
) -> Result<DecodedSwap, DecodeError> {
    if tx.utime == 0 || tx.lt == 0 {
        return Err(DecodeError::InvalidTime);
    }
    let trimmed_hash = tx.hash.trim();
    if trimmed_hash.len() != 64 || !trimmed_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DecodeError::InvalidHash);
    }
    let tx_hash = trimmed_hash.to_ascii_lowercase();
    Ok(DecodedSwap {
        market_id: market.market_id,
        lt: tx.lt,
        tx_hash,
        utime: tx.utime,
        base_units: math.base_units,
        quote_units: math.quote_units,
        price: math.price,
        volume_quote: math.volume_quote,
        is_buy: math.is_buy,
    })
}

fn finish_decoded_swap_tlb(
    market: &OhlcvPoolConfig,
    tx: &ParsedTlbTransaction,
    math: SwapMath,
) -> Result<DecodedSwap, DecodeError> {
    if tx.utime == 0 || tx.lt == 0 {
        return Err(DecodeError::InvalidTime);
    }
    // `hex::encode` on a 32-byte hash always yields 64 lowercase hex chars, so
    // this matches `tlb_tx_to_raw` + `finish_decoded_swap_raw` (including the
    // unreachable `InvalidHash` case) and allocates only on successful swaps.
    Ok(DecodedSwap {
        market_id: market.market_id,
        lt: tx.lt,
        tx_hash: hex::encode(tx.hash),
        utime: tx.utime,
        base_units: math.base_units,
        quote_units: math.quote_units,
        price: math.price,
        volume_quote: math.volume_quote,
        is_buy: math.is_buy,
    })
}

fn validate_v2_swap(
    market: &OhlcvPoolConfig,
    swap: &V2SwapBody,
    pay: &V2PayTo,
) -> Result<SwapMath, DecodeError> {
    if pay.query_id != swap.query_id {
        return Err(DecodeError::MalformedBody(
            "v2 pay-to query_id mismatches swap",
        ));
    }
    if pay.exit_code != STONFI_SUCCESS_EXIT_CODE {
        return Err(DecodeError::NonSuccessExitCode {
            exit_code: pay.exit_code,
        });
    }
    if pay.amount0_out == 0 && pay.amount1_out == 0 {
        return Err(DecodeError::ZeroAmount);
    }
    if (swap.left_amount > 0) == (swap.right_amount > 0) {
        return Err(if swap.left_amount == 0 && swap.right_amount == 0 {
            DecodeError::ZeroAmount
        } else {
            DecodeError::AmbiguousDirection
        });
    }
    let (token0_in, token1_in, token0_out, token1_out) = if swap.left_amount > 0 {
        // token0 deposited -> token1 paid out.
        if pay.amount0_out != 0 || pay.amount1_out == 0 {
            return Err(DecodeError::DirectionMismatch);
        }
        (swap.left_amount, 0, 0, pay.amount1_out)
    } else {
        // token1 deposited -> token0 paid out.
        if pay.amount1_out != 0 || pay.amount0_out == 0 {
            return Err(DecodeError::DirectionMismatch);
        }
        (0, swap.right_amount, pay.amount0_out, 0)
    };
    let output = token0_out.max(token1_out);
    if swap.min_out > 0 && output < swap.min_out {
        return Err(DecodeError::BelowMinOut {
            min_out: swap.min_out,
            output,
        });
    }
    compute_swap_math(market, token0_in, token0_out, token1_in, token1_out)
}

fn decode_v2_swap(
    market: &OhlcvPoolConfig,
    tx: &RawTonTransaction,
    in_root: &Cell,
) -> Result<DecodedSwap, DecodeError> {
    let swap = parse_v2_swap_root(in_root)?;
    let pay_root = find_matching_out_root(tx, OP_STONFI_PAY_TO_V2)?;
    let pay = parse_v2_pay_to_root(&pay_root)?;
    let math = validate_v2_swap(market, &swap, &pay)?;
    finish_decoded_swap_raw(market, tx, math)
}

fn decode_v2_swap_tlb(
    market: &OhlcvPoolConfig,
    tx: &ParsedTlbTransaction,
    in_root: &DecodedRoot,
) -> Result<DecodedSwap, DecodeError> {
    let swap = in_root.parse_v2_swap_root()?;
    let pay_root = find_matching_out_root_tlb(tx, OP_STONFI_PAY_TO_V2)?;
    let pay = pay_root.parse_v2_pay_to_root()?;
    let math = validate_v2_swap(market, &swap, &pay)?;
    finish_decoded_swap_tlb(market, tx, math)
}

fn collect_v1_payments(
    roots: impl Iterator<Item = Option<Result<Cell, DecodeError>>>,
) -> Result<Vec<V1PaymentRequest>, DecodeError> {
    let mut payments: Vec<V1PaymentRequest> = Vec::new();
    for root_result in roots {
        let Some(root_result) = root_result else {
            continue;
        };
        let Ok(root) = root_result else {
            continue;
        };
        let Ok(op) = root_opcode(&root) else {
            continue;
        };
        if op != OP_STONFI_PAYMENT_REQUEST_V1 {
            continue;
        }
        payments.push(parse_v1_payment_request_root(&root)?);
    }
    Ok(payments)
}

fn collect_v1_payments_raw(
    tx: &RawTonTransaction,
) -> Result<Vec<V1PaymentRequest>, DecodeError> {
    collect_v1_payments(tx.out_msgs.iter().map(message_root))
}

fn collect_v1_payments_tlb(
    tx: &ParsedTlbTransaction,
) -> Result<Vec<V1PaymentRequest>, DecodeError> {
    let mut payments: Vec<V1PaymentRequest> = Vec::new();
    for msg in &tx.out_msgs {
        if msg.body_boc.is_empty() {
            continue;
        }
        if !boc_root_opcode_maybe_matches(&msg.body_boc, OP_STONFI_PAYMENT_REQUEST_V1) {
            continue;
        }
        let root = match decode_boc_root_tlb(&msg.body_boc) {
            Ok(cell) => cell,
            Err(_) => continue,
        };
        let Ok(op) = root.root_opcode() else {
            continue;
        };
        if op != OP_STONFI_PAYMENT_REQUEST_V1 {
            continue;
        }
        payments.push(root.parse_v1_payment_request_root()?);
    }
    Ok(payments)
}

fn validate_v1_swap(
    market: &OhlcvPoolConfig,
    swap: &V1SwapBody,
    payments: &[V1PaymentRequest],
) -> Result<SwapMath, DecodeError> {
    // A v1 swap transaction may emit more than one `stonfi_payment_request`:
    // e.g. a referral/fee payout with a non-success custom exit code plus the
    // actual user payout carrying STONFI_SUCCESS_EXIT_CODE. Select the unique
    // success request matching this swap's query_id; if none exist, propagate
    // the non-success exit code so refunds are never counted.
    if payments.is_empty() {
        return Err(DecodeError::MissingPaymentOut);
    }
    let mut success: Option<&V1PaymentRequest> = None;
    let mut non_success_exit: Option<u32> = None;
    let mut saw_mismatched_query = false;
    for pay in payments {
        if pay.query_id != swap.query_id {
            // Mixed referral/fee outputs may include unrelated payment
            // requests; only outputs bound to this swap's query_id participate
            // in success selection.
            saw_mismatched_query = true;
            continue;
        }
        if pay.exit_code == STONFI_SUCCESS_EXIT_CODE {
            if success.is_some() {
                return Err(DecodeError::MultiplePaymentOuts);
            }
            success = Some(pay);
        } else if non_success_exit.is_none() {
            non_success_exit = Some(pay.exit_code);
        }
    }
    let pay = match success {
        Some(pay) => pay,
        None => {
            if let Some(exit_code) = non_success_exit {
                return Err(DecodeError::NonSuccessExitCode { exit_code });
            }
            if saw_mismatched_query {
                return Err(DecodeError::MalformedBody(
                    "v1 payment query_id mismatches swap",
                ));
            }
            return Err(DecodeError::MissingPaymentOut);
        }
    };
    if pay.amount0_out == 0 && pay.amount1_out == 0 {
        return Err(DecodeError::ZeroAmount);
    }
    if (pay.amount0_out > 0) == (pay.amount1_out > 0) {
        return Err(if pay.amount0_out == 0 && pay.amount1_out == 0 {
            DecodeError::ZeroAmount
        } else {
            DecodeError::AmbiguousDirection
        });
    }
    let (token0_in, token1_in, token0_out, token1_out) = if pay.amount0_out > 0 {
        // token0 paid out -> input was token1.
        (0, swap.jetton_amount, pay.amount0_out, 0)
    } else {
        // token1 paid out -> input was token0.
        (swap.jetton_amount, 0, 0, pay.amount1_out)
    };
    if swap.jetton_amount == 0 {
        return Err(DecodeError::ZeroAmount);
    }
    let output = token0_out.max(token1_out);
    if swap.min_out > 0 && output < swap.min_out {
        return Err(DecodeError::BelowMinOut {
            min_out: swap.min_out,
            output,
        });
    }
    compute_swap_math(market, token0_in, token0_out, token1_in, token1_out)
}

fn decode_v1_swap(
    market: &OhlcvPoolConfig,
    tx: &RawTonTransaction,
    in_root: &Cell,
) -> Result<DecodedSwap, DecodeError> {
    let swap = parse_v1_swap_root(in_root)?;
    let payments = collect_v1_payments_raw(tx)?;
    let math = validate_v1_swap(market, &swap, &payments)?;
    finish_decoded_swap_raw(market, tx, math)
}

fn decode_v1_swap_tlb(
    market: &OhlcvPoolConfig,
    tx: &ParsedTlbTransaction,
    in_root: &DecodedRoot,
) -> Result<DecodedSwap, DecodeError> {
    let swap = in_root.parse_v1_swap_root()?;
    let payments = collect_v1_payments_tlb(tx)?;
    let math = validate_v1_swap(market, &swap, &payments)?;
    finish_decoded_swap_tlb(market, tx, math)
}

/// Decode one pool transaction into a validated [`DecodedSwap`].
///
/// Returns [`DecodeError::NotSwap`] for non-swap pool operations (safe to
/// ignore). Failed/aborted/bounced/compute-failed/action-failed transactions,
/// non-success payout exit codes (refunds), direction mismatches, zero/dust
/// amounts, below-`min_out` payouts and non-finite values are rejected.
pub fn decode_swap_transaction(
    market: &OhlcvPoolConfig,
    tx: &RawTonTransaction,
) -> Result<DecodedSwap, DecodeError> {
    validate_envelope(tx)?;
    let in_msg = tx.in_msg.as_ref().ok_or(DecodeError::MissingInMsg)?;
    let raw_body = in_msg.raw_body.as_deref().ok_or(DecodeError::MissingBody)?;
    if raw_body.trim().is_empty() {
        return Err(DecodeError::MissingBody);
    }
    let in_root = decode_boc_root(raw_body)?;
    let op = root_opcode(&in_root)?;
    match market.router_version {
        RouterVersion::V2 => {
            if op != OP_STONFI_SWAP_V2 {
                return Err(DecodeError::NotSwap);
            }
            decode_v2_swap(market, tx, &in_root)
        }
        RouterVersion::V1 => {
            if op != OP_STONFI_SWAP_V1 {
                return Err(DecodeError::NotSwap);
            }
            decode_v1_swap(market, tx, &in_root)
        }
    }
}

/// Decode one parsed TL-B pool transaction directly from its raw BOC bytes
/// without a hex or [`RawTonTransaction`] roundtrip.
///
/// Bit-exact parity with `decode_swap_transaction(market, &tlb_tx_to_raw(tx))`
/// is preserved for all validation, payout matching, direction/min-out/dust
/// checks, price/volume math, and returned error variants.
pub fn decode_swap_tlb_transaction(
    market: &OhlcvPoolConfig,
    tx: &ParsedTlbTransaction,
) -> Result<DecodedSwap, DecodeError> {
    let in_msg = validate_tlb_envelope(tx)?;
    if in_msg.body_boc.is_empty() {
        return Err(DecodeError::MissingBody);
    }
    let in_root = decode_boc_root_tlb(&in_msg.body_boc)?;
    let op = in_root.root_opcode()?;
    match market.router_version {
        RouterVersion::V2 => {
            if op != OP_STONFI_SWAP_V2 {
                return Err(DecodeError::NotSwap);
            }
            decode_v2_swap_tlb(market, tx, &in_root)
        }
        RouterVersion::V1 => {
            if op != OP_STONFI_SWAP_V1 {
                return Err(DecodeError::NotSwap);
            }
            decode_v1_swap_tlb(market, tx, &in_root)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_reader_rejects_truncated_body() {
        let cell = Cell::new(&[0b1010_0000], 3, vec![]).unwrap();
        let mut r = BitReader::new(&cell);
        assert_eq!(r.read_uint(3).unwrap(), 0b101);
        assert!(matches!(
            r.read_uint(2),
            Err(DecodeError::MalformedBody("body truncated"))
        ));
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(DecodeError::NotSwap.code(), "not_swap");
        assert_eq!(
            DecodeError::NonSuccessExitCode {
                exit_code: 0x3960_3190
            }
            .code(),
            "non_success_exit_code"
        );
        assert!(DecodeError::Bounced.to_string().contains("bounced"));
    }

    #[test]
    fn expected_opcodes_match_live_stonfi_constants() {
        assert_eq!(OP_STONFI_SWAP_V1, 0x2593_8561);
        assert_eq!(OP_STONFI_PAYMENT_REQUEST_V1, 0xf93b_b43f);
        assert_eq!(OP_STONFI_SWAP_V2, 0x6664_de2a);
        assert_eq!(OP_STONFI_PAY_TO_V2, 0x657b_54f5);
        assert_eq!(OP_STONFI_PAY_VAULT_V2, 0x6338_1632);
        assert_eq!(STONFI_SUCCESS_EXIT_CODE, 0xc643_70e5);
    }

    fn four_ref_dag_bomb_boc(depth: usize) -> Vec<u8> {
        let cells_num = depth + 1;
        let total_cell_size = depth * 6 + 2;
        let mut out = Vec::with_capacity(11 + total_cell_size);
        out.extend_from_slice(&0xb5ee9c72u32.to_be_bytes());
        out.push(0x01);
        out.push(0x01);
        out.push(cells_num as u8);
        out.push(1);
        out.push(0);
        out.push(total_cell_size as u8);
        out.push(0);
        for i in 0..depth {
            out.push(4);
            out.push(0);
            for _ in 0..4 {
                out.push((i + 1) as u8);
            }
        }
        out.push(0);
        out.push(0);
        out
    }

    #[test]
    fn decode_swap_transaction_rejects_dag_bomb_bocs_fast() {
        let market = crate::pools::pool_by_market_id(0).unwrap();
        for (depth, expected_len) in [(10usize, 73usize), (12, 85)] {
            let bomb = four_ref_dag_bomb_boc(depth);
            assert_eq!(bomb.len(), expected_len);
            let tx = RawTonTransaction {
                hash: "ab".repeat(32),
                lt: 1,
                utime: 1_700_000_000,
                success: Some(true),
                aborted: Some(false),
                compute_phase: Some(RawComputePhase {
                    skipped: Some(false),
                    success: Some(true),
                    exit_code: Some(0),
                }),
                action_phase: Some(RawActionPhase {
                    success: Some(true),
                    result_code: Some(0),
                    skipped_actions: Some(0),
                    total_actions: None,
                }),
                in_msg: Some(RawTonMessage {
                    msg_type: Some("int_msg".to_string()),
                    bounced: Some(false),
                    op_code: None,
                    raw_body: Some(hex::encode(&bomb)),
                }),
                out_msgs: vec![],
                ..Default::default()
            };
            let start = std::time::Instant::now();
            let err = decode_swap_transaction(&market, &tx).unwrap_err();
            let elapsed = start.elapsed();
            match err {
                DecodeError::InvalidBoc(msg) => assert!(
                    msg.contains("boc expanded cell graph exceeds limit"),
                    "{msg}"
                ),
                other => panic!("unexpected decode error: {other:?}"),
            }
            assert!(elapsed < std::time::Duration::from_millis(10), "{elapsed:?}");
        }
    }

    use crate::adnl_fetcher::tlb_tx_to_raw;
    use crate::test_fixtures as common;
    use aegis_core::ton::cell::CellBuilder;
    use aegis_core::ton::tlb_tx::{
        ParsedTlbActionPhase, ParsedTlbComputePhase, ParsedTlbMessage, ParsedTlbTransaction,
    };

    fn decoded_tlb_tx(
        hash: [u8; 32],
        lt: u64,
        utime: u64,
        in_body: Vec<u8>,
        out_bodies: Vec<Vec<u8>>,
    ) -> ParsedTlbTransaction {
        ParsedTlbTransaction {
            hash,
            account_addr: [0xAB; 32],
            lt,
            prev_trans_hash: [0xCD; 32],
            prev_trans_lt: lt.saturating_sub(1),
            utime,
            outmsg_cnt: out_bodies.len() as u16,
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
                total_actions: out_bodies.len() as u64,
            }),
            success: true,
            in_msg: Some(ParsedTlbMessage {
                msg_type: "int_msg",
                bounced: false,
                src: None,
                dest: None,
                created_lt: 1,
                body_boc: in_body,
            }),
            out_msgs: out_bodies
                .into_iter()
                .enumerate()
                .map(|(i, body_boc)| ParsedTlbMessage {
                    msg_type: "int_msg",
                    bounced: false,
                    src: None,
                    dest: None,
                    created_lt: 2 + i as u64,
                    body_boc,
                })
                .collect(),
        }
    }

    fn fixture_tlb_tx(
        hash_hex: &str,
        lt: u64,
        utime: u64,
        in_raw: &str,
        out_raws: &[&str],
    ) -> ParsedTlbTransaction {
        let mut hash = [0u8; 32];
        let decoded_hash = hex::decode(hash_hex).unwrap();
        hash.copy_from_slice(&decoded_hash);
        decoded_tlb_tx(
            hash,
            lt,
            utime,
            hex::decode(in_raw).unwrap(),
            out_raws
                .iter()
                .map(|raw| hex::decode(raw).unwrap())
                .collect(),
        )
    }

    fn assert_decode_parity(
        market: &OhlcvPoolConfig,
        tx: &ParsedTlbTransaction,
    ) -> Result<DecodedSwap, DecodeError> {
        let raw = tlb_tx_to_raw(tx);
        let expected = decode_swap_transaction(market, &raw);
        let actual = decode_swap_tlb_transaction(market, tx);
        match (&actual, &expected) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a, b);
                assert_eq!(a.price.to_bits(), b.price.to_bits());
                assert_eq!(a.volume_quote.to_bits(), b.volume_quote.to_bits());
            }
            (Err(a), Err(b)) => assert_eq!(a, b),
            _ => panic!("decode mismatch: tlb={actual:?}, raw={expected:?}"),
        }
        actual
    }

    fn synthetic_v2_tx(
        query_id: u64,
        left_amount: u128,
        right_amount: u128,
        min_out: u128,
        pay_amount0_out: u128,
        pay_amount1_out: u128,
    ) -> ParsedTlbTransaction {
        let swap_body = {
            let mut b = CellBuilder::new();
            b.store_coins(min_out).unwrap();
            b.build().unwrap()
        };
        let dex_payload = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(0, 32).unwrap(); // transferred_op
            b.store_uint_u64(0, 2).unwrap(); // token_wallet1 addr_none
            b.store_uint_u64(0, 2).unwrap(); // refund_address
            b.store_uint_u64(0, 2).unwrap(); // excesses_address
            b.store_uint_u64(0, 64).unwrap(); // tx_deadline
            b.store_ref(swap_body).unwrap();
            b.build().unwrap()
        };
        let swap_root = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_STONFI_SWAP_V2 as u64, 32).unwrap();
            b.store_uint_u64(query_id, 64).unwrap();
            b.store_uint_u64(0, 2).unwrap(); // from_user addr_none
            b.store_coins(left_amount).unwrap();
            b.store_coins(right_amount).unwrap();
            b.store_ref(dex_payload).unwrap();
            b.build().unwrap()
        };
        let additional_info = {
            let mut b = CellBuilder::new();
            b.store_coins(0).unwrap(); // fwd_ton_amount
            b.store_coins(pay_amount0_out).unwrap();
            b.store_uint_u64(0, 2).unwrap(); // token0_address
            b.store_coins(pay_amount1_out).unwrap();
            b.store_uint_u64(0, 2).unwrap(); // token1_address
            b.build().unwrap()
        };
        let pay_to = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_STONFI_PAY_TO_V2 as u64, 32).unwrap();
            b.store_uint_u64(query_id, 64).unwrap();
            b.store_uint_u64(0, 2).unwrap(); // to_address
            b.store_uint_u64(0, 2).unwrap(); // excesses_address
            b.store_uint_u64(0, 2).unwrap(); // original_caller
            b.store_uint_u64(STONFI_SUCCESS_EXIT_CODE as u64, 32).unwrap();
            b.store_bit(false).unwrap(); // has_custom_payload
            b.store_ref(additional_info).unwrap();
            b.build().unwrap()
        };
        decoded_tlb_tx(
            [0x42; 32],
            123,
            1_700_000_000,
            swap_root.to_boc(),
            vec![pay_to.to_boc()],
        )
    }

    fn synthetic_v1_tx(
        query_id: u64,
        jetton_amount: u128,
        min_out: u128,
        amount0_out: u128,
        amount1_out: u128,
    ) -> ParsedTlbTransaction {
        let addrs = {
            let mut b = CellBuilder::new();
            // recipient + referral addr_none entries in the addrs ref cell.
            b.store_uint_u64(0, 4).unwrap();
            b.build().unwrap()
        };
        let swap_root = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_STONFI_SWAP_V1 as u64, 32).unwrap();
            b.store_uint_u64(query_id, 64).unwrap();
            b.store_uint_u64(0, 2).unwrap(); // to_address
            b.store_uint_u64(0, 2).unwrap(); // sender_address
            b.store_coins(jetton_amount).unwrap();
            b.store_coins(min_out).unwrap();
            b.store_bit(true).unwrap(); // has_ref_address
            b.store_ref(addrs).unwrap();
            b.build().unwrap()
        };
        let payment = {
            let value = {
                let mut b = CellBuilder::new();
                b.store_coins(amount0_out).unwrap();
                b.store_uint_u64(0, 2).unwrap(); // token0_address
                b.store_coins(amount1_out).unwrap();
                b.store_uint_u64(0, 2).unwrap(); // token1_address
                b.build().unwrap()
            };
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_STONFI_PAYMENT_REQUEST_V1 as u64, 32)
                .unwrap();
            b.store_uint_u64(query_id, 64).unwrap();
            b.store_uint_u64(0, 2).unwrap(); // owner
            b.store_uint_u64(STONFI_SUCCESS_EXIT_CODE as u64, 32).unwrap();
            b.store_bit(amount1_out > 0).unwrap(); // is_right
            b.store_ref(value).unwrap();
            b.build().unwrap()
        };
        decoded_tlb_tx(
            [0x43; 32],
            456,
            1_700_000_001,
            swap_root.to_boc(),
            vec![payment.to_boc()],
        )
    }

    #[test]
    fn decode_boc_root_bytes_matches_hex_decoder() {
        let cell = CellBuilder::new()
            .store_uint_u64(0x1234_5678, 32)
            .unwrap()
            .build()
            .unwrap();
        let boc = cell.to_boc();
        let from_bytes = decode_boc_root_bytes(&boc).unwrap();
        let from_hex = decode_boc_root(&hex::encode(&boc)).unwrap();
        let from_prefixed =
            decode_boc_root(&format!(" 0x{} \n", hex::encode(&boc).to_uppercase())).unwrap();
        assert_eq!(from_bytes.hash(), cell.hash());
        assert_eq!(from_hex.hash(), cell.hash());
        assert_eq!(from_prefixed.hash(), cell.hash());
        assert_eq!(
            decode_boc_root_bytes(&[0xde, 0xad]).unwrap_err(),
            decode_boc_root("dead").unwrap_err()
        );
        assert_eq!(decode_boc_root("").unwrap_err(), DecodeError::MissingBody);
        assert_eq!(
            decode_boc_root("zz").unwrap_err(),
            DecodeError::InvalidBodyHex
        );
    }

    #[test]
    fn decode_swap_tlb_transaction_matches_live_v1_and_v2_fixture_parity() {
        let market0 = crate::pools::pool_by_market_id(0).unwrap();
        let market4 = crate::pools::pool_by_market_id(4).unwrap();

        let cases: Vec<(&OhlcvPoolConfig, ParsedTlbTransaction)> = vec![
            (
                &market0,
                fixture_tlb_tx(
                    common::V2_BUY_GRAM_TX_HASH,
                    common::V2_BUY_GRAM_LT,
                    common::V2_BUY_GRAM_UTIME,
                    common::V2_BUY_GRAM_IN_RAW,
                    &[common::V2_BUY_GRAM_PAY_TO_RAW],
                ),
            ),
            (
                &market0,
                fixture_tlb_tx(
                    common::V2_SELL_GRAM_TX_HASH,
                    common::V2_SELL_GRAM_LT,
                    common::V2_SELL_GRAM_UTIME,
                    common::V2_SELL_GRAM_IN_RAW,
                    &[common::V2_SELL_GRAM_PAY_TO_RAW],
                ),
            ),
            (
                &market0,
                fixture_tlb_tx(
                    common::V2_CUSTOM_PAYLOAD_TX_HASH,
                    common::V2_CUSTOM_PAYLOAD_LT,
                    common::V2_CUSTOM_PAYLOAD_UTIME,
                    common::V2_CUSTOM_PAYLOAD_IN_RAW,
                    &[common::V2_CUSTOM_PAYLOAD_PAY_TO_RAW],
                ),
            ),
            (
                &market4,
                fixture_tlb_tx(
                    common::V1_BUY_STON_TX_HASH,
                    common::V1_BUY_STON_LT,
                    common::V1_BUY_STON_UTIME,
                    common::V1_BUY_STON_IN_RAW,
                    &[common::V1_BUY_STON_PAYMENT_REQUEST_RAW],
                ),
            ),
            (
                &market4,
                fixture_tlb_tx(
                    common::V1_SELL_STON_TX_HASH,
                    common::V1_SELL_STON_LT,
                    common::V1_SELL_STON_UTIME,
                    common::V1_SELL_STON_IN_RAW,
                    &[common::V1_SELL_STON_PAYMENT_REQUEST_RAW],
                ),
            ),
            (
                &market4,
                fixture_tlb_tx(
                    common::V1_SELL_STON_REFERRAL_TX_HASH,
                    common::V1_SELL_STON_REFERRAL_LT,
                    common::V1_SELL_STON_REFERRAL_UTIME,
                    common::V1_SELL_STON_REFERRAL_IN_RAW,
                    &[
                        common::V1_SELL_STON_REFERRAL_PAYMENT_0_RAW,
                        common::V1_SELL_STON_REFERRAL_PAYMENT_1_RAW,
                    ],
                ),
            ),
        ];
        for (market, tx) in cases {
            let swap = assert_decode_parity(market, &tx).expect("fixture swap should decode");
            assert_eq!(swap.tx_hash, hex::encode(tx.hash));
        }

        // Zero hash still encodes to 64 hex chars, matching raw decoder parity.
        let mut zero_hash = fixture_tlb_tx(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        zero_hash.hash = [0u8; 32];
        let swap = assert_decode_parity(&market0, &zero_hash).unwrap();
        assert_eq!(swap.tx_hash, "00".repeat(32));
    }

    #[test]
    fn decode_swap_tlb_transaction_matches_refund_non_success_parity() {
        let market0 = crate::pools::pool_by_market_id(0).unwrap();
        let market4 = crate::pools::pool_by_market_id(4).unwrap();

        let v2_refund = fixture_tlb_tx(
            common::V2_REFUND_GRAM_TX_HASH,
            common::V2_REFUND_GRAM_LT,
            common::V2_REFUND_GRAM_UTIME,
            common::V2_REFUND_GRAM_IN_RAW,
            &[common::V2_REFUND_GRAM_PAY_TO_RAW],
        );
        assert_eq!(
            assert_decode_parity(&market0, &v2_refund),
            Err(DecodeError::NonSuccessExitCode {
                exit_code: 0x3960_3190
            })
        );

        let v1_refund = fixture_tlb_tx(
            common::V1_REFUND_STON_TX_HASH,
            common::V1_REFUND_STON_LT,
            common::V1_REFUND_STON_UTIME,
            common::V1_REFUND_STON_IN_RAW,
            &[common::V1_REFUND_STON_PAYMENT_REQUEST_RAW],
        );
        assert_eq!(
            assert_decode_parity(&market4, &v1_refund),
            Err(DecodeError::NonSuccessExitCode {
                exit_code: 0x5ffe_1295
            })
        );
    }

    #[test]
    fn decode_swap_tlb_transaction_matches_non_swap_parity() {
        let market0 = crate::pools::pool_by_market_id(0).unwrap();
        let market4 = crate::pools::pool_by_market_id(4).unwrap();

        let non_swap_v2 = decoded_tlb_tx(
            [0x11; 32],
            10,
            1_700_000_000,
            hex::decode(common::V2_BUY_GRAM_PAY_TO_RAW).unwrap(),
            vec![],
        );
        assert_eq!(
            assert_decode_parity(&market0, &non_swap_v2),
            Err(DecodeError::NotSwap)
        );

        let non_swap_v1 = decoded_tlb_tx(
            [0x12; 32],
            11,
            1_700_000_000,
            hex::decode(common::V1_BUY_STON_PAYMENT_REQUEST_RAW).unwrap(),
            vec![],
        );
        assert_eq!(
            assert_decode_parity(&market4, &non_swap_v1),
            Err(DecodeError::NotSwap)
        );

        let v1_body_on_v2_market = fixture_tlb_tx(
            common::V1_BUY_STON_TX_HASH,
            common::V1_BUY_STON_LT,
            common::V1_BUY_STON_UTIME,
            common::V1_BUY_STON_IN_RAW,
            &[common::V1_BUY_STON_PAYMENT_REQUEST_RAW],
        );
        assert_eq!(
            assert_decode_parity(&market0, &v1_body_on_v2_market),
            Err(DecodeError::NotSwap)
        );

        let v2_body_on_v1_market = fixture_tlb_tx(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        assert_eq!(
            assert_decode_parity(&market4, &v2_body_on_v1_market),
            Err(DecodeError::NotSwap)
        );
    }

    #[test]
    fn decode_swap_tlb_transaction_matches_envelope_failure_parity() {
        let market = crate::pools::pool_by_market_id(0).unwrap();
        let base = fixture_tlb_tx(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );

        let mut failed = base.clone();
        failed.success = false;
        assert_eq!(
            assert_decode_parity(&market, &failed),
            Err(DecodeError::FailedTransaction)
        );

        let mut aborted = base.clone();
        aborted.aborted = true;
        assert_eq!(
            assert_decode_parity(&market, &aborted),
            Err(DecodeError::Aborted)
        );

        let mut bounced = base.clone();
        bounced.in_msg.as_mut().unwrap().bounced = true;
        assert_eq!(
            assert_decode_parity(&market, &bounced),
            Err(DecodeError::Bounced)
        );

        let mut no_in_msg = base.clone();
        no_in_msg.in_msg = None;
        assert_eq!(
            assert_decode_parity(&market, &no_in_msg),
            Err(DecodeError::MissingInMsg)
        );

        let mut non_internal = base.clone();
        non_internal.in_msg.as_mut().unwrap().msg_type = "ext_in_msg";
        assert_eq!(
            assert_decode_parity(&market, &non_internal),
            Err(DecodeError::MalformedBody(
                "in_msg is not an internal message"
            ))
        );

        let mut no_compute = base.clone();
        no_compute.compute_phase = None;
        assert_eq!(
            assert_decode_parity(&market, &no_compute),
            Err(DecodeError::ComputePhaseFailed)
        );

        let mut compute_exit = base.clone();
        compute_exit.compute_phase.as_mut().unwrap().exit_code = Some(1);
        assert_eq!(
            assert_decode_parity(&market, &compute_exit),
            Err(DecodeError::ComputePhaseFailed)
        );

        let mut compute_skipped = base.clone();
        compute_skipped.compute_phase.as_mut().unwrap().skipped = true;
        assert_eq!(
            assert_decode_parity(&market, &compute_skipped),
            Err(DecodeError::ComputePhaseFailed)
        );

        let mut no_action = base.clone();
        no_action.action_phase = None;
        assert_eq!(
            assert_decode_parity(&market, &no_action),
            Err(DecodeError::ActionPhaseFailed)
        );

        let mut action_result = base.clone();
        action_result.action_phase.as_mut().unwrap().result_code = 1;
        assert_eq!(
            assert_decode_parity(&market, &action_result),
            Err(DecodeError::ActionPhaseFailed)
        );

        let mut action_skipped = base.clone();
        action_skipped.action_phase.as_mut().unwrap().skipped_actions = 1;
        assert_eq!(
            assert_decode_parity(&market, &action_skipped),
            Err(DecodeError::ActionPhaseFailed)
        );

        let market4 = crate::pools::pool_by_market_id(4).unwrap();
        let base_v1 = fixture_tlb_tx(
            common::V1_BUY_STON_TX_HASH,
            common::V1_BUY_STON_LT,
            common::V1_BUY_STON_UTIME,
            common::V1_BUY_STON_IN_RAW,
            &[common::V1_BUY_STON_PAYMENT_REQUEST_RAW],
        );
        let mut v1_failed = base_v1.clone();
        v1_failed.success = false;
        assert_eq!(
            assert_decode_parity(&market4, &v1_failed),
            Err(DecodeError::FailedTransaction)
        );
        let mut v1_bounced = base_v1;
        v1_bounced.in_msg.as_mut().unwrap().bounced = true;
        assert_eq!(
            assert_decode_parity(&market4, &v1_bounced),
            Err(DecodeError::Bounced)
        );
    }

    #[test]
    fn decode_swap_tlb_transaction_matches_dust_and_below_min_out_parity() {
        let market0 = crate::pools::pool_by_market_id(0).unwrap();
        let market4 = crate::pools::pool_by_market_id(4).unwrap();

        let v2_dust = synthetic_v2_tx(7, 500, 0, 0, 0, 500);
        assert_eq!(
            assert_decode_parity(&market0, &v2_dust),
            Err(DecodeError::Dust)
        );

        let v2_below = synthetic_v2_tx(8, 500_000, 0, 1_000_000_000, 0, 500_000_000);
        assert_eq!(
            assert_decode_parity(&market0, &v2_below),
            Err(DecodeError::BelowMinOut {
                min_out: 1_000_000_000,
                output: 500_000_000,
            })
        );

        let v1_dust = synthetic_v1_tx(9, 500, 0, 0, 500);
        assert_eq!(
            assert_decode_parity(&market4, &v1_dust),
            Err(DecodeError::Dust)
        );

        let v1_below = synthetic_v1_tx(10, 100_000_000, 50_000_000, 0, 40_000_000);
        assert_eq!(
            assert_decode_parity(&market4, &v1_below),
            Err(DecodeError::BelowMinOut {
                min_out: 50_000_000,
                output: 40_000_000,
            })
        );
    }

    #[test]
    fn decode_swap_tlb_transaction_matches_missing_and_malformed_body_parity() {
        let market0 = crate::pools::pool_by_market_id(0).unwrap();
        let market4 = crate::pools::pool_by_market_id(4).unwrap();

        let missing_body = decoded_tlb_tx([0x21; 32], 100, 1_700_000_000, Vec::new(), vec![]);
        assert_eq!(
            assert_decode_parity(&market0, &missing_body),
            Err(DecodeError::MissingBody)
        );

        let malformed_boc =
            decoded_tlb_tx([0x22; 32], 100, 1_700_000_000, vec![0xde, 0xad], vec![]);
        assert_eq!(
            assert_decode_parity(&market0, &malformed_boc),
            Err(DecodeError::InvalidBoc(
                "protocol error: BOC too short".to_string()
            ))
        );

        let short_root = CellBuilder::new()
            .store_uint_u64(0, 8)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let truncated_tlb = decoded_tlb_tx([0x23; 32], 100, 1_700_000_000, short_root, vec![]);
        assert_eq!(
            assert_decode_parity(&market0, &truncated_tlb),
            Err(DecodeError::MalformedBody("body truncated"))
        );

        let dag_bomb_tx = decoded_tlb_tx(
            [0x24; 32],
            100,
            1_700_000_000,
            four_ref_dag_bomb_boc(10),
            vec![],
        );
        match assert_decode_parity(&market0, &dag_bomb_tx) {
            Err(DecodeError::InvalidBoc(msg)) => {
                assert!(msg.contains("boc expanded cell graph exceeds limit"), "{msg}")
            }
            other => panic!("unexpected DAG bomb result: {other:?}"),
        }

        // Valid v2 swap body with a malformed pay-to (missing additional_info ref).
        let swap_body = {
            let mut b = CellBuilder::new();
            b.store_coins(0).unwrap();
            b.build().unwrap()
        };
        let dex_payload = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(0, 32).unwrap();
            b.store_uint_u64(0, 2).unwrap();
            b.store_uint_u64(0, 2).unwrap();
            b.store_uint_u64(0, 2).unwrap();
            b.store_uint_u64(0, 64).unwrap();
            b.store_ref(swap_body).unwrap();
            b.build().unwrap()
        };
        let swap_root = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_STONFI_SWAP_V2 as u64, 32).unwrap();
            b.store_uint_u64(77, 64).unwrap();
            b.store_uint_u64(0, 2).unwrap();
            b.store_coins(1_000_000).unwrap();
            b.store_coins(0).unwrap();
            b.store_ref(dex_payload).unwrap();
            b.build().unwrap()
        };
        let bad_pay_to = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_STONFI_PAY_TO_V2 as u64, 32).unwrap();
            b.store_uint_u64(77, 64).unwrap();
            b.store_uint_u64(0, 2).unwrap();
            b.store_uint_u64(0, 2).unwrap();
            b.store_uint_u64(0, 2).unwrap();
            b.store_uint_u64(STONFI_SUCCESS_EXIT_CODE as u64, 32).unwrap();
            b.store_bit(false).unwrap(); // has_custom_payload, no refs
            b.build().unwrap()
        };
        let malformed_pay = decoded_tlb_tx(
            [0x25; 32],
            100,
            1_700_000_000,
            swap_root.to_boc(),
            vec![bad_pay_to.to_boc()],
        );
        assert_eq!(
            assert_decode_parity(&market0, &malformed_pay),
            Err(DecodeError::MalformedBody(
                "missing v2 additional_info ref"
            ))
        );

        // Missing and duplicate payout outputs remain parity-identical.
        let v2_missing_payout = decoded_tlb_tx(
            [0x26; 32],
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            hex::decode(common::V2_BUY_GRAM_IN_RAW).unwrap(),
            vec![],
        );
        assert_eq!(
            assert_decode_parity(&market0, &v2_missing_payout),
            Err(DecodeError::MissingPaymentOut)
        );
        let v1_missing_payout = decoded_tlb_tx(
            [0x27; 32],
            common::V1_BUY_STON_LT,
            common::V1_BUY_STON_UTIME,
            hex::decode(common::V1_BUY_STON_IN_RAW).unwrap(),
            vec![],
        );
        assert_eq!(
            assert_decode_parity(&market4, &v1_missing_payout),
            Err(DecodeError::MissingPaymentOut)
        );

        let v2_duplicate_payout = decoded_tlb_tx(
            [0x28; 32],
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            hex::decode(common::V2_BUY_GRAM_IN_RAW).unwrap(),
            vec![
                hex::decode(common::V2_BUY_GRAM_PAY_TO_RAW).unwrap(),
                hex::decode(common::V2_BUY_GRAM_PAY_TO_RAW).unwrap(),
            ],
        );
        assert_eq!(
            assert_decode_parity(&market0, &v2_duplicate_payout),
            Err(DecodeError::MultiplePaymentOuts)
        );
        let v1_duplicate_payout = decoded_tlb_tx(
            [0x29; 32],
            common::V1_BUY_STON_LT,
            common::V1_BUY_STON_UTIME,
            hex::decode(common::V1_BUY_STON_IN_RAW).unwrap(),
            vec![
                hex::decode(common::V1_BUY_STON_PAYMENT_REQUEST_RAW).unwrap(),
                hex::decode(common::V1_BUY_STON_PAYMENT_REQUEST_RAW).unwrap(),
            ],
        );
        assert_eq!(
            assert_decode_parity(&market4, &v1_duplicate_payout),
            Err(DecodeError::MultiplePaymentOuts)
        );

        // Empty and undecodable out bodies are skipped identically before the
        // valid payout is located.
        let v2_extra_invalid_outs = decoded_tlb_tx(
            [0x2A; 32],
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            hex::decode(common::V2_BUY_GRAM_IN_RAW).unwrap(),
            vec![
                Vec::new(),
                vec![0xde, 0xad],
                hex::decode(common::V2_BUY_GRAM_PAY_TO_RAW).unwrap(),
            ],
        );
        assert!(assert_decode_parity(&market0, &v2_extra_invalid_outs).is_ok());
    }

    #[test]
    fn raw_envelope_requires_explicit_success_and_swap_hash_is_strict_64_hex() {
        let market = crate::pools::pool_by_market_id(0).unwrap();
        let base = RawTonTransaction {
            hash: "AB".repeat(32),
            lt: 1,
            utime: 1_700_000_000,
            success: Some(true),
            aborted: Some(false),
            compute_phase: Some(RawComputePhase {
                skipped: Some(false),
                success: Some(true),
                exit_code: Some(0),
            }),
            action_phase: Some(RawActionPhase {
                success: Some(true),
                result_code: Some(0),
                skipped_actions: Some(0),
                total_actions: Some(0),
            }),
            in_msg: Some(RawTonMessage {
                msg_type: Some("int_msg".to_string()),
                bounced: Some(false),
                op_code: None,
                raw_body: None,
            }),
            out_msgs: vec![],
            ..Default::default()
        };
        assert!(validate_envelope(&base).is_ok());
        let math = || SwapMath {
            base_units: 1,
            quote_units: 1,
            price: 1.0,
            volume_quote: 1.0,
            is_buy: false,
        };
        let decoded = finish_decoded_swap_raw(&market, &base, math()).unwrap();
        assert_eq!(decoded.tx_hash, "ab".repeat(32));

        let mut missing_compute_success = base.clone();
        missing_compute_success.compute_phase.as_mut().unwrap().success = None;
        assert_eq!(
            validate_envelope(&missing_compute_success),
            Err(DecodeError::ComputePhaseFailed)
        );
        let mut false_compute_success = base.clone();
        false_compute_success.compute_phase.as_mut().unwrap().success = Some(false);
        assert_eq!(
            validate_envelope(&false_compute_success),
            Err(DecodeError::ComputePhaseFailed)
        );
        let mut missing_action_success = base.clone();
        missing_action_success.action_phase.as_mut().unwrap().success = None;
        assert_eq!(
            validate_envelope(&missing_action_success),
            Err(DecodeError::ActionPhaseFailed)
        );
        let mut false_action_success = base.clone();
        false_action_success.action_phase.as_mut().unwrap().success = Some(false);
        assert_eq!(
            validate_envelope(&false_action_success),
            Err(DecodeError::ActionPhaseFailed)
        );

        for bad in [
            String::new(),
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
            "ab".repeat(31) + "g0",
            format!("{}\n{}", "a".repeat(31), "b".repeat(32)),
        ] {
            let mut tx = base.clone();
            tx.hash = bad.clone();
            assert_eq!(
                finish_decoded_swap_raw(&market, &tx, math()),
                Err(DecodeError::InvalidHash),
                "{bad:?}"
            );
        }
        let mut padded = base.clone();
        padded.hash = format!("  {}  ", "AB".repeat(32));
        let decoded = finish_decoded_swap_raw(&market, &padded, math()).unwrap();
        assert_eq!(decoded.tx_hash, "ab".repeat(32));
    }

    #[test]
    fn v1_swap_validates_addrs_ref_and_selects_matching_query_id_payment() {
        let market4 = crate::pools::pool_by_market_id(4).unwrap();
        let build_swap_body = |query_id: u64, has_ref_address: bool, add_addrs_ref: bool| {
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_STONFI_SWAP_V1 as u64, 32).unwrap();
            b.store_uint_u64(query_id, 64).unwrap();
            b.store_uint_u64(0, 2).unwrap(); // to_address
            b.store_uint_u64(0, 2).unwrap(); // sender_address
            b.store_coins(60_000_000_000).unwrap(); // jetton_amount
            b.store_coins(23_000_000_000).unwrap(); // min_out
            b.store_bit(has_ref_address).unwrap();
            if add_addrs_ref {
                let mut addrs = CellBuilder::new();
                addrs.store_uint_u64(0, 4).unwrap(); // two addr_none entries
                b.store_ref(addrs.build().unwrap()).unwrap();
            }
            b.build().unwrap().to_boc()
        };
        let build_payment = |query_id: u64, amount1_out: u128| {
            let value = {
                let mut b = CellBuilder::new();
                b.store_coins(0).unwrap();
                b.store_uint_u64(0, 2).unwrap(); // token0_address
                b.store_coins(amount1_out).unwrap();
                b.store_uint_u64(0, 2).unwrap(); // token1_address
                b.build().unwrap()
            };
            let mut b = CellBuilder::new();
            b.store_uint_u64(OP_STONFI_PAYMENT_REQUEST_V1 as u64, 32)
                .unwrap();
            b.store_uint_u64(query_id, 64).unwrap();
            b.store_uint_u64(0, 2).unwrap(); // owner
            b.store_uint_u64(STONFI_SUCCESS_EXIT_CODE as u64, 32)
                .unwrap();
            b.store_bit(false).unwrap(); // is_right
            b.store_ref(value).unwrap();
            b.build().unwrap().to_boc()
        };

        // has_ref_address=true requires the addrs ref; detached synthetic shape
        // with has_ref_address=false remains decodable (benchmark compatibility).
        let missing_addrs = decoded_tlb_tx(
            [0x51; 32],
            501,
            1_700_000_001,
            build_swap_body(77, true, false),
            vec![build_payment(77, 23_753_767_258)],
        );
        assert_eq!(
            assert_decode_parity(&market4, &missing_addrs),
            Err(DecodeError::MalformedBody("missing v1 addrs ref"))
        );
        let legacy_shape = decoded_tlb_tx(
            [0x52; 32],
            502,
            1_700_000_001,
            build_swap_body(77, false, false),
            vec![build_payment(77, 23_753_767_258)],
        );
        assert!(assert_decode_parity(&market4, &legacy_shape).is_ok());

        // Mixed referral/payout outputs with different query_ids select the
        // unique success request matching this swap's query_id.
        let mixed = decoded_tlb_tx(
            [0x53; 32],
            503,
            1_700_000_001,
            build_swap_body(77, true, true),
            vec![
                build_payment(88, 999_999_999_999),
                build_payment(77, 23_753_767_258),
            ],
        );
        let swap = assert_decode_parity(&market4, &mixed).unwrap();
        assert_eq!(swap.quote_units, 23_753_767_258);
        assert!(!swap.is_buy);

        // No matching query_id payment still fails closed.
        let mismatched_only = decoded_tlb_tx(
            [0x54; 32],
            504,
            1_700_000_001,
            build_swap_body(77, true, true),
            vec![build_payment(88, 999_999_999_999)],
        );
        assert_eq!(
            assert_decode_parity(&market4, &mismatched_only),
            Err(DecodeError::MalformedBody(
                "v1 payment query_id mismatches swap"
            ))
        );
    }
}
