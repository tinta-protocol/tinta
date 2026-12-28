//! Binary TL codec for TON ADNL and liteserver wire messages.
//!
//! The codec is strictly bounds-checked and panic-free for untrusted input. All
//! lengths are validated before any allocation, padding bytes must be zero, and
//! every decoded message must be fully consumed.

use std::fmt;

use crate::error::{CoreError, CoreResult};

/// Maximum accepted length of a TL `bytes` / `string` payload.
pub const MAX_TL_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted element count of a TL vector.
pub const MAX_TL_VECTOR_LEN: usize = 4096;
/// Maximum number of Unicode scalar values retained in a decoded liteServer error message.
const MAX_RETAINED_LITE_ERROR_CHARS: usize = 1024;
/// Maximum number of Unicode scalar values emitted when displaying an error message.
pub const MAX_LITE_ERROR_MESSAGE_CHARS: usize = 256;

/// Replace control characters in `msg` with spaces and truncate to at most
/// `max_chars` Unicode scalar values.
pub fn sanitize_error_message(msg: &str, max_chars: usize) -> String {
    msg.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect()
}

// ---------------------------------------------------------------------------
// TL constructor IDs (CRC32 of the canonical TL declaration without parens)
// ---------------------------------------------------------------------------

pub const TL_BOOL_TRUE: u32 = 0x9972_75b5;
pub const TL_BOOL_FALSE: u32 = 0xbc79_9737;
pub const TL_PUB_ED25519: u32 = 0x4813_b4c6;
pub const TL_TCP_PING: u32 = 0x4d08_2b9a;
pub const TL_TCP_PONG: u32 = 0xdc69_fb03;
pub const TL_ADNL_MESSAGE_QUERY: u32 = 0xb48b_f97a;
pub const TL_ADNL_MESSAGE_ANSWER: u32 = 0x0fac_8416;
pub const TL_LITESERVER_QUERY: u32 = 0x798c_06df;
pub const TL_LITESERVER_ERROR: u32 = 0xbba9_e148;
pub const TL_LITESERVER_GET_TIME: u32 = 0x16ad_5a34;
pub const TL_LITESERVER_CURRENT_TIME: u32 = 0xe953_000d;
pub const TL_LITESERVER_GET_MASTERCHAIN_INFO: u32 = 0x89b5_e62e;
pub const TL_LITESERVER_MASTERCHAIN_INFO: u32 = 0x8583_2881;
pub const TL_LITESERVER_ACCOUNT_ID: u32 = 0x75a0_e2c5;
pub const TL_LITESERVER_GET_ACCOUNT_STATE: u32 = 0x6b89_0e25;
pub const TL_LITESERVER_ACCOUNT_STATE: u32 = 0x7079_c751;
pub const TL_LITESERVER_GET_TRANSACTIONS: u32 = 0x1c40_e7a1;
pub const TL_LITESERVER_TRANSACTION_LIST: u32 = 0x6f26_c60b;
pub const TL_LITESERVER_SEND_MESSAGE: u32 = 0x690a_d482;
pub const TL_LITESERVER_SEND_MSG_STATUS: u32 = 0x3950_e597;
pub const TL_LITESERVER_RUN_SMC_METHOD: u32 = 0x5cc6_5dd2;
pub const TL_LITESERVER_RUN_METHOD_RESULT: u32 = 0xa39a_616b;
pub const TL_TON_NODE_BLOCK_ID_EXT: u32 = 0x6752_eb78;
pub const TL_TON_NODE_ZERO_STATE_ID_EXT: u32 = 0x1d72_35ae;

const RUN_METHOD_MODE_MASK: u32 = 0x1f;

const BARE_BLOCK_ID_EXT_BYTES: usize = 4 + 8 + 4 + 32 + 32;

// ---------------------------------------------------------------------------
// Shared TL structures
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlockIdExt {
    pub workchain: i32,
    pub shard: i64,
    pub seqno: i32,
    pub root_hash: [u8; 32],
    pub file_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ZeroStateIdExt {
    pub workchain: i32,
    pub root_hash: [u8; 32],
    pub file_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasterchainInfo {
    pub last: BlockIdExt,
    pub state_root_hash: [u8; 32],
    pub init: ZeroStateIdExt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountStateRaw {
    pub id: BlockIdExt,
    pub shardblk: BlockIdExt,
    pub shard_proof: Vec<u8>,
    pub proof: Vec<u8>,
    pub state: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionListRaw {
    pub ids: Vec<BlockIdExt>,
    pub transactions: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunMethodResultRaw {
    pub mode: u32,
    pub id: BlockIdExt,
    pub shardblk: BlockIdExt,
    pub shard_proof: Option<Vec<u8>>,
    pub proof: Option<Vec<u8>>,
    pub state_proof: Option<Vec<u8>>,
    pub init_c7: Option<Vec<u8>>,
    pub lib_extras: Option<Vec<u8>>,
    pub exit_code: i32,
    pub result: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiteServerError {
    pub code: i32,
    pub message: String,
}

impl fmt::Display for LiteServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "liteServer error {}: {}",
            self.code,
            sanitize_error_message(&self.message, MAX_LITE_ERROR_MESSAGE_CHARS)
        )
    }
}

impl std::error::Error for LiteServerError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountId {
    pub workchain: i32,
    pub id: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiteResponse<T> {
    Ok(T),
    ServerError(LiteServerError),
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct TlWriter {
    buf: Vec<u8>,
}

impl TlWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity.min(MAX_TL_BYTES)),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_i32(&mut self, value: i32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_i64(&mut self, value: i64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a 32-byte integer. Accepts either `[u8; 32]` or `&[u8; 32]`.
    ///
    /// For defensive panic-freedom, values shorter than 32 bytes are
    /// zero-padded and longer values are truncated at 32 bytes.
    pub fn write_int256(&mut self, value: impl AsRef<[u8]>) {
        let bytes = value.as_ref();
        let mut out = [0u8; 32];
        let n = bytes.len().min(32);
        out[..n].copy_from_slice(&bytes[..n]);
        self.buf.extend_from_slice(&out);
    }

    pub fn write_bool(&mut self, value: bool) {
        self.write_u32(if value { TL_BOOL_TRUE } else { TL_BOOL_FALSE });
    }

    /// Write a canonical TL byte string with zero padding.
    pub fn write_bytes(&mut self, data: &[u8]) -> CoreResult<()> {
        let len = data.len();
        if len > MAX_TL_BYTES {
            return Err(CoreError::InvalidInput(format!(
                "TL bytes length {len} exceeds maximum {MAX_TL_BYTES}"
            )));
        }
        let header_len = if len <= 253 {
            self.buf.push(len as u8);
            1usize
        } else {
            let l = u32::try_from(len).map_err(|_| {
                CoreError::InvalidInput("TL bytes length does not fit in u32".to_string())
            })?;
            self.buf.push(0xfe);
            self.buf.push((l & 0xff) as u8);
            self.buf.push(((l >> 8) & 0xff) as u8);
            self.buf.push(((l >> 16) & 0xff) as u8);
            4usize
        };
        self.buf.extend_from_slice(data);
        let pad = (4usize - ((header_len + len) % 4)) % 4;
        self.buf.resize(self.buf.len() + pad, 0);
        Ok(())
    }

    /// Write a TL string (UTF-8 bytes framed as a TL `bytes` value).
    pub fn write_string(&mut self, value: &str) -> CoreResult<()> {
        self.write_bytes(value.as_bytes())
    }
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct TlReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> TlReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> CoreResult<&'a [u8]> {
        let avail = self.remaining();
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| CoreError::Protocol("TL reader offset overflow".to_string()))?;
        if n > avail {
            return Err(CoreError::Protocol(format!(
                "truncated TL data: needed {n} byte(s), {avail} remaining"
            )));
        }
        let buf = self.buf;
        let slice = buf
            .get(self.pos..end)
            .ok_or_else(|| CoreError::Protocol("TL reader bounds error".to_string()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> CoreResult<u8> {
        let slice = self.take(1)?;
        Ok(slice[0])
    }

    pub fn read_u32(&mut self) -> CoreResult<u32> {
        let slice = self.take(4)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(slice);
        Ok(u32::from_le_bytes(raw))
    }

    pub fn read_i32(&mut self) -> CoreResult<i32> {
        let slice = self.take(4)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(slice);
        Ok(i32::from_le_bytes(raw))
    }

    pub fn read_u64(&mut self) -> CoreResult<u64> {
        let slice = self.take(8)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(slice);
        Ok(u64::from_le_bytes(raw))
    }

    pub fn read_i64(&mut self) -> CoreResult<i64> {
        let slice = self.take(8)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(slice);
        Ok(i64::from_le_bytes(raw))
    }

    pub fn read_int256(&mut self) -> CoreResult<[u8; 32]> {
        let slice = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub fn read_bool(&mut self) -> CoreResult<bool> {
        match self.read_u32()? {
            TL_BOOL_TRUE => Ok(true),
            TL_BOOL_FALSE => Ok(false),
            other => Err(CoreError::Protocol(format!(
                "invalid TL bool constructor 0x{other:08x}"
            ))),
        }
    }

    /// Validate and consume a canonical TL byte string header + payload +
    /// zero padding without copying the payload. Returns the payload bounds.
    fn skip_bytes_frame(&mut self) -> CoreResult<(usize, usize, usize)> {
        let len_byte = self.read_u8()?;
        let (len, header_len) = if len_byte <= 253 {
            (usize::from(len_byte), 1usize)
        } else if len_byte == 254 {
            let raw = self.take(3)?;
            let len =
                usize::from(raw[0]) | (usize::from(raw[1]) << 8) | (usize::from(raw[2]) << 16);
            if len < 254 {
                return Err(CoreError::Protocol(format!(
                    "non-canonical TL bytes length {len} encoded with 0xfe prefix"
                )));
            }
            (len, 4usize)
        } else {
            return Err(CoreError::Protocol(
                "invalid TL bytes length prefix 0xff".to_string(),
            ));
        };

        if len > MAX_TL_BYTES {
            return Err(CoreError::Protocol(format!(
                "TL bytes length {len} exceeds maximum {MAX_TL_BYTES}"
            )));
        }
        let pad = (4usize - ((header_len + len) % 4)) % 4;
        let total = len
            .checked_add(pad)
            .ok_or_else(|| CoreError::Protocol("TL bytes length overflow".to_string()))?;
        let remaining = self.remaining();
        if total > remaining {
            return Err(CoreError::Protocol(format!(
                "truncated TL bytes: needed {len} byte(s) plus {pad} padding, {remaining} remaining"
            )));
        }
        let data_start = self.pos;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| CoreError::Protocol("TL reader offset overflow".to_string()))?;
        let total_end = data_end
            .checked_add(pad)
            .ok_or_else(|| CoreError::Protocol("TL reader offset overflow".to_string()))?;
        let buf = self.buf;
        let _data = buf
            .get(data_start..data_end)
            .ok_or_else(|| CoreError::Protocol("TL bytes bounds error".to_string()))?;
        let padding = buf
            .get(data_end..total_end)
            .ok_or_else(|| CoreError::Protocol("TL padding bounds error".to_string()))?;
        if padding.iter().any(|&b| b != 0) {
            return Err(CoreError::Protocol(
                "non-zero byte in TL string/bytes padding".to_string(),
            ));
        }
        self.pos = total_end;
        Ok((data_start, data_end, total_end))
    }

    /// Read a canonical TL byte string, rejecting malformed headers, truncation,
    /// oversized payloads and non-zero padding bytes.
    pub fn read_bytes(&mut self) -> CoreResult<Vec<u8>> {
        let (data_start, data_end, total_end) = self.skip_bytes_frame()?;
        let data = self
            .buf
            .get(data_start..data_end)
            .ok_or_else(|| CoreError::Protocol("TL bytes bounds error".to_string()))?
            .to_vec();
        self.pos = total_end;
        Ok(data)
    }

    /// Skip a canonical TL byte string after validating its length prefix,
    /// bounds, maximum size and zero padding without allocating/copying.
    pub fn skip_bytes(&mut self) -> CoreResult<()> {
        let _ = self.skip_bytes_frame()?;
        Ok(())
    }

    pub fn read_string(&mut self) -> CoreResult<String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes)
            .map_err(|_| CoreError::Protocol("invalid UTF-8 in TL string".to_string()))
    }

    /// Reject any trailing bytes after the decoded message.
    pub fn ensure_consumed(&self) -> CoreResult<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CoreError::Protocol(format!(
                "trailing bytes in TL message: {} unread byte(s)",
                self.buf.len() - self.pos
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// Bare (unboxed) field codecs
// ---------------------------------------------------------------------------

fn write_block_id_ext(w: &mut TlWriter, id: &BlockIdExt) {
    w.write_i32(id.workchain);
    w.write_i64(id.shard);
    w.write_i32(id.seqno);
    w.write_int256(id.root_hash);
    w.write_int256(id.file_hash);
}

fn read_block_id_ext(r: &mut TlReader<'_>) -> CoreResult<BlockIdExt> {
    let workchain = r.read_i32()?;
    let shard = r.read_i64()?;
    let seqno = r.read_i32()?;
    let root_hash = r.read_int256()?;
    let file_hash = r.read_int256()?;
    Ok(BlockIdExt {
        workchain,
        shard,
        seqno,
        root_hash,
        file_hash,
    })
}

#[cfg(test)]
pub(crate) fn write_zero_state_id_ext(w: &mut TlWriter, id: &ZeroStateIdExt) {
    w.write_i32(id.workchain);
    w.write_int256(id.root_hash);
    w.write_int256(id.file_hash);
}

fn read_zero_state_id_ext(r: &mut TlReader<'_>) -> CoreResult<ZeroStateIdExt> {
    let workchain = r.read_i32()?;
    let root_hash = r.read_int256()?;
    let file_hash = r.read_int256()?;
    Ok(ZeroStateIdExt {
        workchain,
        root_hash,
        file_hash,
    })
}

fn write_account_id(w: &mut TlWriter, account: &AccountId) {
    w.write_i32(account.workchain);
    w.write_int256(account.id);
}

#[cfg(test)]
pub(crate) fn read_account_id(r: &mut TlReader<'_>) -> CoreResult<AccountId> {
    let workchain = r.read_i32()?;
    let id = r.read_int256()?;
    Ok(AccountId { workchain, id })
}

// ---------------------------------------------------------------------------
// Request encoders
// ---------------------------------------------------------------------------

pub fn encode_get_time() -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_GET_TIME);
    w.into_bytes()
}

pub fn encode_get_masterchain_info() -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_GET_MASTERCHAIN_INFO);
    w.into_bytes()
}

pub fn encode_get_account_state(id: &BlockIdExt, account: &AccountId) -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_GET_ACCOUNT_STATE);
    write_block_id_ext(&mut w, id);
    write_account_id(&mut w, account);
    w.into_bytes()
}

pub fn encode_get_transactions(
    count: u32,
    account: &AccountId,
    lt: u64,
    hash: [u8; 32],
) -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_GET_TRANSACTIONS);
    w.write_u32(count);
    write_account_id(&mut w, account);
    // `lt` is TL `long` (i64) on the wire; same 8-byte little-endian layout.
    w.write_i64(lt as i64);
    w.write_int256(hash);
    w.into_bytes()
}

pub fn encode_send_message(body: &[u8]) -> CoreResult<Vec<u8>> {
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_SEND_MESSAGE);
    w.write_bytes(body)?;
    Ok(w.into_bytes())
}

pub fn encode_run_smc_method(
    mode: u32,
    id: &BlockIdExt,
    account: &AccountId,
    method_id: i64,
    params: &[u8],
) -> CoreResult<Vec<u8>> {
    if (mode & !RUN_METHOD_MODE_MASK) != 0 {
        return Err(CoreError::Protocol(format!(
            "unsupported runSmcMethod mode bits 0x{mode:08x}"
        )));
    }
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_RUN_SMC_METHOD);
    w.write_u32(mode);
    write_block_id_ext(&mut w, id);
    write_account_id(&mut w, account);
    w.write_i64(method_id);
    w.write_bytes(params)?;
    Ok(w.into_bytes())
}

pub fn wrap_lite_query(inner: &[u8]) -> CoreResult<Vec<u8>> {
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_QUERY);
    w.write_bytes(inner)?;
    Ok(w.into_bytes())
}

pub fn encode_adnl_query(query_id: [u8; 32], query: &[u8]) -> CoreResult<Vec<u8>> {
    let mut w = TlWriter::new();
    w.write_u32(TL_ADNL_MESSAGE_QUERY);
    w.write_int256(query_id);
    w.write_bytes(query)?;
    Ok(w.into_bytes())
}

pub fn encode_tcp_ping(random_id: i64) -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_TCP_PING);
    w.write_i64(random_id);
    w.into_bytes()
}

// ---------------------------------------------------------------------------
// Response decoding
// ---------------------------------------------------------------------------

/// Decode a boxed liteserver response (or a boxed `liteServer.error`).
///
/// The parser receives a reader positioned immediately after the response
/// constructor ID and operates on the bare response fields. The reader is
/// checked for full consumption after parsing.
pub fn decode_lite_response<T>(
    bytes: &[u8],
    expected_id: u32,
    parser: impl FnOnce(&mut TlReader<'_>) -> CoreResult<T>,
) -> CoreResult<LiteResponse<T>> {
    let mut reader = TlReader::new(bytes);
    let tag = reader.read_u32()?;
    if tag == TL_LITESERVER_ERROR {
        let code = reader.read_i32()?;
        let message = reader.read_string()?;
        reader.ensure_consumed()?;
        let message: String = message.chars().take(MAX_RETAINED_LITE_ERROR_CHARS).collect();
        return Ok(LiteResponse::ServerError(LiteServerError { code, message }));
    }
    if tag != expected_id {
        return Err(CoreError::Protocol(format!(
            "unexpected TL constructor 0x{tag:08x}, expected 0x{expected_id:08x} or liteServer.error"
        )));
    }
    let value = parser(&mut reader)?;
    reader.ensure_consumed()?;
    Ok(LiteResponse::Ok(value))
}

pub fn decode_masterchain_info(reader: &mut TlReader<'_>) -> CoreResult<MasterchainInfo> {
    let last = read_block_id_ext(reader)?;
    let state_root_hash = reader.read_int256()?;
    let init = read_zero_state_id_ext(reader)?;
    Ok(MasterchainInfo {
        last,
        state_root_hash,
        init,
    })
}

pub fn decode_account_state(reader: &mut TlReader<'_>) -> CoreResult<AccountStateRaw> {
    let id = read_block_id_ext(reader)?;
    let shardblk = read_block_id_ext(reader)?;
    let shard_proof = reader.read_bytes()?;
    let proof = reader.read_bytes()?;
    let state = reader.read_bytes()?;
    Ok(AccountStateRaw {
        id,
        shardblk,
        shard_proof,
        proof,
        state,
    })
}

pub fn decode_transaction_list(reader: &mut TlReader<'_>) -> CoreResult<TransactionListRaw> {
    let count_u32 = reader.read_u32()?;
    let count = usize::try_from(count_u32)
        .map_err(|_| CoreError::Protocol("TL vector length does not fit in usize".to_string()))?;
    if count > MAX_TL_VECTOR_LEN {
        return Err(CoreError::Protocol(format!(
            "TL vector length {count} exceeds maximum {MAX_TL_VECTOR_LEN}"
        )));
    }
    let needed = count
        .checked_mul(BARE_BLOCK_ID_EXT_BYTES)
        .ok_or_else(|| CoreError::Protocol("TL vector byte length overflow".to_string()))?;
    let remaining = reader.remaining();
    if needed > remaining {
        return Err(CoreError::Protocol(format!(
            "truncated TL vector: needed {needed} byte(s), {remaining} remaining"
        )));
    }
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        ids.push(read_block_id_ext(reader)?);
    }
    let transactions = reader.read_bytes()?;
    Ok(TransactionListRaw { transactions, ids })
}

pub fn decode_current_time(reader: &mut TlReader<'_>) -> CoreResult<i32> {
    reader.read_i32()
}

pub fn decode_send_msg_status(reader: &mut TlReader<'_>) -> CoreResult<i32> {
    reader.read_i32()
}

pub fn decode_run_method_result(reader: &mut TlReader<'_>) -> CoreResult<RunMethodResultRaw> {
    let mode = reader.read_u32()?;
    if (mode & !RUN_METHOD_MODE_MASK) != 0 {
        return Err(CoreError::Protocol(format!(
            "unsupported runMethodResult mode bits 0x{mode:08x}"
        )));
    }
    let id = read_block_id_ext(reader)?;
    let shardblk = read_block_id_ext(reader)?;
    let (shard_proof, proof) = if (mode & (1 << 0)) != 0 {
        (Some(reader.read_bytes()?), Some(reader.read_bytes()?))
    } else {
        (None, None)
    };
    let state_proof = if (mode & (1 << 1)) != 0 {
        Some(reader.read_bytes()?)
    } else {
        None
    };
    let init_c7 = if (mode & (1 << 3)) != 0 {
        Some(reader.read_bytes()?)
    } else {
        None
    };
    let lib_extras = if (mode & (1 << 4)) != 0 {
        Some(reader.read_bytes()?)
    } else {
        None
    };
    let exit_code = reader.read_i32()?;
    let result = if (mode & (1 << 2)) != 0 {
        Some(reader.read_bytes()?)
    } else {
        None
    };
    Ok(RunMethodResultRaw {
        mode,
        id,
        shardblk,
        shard_proof,
        proof,
        state_proof,
        init_c7,
        lib_extras,
        exit_code,
        result,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xedb8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn encode_encoded<F>(f: F) -> Vec<u8>
    where
        F: FnOnce(&mut TlWriter) -> CoreResult<()>,
    {
        let mut w = TlWriter::new();
        f(&mut w).unwrap();
        w.into_bytes()
    }

    fn sample_block_id(seed: u8) -> BlockIdExt {
        BlockIdExt {
            workchain: -1,
            shard: i64::MIN,
            seqno: 42 + i32::from(seed),
            root_hash: [seed; 32],
            file_hash: [seed.wrapping_add(1); 32],
        }
    }

    fn sample_zero_state(seed: u8) -> ZeroStateIdExt {
        ZeroStateIdExt {
            workchain: 0,
            root_hash: [seed; 32],
            file_hash: [seed.wrapping_add(3); 32],
        }
    }

    fn sample_account(seed: u8) -> AccountId {
        AccountId {
            workchain: 0,
            id: [seed; 32],
        }
    }

    #[test]
    fn tl_constructor_ids_match_schema_crc32() {
        let entries: &[(&str, u32)] = &[
            ("boolTrue = Bool", TL_BOOL_TRUE),
            ("boolFalse = Bool", TL_BOOL_FALSE),
            ("pub.ed25519 key:int256 = PublicKey", TL_PUB_ED25519),
            ("tcp.ping random_id:long = tcp.Pong", TL_TCP_PING),
            ("tcp.pong random_id:long = tcp.Pong", TL_TCP_PONG),
            (
                "adnl.message.query query_id:int256 query:bytes = adnl.Message",
                TL_ADNL_MESSAGE_QUERY,
            ),
            (
                "adnl.message.answer query_id:int256 answer:bytes = adnl.Message",
                TL_ADNL_MESSAGE_ANSWER,
            ),
            ("liteServer.query data:bytes = Object", TL_LITESERVER_QUERY),
            (
                "liteServer.error code:int message:string = liteServer.Error",
                TL_LITESERVER_ERROR,
            ),
            (
                "liteServer.getTime = liteServer.CurrentTime",
                TL_LITESERVER_GET_TIME,
            ),
            (
                "liteServer.currentTime now:int = liteServer.CurrentTime",
                TL_LITESERVER_CURRENT_TIME,
            ),
            (
                "liteServer.getMasterchainInfo = liteServer.MasterchainInfo",
                TL_LITESERVER_GET_MASTERCHAIN_INFO,
            ),
            (
                "liteServer.masterchainInfo last:tonNode.blockIdExt state_root_hash:int256 init:tonNode.zeroStateIdExt = liteServer.MasterchainInfo",
                TL_LITESERVER_MASTERCHAIN_INFO,
            ),
            (
                "liteServer.accountId workchain:int id:int256 = liteServer.AccountId",
                TL_LITESERVER_ACCOUNT_ID,
            ),
            (
                "liteServer.getAccountState id:tonNode.blockIdExt account:liteServer.accountId = liteServer.AccountState",
                TL_LITESERVER_GET_ACCOUNT_STATE,
            ),
            (
                "liteServer.accountState id:tonNode.blockIdExt shardblk:tonNode.blockIdExt shard_proof:bytes proof:bytes state:bytes = liteServer.AccountState",
                TL_LITESERVER_ACCOUNT_STATE,
            ),
            (
                "liteServer.getTransactions count:# account:liteServer.accountId lt:long hash:int256 = liteServer.TransactionList",
                TL_LITESERVER_GET_TRANSACTIONS,
            ),
            (
                "liteServer.transactionList ids:(vector tonNode.blockIdExt) transactions:bytes = liteServer.TransactionList",
                TL_LITESERVER_TRANSACTION_LIST,
            ),
            (
                "liteServer.sendMessage body:bytes = liteServer.SendMsgStatus",
                TL_LITESERVER_SEND_MESSAGE,
            ),
            (
                "liteServer.sendMsgStatus status:int = liteServer.SendMsgStatus",
                TL_LITESERVER_SEND_MSG_STATUS,
            ),
            (
                "liteServer.runSmcMethod mode:# id:tonNode.blockIdExt account:liteServer.accountId method_id:long params:bytes = liteServer.RunMethodResult",
                TL_LITESERVER_RUN_SMC_METHOD,
            ),
            (
                "liteServer.runMethodResult mode:# id:tonNode.blockIdExt shardblk:tonNode.blockIdExt shard_proof:mode.0?bytes proof:mode.0?bytes state_proof:mode.1?bytes init_c7:mode.3?bytes lib_extras:mode.4?bytes exit_code:int result:mode.2?bytes = liteServer.RunMethodResult",
                TL_LITESERVER_RUN_METHOD_RESULT,
            ),
            (
                "tonNode.blockIdExt workchain:int shard:long seqno:int root_hash:int256 file_hash:int256 = tonNode.BlockIdExt",
                TL_TON_NODE_BLOCK_ID_EXT,
            ),
            (
                "tonNode.zeroStateIdExt workchain:int root_hash:int256 file_hash:int256 = tonNode.ZeroStateIdExt",
                TL_TON_NODE_ZERO_STATE_ID_EXT,
            ),
        ];
        for (schema, expected) in entries {
            let canonical: String = schema.chars().filter(|&c| c != '(' && c != ')').collect();
            let computed = crc32_ieee(canonical.as_bytes());
            assert_eq!(
                computed, *expected,
                "CRC32 mismatch for schema {schema:?}: computed 0x{computed:08x}"
            );
        }
    }

    #[test]
    fn scalar_roundtrips_and_endianness() {
        let mut w = TlWriter::new();
        w.write_u32(0x1122_3344);
        w.write_i32(-7);
        w.write_u64(0x0102_0304_0506_0708);
        w.write_i64(-123_456_789_012);
        w.write_int256([0xab; 32]);
        w.write_int256(&[0xcd; 32]);
        w.write_bool(true);
        w.write_bool(false);
        w.write_string("hello").unwrap();
        w.write_bytes(&[1, 2, 3, 4]).unwrap();
        let bytes = w.into_bytes();
        assert_eq!(&bytes[0..4], &[0x44, 0x33, 0x22, 0x11]);

        let mut r = TlReader::new(&bytes);
        assert_eq!(r.read_u32().unwrap(), 0x1122_3344);
        assert_eq!(r.read_i32().unwrap(), -7);
        assert_eq!(r.read_u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.read_i64().unwrap(), -123_456_789_012);
        assert_eq!(r.read_int256().unwrap(), [0xab; 32]);
        assert_eq!(r.read_int256().unwrap(), [0xcd; 32]);
        assert!(r.read_bool().unwrap());
        assert!(!r.read_bool().unwrap());
        assert_eq!(r.read_string().unwrap(), "hello");
        assert_eq!(r.read_bytes().unwrap(), vec![1, 2, 3, 4]);
        r.ensure_consumed().unwrap();
    }

    #[test]
    fn int256_accepts_value_or_reference() {
        let mut w1 = TlWriter::new();
        w1.write_int256([7u8; 32]);
        let mut w2 = TlWriter::new();
        w2.write_int256(&[7u8; 32]);
        assert_eq!(w1.into_bytes(), w2.into_bytes());
    }

    #[test]
    fn bool_rejects_invalid_constructor() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        let mut r = TlReader::new(&bytes);
        assert!(r.read_bool().is_err());
    }

    #[test]
    fn bytes_framing_canonical_and_padding() {
        for len in [0usize, 1, 2, 3, 4, 5, 252, 253, 254, 255, 256, 257, 1000] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut w = TlWriter::new();
            w.write_bytes(&data).unwrap();
            let out = w.into_bytes();
            let (header_len, encoded_len) = if len <= 253 {
                assert_eq!(out[0] as usize, len);
                (1usize, out[0] as usize)
            } else {
                assert_eq!(out[0], 0xfe);
                let decoded =
                    usize::from(out[1]) | (usize::from(out[2]) << 8) | (usize::from(out[3]) << 16);
                assert_eq!(decoded, len);
                (4usize, decoded)
            };
            let pad = (4 - ((header_len + encoded_len) % 4)) % 4;
            assert_eq!(out.len(), header_len + len + pad);
            assert!(out[header_len + len..].iter().all(|&b| b == 0));

            let mut r = TlReader::new(&out);
            assert_eq!(r.read_bytes().unwrap(), data);
            r.ensure_consumed().unwrap();
        }
    }

    #[test]
    fn bytes_rejects_nonzero_padding() {
        // Short form: len 1 => 1 header + 1 data + 2 padding.
        let mut bytes = vec![1, 0x42, 0, 0];
        *bytes.last_mut().unwrap() = 0x01;
        let mut r = TlReader::new(&bytes);
        assert!(r.read_bytes().is_err());

        // Long form: len 254 => 4 header + 254 data + 2 padding.
        let mut bytes = Vec::new();
        bytes.push(0xfe);
        bytes.extend_from_slice(&[254u8, 0, 0]);
        bytes.extend(std::iter::repeat(0x11).take(254));
        bytes.push(0);
        bytes.push(1);
        let mut r = TlReader::new(&bytes);
        assert!(r.read_bytes().is_err());
    }

    #[test]
    fn bytes_rejects_ff_length_prefix() {
        let mut r = TlReader::new(&[0xff, 0, 0, 0]);
        let err = r.read_bytes().unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)));
    }

    #[test]
    fn bytes_rejects_noncanonical_fe_short_length() {
        for len in [0u8, 1, 253] {
            let mut bytes = vec![0xfe, len, 0, 0];
            bytes.extend(std::iter::repeat(0xaa).take(usize::from(len)));
            bytes.extend(std::iter::repeat(0).take(4));
            let mut r = TlReader::new(&bytes);
            let err = r.read_bytes().unwrap_err();
            assert!(matches!(err, CoreError::Protocol(_)), "len {len}");
        }
    }

    #[test]
    fn bytes_rejects_truncation_without_oom() {
        // Long header claims 1000 bytes but no data follows.
        let mut bytes = vec![0xfe, 0xe8, 0x03, 0x00];
        let mut r = TlReader::new(&bytes);
        assert!(r.read_bytes().is_err());

        // Claimed length exceeds MAX_TL_BYTES; must fail before allocation.
        let oversized = MAX_TL_BYTES + 1;
        let l = oversized as u32;
        bytes.truncate(0);
        bytes.push(0xfe);
        bytes.push((l & 0xff) as u8);
        bytes.push(((l >> 8) & 0xff) as u8);
        bytes.push(((l >> 16) & 0xff) as u8);
        let mut r = TlReader::new(&bytes);
        assert!(r.read_bytes().is_err());

        // Maximum 3-byte length (0xffffff) is also rejected as oversized.
        let mut r = TlReader::new(&[0xfe, 0xff, 0xff, 0xff]);
        assert!(r.read_bytes().is_err());
    }

    #[test]
    fn write_bytes_rejects_oversized_payload() {
        let big = vec![0u8; MAX_TL_BYTES + 1];
        let mut w = TlWriter::new();
        let err = w.write_bytes(&big).unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
        assert!(w.is_empty());
    }

    #[test]
    fn string_utf8_validation() {
        let mut w = TlWriter::new();
        w.write_string("aegis-ton-pq").unwrap();
        let mut r = TlReader::new(w.as_slice());
        assert_eq!(r.read_string().unwrap(), "aegis-ton-pq");
        r.ensure_consumed().unwrap();

        // Invalid UTF-8 payload framed correctly.
        let mut bad = TlWriter::new();
        bad.write_bytes(&[0xff, 0xfe, 0xfd]).unwrap();
        let mut r = TlReader::new(bad.as_slice());
        assert!(r.read_string().is_err());
    }

    #[test]
    fn trailing_garbage_rejected() {
        let mut bytes = encode_get_time();
        bytes.push(0);
        let mut r = TlReader::new(&bytes);
        assert_eq!(r.read_u32().unwrap(), TL_LITESERVER_GET_TIME);
        assert!(r.ensure_consumed().is_err());

        let mut resp = Vec::new();
        resp.extend_from_slice(&TL_LITESERVER_CURRENT_TIME.to_le_bytes());
        resp.extend_from_slice(&123i32.to_le_bytes());
        resp.push(0xaa);
        let err = decode_lite_response(&resp, TL_LITESERVER_CURRENT_TIME, decode_current_time)
            .unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)));
    }

    #[test]
    fn request_helpers_have_exact_layout() {
        assert_eq!(
            encode_get_time(),
            TL_LITESERVER_GET_TIME.to_le_bytes().to_vec()
        );
        assert_eq!(
            encode_get_masterchain_info(),
            TL_LITESERVER_GET_MASTERCHAIN_INFO.to_le_bytes().to_vec()
        );
        let ping = encode_tcp_ping(-0x0102_0304_0506_0708);
        let mut expected_ping = TL_TCP_PING.to_le_bytes().to_vec();
        expected_ping.extend_from_slice(&(-0x0102_0304_0506_0708i64).to_le_bytes());
        assert_eq!(ping, expected_ping);

        let id = sample_block_id(9);
        let account = sample_account(0x22);
        let req = encode_get_account_state(&id, &account);
        let mut r = TlReader::new(&req);
        assert_eq!(r.read_u32().unwrap(), TL_LITESERVER_GET_ACCOUNT_STATE);
        assert_eq!(read_block_id_ext(&mut r).unwrap(), id);
        assert_eq!(read_account_id(&mut r).unwrap(), account);
        r.ensure_consumed().unwrap();

        let hash = [0x33u8; 32];
        let req = encode_get_transactions(77, &account, 0x1122_3344_5566_7788, hash);
        let mut r = TlReader::new(&req);
        assert_eq!(r.read_u32().unwrap(), TL_LITESERVER_GET_TRANSACTIONS);
        assert_eq!(r.read_u32().unwrap(), 77);
        assert_eq!(read_account_id(&mut r).unwrap(), account);
        assert_eq!(r.read_i64().unwrap() as u64, 0x1122_3344_5566_7788);
        assert_eq!(r.read_int256().unwrap(), hash);
        r.ensure_consumed().unwrap();

        let msg = encode_send_message(&[1, 2, 3, 4, 5]).unwrap();
        let mut r = TlReader::new(&msg);
        assert_eq!(r.read_u32().unwrap(), TL_LITESERVER_SEND_MESSAGE);
        assert_eq!(r.read_bytes().unwrap(), vec![1, 2, 3, 4, 5]);
        r.ensure_consumed().unwrap();

        let inner = encode_get_time();
        let wrapped = wrap_lite_query(&inner).unwrap();
        let mut r = TlReader::new(&wrapped);
        assert_eq!(r.read_u32().unwrap(), TL_LITESERVER_QUERY);
        assert_eq!(r.read_bytes().unwrap(), inner);
        r.ensure_consumed().unwrap();

        let query_id = [0x44u8; 32];
        let msg = encode_adnl_query(query_id, &wrapped).unwrap();
        let mut r = TlReader::new(&msg);
        assert_eq!(r.read_u32().unwrap(), TL_ADNL_MESSAGE_QUERY);
        assert_eq!(r.read_int256().unwrap(), query_id);
        assert_eq!(r.read_bytes().unwrap(), wrapped);
        r.ensure_consumed().unwrap();
    }

    #[test]
    fn masterchain_info_roundtrip() {
        let info = MasterchainInfo {
            last: sample_block_id(1),
            state_root_hash: [0x55; 32],
            init: sample_zero_state(2),
        };
        let body = encode_encoded(|w| {
            w.write_u32(TL_LITESERVER_MASTERCHAIN_INFO);
            write_block_id_ext(w, &info.last);
            w.write_int256(info.state_root_hash);
            write_zero_state_id_ext(w, &info.init);
            Ok(())
        });
        let decoded = decode_lite_response(
            &body,
            TL_LITESERVER_MASTERCHAIN_INFO,
            decode_masterchain_info,
        )
        .unwrap();
        assert_eq!(decoded, LiteResponse::Ok(info));
    }

    #[test]
    fn account_state_roundtrip() {
        let state = AccountStateRaw {
            id: sample_block_id(3),
            shardblk: sample_block_id(4),
            shard_proof: vec![0xaa, 1, 2, 3],
            proof: vec![0xbb; 254],
            state: vec![0xcc; 300],
        };
        let body = encode_encoded(|w| {
            w.write_u32(TL_LITESERVER_ACCOUNT_STATE);
            write_block_id_ext(w, &state.id);
            write_block_id_ext(w, &state.shardblk);
            w.write_bytes(&state.shard_proof)?;
            w.write_bytes(&state.proof)?;
            w.write_bytes(&state.state)?;
            Ok(())
        });
        let decoded =
            decode_lite_response(&body, TL_LITESERVER_ACCOUNT_STATE, decode_account_state).unwrap();
        assert_eq!(decoded, LiteResponse::Ok(state));
    }

    #[test]
    fn transaction_list_roundtrip_and_oom_guard() {
        let list = TransactionListRaw {
            ids: vec![sample_block_id(5), sample_block_id(6), sample_block_id(7)],
            transactions: vec![9, 8, 7, 6, 5],
        };
        let body = encode_encoded(|w| {
            w.write_u32(TL_LITESERVER_TRANSACTION_LIST);
            w.write_u32(list.ids.len() as u32);
            for id in &list.ids {
                write_block_id_ext(w, id);
            }
            w.write_bytes(&list.transactions)?;
            Ok(())
        });
        let decoded = decode_lite_response(
            &body,
            TL_LITESERVER_TRANSACTION_LIST,
            decode_transaction_list,
        )
        .unwrap();
        assert_eq!(decoded, LiteResponse::Ok(list));

        // Empty vector works.
        let empty_body = encode_encoded(|w| {
            w.write_u32(TL_LITESERVER_TRANSACTION_LIST);
            w.write_u32(0);
            w.write_bytes(&[])?;
            Ok(())
        });
        let decoded = decode_lite_response(
            &empty_body,
            TL_LITESERVER_TRANSACTION_LIST,
            decode_transaction_list,
        )
        .unwrap();
        assert_eq!(
            decoded,
            LiteResponse::Ok(TransactionListRaw {
                ids: Vec::new(),
                transactions: Vec::new(),
            })
        );

        // Vector length above MAX_TL_VECTOR_LEN rejected even with no data.
        let mut too_many = TL_LITESERVER_TRANSACTION_LIST.to_le_bytes().to_vec();
        too_many.extend_from_slice(&((MAX_TL_VECTOR_LEN as u32) + 1).to_le_bytes());
        let err = decode_lite_response(
            &too_many,
            TL_LITESERVER_TRANSACTION_LIST,
            decode_transaction_list,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)));

        // Huge u32 count rejected without allocating.
        let mut huge = TL_LITESERVER_TRANSACTION_LIST.to_le_bytes().to_vec();
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_lite_response(
            &huge,
            TL_LITESERVER_TRANSACTION_LIST,
            decode_transaction_list
        )
        .is_err());

        // Count within bound but truncated data rejected.
        let mut truncated = TL_LITESERVER_TRANSACTION_LIST.to_le_bytes().to_vec();
        truncated.extend_from_slice(&5u32.to_le_bytes());
        assert!(decode_lite_response(
            &truncated,
            TL_LITESERVER_TRANSACTION_LIST,
            decode_transaction_list
        )
        .is_err());
    }

    #[test]
    fn current_time_and_send_status_roundtrip() {
        let mut body = TL_LITESERVER_CURRENT_TIME.to_le_bytes().to_vec();
        body.extend_from_slice(&(-42i32).to_le_bytes());
        assert_eq!(
            decode_lite_response(&body, TL_LITESERVER_CURRENT_TIME, decode_current_time).unwrap(),
            LiteResponse::Ok(-42)
        );

        let mut body = TL_LITESERVER_SEND_MSG_STATUS.to_le_bytes().to_vec();
        body.extend_from_slice(&1i32.to_le_bytes());
        assert_eq!(
            decode_lite_response(&body, TL_LITESERVER_SEND_MSG_STATUS, decode_send_msg_status)
                .unwrap(),
            LiteResponse::Ok(1)
        );
    }

    #[test]
    fn server_error_decoding_and_wrong_constructor() {
        let err = LiteServerError {
            code: -13,
            message: "account not found".to_string(),
        };
        let body = encode_encoded(|w| {
            w.write_u32(TL_LITESERVER_ERROR);
            w.write_i32(err.code);
            w.write_string(&err.message)?;
            Ok(())
        });
        let decoded =
            decode_lite_response(&body, TL_LITESERVER_CURRENT_TIME, decode_current_time).unwrap();
        assert_eq!(decoded, LiteResponse::ServerError(err.clone()));
        assert!(err.to_string().contains("account not found"));
        assert!(err.to_string().contains("-13"));

        // Wrong success constructor is rejected.
        let body = encode_get_time();
        assert!(
            decode_lite_response(&body, TL_LITESERVER_CURRENT_TIME, decode_current_time).is_err()
        );

        // Trailing bytes after liteServer.error are rejected.
        let mut noisy = body;
        noisy.push(0);
        assert!(
            decode_lite_response(&noisy, TL_LITESERVER_CURRENT_TIME, decode_current_time).is_err()
        );
    }

    #[test]
    fn truncated_scalars_are_rejected() {
        let mut r = TlReader::new(&[1, 2, 3]);
        assert!(r.read_u32().is_err());
        let mut r = TlReader::new(&[1, 2, 3, 4, 5, 6, 7]);
        assert!(r.read_i64().is_err());
        let mut r = TlReader::new(&[0u8; 31]);
        assert!(r.read_int256().is_err());
    }

    #[test]
    fn lite_server_error_display_sanitizes_control_and_ansi_chars() {
        let err = LiteServerError {
            code: -13,
            message: "bad\n\r\t\0\x1b[31mred\x1b[0m\x07end".to_string(),
        };
        let rendered = err.to_string();
        assert!(
            !rendered.chars().any(|c| c.is_control()),
            "Display must not contain control characters: {rendered:?}"
        );
        assert!(rendered.contains("liteServer error -13:"));
        assert!(rendered.contains("bad"));
        assert!(rendered.contains("[31mred [0m"));
        assert!(!rendered.contains('\n'));
        assert!(!rendered.contains('\x1b'));

        let long = LiteServerError {
            code: 1,
            message: "a".repeat(MAX_LITE_ERROR_MESSAGE_CHARS + 50),
        };
        let rendered_long = long.to_string();
        let prefix_len = format!("liteServer error {}: ", long.code).chars().count();
        assert_eq!(
            rendered_long.chars().count(),
            prefix_len + MAX_LITE_ERROR_MESSAGE_CHARS
        );

        assert_eq!(sanitize_error_message("a\u{0000}b\nc", 200), "a b c");
        assert_eq!(sanitize_error_message("ééééé", 3), "ééé");
        assert_eq!(sanitize_error_message("ééééé", 0), "");
    }

    #[test]
    fn decode_lite_response_truncates_oversized_error_and_rejects_trailing() {
        let huge = "x".repeat(5000);
        let body = encode_encoded(|w| {
            w.write_u32(TL_LITESERVER_ERROR);
            w.write_i32(-13);
            w.write_string(&huge)?;
            Ok(())
        });
        match decode_lite_response(&body, TL_LITESERVER_CURRENT_TIME, decode_current_time).unwrap()
        {
            LiteResponse::ServerError(err) => {
                assert_eq!(err.code, -13);
                assert!(err.message.chars().count() <= 1024);
                assert_eq!(err.message.chars().count(), 1024);
            }
            other => panic!("expected server error, got {other:?}"),
        }

        // Trailing garbage after an oversized error is still rejected.
        let mut noisy = body;
        noisy.push(0);
        assert!(
            decode_lite_response(&noisy, TL_LITESERVER_CURRENT_TIME, decode_current_time).is_err()
        );
    }

    #[test]
    fn skip_bytes_validates_canonicality_padding_and_bounds() {
        // Valid framing followed by a readable u32.
        for len in [0usize, 1, 2, 3, 253, 254, 255, 300] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut w = TlWriter::new();
            w.write_bytes(&data).unwrap();
            w.write_u32(0xdead_beef);
            let bytes = w.into_bytes();
            let mut r = TlReader::new(&bytes);
            r.skip_bytes().unwrap();
            assert_eq!(r.read_u32().unwrap(), 0xdead_beef);
            r.ensure_consumed().unwrap();
        }

        // Invalid 0xff prefix.
        let mut r = TlReader::new(&[0xff, 0, 0, 0]);
        assert!(matches!(r.skip_bytes(), Err(CoreError::Protocol(_))));

        // Non-canonical 0xfe short length.
        let mut r = TlReader::new(&[0xfe, 1, 0, 0, 0xaa, 0, 0, 0]);
        assert!(matches!(r.skip_bytes(), Err(CoreError::Protocol(_))));

        // Truncated payload.
        let mut r = TlReader::new(&[0xfe, 0xe8, 0x03, 0x00]);
        assert!(matches!(r.skip_bytes(), Err(CoreError::Protocol(_))));

        // Oversized payload (> MAX_TL_BYTES) rejected before touching data.
        let oversized = (MAX_TL_BYTES + 1) as u32;
        let oversized_header = [
            0xfe,
            (oversized & 0xff) as u8,
            ((oversized >> 8) & 0xff) as u8,
            ((oversized >> 16) & 0xff) as u8,
        ];
        let mut r = TlReader::new(&oversized_header);
        assert!(matches!(r.skip_bytes(), Err(CoreError::Protocol(_))));

        // Non-zero short-form padding.
        let mut r = TlReader::new(&[1, 0x42, 0, 1]);
        assert!(matches!(r.skip_bytes(), Err(CoreError::Protocol(_))));

        // Non-zero long-form padding.
        let mut bytes = vec![0xfe];
        bytes.extend_from_slice(&[254u8, 0, 0]);
        bytes.extend(std::iter::repeat(0x11).take(254));
        bytes.extend_from_slice(&[0, 1]);
        let mut r = TlReader::new(&bytes);
        assert!(matches!(r.skip_bytes(), Err(CoreError::Protocol(_))));

        // read_bytes must also reject non-zero padding before copying.
        let mut r = TlReader::new(&[1, 0x42, 0, 1]);
        assert!(matches!(r.read_bytes(), Err(CoreError::Protocol(_))));
    }

    #[test]
    fn run_smc_method_layout_and_mode_validation() {
        let id = sample_block_id(11);
        let account = sample_account(0x77);
        let params = vec![0xb5, 0xee, 0x9c, 0x72, 0x01];
        let encoded = encode_run_smc_method(0x1f, &id, &account, 113_738, &params).unwrap();
        let mut r = TlReader::new(&encoded);
        assert_eq!(r.read_u32().unwrap(), TL_LITESERVER_RUN_SMC_METHOD);
        assert_eq!(r.read_u32().unwrap(), 0x1f);
        assert_eq!(read_block_id_ext(&mut r).unwrap(), id);
        assert_eq!(read_account_id(&mut r).unwrap(), account);
        assert_eq!(r.read_i64().unwrap(), 113_738);
        assert_eq!(r.read_bytes().unwrap(), params);
        r.ensure_consumed().unwrap();

        // Unknown mode bits rejected.
        for bad_mode in [0x20u32, 0x8000_0000, u32::MAX] {
            let err = encode_run_smc_method(bad_mode, &id, &account, 85_143, &[]).unwrap_err();
            assert!(matches!(err, CoreError::Protocol(_)), "mode={bad_mode:#x}");
        }

        // Oversized params rejected.
        let big = vec![0u8; MAX_TL_BYTES + 1];
        let err = encode_run_smc_method(4, &id, &account, 85_143, &big).unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn run_method_result_roundtrip_all_mode_bits_and_rejections() {
        let id = sample_block_id(1);
        let shardblk = BlockIdExt {
            workchain: 0,
            shard: 0x4000_0000_0000_0000u64 as i64,
            seqno: 99,
            root_hash: [0x21; 32],
            file_hash: [0x22; 32],
        };
        let shard_proof_data = vec![0x01, 0x02, 0x03];
        let proof_data = vec![0x04, 0x05];
        let state_proof_data = vec![0x06, 0x07, 0x08, 0x09];
        let init_c7_data = vec![0x0a];
        let lib_extras_data = vec![0x0b, 0x0c];
        let result_data = vec![0x0d, 0x0e, 0x0f];

        for mode in 0u32..=0x1f {
            let exit_code = if (mode & 1) == 0 { 0 } else { -13 };
            let body = encode_encoded(|w| {
                w.write_u32(TL_LITESERVER_RUN_METHOD_RESULT);
                w.write_u32(mode);
                write_block_id_ext(w, &id);
                write_block_id_ext(w, &shardblk);
                if (mode & (1 << 0)) != 0 {
                    w.write_bytes(&shard_proof_data)?;
                    w.write_bytes(&proof_data)?;
                }
                if (mode & (1 << 1)) != 0 {
                    w.write_bytes(&state_proof_data)?;
                }
                if (mode & (1 << 3)) != 0 {
                    w.write_bytes(&init_c7_data)?;
                }
                if (mode & (1 << 4)) != 0 {
                    w.write_bytes(&lib_extras_data)?;
                }
                w.write_i32(exit_code);
                if (mode & (1 << 2)) != 0 {
                    w.write_bytes(&result_data)?;
                }
                Ok(())
            });

            let expected = RunMethodResultRaw {
                mode,
                id: id.clone(),
                shardblk: shardblk.clone(),
                shard_proof: ((mode & (1 << 0)) != 0).then(|| shard_proof_data.clone()),
                proof: ((mode & (1 << 0)) != 0).then(|| proof_data.clone()),
                state_proof: ((mode & (1 << 1)) != 0).then(|| state_proof_data.clone()),
                init_c7: ((mode & (1 << 3)) != 0).then(|| init_c7_data.clone()),
                lib_extras: ((mode & (1 << 4)) != 0).then(|| lib_extras_data.clone()),
                exit_code,
                result: ((mode & (1 << 2)) != 0).then(|| result_data.clone()),
            };
            let decoded = decode_lite_response(
                &body,
                TL_LITESERVER_RUN_METHOD_RESULT,
                decode_run_method_result,
            )
            .unwrap();
            assert_eq!(decoded, LiteResponse::Ok(expected), "mode={mode:#x}");

            // Trailing byte rejected.
            let mut trailing = body.clone();
            trailing.push(0);
            assert!(matches!(
                decode_lite_response(
                    &trailing,
                    TL_LITESERVER_RUN_METHOD_RESULT,
                    decode_run_method_result,
                ),
                Err(CoreError::Protocol(_))
            ));

            // Truncated payload rejected.
            if body.len() > 4 {
                let truncated = &body[..body.len() - 1];
                assert!(matches!(
                    decode_lite_response(
                        truncated,
                        TL_LITESERVER_RUN_METHOD_RESULT,
                        decode_run_method_result,
                    ),
                    Err(CoreError::Protocol(_))
                ));
            }
        }

        // Unknown mode bits rejected during decode.
        for bad_mode in [0x20u32, 0x40, u32::MAX] {
            let body = encode_encoded(|w| {
                w.write_u32(TL_LITESERVER_RUN_METHOD_RESULT);
                w.write_u32(bad_mode);
                write_block_id_ext(w, &id);
                write_block_id_ext(w, &shardblk);
                w.write_i32(0);
                Ok(())
            });
            assert!(matches!(
                decode_lite_response(
                    &body,
                    TL_LITESERVER_RUN_METHOD_RESULT,
                    decode_run_method_result,
                ),
                Err(CoreError::Protocol(_))
            ));
        }
    }
}
