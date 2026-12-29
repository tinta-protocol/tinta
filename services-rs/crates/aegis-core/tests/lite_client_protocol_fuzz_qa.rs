//! Offline adversarial / differential fuzz QA for the TON direct ADNL
//! LiteClient protocol stack (TL codec, exotic-cell BOCs and Merkle proofs,
//! TL-B transaction & inline-body extraction, and ADNL transport).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes::Aes256;
use cipher::generic_array::GenericArray;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use aegis_core::address::TonAddress;
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::ton::adnl::{
    server_short_id, validate_ed25519_pubkey, AdnlTcpConnection, MAX_ADNL_PACKET_BYTES,
    MAX_INFLIGHT_PINGS, MAX_INFLIGHT_QUERIES,
};
use aegis_core::ton::boc_proof::{
    unwrap_merkle_proof, verify_and_extract_account_state, AccountStatusKind, CellType, LevelMask,
    ProofCell, VerifiedAccountState, MAX_BOC_DEPTH,
};
use aegis_core::ton::cell::{crc32c, Cell};
use aegis_core::ton::tl::{
    decode_account_state, decode_current_time, decode_lite_response, decode_masterchain_info,
    decode_send_msg_status, decode_transaction_list, encode_get_time, sanitize_error_message,
    AccountStateRaw, BlockIdExt, LiteResponse, LiteServerError, MasterchainInfo, TlReader,
    TlWriter, ZeroStateIdExt, MAX_LITE_ERROR_MESSAGE_CHARS, MAX_TL_BYTES, MAX_TL_VECTOR_LEN,
    TL_ADNL_MESSAGE_ANSWER, TL_ADNL_MESSAGE_QUERY, TL_LITESERVER_ACCOUNT_STATE,
    TL_LITESERVER_CURRENT_TIME,
    TL_LITESERVER_ERROR, TL_LITESERVER_GET_TIME, TL_LITESERVER_MASTERCHAIN_INFO,
    TL_LITESERVER_QUERY, TL_LITESERVER_SEND_MSG_STATUS, TL_LITESERVER_TRANSACTION_LIST,
    TL_PUB_ED25519, TL_TCP_PING, TL_TCP_PONG,
};
use aegis_core::ton::tlb_tx::{
    parse_transaction_cell, verify_and_parse_transaction_list, ParsedTlbMessage,
};

// ---------------------------------------------------------------------------
// Deterministic PRNG (SplitMix64, zero external dependencies)
// ---------------------------------------------------------------------------

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % (bound as u64)) as usize
        }
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = self.next_u8();
        }
    }
}

// ---------------------------------------------------------------------------
// Independent reference bitwise CRC32C (Castagnoli, poly 0x82f6_3b78)
// ---------------------------------------------------------------------------

fn reference_crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x82f6_3b78;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// Minimal independent TL-B cell / BOC graph builder
// ---------------------------------------------------------------------------

struct Tb {
    data: Vec<u8>,
    bit_len: usize,
}

impl Tb {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            bit_len: 0,
        }
    }

    fn bit(&mut self, bit: bool) {
        if self.bit_len.is_multiple_of(8) {
            self.data.push(0);
        }
        if bit {
            let idx = self.bit_len / 8;
            self.data[idx] |= 1u8 << (7 - (self.bit_len % 8));
        }
        self.bit_len += 1;
    }

    fn uint(&mut self, value: u128, bits: usize) {
        assert!(bits <= 128, "Tb::uint supports up to 128 bits");
        for i in (0..bits).rev() {
            self.bit(((value >> i) & 1) != 0);
        }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.uint(u128::from(b), 8);
        }
    }

    fn grams(&mut self, amount: u128) {
        if amount == 0 {
            self.uint(0, 4);
            return;
        }
        let bytes_needed = (128 - amount.leading_zeros() as usize).div_ceil(8);
        assert!(bytes_needed < 16);
        self.uint(bytes_needed as u128, 4);
        self.uint(amount, bytes_needed * 8);
    }

    fn var_uint(&mut self, value: u128, len_bits: usize) {
        let bytes_needed = if value == 0 {
            0
        } else {
            (128 - value.leading_zeros() as usize).div_ceil(8)
        };
        self.uint(bytes_needed as u128, len_bits);
        if bytes_needed > 0 {
            self.uint(value, bytes_needed * 8);
        }
    }

    fn append_bits(&mut self, data: &[u8], bit_len: usize) {
        for i in 0..bit_len {
            let byte = data[i / 8];
            self.bit(((byte >> (7 - (i % 8))) & 1) != 0);
        }
    }

    fn finish(mut self) -> (Vec<u8>, usize) {
        let bit_len = self.bit_len;
        if !bit_len.is_multiple_of(8) {
            let idx = bit_len / 8;
            if idx >= self.data.len() {
                self.data.push(0);
            }
            self.data[idx] |= 1u8 << (7 - (bit_len % 8));
        }
        (self.data, bit_len)
    }
}

#[derive(Clone)]
struct RawNode {
    level_mask: u8,
    exotic: bool,
    has_hashes: bool,
    data: Vec<u8>,
    bit_len: usize,
    refs: Vec<usize>,
}

impl RawNode {
    fn d1(&self) -> u8 {
        (self.refs.len() as u8)
            | ((self.exotic as u8) << 3)
            | ((self.has_hashes as u8) << 4)
            | (self.level_mask << 5)
    }

    fn d2(&self) -> u8 {
        let d2 = self.data.len() + self.bit_len / 8;
        assert!(d2 <= 0xff, "cell d2 overflow");
        d2 as u8
    }

    fn size(&self, size_bytes: usize) -> usize {
        let hash_skip = if self.has_hashes {
            (self.level_mask.count_ones() as usize + 1) * 34
        } else {
            0
        };
        2 + hash_skip + self.data.len() + self.refs.len() * size_bytes
    }
}

fn push_be_var(out: &mut Vec<u8>, value: usize, bytes: usize) {
    for i in (0..bytes).rev() {
        out.push(((value >> (i * 8)) & 0xff) as u8);
    }
}

fn encode_boc_crc(nodes: &[RawNode], roots: &[usize]) -> Vec<u8> {
    assert!(!nodes.is_empty());
    assert!(!roots.is_empty());
    let size_bytes = if nodes.len() <= 0xff {
        1
    } else if nodes.len() <= 0xffff {
        2
    } else if nodes.len() <= 0xff_ffff {
        3
    } else {
        4
    };
    let mut total = 0usize;
    for node in nodes {
        total += node.size(size_bytes);
    }
    let offset_bytes = {
        let bits = if total == 0 {
            0
        } else {
            (usize::BITS - total.leading_zeros()) as usize
        };
        bits.div_ceil(8).max(1)
    };
    let mut out = Vec::new();
    out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
    out.push(0x40 | (size_bytes as u8 & 0x07));
    out.push(offset_bytes as u8);
    push_be_var(&mut out, nodes.len(), size_bytes);
    push_be_var(&mut out, roots.len(), size_bytes);
    push_be_var(&mut out, 0, size_bytes);
    push_be_var(&mut out, total, offset_bytes);
    for &root in roots {
        push_be_var(&mut out, root, size_bytes);
    }
    for node in nodes {
        out.push(node.d1());
        out.push(node.d2());
        if node.has_hashes {
            let skip = (node.level_mask.count_ones() as usize + 1) * 34;
            out.extend(std::iter::repeat_n(0u8, skip));
        }
        out.extend_from_slice(&node.data);
        for &r in &node.refs {
            push_be_var(&mut out, r, size_bytes);
        }
    }
    let crc = reference_crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn encode_boc_from_cell_roots(roots: &[Cell]) -> Vec<u8> {
    struct Node {
        data: Vec<u8>,
        bit_len: usize,
        refs: Vec<usize>,
    }
    fn collect(cell: &Cell, nodes: &mut Vec<Node>) -> usize {
        let mut refs = Vec::with_capacity(cell.refs().len());
        for r in cell.refs() {
            refs.push(collect(r, nodes));
        }
        nodes.push(Node {
            data: cell.data().to_vec(),
            bit_len: cell.bit_len(),
            refs,
        });
        nodes.len() - 1
    }
    let mut nodes = Vec::new();
    let root_idxs: Vec<usize> = roots.iter().map(|r| collect(r, &mut nodes)).collect();
    let cells_num = nodes.len();
    let size_bytes = if cells_num <= 0xff {
        1
    } else if cells_num <= 0xffff {
        2
    } else if cells_num <= 0xff_ffff {
        3
    } else {
        4
    };
    let mut total = 0usize;
    for node in &nodes {
        total += 2 + node.data.len() + node.refs.len() * size_bytes;
    }
    let offset_bytes = {
        let bits = if total == 0 {
            0
        } else {
            (usize::BITS - total.leading_zeros()) as usize
        };
        bits.div_ceil(8).max(1)
    };
    let mut out = Vec::new();
    out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
    out.push(0x40 | (size_bytes as u8 & 0x07));
    out.push(offset_bytes as u8);
    push_be_var(&mut out, cells_num, size_bytes);
    push_be_var(&mut out, roots.len(), size_bytes);
    push_be_var(&mut out, 0, size_bytes);
    push_be_var(&mut out, total, offset_bytes);
    for &idx in &root_idxs {
        push_be_var(&mut out, idx, size_bytes);
    }
    for node in &nodes {
        out.push(node.refs.len() as u8);
        out.push((node.data.len() + node.bit_len / 8) as u8);
        out.extend_from_slice(&node.data);
        for &r in &node.refs {
            push_be_var(&mut out, r, size_bytes);
        }
    }
    let crc = reference_crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn bit_width(n: usize) -> usize {
    if n == 0 {
        0
    } else {
        (usize::BITS - n.leading_zeros()) as usize
    }
}

fn store_hm_long_label(tb: &mut Tb, max_bits: usize, label: &[u8], label_bits: usize) {
    tb.uint(2, 2); // hml_long$10
    let len_bits = bit_width(max_bits);
    if len_bits > 0 {
        tb.uint(label_bits as u128, len_bits);
    }
    for i in 0..label_bits {
        let byte = label[i / 8];
        tb.bit(((byte >> (7 - (i % 8))) & 1) != 0);
    }
}

// ---------------------------------------------------------------------------
// 1. TL codec differential & fuzz QA
// ---------------------------------------------------------------------------

fn tl_sample_block_id(seed: u8) -> BlockIdExt {
    BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: 42 + i32::from(seed),
        root_hash: [seed; 32],
        file_hash: [seed.wrapping_add(1); 32],
    }
}

fn tl_sample_zero_state(seed: u8) -> ZeroStateIdExt {
    ZeroStateIdExt {
        workchain: 0,
        root_hash: [seed; 32],
        file_hash: [seed.wrapping_add(3); 32],
    }
}

fn tl_write_block_id(w: &mut TlWriter, id: &BlockIdExt) {
    w.write_i32(id.workchain);
    w.write_i64(id.shard);
    w.write_i32(id.seqno);
    w.write_int256(id.root_hash);
    w.write_int256(id.file_hash);
}

fn tl_encode_masterchain_info_response(info: &MasterchainInfo) -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_MASTERCHAIN_INFO);
    tl_write_block_id(&mut w, &info.last);
    w.write_int256(info.state_root_hash);
    w.write_i32(info.init.workchain);
    w.write_int256(info.init.root_hash);
    w.write_int256(info.init.file_hash);
    w.into_bytes()
}

fn tl_encode_account_state_response(state: &AccountStateRaw) -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_ACCOUNT_STATE);
    tl_write_block_id(&mut w, &state.id);
    tl_write_block_id(&mut w, &state.shardblk);
    w.write_bytes(&state.shard_proof).unwrap();
    w.write_bytes(&state.proof).unwrap();
    w.write_bytes(&state.state).unwrap();
    w.into_bytes()
}

fn tl_encode_transaction_list_response(ids: &[BlockIdExt], transactions: &[u8]) -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_TRANSACTION_LIST);
    w.write_u32(ids.len() as u32);
    for id in ids {
        tl_write_block_id(&mut w, id);
    }
    w.write_bytes(transactions).unwrap();
    w.into_bytes()
}

fn tl_sample_corpus() -> Vec<(u32, Vec<u8>)> {
    let info = MasterchainInfo {
        last: tl_sample_block_id(1),
        state_root_hash: [0x55; 32],
        init: tl_sample_zero_state(2),
    };
    let account_state = AccountStateRaw {
        id: tl_sample_block_id(3),
        shardblk: tl_sample_block_id(4),
        shard_proof: vec![0xaa, 1, 2, 3],
        proof: vec![0xbb; 254],
        state: vec![0xcc; 300],
    };
    let tx_list = tl_encode_transaction_list_response(
        &[tl_sample_block_id(5), tl_sample_block_id(6)],
        &[9, 8, 7, 6, 5],
    );
    let mut current_time = TL_LITESERVER_CURRENT_TIME.to_le_bytes().to_vec();
    current_time.extend_from_slice(&(-42i32).to_le_bytes());
    let mut send_status = TL_LITESERVER_SEND_MSG_STATUS.to_le_bytes().to_vec();
    send_status.extend_from_slice(&1i32.to_le_bytes());
    let mut server_error = TlWriter::new();
    server_error.write_u32(TL_LITESERVER_ERROR);
    server_error.write_i32(-13);
    server_error.write_string("account not found").unwrap();
    vec![
        (
            TL_LITESERVER_MASTERCHAIN_INFO,
            tl_encode_masterchain_info_response(&info),
        ),
        (TL_LITESERVER_ACCOUNT_STATE, tl_encode_account_state_response(&account_state)),
        (TL_LITESERVER_TRANSACTION_LIST, tx_list),
        (TL_LITESERVER_CURRENT_TIME, current_time),
        (TL_LITESERVER_SEND_MSG_STATUS, send_status),
        (TL_LITESERVER_CURRENT_TIME, server_error.into_bytes()),
    ]
}

#[test]
fn tl_codec_fuzz_2000_inputs_zero_panics_and_clean_rejection() {
    let mut rng = SplitMix64::new(0xA61E_5EED_0001);
    let corpus = tl_sample_corpus();
    let mut accepted = 0usize;

    for iter in 0..2000usize {
        let bytes: Vec<u8> = match iter % 4 {
            0 => {
                let len = rng.next_usize(2048);
                let mut v = vec![0u8; len];
                rng.fill(&mut v);
                if iter % 8 == 0 && len >= 4 {
                    let tag = match (iter / 8) % 6 {
                        0 => TL_LITESERVER_MASTERCHAIN_INFO,
                        1 => TL_LITESERVER_ACCOUNT_STATE,
                        2 => TL_LITESERVER_TRANSACTION_LIST,
                        3 => TL_LITESERVER_CURRENT_TIME,
                        4 => TL_LITESERVER_SEND_MSG_STATUS,
                        _ => TL_LITESERVER_ERROR,
                    };
                    v[..4].copy_from_slice(&tag.to_le_bytes());
                }
                v
            }
            1 => {
                let idx = rng.next_usize(corpus.len());
                let mut v = corpus[idx].1.clone();
                let mutations = 1 + rng.next_usize(4);
                for _ in 0..mutations {
                    if v.is_empty() {
                        break;
                    }
                    let pos = rng.next_usize(v.len());
                    v[pos] ^= 1u8 << rng.next_usize(8);
                }
                v
            }
            2 => {
                let idx = rng.next_usize(corpus.len());
                let v = &corpus[idx].1;
                let cut = rng.next_usize(v.len() + 1);
                v[..cut].to_vec()
            }
            _ => {
                let idx = rng.next_usize(corpus.len());
                let mut v = corpus[idx].1.clone();
                v.push(rng.next_u8());
                if rng.next_usize(2) == 0 {
                    v.push(rng.next_u8());
                    v.push(rng.next_u8());
                }
                v
            }
        };

        let r1 = decode_lite_response(
            &bytes,
            TL_LITESERVER_MASTERCHAIN_INFO,
            decode_masterchain_info,
        );
        let r2 = decode_lite_response(&bytes, TL_LITESERVER_ACCOUNT_STATE, decode_account_state);
        let r3 = decode_lite_response(
            &bytes,
            TL_LITESERVER_TRANSACTION_LIST,
            decode_transaction_list,
        );
        let r4 = decode_lite_response(&bytes, TL_LITESERVER_CURRENT_TIME, decode_current_time);
        let r5 = decode_lite_response(&bytes, TL_LITESERVER_SEND_MSG_STATUS, decode_send_msg_status);

        accepted += usize::from(r1.is_ok())
            + usize::from(r2.is_ok())
            + usize::from(r3.is_ok())
            + usize::from(r4.is_ok())
            + usize::from(r5.is_ok());

        if let Ok(LiteResponse::Ok(list)) = r3 {
            assert!(list.ids.len() <= MAX_TL_VECTOR_LEN);
            assert!(list.transactions.len() <= MAX_TL_BYTES);
        }
        if let Ok(LiteResponse::Ok(state)) = r2 {
            assert!(state.shard_proof.len() <= MAX_TL_BYTES);
            assert!(state.proof.len() <= MAX_TL_BYTES);
            assert!(state.state.len() <= MAX_TL_BYTES);
        }
        if let Ok(LiteResponse::Ok(msgs)) = r5 {
            let _ = msgs;
        }
        if let Ok(LiteResponse::ServerError(err)) = r4 {
            assert!(err.message.chars().count() <= 1024);
        }
    }
    eprintln!("[tl fuzz] 2000 iterations x 5 decoders completed, accepted={accepted}");

    // Focused malformed/truncated/trailing/0xff/non-canonical-0xfe/non-zero-padding
    // checks for every response decoder family.
    let info = MasterchainInfo {
        last: tl_sample_block_id(7),
        state_root_hash: [0x44; 32],
        init: tl_sample_zero_state(8),
    };
    let mut masterchain = tl_encode_masterchain_info_response(&info);
    assert!(
        decode_lite_response(&masterchain, TL_LITESERVER_MASTERCHAIN_INFO, decode_masterchain_info)
            .is_ok()
    );
    masterchain.push(0);
    assert!(
        decode_lite_response(&masterchain, TL_LITESERVER_MASTERCHAIN_INFO, decode_masterchain_info)
            .is_err()
    );

    let state = AccountStateRaw {
        id: tl_sample_block_id(9),
        shardblk: tl_sample_block_id(10),
        shard_proof: vec![1, 2, 3],
        proof: vec![4, 5],
        state: vec![6],
    };
    let valid_account = tl_encode_account_state_response(&state);
    assert!(decode_lite_response(
        &valid_account,
        TL_LITESERVER_ACCOUNT_STATE,
        decode_account_state
    )
    .is_ok());

    let mut prefix = TlWriter::new();
    prefix.write_u32(TL_LITESERVER_ACCOUNT_STATE);
    tl_write_block_id(&mut prefix, &state.id);
    tl_write_block_id(&mut prefix, &state.shardblk);
    let prefix = prefix.into_bytes();
    let bad_frames: Vec<Vec<u8>> = vec![
        vec![0xff, 0, 0, 0],
        vec![0xfe, 1, 0, 0, 0xaa, 0, 0, 0],
        vec![0xfe, 253, 0, 0],
        vec![0xfe, 254, 0, 0],
        vec![0xfe, 0x01, 0x00, 0x40],
        vec![0xfe, 0xff, 0xff, 0xff],
        vec![1, 0x42, 0, 1],
        vec![0, 0, 0, 1],
        vec![3, 1, 2],
    ];
    for frame in bad_frames {
        let mut body = prefix.clone();
        body.extend_from_slice(&frame);
        assert!(decode_lite_response(
            &body,
            TL_LITESERVER_ACCOUNT_STATE,
            decode_account_state
        )
        .is_err());
    }

    let tx_body = tl_encode_transaction_list_response(
        &[tl_sample_block_id(11), tl_sample_block_id(12)],
        &[1, 2, 3, 4],
    );
    assert!(decode_lite_response(
        &tx_body,
        TL_LITESERVER_TRANSACTION_LIST,
        decode_transaction_list
    )
    .is_ok());
    let mut tx_trailing = tx_body.clone();
    tx_trailing.push(0xfe);
    assert!(decode_lite_response(
        &tx_trailing,
        TL_LITESERVER_TRANSACTION_LIST,
        decode_transaction_list
    )
    .is_err());

    // Vector length bounds and oversized declared vectors must fail before
    // large allocation.
    let mut huge_vec = TL_LITESERVER_TRANSACTION_LIST.to_le_bytes().to_vec();
    huge_vec.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_lite_response(
        &huge_vec,
        TL_LITESERVER_TRANSACTION_LIST,
        decode_transaction_list
    )
    .is_err());
    let mut over_cap = TL_LITESERVER_TRANSACTION_LIST.to_le_bytes().to_vec();
    over_cap.extend_from_slice(&((MAX_TL_VECTOR_LEN as u32) + 1).to_le_bytes());
    assert!(decode_lite_response(
        &over_cap,
        TL_LITESERVER_TRANSACTION_LIST,
        decode_transaction_list
    )
    .is_err());

    // Wrong success constructor and trailing bytes on scalar responses.
    let mut time = TL_LITESERVER_CURRENT_TIME.to_le_bytes().to_vec();
    time.extend_from_slice(&7i32.to_le_bytes());
    assert!(decode_lite_response(&time, TL_LITESERVER_CURRENT_TIME, decode_current_time).is_ok());
    time.push(0);
    assert!(decode_lite_response(&time, TL_LITESERVER_CURRENT_TIME, decode_current_time).is_err());
    assert!(decode_lite_response(
        &encode_get_time(),
        TL_LITESERVER_CURRENT_TIME,
        decode_current_time
    )
    .is_err());
}

#[test]
fn tl_bytes_boundary_roundtrips_and_skip_parity() {
    let lengths = [
        0usize, 1, 2, 3, 4, 252, 253, 254, 255, 256, 1024, 65536,
    ];
    for (idx, &len) in lengths.iter().enumerate() {
        let mut rng = SplitMix64::new(0x1000_0000 ^ (idx as u64) ^ ((len as u64) << 16));
        let mut data = vec![0u8; len];
        rng.fill(&mut data);

        let mut writer = TlWriter::new();
        writer.write_bytes(&data).unwrap();
        let encoded_len = writer.len();
        let mut frame = writer.into_bytes();

        let header_len = if len <= 253 {
            assert_eq!(frame[0] as usize, len);
            1usize
        } else {
            assert_eq!(frame[0], 0xfe);
            let decoded =
                usize::from(frame[1]) | (usize::from(frame[2]) << 8) | (usize::from(frame[3]) << 16);
            assert_eq!(decoded, len);
            4usize
        };
        let pad = (4 - ((header_len + len) % 4)) % 4;
        assert_eq!(encoded_len, header_len + len + pad);
        assert_eq!(frame.len(), encoded_len);
        assert!(frame[header_len + len..].iter().all(|&b| b == 0));

        let sentinel = 0xA5B6_C7D8u32;
        frame.extend_from_slice(&sentinel.to_le_bytes());

        let mut read_reader = TlReader::new(&frame);
        assert_eq!(read_reader.read_bytes().unwrap(), data);
        let pos_after_bytes = read_reader.position();
        assert_eq!(read_reader.read_u32().unwrap(), sentinel);
        read_reader.ensure_consumed().unwrap();

        let mut skip_reader = TlReader::new(&frame);
        skip_reader.skip_bytes().unwrap();
        assert_eq!(skip_reader.position(), pos_after_bytes);
        assert_eq!(skip_reader.read_u32().unwrap(), sentinel);
        skip_reader.ensure_consumed().unwrap();

        // Every truncated prefix must be rejected by both APIs with identical
        // accept/reject behavior (skip_bytes/read_bytes parity).
        for cut in 0..frame.len() {
            let slice = &frame[..cut];
            let mut a = TlReader::new(slice);
            let ra = a.read_bytes();
            let mut b = TlReader::new(slice);
            let rb = b.skip_bytes();
            assert_eq!(
                ra.is_ok(),
                rb.is_ok(),
                "read_bytes/skip_bytes parity mismatch len={len} cut={cut}"
            );
            if let Ok(ra_bytes) = ra {
                assert_eq!(a.position(), b.position());
                assert_eq!(ra_bytes, data);
            }
        }
    }

    let malformed: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xff, 0, 0, 0],
        vec![0xfe],
        vec![0xfe, 0, 0, 0],
        vec![0xfe, 1, 0, 0, 0xaa, 0, 0, 0],
        vec![0xfe, 253, 0, 0],
        vec![0xfe, 254, 0, 0],
        vec![0xfe, 0x01, 0x00, 0x40], // MAX_TL_BYTES + 1
        vec![0xfe, 0xff, 0xff, 0xff],
        vec![1, 0x42, 0, 1],
        vec![0, 0, 0, 1],
        vec![3, 1, 2],
        {
            let mut v = vec![0xfe];
            v.extend_from_slice(&[254u8, 0, 0]);
            v.extend(std::iter::repeat_n(0x11, 254));
            v.extend_from_slice(&[0, 1]);
            v
        },
    ];
    for frame in malformed {
        let mut a = TlReader::new(&frame);
        let ra = a.read_bytes();
        let mut b = TlReader::new(&frame);
        let rb = b.skip_bytes();
        assert!(matches!(ra, Err(CoreError::Protocol(_))), "frame {frame:?}");
        assert_eq!(ra.is_ok(), rb.is_ok(), "parity frame {frame:?}");
        assert!(matches!(rb, Err(CoreError::Protocol(_))), "frame {frame:?}");
    }

    // Writer must refuse > MAX_TL_BYTES without mutating its buffer.
    let too_big = vec![0u8; MAX_TL_BYTES + 1];
    let mut w = TlWriter::new();
    let err = w.write_bytes(&too_big).unwrap_err();
    assert!(matches!(err, CoreError::InvalidInput(_)));
    assert!(w.is_empty());
}

#[test]
fn tl_lite_server_error_sanitization_stress() {
    const TARGET: usize = MAX_TL_BYTES;
    let pattern = "\x1b[31mred\x1b[0m\0\n\r\t\x07é🔥abc";
    let mut message = String::with_capacity(TARGET);
    while message.len() + pattern.len() <= TARGET {
        message.push_str(pattern);
    }
    while message.len() < TARGET {
        message.push('Z');
    }
    assert_eq!(message.len(), TARGET);

    let mut w = TlWriter::new();
    w.write_u32(TL_LITESERVER_ERROR);
    w.write_i32(-13);
    w.write_string(&message).unwrap();
    let body = w.into_bytes();

    let decoded = decode_lite_response(&body, TL_LITESERVER_CURRENT_TIME, decode_current_time)
        .expect("4 MiB error response should decode cleanly");
    let err = match decoded {
        LiteResponse::ServerError(e) => e,
        other => panic!("expected liteServer.error, got {other:?}"),
    };
    assert_eq!(err.code, -13);
    assert_eq!(
        err.message.chars().count(),
        1024,
        "decoded liteServer.error message must be capped at 1024 scalar values"
    );

    let rendered = err.to_string();
    assert!(
        !rendered.chars().any(|c| c.is_control()),
        "Display leaked control characters: {rendered:?}"
    );
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\0'));
    let prefix = format!("liteServer error {}: ", err.code);
    assert!(rendered.starts_with(&prefix));
    let message_part = &rendered[prefix.len()..];
    assert!(
        message_part.chars().count() <= MAX_LITE_ERROR_MESSAGE_CHARS,
        "Display message part exceeds cap: {}",
        message_part.chars().count()
    );
    assert_eq!(message_part.chars().count(), MAX_LITE_ERROR_MESSAGE_CHARS);

    // Direct sanitizer checks including ANSI/NUL and multi-byte truncation.
    assert_eq!(
        sanitize_error_message("a\0b\nc\x1b[1m", 100),
        "a b c [1m"
    );
    assert_eq!(sanitize_error_message("ééééé", 3), "ééé");
    assert_eq!(sanitize_error_message("\x1b[31mred\x1b[0m", 4), " [31");
    let long_multi = "é".repeat(500);
    assert_eq!(
        sanitize_error_message(&long_multi, MAX_LITE_ERROR_MESSAGE_CHARS)
            .chars()
            .count(),
        MAX_LITE_ERROR_MESSAGE_CHARS
    );

    // Trailing garbage after an oversized error response must still be rejected.
    let mut noisy = body.clone();
    noisy.push(0);
    assert!(decode_lite_response(
        &noisy,
        TL_LITESERVER_CURRENT_TIME,
        decode_current_time
    )
    .is_err());

    // Small error with controls still gets sanitized on Display.
    let small = LiteServerError {
        code: -1,
        message: "bad\n\r\t\0\x1b[31mred\x1b[0m\x07end".to_string(),
    };
    let rendered_small = small.to_string();
    assert!(!rendered_small.chars().any(|c| c.is_control()));
    assert!(rendered_small.contains("liteServer error -1:"));
    assert!(rendered_small.contains("[31mred [0m"));

    // Error constructor with 0xff framing / non-canonical 0xfe / bad padding
    // must be rejected too.
    let mut bad_frames: Vec<Vec<u8>> = Vec::new();
    for frame in [
        vec![0xff, 0, 0, 0],
        vec![0xfe, 1, 0, 0, 0xaa, 0, 0, 0],
        vec![1, 0x42, 0, 1],
        vec![0xfe, 254, 0, 0],
    ] {
        let mut b = TL_LITESERVER_ERROR.to_le_bytes().to_vec();
        b.extend_from_slice(&(-13i32).to_le_bytes());
        b.extend_from_slice(&frame);
        bad_frames.push(b);
    }
    for b in bad_frames {
        assert!(decode_lite_response(&b, TL_LITESERVER_CURRENT_TIME, decode_current_time).is_err());
    }
}

// ---------------------------------------------------------------------------
// 2. BOC, exotic cells & Merkle proof differential/fuzz QA
// ---------------------------------------------------------------------------

fn encode_subgraph(nodes: &[RawNode], roots: &[usize]) -> Vec<u8> {
    fn remap(
        old_idx: usize,
        nodes: &[RawNode],
        map: &mut HashMap<usize, usize>,
        out: &mut Vec<RawNode>,
    ) -> usize {
        if let Some(&idx) = map.get(&old_idx) {
            return idx;
        }
        let node = &nodes[old_idx];
        let mut new_refs = Vec::with_capacity(node.refs.len());
        for &r in &node.refs {
            new_refs.push(remap(r, nodes, map, out));
        }
        let new_idx = out.len();
        let mut cloned = node.clone();
        cloned.refs = new_refs;
        out.push(cloned);
        map.insert(old_idx, new_idx);
        new_idx
    }
    let mut map = HashMap::new();
    let mut out = Vec::new();
    let mut new_roots = Vec::new();
    for &r in roots {
        new_roots.push(remap(r, nodes, &mut map, &mut out));
    }
    encode_boc_crc(&out, &new_roots)
}

struct Graph {
    nodes: Vec<RawNode>,
}

impl Graph {
    fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    fn push(&mut self, node: RawNode) -> usize {
        let idx = self.nodes.len();
        self.nodes.push(node);
        idx
    }

    fn add_ordinary_bits(&mut self, tb: Tb, refs: &[usize]) -> usize {
        let mut mask = 0u8;
        for &r in refs {
            mask |= self.nodes[r].level_mask;
        }
        let (data, bit_len) = tb.finish();
        self.push(RawNode {
            level_mask: mask,
            exotic: false,
            has_hashes: false,
            data,
            bit_len,
            refs: refs.to_vec(),
        })
    }

    fn add_pruned(&mut self, mask: u8, hashes: &[[u8; 32]], depths: &[u16]) -> usize {
        assert_eq!(hashes.len(), depths.len());
        assert_eq!(mask.count_ones() as usize, hashes.len());
        let mut data = vec![1u8, mask];
        for h in hashes {
            data.extend_from_slice(h);
        }
        for d in depths {
            data.extend_from_slice(&d.to_be_bytes());
        }
        let bit_len = data.len() * 8;
        self.push(RawNode {
            level_mask: mask,
            exotic: true,
            has_hashes: false,
            data,
            bit_len,
            refs: Vec::new(),
        })
    }

    fn info(&self, idx: usize) -> ([u8; 32], u16, u8) {
        let roots = ProofCell::from_boc(&encode_subgraph(&self.nodes, &[idx]))
            .expect("test helper graph should parse");
        let cell = &roots[0];
        (cell.hash(0), cell.depth(0), cell.level_mask().0)
    }

    fn add_merkle_proof(&mut self, child: usize) -> usize {
        let (hash, depth, mask) = self.info(child);
        let mut data = vec![3u8];
        data.extend_from_slice(&hash);
        data.extend_from_slice(&depth.to_be_bytes());
        assert_eq!(data.len(), 35);
        self.push(RawNode {
            level_mask: mask >> 1,
            exotic: true,
            has_hashes: false,
            data,
            bit_len: 280,
            refs: vec![child],
        })
    }

    fn add_merkle_update(&mut self, old: usize, new: usize) -> usize {
        let (old_hash, old_depth, old_mask) = self.info(old);
        let (new_hash, new_depth, new_mask) = self.info(new);
        let mut data = vec![4u8];
        data.extend_from_slice(&old_hash);
        data.extend_from_slice(&new_hash);
        data.extend_from_slice(&old_depth.to_be_bytes());
        data.extend_from_slice(&new_depth.to_be_bytes());
        assert_eq!(data.len(), 69);
        self.push(RawNode {
            level_mask: (old_mask | new_mask) >> 1,
            exotic: true,
            has_hashes: false,
            data,
            bit_len: 552,
            refs: vec![old, new],
        })
    }
}

fn parse_boc_nodes(nodes: &[RawNode], roots: &[usize]) -> CoreResult<Vec<ProofCell>> {
    ProofCell::from_boc(&encode_subgraph(nodes, roots))
}

/// Build a valid CRC-protected BOC of exactly `target` bytes for every
/// representable length >= 17. Uses `roots_count` duplicate root entries only
/// for the single structural gap (271 bytes) where offset_bytes bumps.
fn build_valid_boc_exact_len(target: usize) -> (Vec<u8>, usize) {
    assert!(target >= 17);
    let mut chosen: Option<(usize, usize, usize, usize)> = None;
    'outer: for roots_count in 1..=64usize {
        for n in roots_count..=20usize {
            for ob in 1..=4usize {
                if target <= 13 + roots_count + ob {
                    continue;
                }
                let body = target - 13 - roots_count - ob;
                let bits = if body == 0 {
                    0
                } else {
                    (usize::BITS - body.leading_zeros()) as usize
                };
                let actual_ob = bits.div_ceil(8).max(1);
                if actual_ob != ob {
                    continue;
                }
                let base = 3 * n - 1;
                if body >= base && body - base <= 127 * n {
                    chosen = Some((n, roots_count, ob, body));
                    break 'outer;
                }
            }
        }
    }
    let (n, roots_count, ob, body) = chosen.expect("target length must be representable");
    let sum_data = body - (3 * n - 1);
    let mut lens = vec![0usize; n];
    let mut remaining = sum_data;
    for slot in lens.iter_mut() {
        let take = remaining.min(127);
        *slot = take;
        remaining -= take;
    }
    assert_eq!(remaining, 0);

    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
    out.push(0x40 | 0x01); // CRC on, size_bytes = 1
    out.push(ob as u8);
    out.push(n as u8);
    out.push(roots_count as u8);
    out.push(0);
    push_be_var(&mut out, body, ob);
    // root index 0 (duplicate roots when roots_count > 1)
    out.extend(std::iter::repeat_n(0u8, roots_count));

    let mut rng = SplitMix64::new(0x9000_0000 ^ (target as u64) ^ ((n as u64) << 16));
    for (i, &data_len) in lens.iter().enumerate() {
        let refs_count = if i + 1 < n { 1 } else { 0 };
        out.push(refs_count as u8);
        out.push((data_len * 2) as u8); // unpadded full bytes
        let mut data = vec![0u8; data_len];
        rng.fill(&mut data);
        out.extend_from_slice(&data);
        if refs_count == 1 {
            out.push((i + 1) as u8);
        }
    }
    assert_eq!(out.len(), target - 4);
    let crc = reference_crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    assert_eq!(out.len(), target);
    (out, roots_count)
}

#[test]
fn boc_crc32c_differential_matches_reference_all_lengths_0_to_1024() {
    // Reference bitwise CRC32C vs both production implementations on raw
    // buffers of every length 0..=1024.
    for len in 0..=1024usize {
        let mut rng = SplitMix64::new(0xC0FF_EE00 ^ len as u64);
        let mut data = vec![0u8; len];
        rng.fill(&mut data);
        assert_eq!(
            reference_crc32c(&data),
            crc32c(&data),
            "crc32c mismatch at length {len}"
        );
    }

    // Build a valid BOC at every representable length 17..=1024, verify
    // acceptance against the independent reference CRC and verify 1-bit-flip
    // rejection at header, middle and CRC-trailer positions. Tiny buffers
    // 0..=16 are structurally impossible BOCs and must be rejected cleanly.
    for target in 0..=1024usize {
        if target < 17 {
            let mut bytes = vec![0u8; target];
            if target >= 4 {
                bytes[..4].copy_from_slice(&0xb5ee_9c72u32.to_be_bytes());
            }
            assert!(
                ProofCell::from_boc(&bytes).is_err(),
                "length {target} cannot be a valid BOC"
            );
            continue;
        }
        let (valid, roots_count) = build_valid_boc_exact_len(target);
        assert_eq!(valid.len(), target);
        let roots = ProofCell::from_boc(&valid)
            .unwrap_or_else(|e| panic!("valid BOC length {target} rejected: {e}"));
        assert_eq!(roots.len(), roots_count);
        assert!(roots
            .iter()
            .all(|r| r.cell_type() == CellType::Ordinary));

        let positions = [0usize, target / 2, target - 1];
        for (k, &pos) in positions.iter().enumerate() {
            let mut bad = valid.clone();
            let bit = (k + target) % 8;
            bad[pos] ^= 1u8 << bit;
            assert!(
                ProofCell::from_boc(&bad).is_err(),
                "1-bit flip accepted at BOC length {target}, byte {pos}, bit {bit}"
            );
        }
    }
}

#[test]
fn boc_graph_edge_cases_cycles_duplicate_roots_depth_and_dag_bomb() {
    let leaf = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: Vec::new(),
        bit_len: 0,
        refs: Vec::new(),
    };

    let parse_raw = |nodes: &[RawNode], roots: &[usize]| -> CoreResult<Vec<ProofCell>> {
        ProofCell::from_boc(&encode_boc_crc(nodes, roots))
    };

    // Self-loop 0 -> 0 (root [0]).
    let self_loop = vec![RawNode {
        refs: vec![0],
        ..leaf.clone()
    }];
    assert!(parse_raw(&self_loop, &[0]).is_err());

    // Reachable cycle 0 -> 1 -> 0 (root [0]).
    let two_cycle = vec![
        RawNode {
            refs: vec![1],
            ..leaf.clone()
        },
        RawNode {
            refs: vec![0],
            ..leaf.clone()
        },
    ];
    assert!(parse_raw(&two_cycle, &[0]).is_err());

    // Unreachable cycle 1 -> 1 (root [0], cell 1 unreachable).
    let unreachable_cycle = vec![
        leaf.clone(),
        RawNode {
            refs: vec![1],
            ..leaf.clone()
        },
    ];
    assert!(parse_raw(&unreachable_cycle, &[0]).is_err());

    // Duplicate roots [0, 0] on an acyclic 2-cell graph: deterministic, valid,
    // exact equal hashes.
    let mut leaf_tb = Tb::new();
    leaf_tb.uint(0xAB, 8);
    let leaf_node = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: leaf_tb.finish().0,
        bit_len: 8,
        refs: Vec::new(),
    };
    let mut dup_root_tb = Tb::new();
    dup_root_tb.uint(0xCD, 8);
    let dup_root_node = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: dup_root_tb.finish().0,
        bit_len: 8,
        refs: vec![1],
    };
    let dup_boc = encode_boc_crc(&[dup_root_node, leaf_node.clone()], &[0, 0]);
    let roots_a = ProofCell::from_boc(&dup_boc).unwrap();
    let roots_b = ProofCell::from_boc(&dup_boc).unwrap();
    assert_eq!(roots_a.len(), 2);
    assert_eq!(roots_b.len(), 2);
    assert_eq!(roots_a[0].hash(0), roots_a[1].hash(0));
    assert_eq!(roots_a[0].hash(0), roots_b[0].hash(0));
    assert_eq!(
        roots_a[0].representation_hash(),
        roots_a[1].representation_hash()
    );
    assert_eq!(roots_a[0].hash(0), roots_b[1].hash(0));
    assert_eq!(roots_a[0].refs()[0].hash(0), roots_a[1].refs()[0].hash(0));

    // Depth boundary: 511 and 512 edges valid, 513 edges rejected.
    let chain = |edges: usize| -> Vec<RawNode> {
        let mut nodes = Vec::new();
        for i in 0..=edges {
            let refs = if i < edges { vec![i + 1] } else { Vec::new() };
            nodes.push(RawNode {
                refs,
                ..leaf.clone()
            });
        }
        nodes
    };
    for edges in [511usize, 512] {
        let nodes = chain(edges);
        let roots = parse_raw(&nodes, &[0])
            .unwrap_or_else(|e| panic!("depth {edges} should be valid: {e}"));
        assert_eq!(roots[0].depth(0), edges as u16);
    }
    let too_deep = chain(MAX_BOC_DEPTH + 1);
    assert!(parse_raw(&too_deep, &[0]).is_err());

    // 4-ref exponential DAG bomb: (4^9 - 1)/3 = 87,381 expanded nodes >
    // MAX_BOC_CELLS (65,536), rejected in under 1 ms.
    let mut bomb = Vec::new();
    for i in 0..9usize {
        let refs = if i < 8 { vec![i + 1; 4] } else { Vec::new() };
        bomb.push(RawNode {
            refs,
            ..leaf.clone()
        });
    }
    let bomb_boc = encode_boc_crc(&bomb, &[0]);
    let started = Instant::now();
    let result = ProofCell::from_boc(&bomb_boc);
    let elapsed = started.elapsed();
    assert!(result.is_err(), "4-ref DAG bomb must be rejected");
    assert!(
        elapsed < Duration::from_millis(1),
        "4-ref DAG bomb rejection took {elapsed:?}"
    );
}

#[test]
fn boc_sparse_pruned_branch_hash_and_depth_are_exact() {
    for mask in 1u8..=7u8 {
        let n = mask.count_ones() as usize;
        let hashes: Vec<[u8; 32]> = (0..n)
            .map(|i| [0x10u8 + mask * 16 + i as u8; 32])
            .collect();
        let depths: Vec<u16> = (0..n).map(|i| (3 + i as u16 * 5).min(1024)).collect();
        let mut g = Graph::new();
        let idx = g.add_pruned(mask, &hashes, &depths);
        let roots = parse_boc_nodes(&g.nodes, &[idx]).unwrap();
        let cell = &roots[0];
        let level_mask = LevelMask(mask);
        assert_eq!(cell.cell_type(), CellType::PrunedBranch, "mask {mask}");
        assert_eq!(cell.level_mask(), level_mask, "mask {mask}");
        assert_eq!(cell.level(), level_mask.level(), "mask {mask}");
        let expected_bits = 16 + 34 * 8 * n;
        assert_eq!(cell.bit_len(), expected_bits, "mask {mask}");

        // Independent representation hash over [d1, d2] || data.
        let data = g.nodes[idx].data.clone();
        let d1 = 0x08u8 | (mask << 5);
        let d2 = (data.len() + expected_bits / 8) as u8;
        let repr = sha256_parts(&[&[d1, d2], &data]);

        for level in 0u8..=4 {
            let idx_hash = level_mask.apply(level).hash_index();
            if idx_hash < n {
                assert_eq!(
                    cell.hash(level),
                    hashes[idx_hash],
                    "mask {mask} level {level} hash"
                );
                assert_eq!(
                    cell.depth(level),
                    depths[idx_hash],
                    "mask {mask} level {level} depth"
                );
            } else {
                assert_eq!(
                    cell.hash(level),
                    repr,
                    "mask {mask} level {level} expected representation hash"
                );
                assert_eq!(cell.depth(level), 0, "mask {mask} level {level} depth");
            }
        }
        assert_eq!(cell.representation_hash(), repr, "mask {mask}");
    }

    // PrunedBranch stored depth > 1024 must be rejected.
    let mut bad_data = vec![1u8, 1u8];
    bad_data.extend_from_slice(&[0x11u8; 32]);
    bad_data.extend_from_slice(&1025u16.to_be_bytes());
    let bad_node = RawNode {
        level_mask: 1,
        exotic: true,
        has_hashes: false,
        data: bad_data,
        bit_len: 288,
        refs: Vec::new(),
    };
    assert!(parse_boc_nodes(&[bad_node], &[0]).is_err());
}

#[test]
fn boc_merkle_proof_update_and_compact_depth_hash_mismatches_rejected() {
    // MerkleProof valid, then hash mismatch / depth > 1024 / depth mismatch.
    let mut child_tb = Tb::new();
    child_tb.uint(0x42, 8);
    let child_node = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: child_tb.finish().0,
        bit_len: 8,
        refs: Vec::new(),
    };
    let mut g = Graph::new();
    let child_idx = g.add_ordinary_bits(
        {
            let mut b = Tb::new();
            b.uint(0x42, 8);
            b
        },
        &[],
    );
    let (child_hash, child_depth, _) = g.info(child_idx);
    let mut valid_mp_data = vec![3u8];
    valid_mp_data.extend_from_slice(&child_hash);
    valid_mp_data.extend_from_slice(&child_depth.to_be_bytes());
    let valid_mp = RawNode {
        level_mask: 0,
        exotic: true,
        has_hashes: false,
        data: valid_mp_data.clone(),
        bit_len: 280,
        refs: vec![0],
    };
    let parsed_mp = ProofCell::from_boc(&encode_boc_crc(
        &[child_node.clone(), valid_mp.clone()],
        &[1],
    ))
    .unwrap();
    let unwrapped = unwrap_merkle_proof(&parsed_mp[0], &child_hash).unwrap();
    assert_eq!(unwrapped.hash(0), child_hash);
    assert!(unwrap_merkle_proof(&parsed_mp[0], &[0x55; 32]).is_err());
    assert!(unwrap_merkle_proof(&parsed_mp[0].refs()[0], &child_hash).is_err());

    for (label, mut data) in [
        ("hash mismatch", {
            let mut d = valid_mp_data.clone();
            d[1] ^= 0x01;
            d
        }),
        ("depth > 1024", {
            let mut d = valid_mp_data.clone();
            d[33..35].copy_from_slice(&1025u16.to_be_bytes());
            d
        }),
        ("depth mismatch", {
            let mut d = valid_mp_data.clone();
            d[33..35].copy_from_slice(&1u16.to_be_bytes());
            d
        }),
    ] {
        let bad = RawNode {
            data: std::mem::take(&mut data),
            ..valid_mp.clone()
        };
        assert!(
            ProofCell::from_boc(&encode_boc_crc(&[child_node.clone(), bad], &[1])).is_err(),
            "MerkleProof {label} must be rejected"
        );
    }

    // MerkleUpdate valid, then old/new hash mismatch and depth > 1024/mismatch.
    let mut child2_tb = Tb::new();
    child2_tb.uint(0x77, 8);
    let child2_node = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: child2_tb.finish().0,
        bit_len: 8,
        refs: Vec::new(),
    };
    let c1_idx = g.add_ordinary_bits(
        {
            let mut b = Tb::new();
            b.uint(0x77, 8);
            b
        },
        &[],
    );
    let (child2_hash, child2_depth, _) = g.info(c1_idx);
    let mut valid_mu_data = vec![4u8];
    valid_mu_data.extend_from_slice(&child_hash);
    valid_mu_data.extend_from_slice(&child2_hash);
    valid_mu_data.extend_from_slice(&child_depth.to_be_bytes());
    valid_mu_data.extend_from_slice(&child2_depth.to_be_bytes());
    let valid_mu = RawNode {
        level_mask: 0,
        exotic: true,
        has_hashes: false,
        data: valid_mu_data.clone(),
        bit_len: 552,
        refs: vec![0, 1],
    };
    assert!(ProofCell::from_boc(&encode_boc_crc(
        &[child_node.clone(), child2_node.clone(), valid_mu.clone()],
        &[2]
    ))
    .is_ok());
    let mut mu_bad_cases = Vec::new();
    let mut d = valid_mu_data.clone();
    d[1] ^= 0x01;
    mu_bad_cases.push(("old hash mismatch", d));
    let mut d = valid_mu_data.clone();
    d[33] ^= 0x01;
    mu_bad_cases.push(("new hash mismatch", d));
    let mut d = valid_mu_data.clone();
    d[65..67].copy_from_slice(&1025u16.to_be_bytes());
    mu_bad_cases.push(("old depth > 1024", d));
    let mut d = valid_mu_data.clone();
    d[67..69].copy_from_slice(&1025u16.to_be_bytes());
    mu_bad_cases.push(("new depth > 1024", d));
    let mut d = valid_mu_data.clone();
    d[65..67].copy_from_slice(&1u16.to_be_bytes());
    mu_bad_cases.push(("old depth mismatch", d));
    let mut d = valid_mu_data;
    d[67..69].copy_from_slice(&1u16.to_be_bytes());
    mu_bad_cases.push(("new depth mismatch", d));
    for (label, data) in mu_bad_cases {
        let bad = RawNode {
            data,
            ..valid_mu.clone()
        };
        assert!(
            ProofCell::from_boc(&encode_boc_crc(
                &[child_node.clone(), child2_node.clone(), bad],
                &[2]
            ))
            .is_err(),
            "MerkleUpdate {label} must be rejected"
        );
    }

    // CompactMerkleUpdate (GV19) valid and tampered variants through the public
    // verify entrypoint.
    assert_eq!(
        verify_compact_case(CompactCase::ValidUnpruned).unwrap(),
        VerifiedAccountState::Absent
    );
    assert_eq!(
        verify_compact_case(CompactCase::ValidPruned).unwrap(),
        VerifiedAccountState::Absent
    );
    for case in [
        CompactCase::WrongTag,
        CompactCase::HashMismatch,
        CompactCase::OldDepthOver1024,
        CompactCase::NewDepthOver1024,
        CompactCase::NewDepthMismatch,
        CompactCase::OrdinaryNewRef,
        CompactCase::PrunedNewDepthOver1024,
    ] {
        assert!(
            verify_compact_case(case).is_err(),
            "CompactMerkleUpdate case {case:?} must be rejected"
        );
    }
}

// ---------------------------------------------------------------------------
// Synthetic AccountState proof scenarios (basechain / masterchain / GV19)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ScenarioCfg {
    masterchain: bool,
    present: bool,
    account_hash: [u8; 32],
    account_cell_addr: Option<TonAddress>,
    account_anycast_depth: Option<u8>,
    leaf_split_depth: Option<u8>,
    account_tail_bits: bool,
    account_tail_ref: bool,
    shard_pfx_bits: u32,
    shard_prefix: u64,
    shard_seqno: u32,
}

impl Default for ScenarioCfg {
    fn default() -> Self {
        Self {
            masterchain: false,
            present: true,
            account_hash: [0xA5; 32],
            account_cell_addr: None,
            account_anycast_depth: None,
            leaf_split_depth: None,
            account_tail_bits: false,
            account_tail_ref: false,
            shard_pfx_bits: 0,
            shard_prefix: 0,
            shard_seqno: 123,
        }
    }
}

struct Scenario {
    raw: AccountStateRaw,
    mc_block: BlockIdExt,
    account: TonAddress,
}

fn store_empty_depth_balance(tb: &mut Tb) {
    tb.uint(0, 5); // split_depth
    tb.grams(0);
    tb.bit(false);
}

fn add_account_node(
    g: &mut Graph,
    addr: &TonAddress,
    anycast_depth: Option<u8>,
    trailing_bits: bool,
    trailing_ref: bool,
) -> usize {
    let mut tb = Tb::new();
    tb.bit(true); // account$1
    tb.uint(2, 2); // addr_std$10
    if let Some(depth) = anycast_depth {
        tb.bit(true);
        tb.uint(depth as u128, 5);
        for _ in 0..depth {
            tb.bit(false);
        }
    } else {
        tb.bit(false);
    }
    tb.uint(addr.workchain as u8 as u128, 8);
    tb.bytes(&addr.hash);
    // StorageUsed: cells, bits (VarUInteger 7)
    tb.var_uint(0, 3);
    tb.var_uint(0, 3);
    tb.uint(0b000, 3); // storage_extra_none
    tb.uint(1234, 32); // last_paid
    tb.bit(false); // due payment None
    // AccountStorage
    tb.uint(43, 64); // last_trans_lt = last_trans_lt(42) + 1
    tb.grams(1_000_000_000);
    tb.bit(false); // no extra currencies
    tb.bit(true); // account_active$1
    for _ in 0..5 {
        tb.bit(false); // inline StateInit with all Maybe fields absent
    }
    if trailing_bits {
        tb.bit(true);
    }
    let mut refs = Vec::new();
    if trailing_ref {
        let extra = g.add_ordinary_bits(Tb::new(), &[]);
        refs.push(extra);
    }
    g.add_ordinary_bits(tb, &refs)
}

fn add_accounts_node(
    g: &mut Graph,
    present: bool,
    account_hash: &[u8; 32],
    leaf_split_depth: u8,
    account_idx: Option<usize>,
) -> usize {
    if !present {
        let mut wb = Tb::new();
        wb.bit(false);
        store_empty_depth_balance(&mut wb);
        return g.add_ordinary_bits(wb, &[]);
    }
    let acct = account_idx.expect("present account cell");
    let mut leaf_tb = Tb::new();
    store_hm_long_label(&mut leaf_tb, 256, account_hash, 256);
    leaf_tb.uint(leaf_split_depth as u128, 5);
    leaf_tb.grams(1_000_000_000);
    leaf_tb.bit(false);
    leaf_tb.bytes(&[0x33; 32]); // last_trans_hash
    leaf_tb.uint(42, 64); // last_trans_lt
    let leaf = g.add_ordinary_bits(leaf_tb, &[acct]);
    let mut wb = Tb::new();
    wb.bit(true);
    store_empty_depth_balance(&mut wb);
    g.add_ordinary_bits(wb, &[leaf])
}

fn build_shard_state_node(
    g: &mut Graph,
    accounts_idx: usize,
    workchain: i32,
    custom_extra: Option<usize>,
    shard_pfx_bits: u32,
    shard_prefix: u64,
    seq_no: u32,
) -> usize {
    let out_msg = g.add_ordinary_bits(Tb::new(), &[]);
    let extra_ref = g.add_ordinary_bits(Tb::new(), &[]);
    let mut refs = vec![out_msg, accounts_idx, extra_ref];
    if let Some(extra) = custom_extra {
        refs.push(extra);
    }
    let mut tb = Tb::new();
    tb.uint(0x9023_afe2, 32);
    tb.uint(0, 32); // global_id
    tb.uint(0, 2); // ShardIdent tag
    tb.uint(shard_pfx_bits as u128, 6);
    tb.uint(workchain as u32 as u128, 32);
    tb.uint(shard_prefix as u128, 64);
    tb.uint(seq_no as u128, 32); // seq_no
    tb.uint(100, 32); // vert_seq_no
    tb.uint(1_700_000_000, 32); // gen_utime
    tb.uint(0, 64); // gen_lt
    tb.uint(0, 32); // min_ref_mc_seqno
    tb.bit(false); // before_split
    tb.bit(custom_extra.is_some()); // custom
    g.add_ordinary_bits(tb, &refs)
}

fn build_block_node(g: &mut Graph, state_update_idx: usize) -> usize {
    let d1 = g.add_ordinary_bits(Tb::new(), &[]);
    let d2 = g.add_ordinary_bits(Tb::new(), &[]);
    let d3 = g.add_ordinary_bits(Tb::new(), &[]);
    let mut tb = Tb::new();
    tb.uint(0x11ef_55aa, 32);
    tb.uint(0, 32); // global_id
    g.add_ordinary_bits(tb, &[d1, d2, state_update_idx, d3])
}

fn build_scenario(cfg: &ScenarioCfg) -> Scenario {
    let workchain: i8 = if cfg.masterchain { -1 } else { 0 };
    let requested_account = TonAddress::new(workchain, cfg.account_hash);
    let cell_account = cfg.account_cell_addr.unwrap_or(requested_account);
    let mut g = Graph::new();
    let account_idx = if cfg.present {
        Some(add_account_node(
            &mut g,
            &cell_account,
            cfg.account_anycast_depth,
            cfg.account_tail_bits,
            cfg.account_tail_ref,
        ))
    } else {
        None
    };
    let raw_state = if cfg.present {
        encode_subgraph(&g.nodes, &[account_idx.expect("account")])
    } else {
        Vec::new()
    };
    let accounts_idx = add_accounts_node(
        &mut g,
        cfg.present,
        &cfg.account_hash,
        cfg.leaf_split_depth.unwrap_or(0),
        account_idx,
    );
    let custom_extra = if cfg.masterchain {
        let mut eb = Tb::new();
        eb.uint(0xcc26, 16);
        eb.bit(false);
        Some(g.add_ordinary_bits(eb, &[]))
    } else {
        None
    };
    let state_seq_no = if cfg.masterchain { 1000 } else { cfg.shard_seqno };
    let target_state_idx = build_shard_state_node(
        &mut g,
        accounts_idx,
        i32::from(workchain),
        custom_extra,
        cfg.shard_pfx_bits,
        cfg.shard_prefix,
        state_seq_no,
    );
    let old_state_idx = g.add_ordinary_bits(Tb::new(), &[]);
    let update_idx = g.add_merkle_update(old_state_idx, target_state_idx);
    let target_block_idx = build_block_node(&mut g, update_idx);
    let target_block_hash = g.info(target_block_idx).0;

    if cfg.masterchain {
        let mp_block = g.add_merkle_proof(target_block_idx);
        let mp_state = g.add_merkle_proof(target_state_idx);
        let proof_boc = encode_subgraph(&g.nodes, &[mp_block, mp_state]);
        let mc_block = BlockIdExt {
            workchain: -1,
            shard: i64::MIN,
            seqno: 1000,
            root_hash: target_block_hash,
            file_hash: [0xCD; 32],
        };
        let raw = AccountStateRaw {
            id: mc_block.clone(),
            shardblk: mc_block.clone(),
            shard_proof: Vec::new(),
            proof: proof_boc,
            state: raw_state,
        };
        return Scenario {
            raw,
            mc_block,
            account: requested_account,
        };
    }

    let shard_file_hash = [0xEF; 32];
    let mut bt_tb = Tb::new();
    bt_tb.bit(false); // bt_leaf$0
    bt_tb.uint(0x0b, 4); // ShardDescr tag
    bt_tb.uint(cfg.shard_seqno as u128, 32);
    bt_tb.uint(0, 32); // reg_mc_seqno
    bt_tb.uint(0, 64); // start_lt
    bt_tb.uint(0, 64); // end_lt
    bt_tb.bytes(&target_block_hash);
    bt_tb.bytes(&shard_file_hash);
    let bt_leaf = g.add_ordinary_bits(bt_tb, &[]);

    let wc_key = 0i32.to_be_bytes();
    let mut hm_tb = Tb::new();
    store_hm_long_label(&mut hm_tb, 32, &wc_key, 32);
    let hm_leaf = g.add_ordinary_bits(hm_tb, &[bt_leaf]);

    let mut extra_tb = Tb::new();
    extra_tb.uint(0xcc26, 16);
    extra_tb.bit(true);
    let mc_extra = g.add_ordinary_bits(extra_tb, &[hm_leaf]);

    let mc_accounts_dummy = g.add_ordinary_bits(Tb::new(), &[]);
    let mc_state_idx = build_shard_state_node(
        &mut g,
        mc_accounts_dummy,
        -1,
        Some(mc_extra),
        0,
        0,
        1000,
    );
    let mc_old_state = g.add_ordinary_bits(Tb::new(), &[]);
    let mc_update_idx = g.add_merkle_update(mc_old_state, mc_state_idx);
    let mc_block_idx = build_block_node(&mut g, mc_update_idx);
    let mc_block_hash = g.info(mc_block_idx).0;
    let mp_mc_block = g.add_merkle_proof(mc_block_idx);
    let mp_mc_state = g.add_merkle_proof(mc_state_idx);
    let shard_proof_boc = encode_subgraph(&g.nodes, &[mp_mc_block, mp_mc_state]);
    let mp_block = g.add_merkle_proof(target_block_idx);
    let mp_state = g.add_merkle_proof(target_state_idx);
    let proof_boc = encode_subgraph(&g.nodes, &[mp_block, mp_state]);

    let mc_block = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: 1000,
        root_hash: mc_block_hash,
        file_hash: [0xCD; 32],
    };
    let shardblk = BlockIdExt {
        workchain: 0,
        shard: i64::MIN,
        seqno: cfg.shard_seqno as i32,
        root_hash: target_block_hash,
        file_hash: shard_file_hash,
    };
    let raw = AccountStateRaw {
        id: mc_block.clone(),
        shardblk,
        shard_proof: shard_proof_boc,
        proof: proof_boc,
        state: raw_state,
    };
    Scenario {
        raw,
        mc_block,
        account: requested_account,
    }
}

#[derive(Clone, Copy, Debug)]
enum CompactCase {
    ValidUnpruned,
    ValidPruned,
    WrongTag,
    HashMismatch,
    OldDepthOver1024,
    NewDepthOver1024,
    NewDepthMismatch,
    OrdinaryNewRef,
    PrunedNewDepthOver1024,
}

fn verify_compact_case(case: CompactCase) -> CoreResult<VerifiedAccountState> {
    let account = TonAddress::new(-1, [0xA5u8; 32]);
    let mut g = Graph::new();
    let mut accounts_tb = Tb::new();
    accounts_tb.bit(false);
    store_empty_depth_balance(&mut accounts_tb);
    let accounts_idx = g.add_ordinary_bits(accounts_tb, &[]);
    let state_idx = build_shard_state_node(&mut g, accounts_idx, -1, None, 0, 0, 1000);
    let (state_hash, state_depth, _) = g.info(state_idx);
    let mp_state = g.add_merkle_proof(state_idx);
    let old_state_idx = g.add_ordinary_bits(Tb::new(), &[]);
    let (old_hash, old_depth, _) = g.info(old_state_idx);

    let (tag, new_hash, old_d, new_d, new_ref) = match case {
        CompactCase::ValidUnpruned => (0x04, state_hash, old_depth, state_depth, mp_state),
        CompactCase::ValidPruned => {
            let pruned = g.add_pruned(1, &[state_hash], &[state_depth]);
            (0x04, state_hash, old_depth, state_depth, pruned)
        }
        CompactCase::WrongTag => (0x05, state_hash, old_depth, state_depth, mp_state),
        CompactCase::HashMismatch => (0x04, [0xEE; 32], old_depth, state_depth, mp_state),
        CompactCase::OldDepthOver1024 => (0x04, state_hash, 1025, state_depth, mp_state),
        CompactCase::NewDepthOver1024 => (0x04, state_hash, old_depth, 1025, mp_state),
        CompactCase::NewDepthMismatch => {
            let wrong = if state_depth == 77 { 78 } else { 77 };
            (0x04, state_hash, old_depth, wrong, mp_state)
        }
        CompactCase::OrdinaryNewRef => (0x04, state_hash, old_depth, state_depth, old_state_idx),
        CompactCase::PrunedNewDepthOver1024 => {
            let pruned = g.add_pruned(1, &[state_hash], &[state_depth]);
            (0x04, state_hash, old_depth, 1025, pruned)
        }
    };
    let mut data = vec![tag];
    data.extend_from_slice(&old_hash);
    data.extend_from_slice(&new_hash);
    data.extend_from_slice(&old_d.to_be_bytes());
    data.extend_from_slice(&new_d.to_be_bytes());
    assert_eq!(data.len(), 69);
    let mut tb = Tb::new();
    tb.bytes(&data);
    let compact_idx = g.add_ordinary_bits(tb, &[old_state_idx, new_ref]);
    let block_idx = build_block_node(&mut g, compact_idx);
    let block_hash = g.info(block_idx).0;
    let mp_block = g.add_merkle_proof(block_idx);
    let proof_boc = encode_subgraph(&g.nodes, &[mp_block, mp_state]);
    let mc_block = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: 1000,
        root_hash: block_hash,
        file_hash: [0xCD; 32],
    };
    let raw = AccountStateRaw {
        id: mc_block.clone(),
        shardblk: mc_block.clone(),
        shard_proof: Vec::new(),
        proof: proof_boc,
        state: Vec::new(),
    };
    verify_and_extract_account_state(&mc_block, &raw, &account)
}

#[test]
fn boc_proof_scenarios_valid_and_explicit_edge_cases_rejected() {
    let base_cfg = ScenarioCfg::default();
    let base = build_scenario(&base_cfg);
    assert_eq!(
        verify_and_extract_account_state(&base.mc_block, &base.raw, &base.account).unwrap(),
        VerifiedAccountState::Present {
            last_trans_lt: 42,
            last_trans_hash: [0x33; 32],
            balance_nano: 1_000_000_000,
            status: AccountStatusKind::Active,
        }
    );

    let mc_cfg = ScenarioCfg {
        masterchain: true,
        ..ScenarioCfg::default()
    };
    let mc = build_scenario(&mc_cfg);
    assert_eq!(
        verify_and_extract_account_state(&mc.mc_block, &mc.raw, &mc.account).unwrap(),
        VerifiedAccountState::Present {
            last_trans_lt: 42,
            last_trans_hash: [0x33; 32],
            balance_nano: 1_000_000_000,
            status: AccountStatusKind::Active,
        }
    );

    // Non-canonical ShardIdent prefixes (pfx_bits=0 with nonzero prefix, and
    // pfx_bits=1 with the low canonical-mask bit set).
    for (pfx_bits, prefix) in [(0u32, 0x8000_0000_0000_0000u64), (1, 1)] {
        let cfg = ScenarioCfg {
            shard_pfx_bits: pfx_bits,
            shard_prefix: prefix,
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(
            verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err(),
            "non-canonical ShardIdent pfx_bits={pfx_bits} prefix={prefix:#x}"
        );
    }
    let cfg = ScenarioCfg {
        masterchain: true,
        shard_pfx_bits: 0,
        shard_prefix: 0x8000_0000_0000_0000,
        ..ScenarioCfg::default()
    };
    let sc = build_scenario(&cfg);
    assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());

    // Negative shardblk.seqno rejected explicitly.
    let mut raw_neg = base.raw.clone();
    raw_neg.shardblk.seqno = -1;
    assert!(verify_and_extract_account_state(&base.mc_block, &raw_neg, &base.account).is_err());

    // Account.addr mismatch (different hash and different workchain).
    for wrong_addr in [
        TonAddress::new(0, [0xA6; 32]),
        TonAddress::new(1, [0xA5; 32]),
    ] {
        let cfg = ScenarioCfg {
            account_cell_addr: Some(wrong_addr),
            ..ScenarioCfg::default()
        };
        let sc = build_scenario(&cfg);
        assert!(
            verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err(),
            "Account.addr mismatch {wrong_addr:?} must be rejected"
        );
    }

    // DepthBalanceInfo.split_depth vs Account.addr anycast depth mismatch.
    let cfg = ScenarioCfg {
        account_anycast_depth: Some(5),
        leaf_split_depth: Some(0),
        ..ScenarioCfg::default()
    };
    let sc = build_scenario(&cfg);
    assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
    let cfg = ScenarioCfg {
        leaf_split_depth: Some(5),
        ..ScenarioCfg::default()
    };
    let sc = build_scenario(&cfg);
    assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
    let cfg = ScenarioCfg {
        account_anycast_depth: Some(5),
        leaf_split_depth: Some(5),
        ..ScenarioCfg::default()
    };
    let sc = build_scenario(&cfg);
    assert_eq!(
        verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).unwrap(),
        VerifiedAccountState::Present {
            last_trans_lt: 42,
            last_trans_hash: [0x33; 32],
            balance_nano: 1_000_000_000,
            status: AccountStatusKind::Active,
        }
    );

    // Inline StateInit trailing bits / refs rejected.
    let cfg = ScenarioCfg {
        account_tail_bits: true,
        ..ScenarioCfg::default()
    };
    let sc = build_scenario(&cfg);
    assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
    let cfg = ScenarioCfg {
        account_tail_ref: true,
        ..ScenarioCfg::default()
    };
    let sc = build_scenario(&cfg);
    assert!(verify_and_extract_account_state(&sc.mc_block, &sc.raw, &sc.account).is_err());
}

#[test]
fn boc_proof_mutations_1500_across_basechain_gv19_masterchain_and_dag() {
    let base = build_scenario(&ScenarioCfg::default());
    assert!(verify_and_extract_account_state(&base.mc_block, &base.raw, &base.account).is_ok());

    // GV19 compact proofs (both MerkleProof and PrunedBranch new_state refs).
    let gv19_a = verify_compact_expected_absent(false);
    let gv19_b = verify_compact_expected_absent(true);
    let mc = build_scenario(&ScenarioCfg {
        masterchain: true,
        ..ScenarioCfg::default()
    });
    assert!(verify_and_extract_account_state(&mc.mc_block, &mc.raw, &mc.account).is_ok());

    // Shared-cell DAG BOC: root -> (a, b, a); a -> leaf; b -> leaf.
    let mut leaf_tb = Tb::new();
    leaf_tb.uint(0xCC, 8);
    let leaf = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: leaf_tb.finish().0,
        bit_len: 8,
        refs: Vec::new(),
    };
    let mut a_tb = Tb::new();
    a_tb.uint(0xAA, 8);
    let a = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: a_tb.finish().0,
        bit_len: 8,
        refs: vec![0],
    };
    let mut b_tb = Tb::new();
    b_tb.uint(0xBB, 8);
    let b = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: b_tb.finish().0,
        bit_len: 8,
        refs: vec![0],
    };
    let mut r_tb = Tb::new();
    r_tb.uint(0xDD, 8);
    let root = RawNode {
        level_mask: 0,
        exotic: false,
        has_hashes: false,
        data: r_tb.finish().0,
        bit_len: 8,
        refs: vec![1, 2, 1],
    };
    let shared_dag_boc = encode_boc_crc(&[leaf, a, b, root], &[3]);
    let dag_roots = ProofCell::from_boc(&shared_dag_boc).unwrap();
    assert_eq!(dag_roots.len(), 1);
    assert_eq!(dag_roots[0].refs().len(), 3);
    assert_eq!(
        dag_roots[0].refs()[0].hash(0),
        dag_roots[0].refs()[2].hash(0)
    );

    let mut total = 0usize;
    for kind in 0..4usize {
        for iter in 0..375usize {
            let mut rng = SplitMix64::new(
                0xB0C_F00D_0000 ^ ((kind as u64) << 20) ^ (iter as u64),
            );
            let source: Vec<u8> = match kind {
                0 => {
                    if iter % 2 == 0 {
                        base.raw.proof.clone()
                    } else {
                        base.raw.shard_proof.clone()
                    }
                }
                1 => {
                    if iter % 2 == 0 {
                        gv19_a.raw.proof.clone()
                    } else {
                        gv19_b.raw.proof.clone()
                    }
                }
                2 => mc.raw.proof.clone(),
                _ => shared_dag_boc.clone(),
            };
            let bad: Vec<u8> = match iter % 3 {
                0 => {
                    let mut m = source;
                    let pos = rng.next_usize(m.len());
                    m[pos] ^= 1u8 << rng.next_usize(8);
                    m
                }
                1 => {
                    let mut m = source;
                    let cut = rng.next_usize(m.len());
                    m.truncate(cut);
                    m
                }
                _ => {
                    let mut m = source;
                    match rng.next_usize(6) {
                        0 => m[0] ^= 0x01,
                        1 => m[4] ^= 0x20,
                        2 => m[5] = 0,
                        3 => m[6] ^= 0x01,
                        4 => {
                            let last = m.len() - 1;
                            m[last] ^= 0x01;
                        }
                        _ => m.push(0),
                    }
                    m
                }
            };

            assert!(
                ProofCell::from_boc(&bad).is_err(),
                "BOC mutation accepted kind={kind} iter={iter}"
            );
            match kind {
                0 => {
                    let mut raw = base.raw.clone();
                    if iter % 2 == 0 {
                        raw.proof = bad;
                    } else {
                        raw.shard_proof = bad;
                    }
                    assert!(verify_and_extract_account_state(
                        &base.mc_block,
                        &raw,
                        &base.account
                    )
                    .is_err());
                }
                1 => {
                    let mut raw = if iter % 2 == 0 {
                        gv19_a.raw.clone()
                    } else {
                        gv19_b.raw.clone()
                    };
                    let mc_block = if iter % 2 == 0 {
                        gv19_a.mc_block.clone()
                    } else {
                        gv19_b.mc_block.clone()
                    };
                    let account = if iter % 2 == 0 {
                        gv19_a.account
                    } else {
                        gv19_b.account
                    };
                    raw.proof = bad;
                    assert!(
                        verify_and_extract_account_state(&mc_block, &raw, &account).is_err()
                    );
                }
                2 => {
                    let mut raw = mc.raw.clone();
                    raw.proof = bad;
                    assert!(verify_and_extract_account_state(
                        &mc.mc_block,
                        &raw,
                        &mc.account
                    )
                    .is_err());
                }
                _ => {}
            }
            total += 1;
        }
    }
    assert_eq!(total, 1500);
}

fn verify_compact_expected_absent(pruned: bool) -> Scenario {
    let case = if pruned {
        CompactCase::ValidPruned
    } else {
        CompactCase::ValidUnpruned
    };
    // Rebuild with public helper-style construction so the raw scenario is
    // available for mutation testing; verify_compact_case exercises the same
    // graph shape.
    assert_eq!(verify_compact_case(case).unwrap(), VerifiedAccountState::Absent);
    let account = TonAddress::new(-1, [0xA5u8; 32]);
    let mut g = Graph::new();
    let mut accounts_tb = Tb::new();
    accounts_tb.bit(false);
    store_empty_depth_balance(&mut accounts_tb);
    let accounts_idx = g.add_ordinary_bits(accounts_tb, &[]);
    let state_idx = build_shard_state_node(&mut g, accounts_idx, -1, None, 0, 0, 1000);
    let (state_hash, state_depth, _) = g.info(state_idx);
    let mp_state = g.add_merkle_proof(state_idx);
    let old_state_idx = g.add_ordinary_bits(Tb::new(), &[]);
    let (old_hash, old_depth, _) = g.info(old_state_idx);
    let new_ref = if pruned {
        g.add_pruned(1, &[state_hash], &[state_depth])
    } else {
        mp_state
    };
    let mut data = vec![0x04u8];
    data.extend_from_slice(&old_hash);
    data.extend_from_slice(&state_hash);
    data.extend_from_slice(&old_depth.to_be_bytes());
    data.extend_from_slice(&state_depth.to_be_bytes());
    let mut tb = Tb::new();
    tb.bytes(&data);
    let compact_idx = g.add_ordinary_bits(tb, &[old_state_idx, new_ref]);
    let block_idx = build_block_node(&mut g, compact_idx);
    let block_hash = g.info(block_idx).0;
    let mp_block = g.add_merkle_proof(block_idx);
    let proof_boc = encode_subgraph(&g.nodes, &[mp_block, mp_state]);
    let mc_block = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: 1000,
        root_hash: block_hash,
        file_hash: [0xCD; 32],
    };
    let raw = AccountStateRaw {
        id: mc_block.clone(),
        shardblk: mc_block.clone(),
        shard_proof: Vec::new(),
        proof: proof_boc,
        state: Vec::new(),
    };
    assert_eq!(
        verify_and_extract_account_state(&mc_block, &raw, &account).unwrap(),
        VerifiedAccountState::Absent
    );
    Scenario {
        raw,
        mc_block,
        account,
    }
}

// ---------------------------------------------------------------------------
// 3. TL-B transaction & inline-body differential/fuzz QA
// ---------------------------------------------------------------------------

fn cell_from_tb(tb: Tb, refs: Vec<Cell>) -> Cell {
    let (data, bit_len) = tb.finish();
    Cell::new(&data, bit_len, refs).expect("valid test cell")
}

fn test_addr(byte: u8) -> TonAddress {
    TonAddress::new(0, [byte; 32])
}

fn write_addr_std(tb: &mut Tb, addr: &TonAddress) {
    tb.uint(2, 2); // addr_std$10
    tb.bit(false); // no anycast
    tb.uint(addr.workchain as u8 as u128, 8);
    tb.bytes(&addr.hash);
}

fn build_simple_body_cell(payload: &[u8]) -> Cell {
    let mut tb = Tb::new();
    tb.bytes(payload);
    cell_from_tb(tb, Vec::new())
}

fn build_compute_detail_cell(exit_code: i64) -> Cell {
    let mut tb = Tb::new();
    tb.uint(0, 3); // gas_used VarUInteger 7 len=0
    tb.uint(0, 3); // gas_limit VarUInteger 7 len=0
    tb.bit(false); // gas_credit None
    tb.uint(0, 8); // mode
    tb.uint(exit_code as u32 as u128, 32);
    tb.bit(false); // exit_arg None
    tb.uint(1, 32); // vm_steps
    tb.bytes(&[0u8; 32]);
    tb.bytes(&[0u8; 32]);
    cell_from_tb(tb, Vec::new())
}

#[derive(Clone, Copy)]
struct ActionSpec {
    success: bool,
    valid: bool,
    no_funds: bool,
    result_code: i64,
    skipped_actions: u16,
}

impl ActionSpec {
    fn success() -> Self {
        Self {
            success: true,
            valid: true,
            no_funds: false,
            result_code: 0,
            skipped_actions: 0,
        }
    }
}

fn build_action_cell(spec: &ActionSpec) -> Cell {
    let mut tb = Tb::new();
    tb.bit(spec.success);
    tb.bit(spec.valid);
    tb.bit(spec.no_funds);
    tb.bit(false); // status_changed$0
    tb.bit(true);
    tb.grams(3); // total_fwd_fees Some
    tb.bit(true);
    tb.grams(2); // total_action_fees Some
    tb.uint(spec.result_code as u32 as u128, 32);
    tb.bit(false); // result_arg None
    tb.uint(2, 16); // total_actions
    tb.uint(1, 16); // spec_actions
    tb.uint(spec.skipped_actions as u128, 16);
    tb.uint(2, 16); // msgs_created
    tb.bytes(&[0u8; 32]); // action_list_hash
    tb.uint(0, 3); // tot_msg_size cells len 0
    tb.uint(0, 3); // tot_msg_size bits len 0
    cell_from_tb(tb, Vec::new())
}

fn build_ordinary_descr_cell(action: &ActionSpec) -> Cell {
    let detail = build_compute_detail_cell(0);
    let action_cell = build_action_cell(action);
    let mut tb = Tb::new();
    tb.uint(0, 4); // trans_ord$0000
    tb.bit(true); // credit_first
    tb.bit(true); // storage_ph Some
    tb.grams(5);
    tb.bit(false); // storage_fees_due None
    tb.bit(false); // acst_unchanged$0
    tb.bit(true); // credit_ph Some
    tb.bit(false); // due_fees_collected None
    tb.grams(9);
    tb.bit(false); // credit other currencies none
    tb.bit(true); // tr_compute_phase_vm$1
    tb.bit(true); // success
    tb.bit(false); // msg_state_used
    tb.bit(true); // account_activated
    tb.grams(10); // gas_fees
    tb.bit(true); // action Some
    tb.bit(false); // aborted
    tb.bit(false); // bounce None
    tb.bit(false); // destroyed
    cell_from_tb(tb, vec![detail, action_cell])
}

fn success_descr() -> Cell {
    build_ordinary_descr_cell(&ActionSpec::success())
}

fn build_state_update_cell() -> Cell {
    let mut tb = Tb::new();
    tb.uint(0x72, 8);
    tb.bytes(&[0x5Au8; 64]);
    cell_from_tb(tb, Vec::new())
}

fn build_state_update_variant(tag: u8, payload_bytes: usize, extra_ref: bool) -> Cell {
    let mut tb = Tb::new();
    tb.uint(tag as u128, 8);
    tb.bytes(&vec![0x5Au8; payload_bytes]);
    let refs = if extra_ref {
        vec![build_simple_body_cell(&[0x01])]
    } else {
        Vec::new()
    };
    cell_from_tb(tb, refs)
}

enum OutMsgsSpec {
    Empty,
    Root(Cell),
}

struct TxSpec {
    account: [u8; 32],
    lt: u64,
    prev_hash: [u8; 32],
    prev_lt: u64,
    utime: u64,
    outmsg_cnt: u16,
    orig_status: u8,
    end_status: u8,
    in_msg: Option<Cell>,
    out_msgs: OutMsgsSpec,
    descr: Cell,
    state_update: Cell,
}

fn default_tx_spec(
    account: [u8; 32],
    lt: u64,
    prev_hash: [u8; 32],
    prev_lt: u64,
) -> TxSpec {
    TxSpec {
        account,
        lt,
        prev_hash,
        prev_lt,
        utime: 1_000_000 + lt,
        outmsg_cnt: 0,
        orig_status: 2,
        end_status: 2,
        in_msg: None,
        out_msgs: OutMsgsSpec::Empty,
        descr: success_descr(),
        state_update: build_state_update_cell(),
    }
}

fn build_transaction_cell(spec: TxSpec) -> Cell {
    let mut r1 = Tb::new();
    let mut r1_refs = Vec::new();
    if let Some(msg) = spec.in_msg {
        r1.bit(true);
        r1_refs.push(msg);
    } else {
        r1.bit(false);
    }
    match spec.out_msgs {
        OutMsgsSpec::Empty => r1.bit(false),
        OutMsgsSpec::Root(root) => {
            r1.bit(true);
            r1_refs.push(root);
        }
    }
    let r1_cell = cell_from_tb(r1, r1_refs);

    let mut tb = Tb::new();
    tb.uint(0b0111, 4);
    tb.bytes(&spec.account);
    tb.uint(spec.lt as u128, 64);
    tb.bytes(&spec.prev_hash);
    tb.uint(spec.prev_lt as u128, 64);
    tb.uint(spec.utime as u128, 32);
    tb.uint(spec.outmsg_cnt as u128, 15);
    tb.uint(spec.orig_status as u128, 2);
    tb.uint(spec.end_status as u128, 2);
    tb.grams(100); // total_fees grams
    tb.bit(false); // no extra currencies
    cell_from_tb(tb, vec![r1_cell, spec.state_update, spec.descr])
}

fn success_tx_cell(
    account: [u8; 32],
    lt: u64,
    prev_hash: [u8; 32],
    prev_lt: u64,
) -> Cell {
    build_transaction_cell(default_tx_spec(account, lt, prev_hash, prev_lt))
}

fn build_tx_with_in_msg(account: [u8; 32], msg: Cell) -> Cell {
    let mut spec = default_tx_spec(account, 5_000, [0x11; 32], 4_999);
    spec.utime = 1_700_000_000;
    spec.in_msg = Some(msg);
    build_transaction_cell(spec)
}

fn label_short(tb: &mut Tb, len: usize, value: u128) {
    tb.bit(false); // hml_short$0
    for _ in 0..len {
        tb.bit(true);
    }
    tb.bit(false); // unary terminator
    if len > 0 {
        tb.uint(value, len);
    }
}

fn label_long(tb: &mut Tb, max_len: usize, len: usize, value: u128) {
    tb.bit(true);
    tb.bit(false); // hml_long$10
    let bits = bit_width(max_len);
    if bits > 0 {
        tb.uint(len as u128, bits);
    }
    if len > 0 {
        tb.uint(value, len);
    }
}

fn label_same(tb: &mut Tb, max_len: usize, value: bool, len: usize) {
    tb.bit(true);
    tb.bit(true); // hml_same$11
    tb.bit(value);
    let bits = bit_width(max_len);
    if bits > 0 {
        tb.uint(len as u128, bits);
    }
}

fn build_ext_in_msg_cell(body_id: u8) -> Cell {
    let dest = test_addr(0x33);
    let mut tb = Tb::new();
    tb.bit(true); // ext_in_msg_info$10
    tb.bit(false);
    tb.uint(0, 2); // src addr_none$00
    write_addr_std(&mut tb, &dest);
    tb.grams(0); // import_fee
    tb.bit(false); // init None
    tb.bit(false); // body inline
    tb.uint(body_id as u128, 8);
    cell_from_tb(tb, Vec::new())
}

fn build_int_msg_with_addrs<F, G>(write_src: F, write_dest: G) -> Cell
where
    F: FnOnce(&mut Tb),
    G: FnOnce(&mut Tb),
{
    let mut tb = Tb::new();
    tb.bit(false); // int_msg_info$0
    tb.bit(true); // ihr_disabled
    tb.bit(true); // bounce
    tb.bit(false); // bounced
    write_src(&mut tb);
    write_dest(&mut tb);
    tb.grams(1000);
    tb.bit(false); // no extra currencies
    tb.grams(0); // ihr_fee
    tb.grams(7); // fwd_fee
    tb.uint(777, 64); // created_lt
    tb.uint(123_456, 32); // created_at
    tb.bit(false); // init None
    tb.bit(false); // body inline empty
    cell_from_tb(tb, Vec::new())
}

fn build_int_msg_with_src<F>(write_src: F) -> Cell
where
    F: FnOnce(&mut Tb),
{
    build_int_msg_with_addrs(write_src, |tb| {
        write_addr_std(tb, &test_addr(0x22));
    })
}

fn build_int_msg_with_dest<G>(write_dest: G) -> Cell
where
    G: FnOnce(&mut Tb),
{
    build_int_msg_with_addrs(
        |tb| write_addr_std(tb, &test_addr(0x11)),
        write_dest,
    )
}

fn build_contiguous_out_msgs_map() -> Cell {
    let msg0 = build_ext_in_msg_cell(0x11);
    let msg1 = build_ext_in_msg_cell(0x22);
    let msg2 = build_ext_in_msg_cell(0x33);

    let mut b = Tb::new();
    label_short(&mut b, 0, 0);
    let leaf0 = cell_from_tb(b, vec![msg0]);

    let mut b = Tb::new();
    label_short(&mut b, 0, 0);
    let leaf1 = cell_from_tb(b, vec![msg1]);

    let mut b = Tb::new();
    label_long(&mut b, 1, 0, 0);
    let left_fork = cell_from_tb(b, vec![leaf0, leaf1]);

    let mut b = Tb::new();
    label_long(&mut b, 1, 1, 0);
    let right_leaf = cell_from_tb(b, vec![msg2]);

    let mut b = Tb::new();
    label_same(&mut b, 15, false, 13);
    cell_from_tb(b, vec![left_fork, right_leaf])
}

fn build_non_contiguous_out_msgs_map() -> Cell {
    let msg = build_ext_in_msg_cell(0x11);
    let msg_r = build_ext_in_msg_cell(0x22);
    let mut left_tb = Tb::new();
    label_same(&mut left_tb, 14, false, 14);
    let left = cell_from_tb(left_tb, vec![msg]);
    let mut right_tb = Tb::new();
    label_long(&mut right_tb, 14, 14, 2);
    let right = cell_from_tb(right_tb, vec![msg_r]);
    let mut fork_tb = Tb::new();
    label_short(&mut fork_tb, 0, 0);
    cell_from_tb(fork_tb, vec![left, right])
}

fn body_byte(msg: &ParsedTlbMessage) -> Option<u8> {
    let roots = Cell::from_boc(&msg.body_boc).ok()?;
    if roots.len() != 1 || roots[0].bit_len() != 8 {
        return None;
    }
    roots[0].read_uint_bits(0, 8).ok().map(|v| v.low_u64() as u8)
}

fn inline_body_capacity(offset: usize) -> usize {
    let addr_len = (offset + 2) % 8;
    1023 - (54 + addr_len)
}

fn build_ext_in_inline_body_msg(offset: usize, body_cell: &Cell) -> Cell {
    let addr_len = (offset + 2) % 8;
    let mut tb = Tb::new();
    tb.bit(true); // ext_in_msg_info$10
    tb.bit(false);
    tb.uint(0, 2); // src addr_none$00
    tb.uint(3, 2); // dest addr_var$11
    tb.bit(false); // no anycast
    tb.uint(addr_len as u128, 9);
    tb.uint(0, 32); // workchain int32
    for _ in 0..addr_len {
        tb.bit(false);
    }
    tb.grams(0); // import_fee
    tb.bit(false); // init None
    tb.bit(false); // body left inline
    assert_eq!(tb.bit_len % 8, offset % 8, "inline body start offset");
    tb.append_bits(body_cell.data(), body_cell.bit_len());
    cell_from_tb(tb, body_cell.refs().to_vec())
}

fn random_cell(rng: &mut SplitMix64, bit_len: usize, refs: Vec<Cell>) -> Cell {
    let nbytes = bit_len.div_ceil(8);
    let mut data = vec![0u8; nbytes];
    rng.fill(&mut data);
    Cell::new(&data, bit_len, refs).expect("valid random test cell")
}

fn assert_all_boc_refs_forward(boc: &[u8]) {
    assert!(boc.len() > 4 + 2 + 4);
    assert_eq!(&boc[..4], &0xb5ee_9c72u32.to_be_bytes());
    let flags = boc[4];
    assert_eq!(flags & 0xf8, 0x40, "unexpected BOC flags 0x{flags:02x}");
    let size_bytes = (flags & 0x07) as usize;
    assert!((1..=4).contains(&size_bytes));
    let offset_bytes = boc[5] as usize;
    assert!((1..=8).contains(&offset_bytes));
    let read_be = |pos: usize, n: usize| -> usize {
        let mut v = 0usize;
        for &b in &boc[pos..pos + n] {
            v = (v << 8) | b as usize;
        }
        v
    };
    let mut pos = 6usize;
    let cells_num = read_be(pos, size_bytes);
    pos += size_bytes;
    let roots_num = read_be(pos, size_bytes);
    pos += size_bytes;
    let absent_num = read_be(pos, size_bytes);
    pos += size_bytes;
    assert_eq!(absent_num, 0);
    let total_cell_size = read_be(pos, offset_bytes);
    pos += offset_bytes;
    pos += roots_num * size_bytes;
    let body_end = pos + total_cell_size;
    assert_eq!(body_end + 4, boc.len(), "CRC trailer length mismatch");
    let crc_expected = u32::from_le_bytes([
        boc[body_end],
        boc[body_end + 1],
        boc[body_end + 2],
        boc[body_end + 3],
    ]);
    assert_eq!(crc_expected, reference_crc32c(&boc[..body_end]));

    for parent_idx in 0..cells_num {
        assert!(pos + 2 <= body_end, "truncated cell header");
        let d1 = boc[pos];
        let d2 = boc[pos + 1];
        pos += 2;
        let refs_count = (d1 & 0x07) as usize;
        assert!(refs_count <= 4);
        assert_eq!(d1 & 0x18, 0, "expected ordinary cell without hashes");
        let data_len = (d2 as usize).div_ceil(2);
        pos += data_len;
        assert!(pos <= body_end, "truncated cell data");
        for _ in 0..refs_count {
            assert!(pos + size_bytes <= body_end);
            let child_idx = read_be(pos, size_bytes);
            pos += size_bytes;
            assert!(child_idx < cells_num, "ref out of range");
            assert!(
                parent_idx < child_idx,
                "non-canonical backward/self ref: parent {parent_idx} -> child {child_idx}"
            );
        }
    }
    assert_eq!(pos, body_end, "BOC cell section trailing bytes");
}

#[test]
fn tlb_transaction_list_1000_mutations_zero_panics_and_all_rejected() {
    let account = [0xAB; 32];
    let expected_account = TonAddress::new(0, account);
    let oldest = success_tx_cell(account, 100, [0x01; 32], 90);
    let mid = success_tx_cell(account, 200, oldest.hash(), 100);
    let newest = success_tx_cell(account, 300, mid.hash(), 200);
    let roots = [newest.clone(), mid.clone(), oldest.clone()];
    let valid_boc = encode_boc_from_cell_roots(&roots);
    let parsed = verify_and_parse_transaction_list(
        &valid_boc,
        &expected_account,
        300,
        &newest.hash(),
        10,
    )
    .unwrap();
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].hash, newest.hash());
    assert_eq!(parsed[1].hash, mid.hash());
    assert_eq!(parsed[2].hash, oldest.hash());
    assert!(parsed.iter().all(|tx| tx.success && tx.account_addr == account));

    let mut rng = SplitMix64::new(0x7BC0_0010_0000);
    for i in 0..1000usize {
        let mut bad = valid_boc.clone();
        match i % 5 {
            0 => {
                let pos = rng.next_usize(bad.len());
                bad[pos] ^= 1u8 << rng.next_usize(8);
            }
            1 => {
                let cut = rng.next_usize(bad.len());
                bad.truncate(cut);
            }
            2 => {
                let extra = 1 + rng.next_usize(4);
                for _ in 0..extra {
                    bad.push(rng.next_u8());
                }
            }
            3 => {
                let positions = [0usize, 4, 5, 6, bad.len() - 1];
                let pos = positions[rng.next_usize(positions.len())];
                bad[pos] ^= 1u8 << rng.next_usize(8);
            }
            _ => {
                for _ in 0..3 {
                    let pos = rng.next_usize(bad.len());
                    bad[pos] ^= 1u8 << rng.next_usize(8);
                }
            }
        }
        assert!(
            verify_and_parse_transaction_list(
                &bad,
                &expected_account,
                300,
                &newest.hash(),
                10
            )
            .is_err(),
            "tx-list BOC mutation {i} was accepted"
        );
    }
    eprintln!("[tlb tx-list fuzz] 1000 CRC BOC mutations all rejected");
}

#[test]
fn tlb_transaction_semantic_mutations_and_edge_cases_rejected() {
    let account = [0xAB; 32];
    let expected_account = TonAddress::new(0, account);

    // Valid contiguous out_msgs map with all three label encodings.
    let mut spec = default_tx_spec([0x77; 32], 100, [0x10; 32], 99);
    spec.outmsg_cnt = 3;
    spec.out_msgs = OutMsgsSpec::Root(build_contiguous_out_msgs_map());
    let tx = parse_transaction_cell(&build_transaction_cell(spec)).unwrap();
    assert_eq!(tx.outmsg_cnt, 3);
    assert!(tx.success);
    let ids: Vec<u8> = tx.out_msgs.iter().filter_map(body_byte).collect();
    assert_eq!(ids, vec![0x11, 0x22, 0x33]);

    // Valid chain and start binding.
    let oldest = success_tx_cell(account, 100, [0x01; 32], 90);
    let mid = success_tx_cell(account, 200, oldest.hash(), 100);
    let newest = success_tx_cell(account, 300, mid.hash(), 200);
    let valid_boc = encode_boc_from_cell_roots(&[newest.clone(), mid.clone(), oldest.clone()]);
    assert!(verify_and_parse_transaction_list(
        &valid_boc,
        &expected_account,
        300,
        &newest.hash(),
        10
    )
    .is_ok());

    // Wrong start hash / wrong start lt.
    let mut wrong_hash = newest.hash();
    wrong_hash[0] ^= 0xff;
    assert!(verify_and_parse_transaction_list(
        &valid_boc,
        &expected_account,
        300,
        &wrong_hash,
        10
    )
    .is_err());
    assert!(verify_and_parse_transaction_list(
        &valid_boc,
        &expected_account,
        301,
        &newest.hash(),
        10
    )
    .is_err());

    // Broken chain: wrong prev hash, wrong prev_lt, non-monotonic lt.
    let broken_newest = success_tx_cell(account, 300, [0xEE; 32], 200);
    let broken_boc = encode_boc_from_cell_roots(&[
        broken_newest.clone(),
        mid.clone(),
        oldest.clone(),
    ]);
    assert!(verify_and_parse_transaction_list(
        &broken_boc,
        &expected_account,
        300,
        &broken_newest.hash(),
        10
    )
    .is_err());

    let bad_prev_lt_newest = success_tx_cell(account, 300, mid.hash(), 150);
    let bad_prev_lt_boc = encode_boc_from_cell_roots(&[
        bad_prev_lt_newest.clone(),
        mid.clone(),
        oldest.clone(),
    ]);
    assert!(verify_and_parse_transaction_list(
        &bad_prev_lt_boc,
        &expected_account,
        300,
        &bad_prev_lt_newest.hash(),
        10
    )
    .is_err());

    let older = success_tx_cell(account, 200, [0x02; 32], 190);
    let newest_non_mono = success_tx_cell(account, 100, older.hash(), 200);
    let non_mono_boc = encode_boc_from_cell_roots(&[newest_non_mono.clone(), older]);
    assert!(verify_and_parse_transaction_list(
        &non_mono_boc,
        &expected_account,
        100,
        &newest_non_mono.hash(),
        10
    )
    .is_err());

    // lt == 0.
    let zero_lt = success_tx_cell(account, 0, [0x03; 32], 0);
    let zero_lt_boc = encode_boc_from_cell_roots(std::slice::from_ref(&zero_lt));
    assert!(verify_and_parse_transaction_list(
        &zero_lt_boc,
        &expected_account,
        1,
        &zero_lt.hash(),
        10
    )
    .is_err());

    // prev_trans_lt >= lt (equal and greater).
    for prev_lt in [100u64, 101] {
        let bad = success_tx_cell(account, 100, [0x04; 32], prev_lt);
        let boc = encode_boc_from_cell_roots(std::slice::from_ref(&bad));
        assert!(verify_and_parse_transaction_list(
            &boc,
            &expected_account,
            100,
            &bad.hash(),
            10
        )
        .is_err());
    }

    // Wrong account_addr in chain.
    let wrong_account = success_tx_cell([0xCD; 32], 100, [0x05; 32], 90);
    let wrong_account_boc = encode_boc_from_cell_roots(std::slice::from_ref(&wrong_account));
    assert!(verify_and_parse_transaction_list(
        &wrong_account_boc,
        &expected_account,
        100,
        &wrong_account.hash(),
        10
    )
    .is_err());

    // Non-zero root level transaction root (ordinary cell referencing a
    // level-1 PrunedBranch cell).
    let mut pruned_data = vec![1u8, 1u8];
    pruned_data.extend_from_slice(&[0x11u8; 32]);
    pruned_data.extend_from_slice(&0u16.to_be_bytes());
    let pruned_node = RawNode {
        level_mask: 1,
        exotic: true,
        has_hashes: false,
        data: pruned_data,
        bit_len: 288,
        refs: Vec::new(),
    };
    let mut root_tb = Tb::new();
    root_tb.uint(0x70, 8);
    let level_root = RawNode {
        level_mask: 1,
        exotic: false,
        has_hashes: false,
        data: root_tb.finish().0,
        bit_len: 8,
        refs: vec![0],
    };
    let level_boc = encode_boc_crc(&[pruned_node, level_root], &[1]);
    let level_roots = ProofCell::from_boc(&level_boc).unwrap();
    assert_eq!(level_roots[0].level(), 1);
    assert!(verify_and_parse_transaction_list(
        &level_boc,
        &expected_account,
        1,
        &level_roots[0].hash(0),
        10
    )
    .is_err());

    // outmsg_cnt mismatches: empty map with cnt=1; one leaf with cnt=0/5.
    let leaf = {
        let mut b = Tb::new();
        label_short(&mut b, 0, 0);
        cell_from_tb(b, vec![build_ext_in_msg_cell(0x11)])
    };
    let mut spec = default_tx_spec(account, 10, [0; 32], 9);
    spec.outmsg_cnt = 1;
    assert!(parse_transaction_cell(&build_transaction_cell(spec)).is_err());
    for cnt in [0u16, 5] {
        let mut spec = default_tx_spec(account, 10, [0; 32], 9);
        spec.outmsg_cnt = cnt;
        spec.out_msgs = OutMsgsSpec::Root(leaf.clone());
        assert!(parse_transaction_cell(&build_transaction_cell(spec)).is_err());
    }

    // Non-contiguous out_msg keys (0 and 0x4002 with outmsg_cnt=2).
    let mut spec = default_tx_spec(account, 10, [0; 32], 9);
    spec.outmsg_cnt = 2;
    spec.out_msgs = OutMsgsSpec::Root(build_non_contiguous_out_msgs_map());
    assert!(parse_transaction_cell(&build_transaction_cell(spec)).is_err());

    // action valid=false and no_funds=true must never yield a successful
    // transaction (they parse structurally, but success is gated false).
    for (valid, no_funds) in [(false, false), (true, true)] {
        let action = ActionSpec {
            success: true,
            valid,
            no_funds,
            result_code: 0,
            skipped_actions: 0,
        };
        let mut spec = default_tx_spec(account, 10, [0; 32], 9);
        spec.descr = build_ordinary_descr_cell(&action);
        let tx = parse_transaction_cell(&build_transaction_cell(spec)).unwrap();
        let action_phase = tx.action_phase.expect("action phase present");
        assert!(!action_phase.success, "valid={valid} no_funds={no_funds}");
        assert!(!tx.success, "valid={valid} no_funds={no_funds}");
    }

    // Invalid HASH_UPDATE#72 shape: wrong tag, wrong bit length, extra ref.
    for (tag, payload_bytes, extra_ref) in [(0x73u8, 64usize, false), (0x72, 65, false), (0x72, 64, true)] {
        let mut spec = default_tx_spec(account, 100, [0; 32], 99);
        spec.state_update = build_state_update_variant(tag, payload_bytes, extra_ref);
        assert!(parse_transaction_cell(&build_transaction_cell(spec)).is_err());
    }

    // Anycast depth 0 / 31 rejected; valid depth 5 accepted.
    for depth in [0u8, 31] {
        let msg = build_int_msg_with_src(|tb| {
            tb.uint(2, 2); // addr_std
            tb.bit(true); // anycast present
            tb.uint(depth as u128, 5);
            for _ in 0..depth {
                tb.bit(false);
            }
            tb.uint(0, 8);
            tb.bytes(&[0x11; 32]);
        });
        let tx = build_tx_with_in_msg(account, msg);
        assert!(
            parse_transaction_cell(&tx).is_err(),
            "anycast depth {depth} must be rejected"
        );
    }
    let valid_anycast = build_int_msg_with_src(|tb| {
        tb.uint(2, 2);
        tb.bit(true);
        tb.uint(5, 5);
        for _ in 0..5 {
            tb.bit(false);
        }
        tb.uint(0, 8);
        tb.bytes(&[0x11; 32]);
    });
    let tx = parse_transaction_cell(&build_tx_with_in_msg(account, valid_anycast)).unwrap();
    assert_eq!(tx.in_msg.unwrap().src, None);

    // Wrong address kinds for int_msg / ext_in / ext_out.
    let src_none = build_int_msg_with_src(|tb| tb.uint(0, 2));
    assert!(parse_transaction_cell(&build_tx_with_in_msg(account, src_none)).is_err());
    let src_extern = build_int_msg_with_src(|tb| {
        tb.uint(1, 2);
        tb.uint(0, 9);
    });
    assert!(parse_transaction_cell(&build_tx_with_in_msg(account, src_extern)).is_err());
    let dest_none = build_int_msg_with_dest(|tb| tb.uint(0, 2));
    assert!(parse_transaction_cell(&build_tx_with_in_msg(account, dest_none)).is_err());

    let mut ext_in_bad_src = Tb::new();
    ext_in_bad_src.bit(true);
    ext_in_bad_src.bit(false);
    ext_in_bad_src.uint(2, 2); // addr_std tag where MsgAddressExt is required
    assert!(parse_transaction_cell(&build_tx_with_in_msg(
        account,
        cell_from_tb(ext_in_bad_src, Vec::new())
    ))
    .is_err());

    let mut ext_out_bad_dest = Tb::new();
    ext_out_bad_dest.bit(true);
    ext_out_bad_dest.bit(true);
    write_addr_std(&mut ext_out_bad_dest, &test_addr(0x11));
    ext_out_bad_dest.uint(2, 2); // addr_std tag where MsgAddressExt is required
    assert!(parse_transaction_cell(&build_tx_with_in_msg(
        account,
        cell_from_tb(ext_out_bad_dest, Vec::new())
    ))
    .is_err());
}

#[test]
fn tlb_inline_body_random_dags_match_canonical_boc_and_forward_refs() {
    let mut saw_child_1023 = false;
    let mut max_root_bits = 0usize;
    let mut shared_cases = 0usize;
    let mut nonempty_checked = 0usize;

    for case_idx in 0..50usize {
        let offset = case_idx % 8;
        let capacity = inline_body_capacity(offset);
        let mut rng = SplitMix64::new(0x1A11_B0D1_2026_0000 ^ case_idx as u64);
        let node_count = if case_idx % 2 == 0 {
            1 + rng.next_usize(6)
        } else {
            2 + rng.next_usize(8)
        };
        let mut pool: Vec<Cell> = Vec::new();
        for j in 0..node_count {
            let mut refs = Vec::new();
            if j > 0 {
                let ref_count = if case_idx % 2 == 1 && j >= 2 && rng.next_bool() {
                    1
                } else {
                    rng.next_usize(5)
                };
                for k in 0..ref_count {
                    let idx = if j >= 2 && case_idx % 2 == 1 && k == 0 {
                        0
                    } else {
                        rng.next_usize(j)
                    };
                    refs.push(pool[idx].clone());
                }
            }
            let bit_len = match rng.next_usize(10) {
                0 => 0,
                1 => 1,
                2 => 7,
                3 => 8,
                4 => 255,
                5 => 511,
                6 => 512,
                7 => 1022,
                8 => 1023,
                _ => rng.next_usize(1024),
            };
            let cell = random_cell(&mut rng, bit_len, refs);
            if bit_len == 1023 {
                saw_child_1023 = true;
            }
            pool.push(cell);
        }

        let root_refs: Vec<Cell> = if case_idx == 0 {
            Vec::new()
        } else if case_idx % 2 == 1 {
            shared_cases += 1;
            let mut r = vec![pool[0].clone(), pool[0].clone()];
            let extra = rng.next_usize(3);
            for _ in 0..extra {
                let idx = rng.next_usize(pool.len());
                r.push(pool[idx].clone());
            }
            r
        } else {
            let count = rng.next_usize(5);
            let mut r = Vec::with_capacity(count);
            for _ in 0..count {
                let idx = rng.next_usize(pool.len());
                r.push(pool[idx].clone());
            }
            r
        };

        let root_bit_len = if case_idx == 0 {
            0
        } else if case_idx == 1 {
            capacity
        } else {
            rng.next_usize(capacity + 1)
        };
        max_root_bits = max_root_bits.max(root_bit_len);
        let root = random_cell(&mut rng, root_bit_len, root_refs);

        let msg = build_ext_in_inline_body_msg(offset, &root);
        let tx = build_tx_with_in_msg([0xAB; 32], msg);
        let parsed = parse_transaction_cell(&tx)
            .unwrap_or_else(|e| panic!("inline parity case {case_idx} failed: {e}"));
        let in_msg = parsed.in_msg.expect("in_msg present");
        assert_eq!(in_msg.msg_type, "ext_in_msg");
        if root.bit_len() == 0 && root.refs().is_empty() {
            assert!(in_msg.body_boc.is_empty());
        } else {
            assert_all_boc_refs_forward(&in_msg.body_boc);
            assert_eq!(
                in_msg.body_boc,
                root.to_boc(),
                "inline body BOC mismatch case={case_idx} offset={offset} root_bits={} root_refs={}",
                root.bit_len(),
                root.refs().len()
            );
            nonempty_checked += 1;
        }
    }
    assert!(saw_child_1023, "1023-bit child cells must be exercised");
    assert!(max_root_bits > 900, "root bit lengths must reach near capacity");
    assert_eq!(shared_cases, 25, "diamond/shared-ref cases must run");
    assert!(
        nonempty_checked >= 40,
        "too few non-empty inline bodies checked: {nonempty_checked}"
    );
    eprintln!(
        "[tlb inline body] 50 random DAG/tree cases matched Cell::to_boc byte-for-byte with forward refs"
    );
}

// ---------------------------------------------------------------------------
// 4. ADNL transport adversarial wire QA (loopback mock ADNL servers)
// ---------------------------------------------------------------------------

const MOCK_NOW: i32 = 1_700_000_123;
const MOCK_SEED: [u8; 32] = [0x42; 32];
const MOCK_HANDSHAKE_BYTES: usize = 256;
const MOCK_AES_PARAMS_BYTES: usize = 160;
const MOCK_ADNL_MIN_PACKET_BYTES: usize = 64;

fn mock_server_scalar(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hash = Sha512::digest(&seed[..]);
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(&hash[..32]);
    scalar
}

fn mock_server_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let scalar = mock_server_scalar(seed);
    EdwardsPoint::mul_base_clamped(*scalar)
        .compress()
        .to_bytes()
}

fn mock_make_ctr(key: &[u8], iv: &[u8]) -> Ctr128BE<Aes256> {
    let mut k = [0u8; 32];
    let mut i = [0u8; 16];
    k.copy_from_slice(key);
    i.copy_from_slice(iv);
    Ctr128BE::<Aes256>::new(
        GenericArray::from_slice(&k),
        GenericArray::from_slice(&i),
    )
}

async fn mock_read_exact_stream(stream: &TcpStream, buf: &mut [u8]) -> CoreResult<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        stream
            .readable()
            .await
            .map_err(|e| CoreError::Io(format!("mock read readiness: {e}")))?;
        match stream.try_read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(CoreError::Io(
                    "mock: TCP connection closed by peer".to_string(),
                ))
            }
            Ok(n) => offset += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue
            }
            Err(e) => return Err(CoreError::Io(format!("mock TCP read failed: {e}"))),
        }
    }
    Ok(())
}

async fn mock_write_all_stream(stream: &TcpStream, buf: &[u8]) -> CoreResult<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        stream
            .writable()
            .await
            .map_err(|e| CoreError::Io(format!("mock write readiness: {e}")))?;
        match stream.try_write(&buf[offset..]) {
            Ok(0) => {
                return Err(CoreError::Io(
                    "mock: TCP write returned zero bytes".to_string(),
                ))
            }
            Ok(n) => offset += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue
            }
            Err(e) => return Err(CoreError::Io(format!("mock TCP write failed: {e}"))),
        }
    }
    Ok(())
}

fn mock_build_frame(payload: &[u8]) -> Vec<u8> {
    let len = 32 + payload.len() + 32;
    assert!(len <= MAX_ADNL_PACKET_BYTES);
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&(len as u32).to_le_bytes());
    frame.extend_from_slice(&[0x5Au8; 32]); // deterministic nonce
    frame.extend_from_slice(payload);
    let digest = Sha256::digest(&frame[4..]);
    frame.extend_from_slice(&digest);
    assert_eq!(frame.len(), 4 + len);
    frame
}

async fn mock_send_frame(
    stream: &TcpStream,
    tx_cipher: &mut Ctr128BE<Aes256>,
    payload: &[u8],
    slow_byte_at_a_time: bool,
) -> CoreResult<()> {
    let mut frame = mock_build_frame(payload);
    tx_cipher.apply_keystream(&mut frame);
    if slow_byte_at_a_time {
        for byte in &frame {
            mock_write_all_stream(stream, std::slice::from_ref(byte)).await?;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Ok(())
    } else {
        mock_write_all_stream(stream, &frame).await
    }
}

async fn mock_handshake(
    stream: &TcpStream,
    server_seed: &[u8; 32],
    slow_confirmation: bool,
) -> CoreResult<(Ctr128BE<Aes256>, Ctr128BE<Aes256>)> {
    let scalar = mock_server_scalar(server_seed);
    let server_pub = mock_server_public_key(server_seed);
    let mut hs = [0u8; MOCK_HANDSHAKE_BYTES];
    mock_read_exact_stream(stream, &mut hs).await?;
    let expected_short = server_short_id(&server_pub);
    if !bool::from(hs[..32].ct_eq(&expected_short[..])) {
        return Err(CoreError::Protocol(
            "mock: handshake server key id mismatch".into(),
        ));
    }
    let mut client_pub = [0u8; 32];
    client_pub.copy_from_slice(&hs[32..64]);
    let client_mont = validate_ed25519_pubkey(&client_pub)?;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hs[64..96]);
    let mut enc_params = [0u8; MOCK_AES_PARAMS_BYTES];
    enc_params.copy_from_slice(&hs[96..256]);

    let shared_secret = Zeroizing::new(client_mont.mul_clamped(*scalar).to_bytes());
    let mut hs_key = Zeroizing::new([0u8; 32]);
    hs_key[..16].copy_from_slice(&shared_secret[..16]);
    hs_key[16..].copy_from_slice(&digest[16..32]);
    let mut hs_iv = Zeroizing::new([0u8; 16]);
    hs_iv[..4].copy_from_slice(&digest[..4]);
    hs_iv[4..].copy_from_slice(&shared_secret[20..32]);

    let mut params = Zeroizing::new([0u8; MOCK_AES_PARAMS_BYTES]);
    params.copy_from_slice(&enc_params);
    let mut hs_cipher = mock_make_ctr(&hs_key[..], &hs_iv[..]);
    hs_cipher.apply_keystream(&mut params[..]);

    let computed_digest = Sha256::digest(&params[..]);
    if !bool::from(computed_digest[..].ct_eq(&digest[..])) {
        return Err(CoreError::Protocol(
            "mock: handshake parameter digest mismatch".into(),
        ));
    }

    // Server -> client uses client rx key/iv; client -> server uses tx.
    let mut server_tx = mock_make_ctr(&params[0..32], &params[64..80]);
    let server_rx = mock_make_ctr(&params[32..64], &params[80..96]);

    let mut frame = mock_build_frame(&[]);
    server_tx.apply_keystream(&mut frame);
    if slow_confirmation {
        for byte in &frame {
            mock_write_all_stream(stream, std::slice::from_ref(byte)).await?;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    } else {
        mock_write_all_stream(stream, &frame).await?;
    }
    Ok((server_rx, server_tx))
}

async fn mock_read_client_frame(
    stream: &TcpStream,
    rx_cipher: &mut Ctr128BE<Aes256>,
) -> CoreResult<Vec<u8>> {
    let mut len_raw = [0u8; 4];
    mock_read_exact_stream(stream, &mut len_raw).await?;
    rx_cipher.apply_keystream(&mut len_raw);
    let len = u32::from_le_bytes(len_raw) as usize;
    if !(MOCK_ADNL_MIN_PACKET_BYTES..=MAX_ADNL_PACKET_BYTES).contains(&len) {
        return Err(CoreError::Protocol(format!(
            "mock: invalid client frame length {len}"
        )));
    }
    let mut body = vec![0u8; len];
    mock_read_exact_stream(stream, &mut body).await?;
    rx_cipher.apply_keystream(&mut body);
    let digest = Sha256::digest(&body[..len - 32]);
    if !bool::from(digest[..].ct_eq(&body[len - 32..])) {
        return Err(CoreError::Protocol("mock: client frame checksum mismatch".into()));
    }
    Ok(body[32..len - 32].to_vec())
}

enum ParsedClient {
    Query {
        query_id: [u8; 32],
        lite_request: Vec<u8>,
    },
    Ping {
        random_id: i64,
    },
}

fn mock_parse_client_message(payload: &[u8]) -> Option<ParsedClient> {
    let mut r = TlReader::new(payload);
    let ctor = r.read_u32().ok()?;
    match ctor {
        TL_ADNL_MESSAGE_QUERY => {
            let query_id = r.read_int256().ok()?;
            let query = r.read_bytes().ok()?;
            r.ensure_consumed().ok()?;
            let mut qr = TlReader::new(&query);
            if qr.read_u32().ok()? != TL_LITESERVER_QUERY {
                return None;
            }
            let lite_request = qr.read_bytes().ok()?;
            qr.ensure_consumed().ok()?;
            Some(ParsedClient::Query {
                query_id,
                lite_request,
            })
        }
        TL_TCP_PING => {
            let random_id = r.read_i64().ok()?;
            r.ensure_consumed().ok()?;
            Some(ParsedClient::Ping { random_id })
        }
        _ => None,
    }
}

fn mock_build_lite_reply(lite_request: &[u8]) -> Vec<u8> {
    let mut r = TlReader::new(lite_request);
    let ctor = r.read_u32().unwrap_or(0);
    let mut w = TlWriter::new();
    if ctor == TL_LITESERVER_GET_TIME && r.ensure_consumed().is_ok() {
        w.write_u32(TL_LITESERVER_CURRENT_TIME);
        w.write_i32(MOCK_NOW);
    } else {
        w.write_u32(TL_LITESERVER_ERROR);
        w.write_i32(-13);
        w.write_string("unsupported request").expect("write string");
    }
    w.into_bytes()
}

fn mock_adnl_answer(query_id: [u8; 32], answer: &[u8]) -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_ADNL_MESSAGE_ANSWER);
    w.write_int256(query_id);
    w.write_bytes(answer).expect("write answer bytes");
    w.into_bytes()
}

fn mock_tcp_pong(random_id: i64) -> Vec<u8> {
    let mut w = TlWriter::new();
    w.write_u32(TL_TCP_PONG);
    w.write_i64(random_id);
    w.into_bytes()
}

fn mock_reply_payload(parsed: ParsedClient) -> Vec<u8> {
    match parsed {
        ParsedClient::Query {
            query_id,
            lite_request,
        } => {
            let response = mock_build_lite_reply(&lite_request);
            mock_adnl_answer(query_id, &response)
        }
        ParsedClient::Ping { random_id } => mock_tcp_pong(random_id),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MockMode {
    Normal,
    SlowHandshake,
    SlowAnswer,
    MidFrameRst,
    StallMaxLen,
    StallIdle,
    TamperFrame,
    UnsolicitedLargeThenValid,
    SuppressAll,
}

async fn mock_handle_connection(
    stream: TcpStream,
    server_seed: &[u8; 32],
    mode: MockMode,
    frame_counter: Option<Arc<AtomicUsize>>,
) -> CoreResult<()> {
    let (mut rx_cipher, mut tx_cipher) =
        mock_handshake(&stream, server_seed, mode == MockMode::SlowHandshake).await?;

    match mode {
        MockMode::StallIdle => {
            tokio::time::sleep(Duration::from_secs(5)).await;
            return Ok(());
        }
        MockMode::StallMaxLen => {
            let mut len_raw = (MAX_ADNL_PACKET_BYTES as u32).to_le_bytes();
            tx_cipher.apply_keystream(&mut len_raw);
            mock_write_all_stream(&stream, &len_raw).await?;
            tokio::time::sleep(Duration::from_secs(5)).await;
            return Ok(());
        }
        _ => {}
    }

    if mode == MockMode::UnsolicitedLargeThenValid {
        let small = mock_adnl_answer([0x99u8; 32], &[1, 2, 3]);
        mock_send_frame(&stream, &mut tx_cipher, &small, false).await?;
    }

    let mut frames_read = 0usize;
    loop {
        let payload = match mock_read_client_frame(&stream, &mut rx_cipher).await {
            Ok(payload) => payload,
            Err(_) => return Ok(()),
        };
        frames_read += 1;
        if let Some(counter) = &frame_counter {
            counter.fetch_add(1, Ordering::SeqCst);
        }
        match mode {
            MockMode::SuppressAll => continue,
            MockMode::MidFrameRst => {
                if frames_read >= 3 {
                    let mut partial = vec![0u8; 4 + 24];
                    partial[..4].copy_from_slice(&512u32.to_le_bytes());
                    for byte in partial.iter_mut().skip(4) {
                        *byte = 0x5A;
                    }
                    tx_cipher.apply_keystream(&mut partial);
                    mock_write_all_stream(&stream, &partial).await?;
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let _ = stream.set_zero_linger();
                    return Ok(());
                }
                continue;
            }
            MockMode::TamperFrame => {
                let reply = match mock_parse_client_message(&payload) {
                    Some(parsed) => mock_reply_payload(parsed),
                    None => mock_adnl_answer([0u8; 32], &[]),
                };
                let mut frame = mock_build_frame(&reply);
                tx_cipher.apply_keystream(&mut frame);
                frame[4 + 5] ^= 0x01; // tamper one byte of ciphertext body
                mock_write_all_stream(&stream, &frame).await?;
                tokio::time::sleep(Duration::from_secs(5)).await;
                return Ok(());
            }
            MockMode::UnsolicitedLargeThenValid => match mock_parse_client_message(&payload) {
                Some(ParsedClient::Query {
                    query_id,
                    lite_request,
                }) => {
                    let huge = vec![0xA5u8; 1_048_577];
                    let unsolicited = mock_adnl_answer([0x77u8; 32], &huge);
                    mock_send_frame(&stream, &mut tx_cipher, &unsolicited, false).await?;
                    let response = mock_build_lite_reply(&lite_request);
                    let answer = mock_adnl_answer(query_id, &response);
                    mock_send_frame(&stream, &mut tx_cipher, &answer, false).await?;
                }
                Some(ParsedClient::Ping { random_id }) => {
                    mock_send_frame(
                        &stream,
                        &mut tx_cipher,
                        &mock_tcp_pong(random_id),
                        false,
                    )
                    .await?;
                }
                None => {}
            },
            _ => {
                if let Some(parsed) = mock_parse_client_message(&payload) {
                    let reply = mock_reply_payload(parsed);
                    let slow = mode == MockMode::SlowAnswer;
                    mock_send_frame(&stream, &mut tx_cipher, &reply, slow).await?;
                }
            }
        }
    }
}

async fn spawn_mock_server(
    mode: MockMode,
    frame_counter: Option<Arc<AtomicUsize>>,
) -> (SocketAddr, [u8; 32], JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pubkey = mock_server_public_key(&MOCK_SEED);
    let handle = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let _ = mock_handle_connection(stream, &MOCK_SEED, mode, frame_counter).await;
    });
    (addr, pubkey, handle)
}

async fn connect_mock_with(
    addr: SocketAddr,
    pubkey: [u8; 32],
    idle: Duration,
    body: Duration,
) -> CoreResult<AdnlTcpConnection> {
    AdnlTcpConnection::connect_with_timeouts(
        addr,
        pubkey,
        Duration::from_secs(2),
        Duration::from_secs(2),
        idle,
        body,
    )
    .await
}

fn assert_current_time_response(raw: &[u8]) {
    let decoded = decode_lite_response(
        raw,
        TL_LITESERVER_CURRENT_TIME,
        decode_current_time,
    )
    .expect("decode currentTime");
    assert_eq!(decoded, LiteResponse::Ok(MOCK_NOW));
}

async fn assert_connect_rejects_crypto(pubkey: [u8; 32]) {
    let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let err = AdnlTcpConnection::connect(
        addr,
        pubkey,
        Duration::from_millis(50),
        Duration::from_millis(50),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, CoreError::Crypto(_)), "got {err:?}");
}

async fn wait_for_frames(counter: &Arc<AtomicUsize>, target: usize, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while counter.load(Ordering::SeqCst) < target {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {label} frames: got {} expected {target}",
            counter.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn adnl_pubkey_validation_rejects_noncanonical_small_order_and_mixed_torsion() {
    let seed = [9u8; 32];
    let scalar = mock_server_scalar(&seed);
    let pubkey = EdwardsPoint::mul_base_clamped(*scalar)
        .compress()
        .to_bytes();
    let mont = validate_ed25519_pubkey(&pubkey).unwrap();
    assert_eq!(
        mont.to_bytes(),
        CompressedEdwardsY(pubkey)
            .decompress()
            .unwrap()
            .to_montgomery()
            .to_bytes()
    );
    let mut preimage = TL_PUB_ED25519.to_le_bytes().to_vec();
    preimage.extend_from_slice(&pubkey);
    let expected = Sha256::digest(&preimage);
    assert_eq!(server_short_id(&pubkey), expected.as_slice());

    // Identity / zero encodings are small-order and rejected.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(matches!(
        validate_ed25519_pubkey(&identity),
        Err(CoreError::Crypto(_))
    ));
    assert_connect_rejects_crypto(identity).await;
    assert!(validate_ed25519_pubkey(&[0u8; 32]).is_err());
    assert_connect_rejects_crypto([0u8; 32]).await;

    // Non-canonical y = p + 3 = 2^255 - 16 (little-endian f0 ff .. ff 7f).
    let mut noncanonical = [0xffu8; 32];
    noncanonical[0] = 0xf0;
    noncanonical[31] = 0x7f;
    let decompressed = CompressedEdwardsY(noncanonical)
        .decompress()
        .expect("y = p + 3 reduces to valid point y = 3");
    assert_ne!(decompressed.compress().to_bytes(), noncanonical);
    assert!(matches!(
        validate_ed25519_pubkey(&noncanonical),
        Err(CoreError::Crypto(_))
    ));
    assert_connect_rejects_crypto(noncanonical).await;

    // Mixed-torsion point: prime-order base point + small-order torsion.
    let prime_order = EdwardsPoint::mul_base_clamped(*scalar);
    let torsion = CompressedEdwardsY([0u8; 32])
        .decompress()
        .expect("y = 0 is a valid small-order point");
    assert!(torsion.is_small_order());
    let mixed = prime_order + torsion;
    assert!(!mixed.is_small_order());
    assert!(!mixed.is_torsion_free());
    let mixed_bytes = mixed.compress().to_bytes();
    assert_eq!(
        CompressedEdwardsY(mixed_bytes)
            .decompress()
            .unwrap()
            .compress()
            .to_bytes(),
        mixed_bytes
    );
    assert!(matches!(
        validate_ed25519_pubkey(&mixed_bytes),
        Err(CoreError::Crypto(_))
    ));
    assert_connect_rejects_crypto(mixed_bytes).await;
}

#[tokio::test]
async fn adnl_slowloris_byte_at_a_time_handshake_and_query_answer() {
    let (addr, pubkey, server_task) = spawn_mock_server(MockMode::SlowHandshake, None).await;
    let conn = connect_mock_with(
        addr,
        pubkey,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let raw = conn
        .query_lite(&encode_get_time(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_current_time_response(&raw);
    conn.close();
    server_task.abort();

    let (addr, pubkey, server_task) = spawn_mock_server(MockMode::SlowAnswer, None).await;
    let conn = connect_mock_with(
        addr,
        pubkey,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let raw = conn
        .query_lite(&encode_get_time(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_current_time_response(&raw);
    conn.ping(Duration::from_secs(2)).await.unwrap();
    conn.close();
    server_task.abort();
}

#[tokio::test]
async fn adnl_mid_frame_tcp_rst_wakes_all_waiters_cleanly() {
    let (addr, pubkey, server_task) = spawn_mock_server(MockMode::MidFrameRst, None).await;
    let conn = Arc::new(
        connect_mock_with(
            addr,
            pubkey,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap(),
    );

    let mut query_handles = Vec::new();
    for _ in 0..2 {
        let c = Arc::clone(&conn);
        query_handles.push(tokio::spawn(async move {
            c.query_lite(&encode_get_time(), Duration::from_secs(5)).await
        }));
    }
    let c = Arc::clone(&conn);
    let ping_handle = tokio::spawn(async move { c.ping(Duration::from_secs(5)).await });

    let (query_results, ping_result) =
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut qout = Vec::new();
            for handle in query_handles {
                qout.push(handle.await.unwrap());
            }
            let p = ping_handle.await.unwrap();
            (qout, p)
        })
        .await
        .expect("waiters hung after mid-frame RST");
    assert_eq!(query_results.len(), 2);
    for res in query_results {
        assert!(res.is_err(), "query waiter should fail after RST");
    }
    assert!(ping_result.is_err(), "ping waiter should fail after RST");
    assert!(conn.is_closed());
    tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("mock RST server task hung")
        .expect("mock server task panicked");
}

#[tokio::test]
async fn adnl_stalled_4mib_frame_body_and_idle_timeout_close_promptly() {
    // 4-byte encrypted length = 4 MiB, then no body bytes at all.
    let (addr, pubkey, server_task) = spawn_mock_server(MockMode::StallMaxLen, None).await;
    let conn = connect_mock_with(
        addr,
        pubkey,
        Duration::from_secs(5),
        Duration::from_millis(150),
    )
    .await
    .unwrap();
    let started = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !conn.is_closed() {
        assert!(
            Instant::now() < deadline,
            "connection did not close after frame_body_timeout"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(100),
        "frame body timeout fired too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "frame body timeout not bounded: {elapsed:?}"
    );
    server_task.abort();

    // Idle connection: no frame length bytes at all.
    let (addr, pubkey, server_task) = spawn_mock_server(MockMode::StallIdle, None).await;
    let conn = connect_mock_with(
        addr,
        pubkey,
        Duration::from_millis(150),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let started = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !conn.is_closed() {
        assert!(
            Instant::now() < deadline,
            "connection did not close after idle_read_timeout"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(100),
        "idle timeout fired too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "idle timeout not bounded: {elapsed:?}"
    );
    server_task.abort();
}

#[tokio::test]
async fn adnl_single_byte_ciphertext_tamper_fails_closed() {
    let (addr, pubkey, server_task) = spawn_mock_server(MockMode::TamperFrame, None).await;
    let conn = connect_mock_with(
        addr,
        pubkey,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let started = Instant::now();
    let err = conn
        .query_lite(&encode_get_time(), Duration::from_secs(2))
        .await
        .unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        matches!(err, CoreError::Protocol(_) | CoreError::Io(_)),
        "expected fail-closed error, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "tampered ciphertext was not rejected promptly: {elapsed:?}"
    );
    assert!(conn.is_closed());
    let err = conn
        .query_lite(&encode_get_time(), Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Io(_)), "got {err:?}");
    server_task.abort();
}

#[tokio::test]
async fn adnl_unsolicited_large_answer_interleaved_keeps_connection_usable() {
    let (addr, pubkey, server_task) =
        spawn_mock_server(MockMode::UnsolicitedLargeThenValid, None).await;
    let conn = connect_mock_with(
        addr,
        pubkey,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let raw = tokio::time::timeout(
        Duration::from_secs(5),
        conn.query_lite(&encode_get_time(), Duration::from_secs(5)),
    )
    .await
    .expect("query timed out after unsolicited large answer")
    .unwrap();
    assert_current_time_response(&raw);
    assert!(!conn.is_closed());
    conn.ping(Duration::from_secs(2)).await.unwrap();
    conn.close();
    server_task.abort();
}

#[tokio::test]
async fn adnl_query_and_ping_inflight_caps_64_and_65th_rejected() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (addr, pubkey, server_task) =
        spawn_mock_server(MockMode::SuppressAll, Some(Arc::clone(&counter))).await;
    let conn = Arc::new(
        connect_mock_with(
            addr,
            pubkey,
            Duration::from_secs(15),
            Duration::from_secs(5),
        )
        .await
        .unwrap(),
    );

    let mut query_tasks = Vec::new();
    for _ in 0..MAX_INFLIGHT_QUERIES {
        let c = Arc::clone(&conn);
        query_tasks.push(tokio::spawn(async move {
            c.query_lite(&encode_get_time(), Duration::from_secs(10))
                .await
        }));
    }
    wait_for_frames(&counter, MAX_INFLIGHT_QUERIES, "query").await;
    let err = conn
        .query_lite(&encode_get_time(), Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Protocol(_)), "got {err:?}");

    let mut ping_tasks = Vec::new();
    for _ in 0..MAX_INFLIGHT_PINGS {
        let c = Arc::clone(&conn);
        ping_tasks.push(tokio::spawn(async move {
            c.ping(Duration::from_secs(10)).await
        }));
    }
    wait_for_frames(
        &counter,
        MAX_INFLIGHT_QUERIES + MAX_INFLIGHT_PINGS,
        "ping",
    )
    .await;
    let err = conn.ping(Duration::from_secs(1)).await.unwrap_err();
    assert!(matches!(err, CoreError::Protocol(_)), "got {err:?}");
    assert!(!conn.is_closed());

    conn.close();
    let query_results = tokio::time::timeout(Duration::from_secs(2), async {
        let mut out = Vec::new();
        for handle in query_tasks {
            out.push(handle.await.unwrap());
        }
        out
    })
    .await
    .expect("query waiters hung after close");
    for res in query_results {
        assert!(res.is_err());
    }
    let ping_results = tokio::time::timeout(Duration::from_secs(2), async {
        let mut out = Vec::new();
        for handle in ping_tasks {
            out.push(handle.await.unwrap());
        }
        out
    })
    .await
    .expect("ping waiters hung after close");
    for res in ping_results {
        assert!(res.is_err());
    }
    server_task.abort();
}

#[tokio::test]
async fn adnl_rapid_connect_query_close_drop_churn_30_cycles() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pubkey = mock_server_public_key(&MOCK_SEED);
    let server_task = tokio::spawn(async move {
        for _ in 0..30 {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let _ = stream.set_nodelay(true);
            let _ = mock_handle_connection(stream, &MOCK_SEED, MockMode::Normal, None).await;
        }
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        for i in 0..30usize {
            let conn = connect_mock_with(
                addr,
                pubkey,
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .await
            .unwrap_or_else(|e| panic!("churn cycle {i} connect failed: {e}"));
            if i % 2 == 0 {
                let raw = conn
                    .query_lite(&encode_get_time(), Duration::from_secs(1))
                    .await
                    .unwrap();
                assert_current_time_response(&raw);
            } else {
                conn.ping(Duration::from_secs(1)).await.unwrap();
            }
            if i % 3 == 0 {
                conn.close();
                assert!(conn.is_closed());
            }
            drop(conn);
        }
    })
    .await
    .expect("30-cycle churn timed out");

    tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("churn server hung")
        .expect("churn server panicked");
}
