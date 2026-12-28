//! QA Tester 2: Byzantine multi-node chaos, untrusted-block poisoning,
//! adversarial HistoryPruned voting, concurrency/cancellation/eviction budget
//! and GlobalConfig SSRF/file-safety integration coverage for the direct ADNL
//! LiteClient pool.
//!
//! Everything in this file is 100% offline and deterministic: all liteservers
//! are loopback mock ADNL servers speaking the real encrypted ADNL/TL wire
//! protocol and returning cryptographically real BOC proofs / TLB transactions
//! only when honest.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aes::Aes256;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cipher::generic_array::GenericArray;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use curve25519_dalek::edwards::EdwardsPoint;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use aegis_core::address::TonAddress;
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::ton::adnl::{server_short_id, validate_ed25519_pubkey};
use aegis_core::ton::boc_proof::{verify_and_extract_account_state, ProofCell, VerifiedAccountState};
use aegis_core::ton::cell::{crc32c, Cell, CellBuilder};
use aegis_core::ton::lite::{
    GlobalConfig, LiteClientPool, LiteClientPoolConfig, LiteServerEndpoint, LiteTxResult,
    MAX_GLOBAL_CONFIG_BYTES, MAX_LITESERVERS,
};
use aegis_core::ton::tl::{
    self, AccountId, AccountStateRaw, BlockIdExt, MasterchainInfo, TlReader, TlWriter,
    TransactionListRaw, ZeroStateIdExt,
};

const MOCK_NOW: i32 = 1_700_000_123;

const ROLE_HONEST: u8 = 0;
const ROLE_BYZANTINE: u8 = 1;
const ROLE_BLACKHOLE: u8 = 2;
const ROLE_FLAKY: u8 = 3;
const ROLE_SLOW_ACCEPT: u8 = 4;
const ROLE_DROP: u8 = 5;

// ============================================================================
// Mock ADNL/TL wire helpers
// ============================================================================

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

fn mock_ctr_from_slices(key: &[u8], iv: &[u8]) -> Ctr128BE<Aes256> {
    let mut k = [0u8; 32];
    let mut i = [0u8; 16];
    k.copy_from_slice(key);
    i.copy_from_slice(iv);
    Ctr128BE::<Aes256>::new(GenericArray::from_slice(&k), GenericArray::from_slice(&i))
}

async fn read_exact_stream(stream: &TcpStream, buf: &mut [u8]) -> CoreResult<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        stream
            .readable()
            .await
            .map_err(|e| CoreError::Io(format!("mock TCP read readiness: {e}")))?;
        match stream.try_read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(CoreError::Io(
                    "mock TCP connection closed by peer".to_string(),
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

async fn write_all_stream(stream: &TcpStream, buf: &[u8]) -> CoreResult<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        stream
            .writable()
            .await
            .map_err(|e| CoreError::Io(format!("mock TCP write readiness: {e}")))?;
        match stream.try_write(&buf[offset..]) {
            Ok(0) => {
                return Err(CoreError::Io(
                    "mock TCP write returned zero bytes".to_string(),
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

fn build_mock_frame(payload: &[u8]) -> Vec<u8> {
    let len = 32 + payload.len() + 32;
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&(len as u32).to_le_bytes());
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).unwrap();
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(payload);
    let digest = Sha256::digest(&frame[4..]);
    let mut checksum = [0u8; 32];
    checksum.copy_from_slice(&digest);
    frame.extend_from_slice(&checksum);
    frame
}

async fn mock_handshake(
    stream: &TcpStream,
    server_seed: &[u8; 32],
) -> CoreResult<(Ctr128BE<Aes256>, Ctr128BE<Aes256>)> {
    let scalar = mock_server_scalar(server_seed);
    let server_pub = mock_server_public_key(server_seed);
    let mut hs = [0u8; 256];
    read_exact_stream(stream, &mut hs).await?;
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
    let mut enc_params = [0u8; 160];
    enc_params.copy_from_slice(&hs[96..256]);

    let shared_secret = Zeroizing::new(client_mont.mul_clamped(*scalar).to_bytes());
    let mut hs_key = Zeroizing::new([0u8; 32]);
    hs_key[..16].copy_from_slice(&shared_secret[..16]);
    hs_key[16..].copy_from_slice(&digest[16..32]);
    let mut hs_iv = Zeroizing::new([0u8; 16]);
    hs_iv[..4].copy_from_slice(&digest[..4]);
    hs_iv[4..].copy_from_slice(&shared_secret[20..32]);

    let mut params = Zeroizing::new([0u8; 160]);
    params.copy_from_slice(&enc_params);
    let mut hs_cipher = mock_ctr_from_slices(&hs_key[..], &hs_iv[..]);
    hs_cipher.apply_keystream(&mut params[..]);

    let computed_digest = Sha256::digest(&params[..]);
    if !bool::from((&computed_digest[..]).ct_eq(&digest[..])) {
        return Err(CoreError::Protocol(
            "mock: handshake parameter digest mismatch".into(),
        ));
    }

    let mut server_tx = mock_ctr_from_slices(&params[0..32], &params[64..80]);
    let server_rx = mock_ctr_from_slices(&params[32..64], &params[80..96]);
    let mut frame = build_mock_frame(&[]);
    server_tx.apply_keystream(&mut frame);
    write_all_stream(stream, &frame).await?;
    Ok((server_rx, server_tx))
}

async fn read_mock_frame(
    stream: &TcpStream,
    rx_cipher: &mut Ctr128BE<Aes256>,
) -> CoreResult<Vec<u8>> {
    let mut len_raw = [0u8; 4];
    read_exact_stream(stream, &mut len_raw).await?;
    rx_cipher.apply_keystream(&mut len_raw);
    let len = u32::from_le_bytes(len_raw) as usize;
    if !(64..=4 * 1024 * 1024).contains(&len) {
        return Err(CoreError::Protocol(format!(
            "mock: invalid frame length {len}"
        )));
    }
    let mut body = vec![0u8; len];
    read_exact_stream(stream, &mut body).await?;
    rx_cipher.apply_keystream(&mut body);
    let digest = Sha256::digest(&body[..len - 32]);
    if !bool::from((&digest[..]).ct_eq(&body[len - 32..])) {
        return Err(CoreError::Protocol("mock: frame checksum mismatch".into()));
    }
    Ok(body[32..len - 32].to_vec())
}

async fn write_mock_frame(
    stream: &TcpStream,
    tx_cipher: &mut Ctr128BE<Aes256>,
    payload: &[u8],
) -> CoreResult<()> {
    let mut frame = build_mock_frame(payload);
    tx_cipher.apply_keystream(&mut frame);
    write_all_stream(stream, &frame).await
}

// ============================================================================
// Real proof/BOC fixtures
// ============================================================================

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

    fn store_bit(&mut self, bit: bool) {
        if self.bit_len % 8 == 0 {
            self.data.push(0);
        }
        if bit {
            let idx = self.bit_len / 8;
            self.data[idx] |= 1u8 << (7 - (self.bit_len % 8));
        }
        self.bit_len += 1;
    }

    fn store_uint(&mut self, value: u128, bits: usize) {
        for i in (0..bits).rev() {
            self.store_bit(((value >> i) & 1) != 0);
        }
    }

    fn finish(mut self) -> (Vec<u8>, usize) {
        let bit_len = self.bit_len;
        if bit_len % 8 != 0 {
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
    data: Vec<u8>,
    bit_len: usize,
    refs: Vec<usize>,
}

fn push_be(out: &mut Vec<u8>, value: usize, bytes: usize) {
    for i in (0..bytes).rev() {
        out.push(((value >> (i * 8)) & 0xFF) as u8);
    }
}

fn encode_boc(nodes: &[RawNode], roots: &[usize]) -> Vec<u8> {
    assert!(!nodes.is_empty());
    assert!(!roots.is_empty());
    let size_bytes = if nodes.len() <= 0xFF {
        1
    } else if nodes.len() <= 0xFFFF {
        2
    } else if nodes.len() <= 0xFF_FFFF {
        3
    } else {
        4
    };
    let offset_bytes = 4usize;
    let mut total = 0usize;
    for node in nodes {
        total += 2 + node.data.len() + node.refs.len() * size_bytes;
    }
    let flags = 0x40u8 | (size_bytes as u8 & 0x07);
    let mut out = Vec::new();
    out.extend_from_slice(&0xb5ee_9c72u32.to_be_bytes());
    out.push(flags);
    out.push(offset_bytes as u8);
    push_be(&mut out, nodes.len(), size_bytes);
    push_be(&mut out, roots.len(), size_bytes);
    push_be(&mut out, 0, size_bytes);
    push_be(&mut out, total, offset_bytes);
    for &root in roots {
        push_be(&mut out, root, size_bytes);
    }
    for node in nodes {
        let d1 = (node.refs.len() as u8)
            | ((node.exotic as u8) << 3)
            | (node.level_mask << 5);
        let d2 = node.data.len() + node.bit_len / 8;
        out.push(d1);
        out.push(d2 as u8);
        out.extend_from_slice(&node.data);
        for &r in &node.refs {
            push_be(&mut out, r, size_bytes);
        }
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn encode_subgraph(nodes: &[RawNode], roots: &[usize]) -> Vec<u8> {
    fn remap(
        old_idx: usize,
        nodes: &[RawNode],
        map: &mut HashMap<usize, usize>,
        new_nodes: &mut Vec<RawNode>,
    ) -> usize {
        if let Some(&idx) = map.get(&old_idx) {
            return idx;
        }
        let node = &nodes[old_idx];
        let mut new_refs = Vec::with_capacity(node.refs.len());
        for &r in &node.refs {
            new_refs.push(remap(r, nodes, map, new_nodes));
        }
        let new_idx = new_nodes.len();
        let mut cloned = node.clone();
        cloned.refs = new_refs;
        new_nodes.push(cloned);
        map.insert(old_idx, new_idx);
        new_idx
    }

    let mut map = HashMap::new();
    let mut new_nodes = Vec::new();
    let mut new_roots = Vec::new();
    for &r in roots {
        new_roots.push(remap(r, nodes, &mut map, &mut new_nodes));
    }
    encode_boc(&new_nodes, &new_roots)
}

struct Graph {
    nodes: Vec<RawNode>,
}

impl Graph {
    fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    fn add_ordinary_bits(&mut self, tb: Tb, refs: &[usize]) -> usize {
        let mut mask = 0u8;
        for &r in refs {
            mask |= self.nodes[r].level_mask;
        }
        let (data, bit_len) = tb.finish();
        let idx = self.nodes.len();
        self.nodes.push(RawNode {
            level_mask: mask,
            exotic: false,
            data,
            bit_len,
            refs: refs.to_vec(),
        });
        idx
    }

    fn info(&self, idx: usize) -> ([u8; 32], u16, u8) {
        let boc = encode_subgraph(&self.nodes, &[idx]);
        let roots = ProofCell::from_boc(&boc).expect("mock proof graph must parse");
        let cell = &roots[0];
        (cell.hash(0), cell.depth(0), cell.level_mask().0)
    }

    fn add_merkle_proof(&mut self, child: usize) -> usize {
        let (child_hash, child_depth, child_mask) = self.info(child);
        let mut data = vec![3u8];
        data.extend_from_slice(&child_hash);
        data.extend_from_slice(&child_depth.to_be_bytes());
        let idx = self.nodes.len();
        self.nodes.push(RawNode {
            level_mask: child_mask >> 1,
            exotic: true,
            data,
            bit_len: 280,
            refs: vec![child],
        });
        idx
    }

    fn add_merkle_update(&mut self, old: usize, new: usize) -> usize {
        let (old_hash, old_depth, old_mask) = self.info(old);
        let (new_hash, new_depth, new_mask) = self.info(new);
        let mut data = vec![4u8];
        data.extend_from_slice(&old_hash);
        data.extend_from_slice(&new_hash);
        data.extend_from_slice(&old_depth.to_be_bytes());
        data.extend_from_slice(&new_depth.to_be_bytes());
        let idx = self.nodes.len();
        self.nodes.push(RawNode {
            level_mask: (old_mask | new_mask) >> 1,
            exotic: true,
            data,
            bit_len: 552,
            refs: vec![old, new],
        });
        idx
    }
}

fn build_mc_absent_account_scenario() -> (MasterchainInfo, AccountStateRaw, TonAddress) {
    let account = TonAddress::new(-1, [0xA5; 32]);
    let mut g = Graph::new();

    let mut accounts_tb = Tb::new();
    accounts_tb.store_bit(false);
    accounts_tb.store_uint(0, 5);
    accounts_tb.store_uint(0, 4);
    accounts_tb.store_bit(false);
    let accounts_idx = g.add_ordinary_bits(accounts_tb, &[]);

    let mut extra_tb = Tb::new();
    extra_tb.store_uint(0xcc26, 16);
    extra_tb.store_bit(false);
    let extra_idx = g.add_ordinary_bits(extra_tb, &[]);

    let out_msg = g.add_ordinary_bits(Tb::new(), &[]);
    let extra_ref = g.add_ordinary_bits(Tb::new(), &[]);
    let mut state_tb = Tb::new();
    state_tb.store_uint(0x9023_afe2, 32);
    state_tb.store_uint(0, 32);
    state_tb.store_uint(0, 2);
    state_tb.store_uint(0, 6);
    state_tb.store_uint(u128::from((-1i32) as u32), 32);
    state_tb.store_uint(0, 64);
    state_tb.store_uint(1000, 32);
    state_tb.store_uint(100, 32);
    state_tb.store_uint(1_700_000_000, 32);
    state_tb.store_uint(0, 64);
    state_tb.store_uint(0, 32);
    state_tb.store_bit(false);
    state_tb.store_bit(true);
    let state_idx = g.add_ordinary_bits(state_tb, &[out_msg, accounts_idx, extra_ref, extra_idx]);

    let old_state_idx = g.add_ordinary_bits(Tb::new(), &[]);
    let update_idx = g.add_merkle_update(old_state_idx, state_idx);

    let d1 = g.add_ordinary_bits(Tb::new(), &[]);
    let d2 = g.add_ordinary_bits(Tb::new(), &[]);
    let d3 = g.add_ordinary_bits(Tb::new(), &[]);
    let mut block_tb = Tb::new();
    block_tb.store_uint(0x11ef_55aa, 32);
    block_tb.store_uint(0, 32);
    let block_idx = g.add_ordinary_bits(block_tb, &[d1, d2, update_idx, d3]);
    let block_hash = g.info(block_idx).0;

    let mp_block = g.add_merkle_proof(block_idx);
    let mp_state = g.add_merkle_proof(state_idx);
    let proof_boc = encode_subgraph(&g.nodes, &[mp_block, mp_state]);

    let mc_block = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: 1000,
        root_hash: block_hash,
        file_hash: [0xCD; 32],
    };
    let mc_info = MasterchainInfo {
        last: mc_block.clone(),
        state_root_hash: [0x33; 32],
        init: ZeroStateIdExt {
            workchain: -1,
            root_hash: [0x44; 32],
            file_hash: [0x55; 32],
        },
    };
    let raw = AccountStateRaw {
        id: mc_block.clone(),
        shardblk: mc_block,
        shard_proof: Vec::new(),
        proof: proof_boc,
        state: Vec::new(),
    };
    let verified = verify_and_extract_account_state(&mc_info.last, &raw, &account)
        .expect("synthetic account state proof must verify");
    assert_eq!(verified, VerifiedAccountState::Absent);
    (mc_info, raw, account)
}

fn write_be_var(out: &mut Vec<u8>, value: usize, n: usize) {
    for i in (0..n).rev() {
        out.push(((value >> (i * 8)) & 0xFF) as u8);
    }
}

fn boc_from_roots(roots: &[Cell]) -> Vec<u8> {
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
    let bits_for = |v: usize| -> usize {
        if v == 0 {
            0
        } else {
            (usize::BITS - v.leading_zeros()) as usize
        }
    };
    let size_bytes = std::cmp::max((bits_for(cells_num) + 7) / 8, 1);
    let mut total_cell_size = 0usize;
    for node in &nodes {
        total_cell_size += 2 + node.data.len() + node.refs.len() * size_bytes;
    }
    let offset_bytes = std::cmp::max((bits_for(total_cell_size) + 7) / 8, 1);

    let mut out = Vec::new();
    out.extend_from_slice(&0xb5ee9c72u32.to_be_bytes());
    out.push(0x00 | (size_bytes as u8 & 0x07));
    out.push(offset_bytes as u8);
    write_be_var(&mut out, cells_num, size_bytes);
    write_be_var(&mut out, roots.len(), size_bytes);
    write_be_var(&mut out, 0, size_bytes);
    write_be_var(&mut out, total_cell_size, offset_bytes);
    for idx in &root_idxs {
        write_be_var(&mut out, *idx, size_bytes);
    }
    for node in &nodes {
        let d1 = node.refs.len() as u8;
        let d2 = (node.data.len() + node.bit_len / 8) as u8;
        out.push(d1);
        out.push(d2);
        out.extend_from_slice(&node.data);
        for r in &node.refs {
            write_be_var(&mut out, *r, size_bytes);
        }
    }
    out
}

fn build_compute_detail_cell() -> Cell {
    let mut d = CellBuilder::new();
    d.store_uint_u64(0, 3).unwrap();
    d.store_uint_u64(0, 3).unwrap();
    d.store_bit(false).unwrap();
    d.store_int_i64(0, 8).unwrap();
    d.store_int_i64(0, 32).unwrap();
    d.store_bit(false).unwrap();
    d.store_uint_u64(1, 32).unwrap();
    d.store_bytes(&[0u8; 32]).unwrap();
    d.store_bytes(&[0u8; 32]).unwrap();
    d.build().unwrap()
}

fn build_action_cell() -> Cell {
    let mut a = CellBuilder::new();
    a.store_bit(true).unwrap();
    a.store_bit(true).unwrap();
    a.store_bit(false).unwrap();
    a.store_bit(false).unwrap();
    a.store_bit(true).unwrap();
    a.store_coins(3).unwrap();
    a.store_bit(true).unwrap();
    a.store_coins(2).unwrap();
    a.store_int_i64(0, 32).unwrap();
    a.store_bit(false).unwrap();
    a.store_uint_u64(2, 16).unwrap();
    a.store_uint_u64(1, 16).unwrap();
    a.store_uint_u64(0, 16).unwrap();
    a.store_uint_u64(2, 16).unwrap();
    a.store_bytes(&[0u8; 32]).unwrap();
    a.store_uint_u64(0, 3).unwrap();
    a.store_uint_u64(0, 3).unwrap();
    a.build().unwrap()
}

fn build_state_update_cell() -> Cell {
    let mut b = CellBuilder::new();
    b.store_uint_u64(0x72, 8).unwrap();
    b.store_bytes(&[0x5Au8; 64]).unwrap();
    b.build().unwrap()
}

fn build_success_descr_cell() -> Cell {
    let mut b = CellBuilder::new();
    b.store_uint_u64(0, 4).unwrap();
    b.store_bit(true).unwrap();
    b.store_bit(true).unwrap();
    b.store_coins(5).unwrap();
    b.store_bit(false).unwrap();
    b.store_bit(false).unwrap();
    b.store_bit(true).unwrap();
    b.store_bit(false).unwrap();
    b.store_coins(9).unwrap();
    b.store_bit(false).unwrap();
    b.store_bit(true).unwrap();
    b.store_bit(true).unwrap();
    b.store_bit(false).unwrap();
    b.store_bit(true).unwrap();
    b.store_coins(10).unwrap();
    b.store_ref(build_compute_detail_cell()).unwrap();
    b.store_bit(true).unwrap();
    b.store_ref(build_action_cell()).unwrap();
    b.store_bit(false).unwrap();
    b.store_bit(false).unwrap();
    b.store_bit(false).unwrap();
    b.build().unwrap()
}

fn build_tx_cell(account: &[u8; 32], lt: u64, prev_hash: &[u8; 32], prev_lt: u64) -> Cell {
    let mut b = CellBuilder::new();
    b.store_uint_u64(0b0111, 4).unwrap();
    b.store_bytes(account).unwrap();
    b.store_uint_u64(lt, 64).unwrap();
    b.store_bytes(prev_hash).unwrap();
    b.store_uint_u64(prev_lt, 64).unwrap();
    b.store_uint_u64(1_000_000 + lt, 32).unwrap();
    b.store_uint_u64(0, 15).unwrap();
    b.store_uint_u64(2, 2).unwrap();
    b.store_uint_u64(2, 2).unwrap();
    let mut r1 = CellBuilder::new();
    r1.store_bit(false).unwrap();
    r1.store_bit(false).unwrap();
    b.store_ref(r1.build().unwrap()).unwrap();
    b.store_coins(100).unwrap();
    b.store_bit(false).unwrap();
    b.store_ref(build_state_update_cell()).unwrap();
    b.store_ref(build_success_descr_cell()).unwrap();
    b.build().unwrap()
}

fn tx_block_id(root_hash: [u8; 32], seqno: i32) -> BlockIdExt {
    BlockIdExt {
        workchain: 0,
        shard: 0x8000_0000_0000_0000u64 as i64,
        seqno,
        root_hash,
        file_hash: [0x11; 32],
    }
}

fn build_tx_list_variants(
    account_hash: [u8; 32],
) -> (TransactionListRaw, TransactionListRaw, u64, [u8; 32]) {
    let old_good = build_tx_cell(&account_hash, 4_000, &[0u8; 32], 0);
    let old_good_hash = old_good.hash();
    let new_tx = build_tx_cell(&account_hash, 5_000, &old_good_hash, 4_000);
    let new_hash = new_tx.hash();
    let old_bad = build_tx_cell(&account_hash, 4_000, &[0xAA; 32], 0);
    let old_bad_hash = old_bad.hash();

    let valid = TransactionListRaw {
        ids: vec![tx_block_id(new_hash, 1), tx_block_id(old_good_hash, 2)],
        transactions: boc_from_roots(&[new_tx.clone(), old_good]),
    };
    let broken = TransactionListRaw {
        ids: vec![tx_block_id(new_hash, 1), tx_block_id(old_bad_hash, 2)],
        transactions: boc_from_roots(&[new_tx, old_bad]),
    };
    (valid, broken, 5_000, new_hash)
}

struct TestFixture {
    mc_info: MasterchainInfo,
    mc_info_skew: MasterchainInfo,
    raw_account: AccountStateRaw,
    account: TonAddress,
    tx_account: TonAddress,
    valid_tx_list: TransactionListRaw,
    broken_tx_list: TransactionListRaw,
    tx_start_lt: u64,
    tx_start_hash: [u8; 32],
}

fn build_test_fixture() -> TestFixture {
    let (mc_info, raw_account, account) = build_mc_absent_account_scenario();
    let mut mc_info_skew = mc_info.clone();
    mc_info_skew.last.seqno += 1;
    mc_info_skew.last.root_hash = [0x66; 32];
    mc_info_skew.last.file_hash = [0x67; 32];
    mc_info_skew.state_root_hash = [0x34; 32];

    let account_hash = [0x77u8; 32];
    let tx_account = TonAddress::new(0, account_hash);
    let (valid_tx_list, broken_tx_list, tx_start_lt, tx_start_hash) =
        build_tx_list_variants(account_hash);
    TestFixture {
        mc_info,
        mc_info_skew,
        raw_account,
        account,
        tx_account,
        valid_tx_list,
        broken_tx_list,
        tx_start_lt,
        tx_start_hash,
    }
}

// ============================================================================
// Dynamic mock liteserver cluster
// ============================================================================

struct MockShared {
    fixture: Arc<TestFixture>,
    role: AtomicU8,
    attack: AtomicU8,
    mc_req_count: AtomicUsize,
    skew_mc_info: AtomicBool,
    account_mode: AtomicU8,
    tx_mode: AtomicU8,
    tx_err_code: AtomicI32,
    tx_err_message: Mutex<String>,
    query_delay_ms: AtomicU64,
    handshake_delay_ms: AtomicU64,
    connections: AtomicUsize,
    requests_started: AtomicUsize,
    time_requests: AtomicUsize,
    mc_info_requests: AtomicUsize,
    account_state_requests: AtomicUsize,
    tx_requests: AtomicUsize,
    flaky_seq: AtomicUsize,
    flaky_mid_response: AtomicUsize,
}

impl MockShared {
    fn new(fixture: &Arc<TestFixture>, role: u8) -> Arc<Self> {
        Arc::new(Self {
            fixture: Arc::clone(fixture),
            role: AtomicU8::new(role),
            attack: AtomicU8::new(0),
            mc_req_count: AtomicUsize::new(0),
            skew_mc_info: AtomicBool::new(false),
            account_mode: AtomicU8::new(0),
            tx_mode: AtomicU8::new(0),
            tx_err_code: AtomicI32::new(0),
            tx_err_message: Mutex::new(String::new()),
            query_delay_ms: AtomicU64::new(0),
            handshake_delay_ms: AtomicU64::new(0),
            connections: AtomicUsize::new(0),
            requests_started: AtomicUsize::new(0),
            time_requests: AtomicUsize::new(0),
            mc_info_requests: AtomicUsize::new(0),
            account_state_requests: AtomicUsize::new(0),
            tx_requests: AtomicUsize::new(0),
            flaky_seq: AtomicUsize::new(0),
            flaky_mid_response: AtomicUsize::new(0),
        })
    }

    fn set_role(&self, role: u8) {
        self.role.store(role, Ordering::SeqCst);
    }

    fn set_attack(&self, attack: u8) {
        self.attack.store(attack % 7, Ordering::SeqCst);
        self.mc_req_count.store(0, Ordering::SeqCst);
    }

    fn set_account_mode(&self, mode: u8) {
        self.account_mode.store(mode, Ordering::SeqCst);
    }

    fn set_tx_mode(&self, mode: u8) {
        self.tx_mode.store(mode, Ordering::SeqCst);
    }

    fn set_tx_error(&self, code: i32, message: &str) {
        self.tx_err_code.store(code, Ordering::SeqCst);
        *self.tx_err_message.lock().unwrap() = message.to_string();
        self.tx_mode.store(6, Ordering::SeqCst);
    }

    fn set_skew(&self, skew: bool) {
        self.skew_mc_info.store(skew, Ordering::SeqCst);
    }

    fn set_query_delay_ms(&self, ms: u64) {
        self.query_delay_ms.store(ms, Ordering::SeqCst);
    }

    fn set_handshake_delay_ms(&self, ms: u64) {
        self.handshake_delay_ms.store(ms, Ordering::SeqCst);
    }
}

struct MockServer {
    endpoint: LiteServerEndpoint,
    shared: Arc<MockShared>,
    task: JoinHandle<()>,
}

async fn spawn_mock(
    seed: [u8; 32],
    fixture: Arc<TestFixture>,
    role: u8,
) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = MockShared::new(&fixture, role);
    let accept_shared = Arc::clone(&shared);
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    accept_shared.connections.fetch_add(1, Ordering::SeqCst);
                    let conn_shared = Arc::clone(&accept_shared);
                    tokio::spawn(async move {
                        let _ = mock_connection(stream, &seed, &conn_shared).await;
                    });
                }
                Err(_) => break,
            }
        }
    });
    MockServer {
        endpoint: LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port,
            pubkey: mock_server_public_key(&seed),
        },
        shared,
        task,
    }
}

fn write_block_id(w: &mut TlWriter, id: &BlockIdExt) {
    w.write_i32(id.workchain);
    w.write_i64(id.shard);
    w.write_i32(id.seqno);
    w.write_int256(id.root_hash);
    w.write_int256(id.file_hash);
}

fn read_block_id(r: &mut TlReader<'_>) -> CoreResult<BlockIdExt> {
    Ok(BlockIdExt {
        workchain: r.read_i32()?,
        shard: r.read_i64()?,
        seqno: r.read_i32()?,
        root_hash: r.read_int256()?,
        file_hash: r.read_int256()?,
    })
}

fn write_zero_state(w: &mut TlWriter, id: &ZeroStateIdExt) {
    w.write_i32(id.workchain);
    w.write_int256(id.root_hash);
    w.write_int256(id.file_hash);
}

fn read_account_id(r: &mut TlReader<'_>) -> CoreResult<AccountId> {
    Ok(AccountId {
        workchain: r.read_i32()?,
        id: r.read_int256()?,
    })
}

fn write_tx_list(w: &mut TlWriter, list: &TransactionListRaw) -> CoreResult<()> {
    w.write_u32(tl::TL_LITESERVER_TRANSACTION_LIST);
    w.write_u32(list.ids.len() as u32);
    for id in &list.ids {
        write_block_id(w, id);
    }
    w.write_bytes(&list.transactions)?;
    Ok(())
}

fn write_mock_error(w: &mut TlWriter, code: i32, message: &str) -> CoreResult<()> {
    w.write_u32(tl::TL_LITESERVER_ERROR);
    w.write_i32(code);
    w.write_string(message)?;
    Ok(())
}

async fn handle_lite_request(data: &[u8], shared: &Arc<MockShared>) -> CoreResult<Vec<u8>> {
    let mut r = TlReader::new(data);
    let ctor = r.read_u32()?;
    shared.requests_started.fetch_add(1, Ordering::SeqCst);
    let delay = shared.query_delay_ms.load(Ordering::SeqCst);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    let role = shared.role.load(Ordering::SeqCst);
    let byzantine = role == ROLE_BYZANTINE;
    let attack = shared.attack.load(Ordering::SeqCst) % 7;
    let mut w = TlWriter::new();
    match ctor {
        tl::TL_LITESERVER_GET_TIME => {
            r.ensure_consumed()?;
            shared.time_requests.fetch_add(1, Ordering::SeqCst);
            w.write_u32(tl::TL_LITESERVER_CURRENT_TIME);
            w.write_i32(MOCK_NOW);
        }
        tl::TL_LITESERVER_GET_MASTERCHAIN_INFO => {
            r.ensure_consumed()?;
            shared.mc_info_requests.fetch_add(1, Ordering::SeqCst);
            let base_info = if shared.skew_mc_info.load(Ordering::SeqCst) {
                &shared.fixture.mc_info_skew
            } else {
                &shared.fixture.mc_info
            };
            let info = if byzantine {
                match attack {
                    0 => {
                        let mut x = base_info.clone();
                        x.last.root_hash[0] ^= 0xFF;
                        x
                    }
                    1 => {
                        let mut x = base_info.clone();
                        x.state_root_hash = [0xAA; 32];
                        x
                    }
                    2 => {
                        let mut x = base_info.clone();
                        x.init.root_hash[0] ^= 0xFF;
                        x
                    }
                    3 => {
                        let n = shared.mc_req_count.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            base_info.clone()
                        } else {
                            let mut x = base_info.clone();
                            x.last.seqno = 500;
                            x.last.root_hash = [0xBB; 32];
                            x.last.file_hash = [0xBC; 32];
                            x
                        }
                    }
                    _ => base_info.clone(),
                }
            } else {
                base_info.clone()
            };
            w.write_u32(tl::TL_LITESERVER_MASTERCHAIN_INFO);
            write_block_id(&mut w, &info.last);
            w.write_int256(info.state_root_hash);
            write_zero_state(&mut w, &info.init);
        }
        tl::TL_LITESERVER_GET_ACCOUNT_STATE => {
            let requested_block = read_block_id(&mut r)?;
            let _account = read_account_id(&mut r)?;
            r.ensure_consumed()?;
            shared.account_state_requests.fetch_add(1, Ordering::SeqCst);
            let mode = shared.account_mode.load(Ordering::SeqCst);
            if mode == 1 && requested_block != shared.fixture.raw_account.id {
                write_mock_error(&mut w, 651, "cannot find block")?;
                return Ok(w.into_bytes());
            }
            let mut raw = shared.fixture.raw_account.clone();
            if byzantine && attack == 4 {
                raw.proof = vec![0xde, 0xad, 0xbe, 0xef];
            }
            w.write_u32(tl::TL_LITESERVER_ACCOUNT_STATE);
            write_block_id(&mut w, &raw.id);
            write_block_id(&mut w, &raw.shardblk);
            w.write_bytes(&raw.shard_proof)?;
            w.write_bytes(&raw.proof)?;
            w.write_bytes(&raw.state)?;
        }
        tl::TL_LITESERVER_GET_TRANSACTIONS => {
            let _count = r.read_u32()?;
            let _account = read_account_id(&mut r)?;
            let _lt = r.read_i64()?;
            let _hash = r.read_int256()?;
            r.ensure_consumed()?;
            shared.tx_requests.fetch_add(1, Ordering::SeqCst);
            let base_mode = shared.tx_mode.load(Ordering::SeqCst);
            let mode = if byzantine && attack == 5 {
                5
            } else if byzantine && attack == 6 {
                4
            } else {
                base_mode
            };
            match mode {
                0 => write_tx_list(&mut w, &shared.fixture.valid_tx_list)?,
                1 => write_mock_error(&mut w, 651, "state pruned")?,
                2 => write_tx_list(
                    &mut w,
                    &TransactionListRaw {
                        ids: Vec::new(),
                        transactions: Vec::new(),
                    },
                )?,
                3 => write_tx_list(
                    &mut w,
                    &TransactionListRaw {
                        ids: Vec::new(),
                        transactions: shared.fixture.valid_tx_list.transactions.clone(),
                    },
                )?,
                4 => {
                    let mut list = shared.fixture.valid_tx_list.clone();
                    list.ids.truncate(1);
                    write_tx_list(&mut w, &list)?;
                }
                5 => write_tx_list(&mut w, &shared.fixture.broken_tx_list)?,
                6 => {
                    let code = shared.tx_err_code.load(Ordering::SeqCst);
                    let message = shared.tx_err_message.lock().unwrap().clone();
                    write_mock_error(&mut w, code, &message)?;
                }
                _ => write_mock_error(&mut w, -13, "mock: invalid tx mode")?,
            }
        }
        _ => write_mock_error(&mut w, -13, "mock: unsupported request")?,
    }
    Ok(w.into_bytes())
}

async fn mock_flaky_connection(
    stream: TcpStream,
    seed: &[u8; 32],
    shared: &Arc<MockShared>,
) -> CoreResult<()> {
    let seq = shared.flaky_seq.fetch_add(1, Ordering::SeqCst);
    match seq % 4 {
        0 => return Ok(()),
        1 => {
            let mut partial = [0u8; 37];
            let _ = read_exact_stream(&stream, &mut partial).await;
            return Ok(());
        }
        2 => {
            let (_rx_cipher, _tx_cipher) = mock_handshake(&stream, seed).await?;
            let mut partial = [0u8; 13];
            let _ = read_exact_stream(&stream, &mut partial).await;
            return Ok(());
        }
        _ => {
            let (mut rx_cipher, mut tx_cipher) = mock_handshake(&stream, seed).await?;
            let _query = read_mock_frame(&stream, &mut rx_cipher).await?;
            shared.flaky_mid_response.fetch_add(1, Ordering::SeqCst);
            let mut frame = build_mock_frame(&[]);
            tx_cipher.apply_keystream(&mut frame);
            write_all_stream(&stream, &frame[..17]).await?;
            return Ok(());
        }
    }
}

async fn mock_connection(
    stream: TcpStream,
    seed: &[u8; 32],
    shared: &Arc<MockShared>,
) -> CoreResult<()> {
    stream.set_nodelay(true)?;
    let role = shared.role.load(Ordering::SeqCst);
    if role == ROLE_DROP {
        return Ok(());
    }
    if role == ROLE_SLOW_ACCEPT {
        let delay = shared.handshake_delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        return Ok(());
    }
    if role == ROLE_FLAKY {
        return mock_flaky_connection(stream, seed, shared).await;
    }
    let (mut rx_cipher, mut tx_cipher) = mock_handshake(&stream, seed).await?;
    loop {
        let payload = read_mock_frame(&stream, &mut rx_cipher).await?;
        if payload.is_empty() {
            continue;
        }
        let mut reader = TlReader::new(&payload);
        let ctor = reader.read_u32()?;
        match ctor {
            tl::TL_ADNL_MESSAGE_QUERY => {
                let query_id = reader.read_int256()?;
                let query = reader.read_bytes()?;
                reader.ensure_consumed()?;
                let mut lr = TlReader::new(&query);
                if lr.read_u32()? != tl::TL_LITESERVER_QUERY {
                    return Err(CoreError::Protocol(
                        "mock: expected liteServer.query wrapper".into(),
                    ));
                }
                let data = lr.read_bytes()?;
                lr.ensure_consumed()?;
                let response = handle_lite_request(&data, shared).await?;
                if role == ROLE_BLACKHOLE {
                    continue;
                }
                let mut w = TlWriter::new();
                w.write_u32(tl::TL_ADNL_MESSAGE_ANSWER);
                w.write_int256(query_id);
                w.write_bytes(&response)?;
                write_mock_frame(&stream, &mut tx_cipher, &w.into_bytes()).await?;
            }
            tl::TL_TCP_PING => {
                let random_id = reader.read_i64()?;
                reader.ensure_consumed()?;
                if role == ROLE_BLACKHOLE {
                    continue;
                }
                let mut w = TlWriter::new();
                w.write_u32(tl::TL_TCP_PONG);
                w.write_i64(random_id);
                write_mock_frame(&stream, &mut tx_cipher, &w.into_bytes()).await?;
            }
            other => {
                return Err(CoreError::Protocol(format!(
                    "mock: unexpected ADNL constructor 0x{other:08x}"
                )))
            }
        }
    }
}

// ============================================================================
// GlobalConfig JSON helpers
// ============================================================================

fn ip_to_i32(ip: Ipv4Addr) -> i32 {
    u32::from(ip) as i32
}

fn liteserver_json(ip: Ipv4Addr, port: u64, key_b64: &str) -> String {
    format!(
        r#"{{"ip":{},"port":{},"id":{{"@type":"pub.ed25519","key":{}}}}}"#,
        ip_to_i32(ip),
        port,
        serde_json::to_string(key_b64).unwrap()
    )
}

fn endpoint_json(ep: &LiteServerEndpoint) -> String {
    liteserver_json(ep.ip, u64::from(ep.port), &STANDARD.encode(ep.pubkey))
}

fn config_json(entries: &[String]) -> Vec<u8> {
    format!(r#"{{"liteservers":[{}]}}"#, entries.join(",")).into_bytes()
}

fn config_with_zero_state_json(entries: &[String], zero: &ZeroStateIdExt) -> Vec<u8> {
    format!(
        r#"{{"liteservers":[{}],"validator":{{"zero_state":{{"workchain":{},"shard":{},"seqno":0,"root_hash":"{}","file_hash":"{}"}}}}}}"#,
        entries.join(","),
        zero.workchain,
        i64::MIN,
        STANDARD.encode(zero.root_hash),
        STANDARD.encode(zero.file_hash)
    )
    .into_bytes()
}

fn single_endpoint_config_json(ip: Ipv4Addr, port: u64, key_b64: &str) -> Vec<u8> {
    config_json(&[liteserver_json(ip, port, key_b64)])
}

fn snapshot_stats(servers: &[MockServer]) -> Vec<[usize; 5]> {
    servers
        .iter()
        .map(|s| {
            [
                s.shared.connections.load(Ordering::SeqCst),
                s.shared.mc_info_requests.load(Ordering::SeqCst),
                s.shared.account_state_requests.load(Ordering::SeqCst),
                s.shared.tx_requests.load(Ordering::SeqCst),
                s.shared.time_requests.load(Ordering::SeqCst),
            ]
        })
        .collect()
}

fn pool_cfg(
    max_active_connections: usize,
    connect_timeout_ms: u64,
    handshake_timeout_ms: u64,
    query_timeout_ms: u64,
    max_failover_attempts: usize,
    mc_info_cache_ttl_ms: u64,
    mc_info_quorum: usize,
) -> LiteClientPoolConfig {
    let cfg = LiteClientPoolConfig {
        max_active_connections,
        connect_timeout_ms,
        handshake_timeout_ms,
        query_timeout_ms,
        max_failover_attempts,
        mc_info_cache_ttl_ms,
        mc_info_quorum,
        smc_method_quorum: None,
    };
    cfg.validate().expect("test pool config must be valid");
    cfg
}

// ============================================================================
// Scenario 1: 7-node Byzantine chaos cluster
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scenario1_seven_node_byzantine_chaos_cluster() {
    let fixture = Arc::new(build_test_fixture());

    // Deterministic endpoint order:
    //   0 = byz0, 1 = flaky, 2 = blackhole, 3 = byz1,
    //   4 = honest N, 5 = honest skew N+1, 6 = honest N
    let mut servers = Vec::new();
    servers.push(spawn_mock([0x10; 32], Arc::clone(&fixture), ROLE_BYZANTINE).await);
    servers.push(spawn_mock([0x11; 32], Arc::clone(&fixture), ROLE_FLAKY).await);
    servers.push(spawn_mock([0x12; 32], Arc::clone(&fixture), ROLE_BLACKHOLE).await);
    servers.push(spawn_mock([0x13; 32], Arc::clone(&fixture), ROLE_BYZANTINE).await);
    servers.push(spawn_mock([0x14; 32], Arc::clone(&fixture), ROLE_HONEST).await);
    servers.push(spawn_mock([0x15; 32], Arc::clone(&fixture), ROLE_HONEST).await);
    servers.push(spawn_mock([0x16; 32], Arc::clone(&fixture), ROLE_HONEST).await);

    for server in &servers[4..] {
        server.shared.set_query_delay_ms(5);
    }
    servers[5].shared.set_skew(true);

    let endpoints: Vec<LiteServerEndpoint> = servers.iter().map(|s| s.endpoint.clone()).collect();
    assert_eq!(endpoints.len(), 7);
    let pinned_zero_state = fixture.mc_info.init.clone();
    let global_cfg = GlobalConfig {
        liteservers: endpoints,
        zero_state: Some(pinned_zero_state.clone()),
    };
    let cfg = pool_cfg(7, 2_000, 500, 120, 7, 0, 2);

    for round in 0..20usize {
        let attack0 = (round % 7) as u8;
        let attack1 = ((round + 3) % 7) as u8;
        servers[0].shared.set_attack(attack0);
        servers[3].shared.set_attack(attack1);

        let before = snapshot_stats(&servers);
        let pool = LiteClientPool::new(global_cfg.clone(), cfg.clone()).unwrap();

        // Call 1 exercises freshly rotating attacks + honest quorum (N beats N+1).
        let info = pool
            .get_masterchain_info()
            .await
            .unwrap_or_else(|e| panic!("round {round}: mc info failed: {e:?}"));
        assert_eq!(info, fixture.mc_info, "round {round}: wrong masterchain info");
        assert_eq!(info.init, pinned_zero_state, "round {round}: zero_state drift");
        assert_eq!(info.last.seqno, 1000, "round {round}: skew block won quorum");

        // Call 2 with zero cache TTL forces another network quorum; this also
        // exercises the rollback-seqno attack after the verified floor is set.
        let info2 = pool
            .get_masterchain_info()
            .await
            .unwrap_or_else(|e| panic!("round {round}: second mc info failed: {e:?}"));
        assert_eq!(info2, fixture.mc_info, "round {round}: second call wrong info");

        // Honest verified account state + transaction chain must work after
        // byzantine failover.
        let state = pool
            .get_account_state(&info.last, &fixture.account)
            .await
            .unwrap_or_else(|e| panic!("round {round}: account state failed: {e:?}"));
        assert_eq!(state, VerifiedAccountState::Absent);

        let tx_result = pool
            .get_transactions(
                &fixture.tx_account,
                2,
                fixture.tx_start_lt,
                fixture.tx_start_hash,
            )
            .await
            .unwrap_or_else(|e| panic!("round {round}: transactions failed: {e:?}"));
        match tx_result {
            LiteTxResult::Transactions(txs) => {
                assert_eq!(txs.len(), 2, "round {round}: expected 2 txs");
                assert_eq!(txs[0].hash, fixture.tx_start_hash);
                assert_eq!(txs[0].lt, fixture.tx_start_lt);
                assert_eq!(txs[1].hash, fixture.valid_tx_list.ids[1].root_hash);
                assert_eq!(txs[1].lt, 4_000);
            }
            LiteTxResult::HistoryPruned => {
                panic!("round {round}: honest transaction history reported pruned")
            }
        }

        let health = pool.health_snapshot();
        assert_eq!(health.total_nodes, 7, "round {round}: node count");
        assert_eq!(
            health.cooldown_nodes, 4,
            "round {round}: all 4 malicious/chaotic nodes must be penalized, got {health:?}"
        );
        assert_eq!(
            health.healthy_nodes, 3,
            "round {round}: exactly the 3 honest nodes must remain healthy, got {health:?}"
        );

        let after = snapshot_stats(&servers);
        let delta = |idx: usize| -> [usize; 5] {
            let mut d = [0usize; 5];
            for k in 0..5 {
                d[k] = after[idx][k].saturating_sub(before[idx][k]);
            }
            d
        };

        // Blackhole & flaky were genuinely exercised and penalized as transient.
        assert!(delta(2)[0] > 0, "round {round}: blackhole never accepted a connection");
        assert!(delta(2)[1] > 0, "round {round}: blackhole never received mc query");
        assert!(delta(1)[0] > 0, "round {round}: flaky never accepted a connection");

        // Honest N node and honest skew node participated every round.
        assert!(
            delta(4)[1] > 0,
            "round {round}: honest N node H0 was not queried"
        );
        assert!(
            delta(5)[1] > 0,
            "round {round}: honest skew node was not queried"
        );

        // Both Byzantine nodes were contacted and their rotating attacks served.
        for (idx, attack) in [(0usize, attack0), (3usize, attack1)] {
            let d = delta(idx);
            let total = d[0] + d[1] + d[2] + d[3] + d[4];
            assert!(total > 0, "round {round}: byz node {idx} was never contacted");
            assert!(
                d[1] >= 1,
                "round {round}: byz node {idx} attack {attack} never served mc info"
            );
            match attack {
                3 => assert!(
                    d[1] >= 2,
                    "round {round}: rollback attack node {idx} got only {} mc request(s)",
                    d[1]
                ),
                4 => assert!(
                    d[2] >= 1,
                    "round {round}: tampered account proof node {idx} was never asked account state"
                ),
                5 | 6 => assert!(
                    d[3] >= 1,
                    "round {round}: tx attack node {idx} (attack {attack}) was never asked transactions"
                ),
                _ => {}
            }
        }

        pool.close_all();
        assert_eq!(pool.health_snapshot().connected_nodes, 0);
        drop(pool);
    }

    assert!(
        servers[1].shared.flaky_mid_response.load(Ordering::SeqCst) > 0,
        "flaky node never closed TCP mid-response"
    );

    // GlobalConfig zero_state pinning must reject a wrong chain immediately.
    let z1 = spawn_mock([0x18; 32], Arc::clone(&fixture), ROLE_HONEST).await;
    let z2 = spawn_mock([0x19; 32], Arc::clone(&fixture), ROLE_HONEST).await;
    let mut wrong_root = fixture.mc_info.init.root_hash;
    wrong_root[0] ^= 0xFF;
    let wrong_zero = ZeroStateIdExt {
        workchain: -1,
        root_hash: wrong_root,
        file_hash: fixture.mc_info.init.file_hash,
    };
    let json = config_with_zero_state_json(
        &[endpoint_json(&z1.endpoint), endpoint_json(&z2.endpoint)],
        &wrong_zero,
    );
    let parsed = GlobalConfig::from_json_bytes(&json, true).unwrap();
    assert_eq!(parsed.zero_state, Some(wrong_zero));
    let wrong_pool = LiteClientPool::new(parsed, pool_cfg(2, 500, 500, 500, 2, 0, 2)).unwrap();
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(2), wrong_pool.get_masterchain_info())
        .await
        .expect("wrong zero_state pin must reject promptly");
    let err = result.expect_err("wrong zero_state pin must fail");
    assert!(
        err.to_string().contains("zero_state"),
        "expected zero_state error, got {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "wrong zero_state rejection took too long: {:?}",
        started.elapsed()
    );
    assert_eq!(wrong_pool.health_snapshot().cooldown_nodes, 2);
    wrong_pool.close_all();
    z1.task.abort();
    z2.task.abort();

    for server in &servers {
        server.task.abort();
    }
}

// ============================================================================
// Scenario 2: Untrusted-block poisoning & honest-node survival
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scenario2_untrusted_block_poisoning_does_not_ban_honest_nodes() {
    let fixture = Arc::new(build_test_fixture());
    let cfg = pool_cfg(5, 1_000, 500, 1_000, 5, 0, 2);

    // Subcase A: 5 honest nodes return 651 cannot find block for forged block.
    let mut cluster_a = Vec::new();
    for i in 0..5u8 {
        let s = spawn_mock([0x30 + i; 32], Arc::clone(&fixture), ROLE_HONEST).await;
        s.shared.set_account_mode(1);
        cluster_a.push(s);
    }
    let endpoints_a: Vec<LiteServerEndpoint> =
        cluster_a.iter().map(|s| s.endpoint.clone()).collect();
    let pool_a =
        LiteClientPool::new(GlobalConfig::from_endpoints(endpoints_a), cfg.clone()).unwrap();
    let forged = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: fixture.mc_info.last.seqno,
        root_hash: [0xEE; 32],
        file_hash: [0xEF; 32],
    };
    let err = pool_a
        .get_account_state(&forged, &fixture.account)
        .await
        .expect_err("forged untrusted block must fail");
    assert!(
        matches!(err, CoreError::Protocol(_)),
        "expected protocol error for 651, got {err:?}"
    );
    assert!(
        err.to_string().contains("651") || err.to_string().contains("cannot find block"),
        "unexpected error: {err}"
    );
    let health = pool_a.health_snapshot();
    assert_eq!(health.total_nodes, 5);
    assert_eq!(health.cooldown_nodes, 0, "honest nodes must not be banned");
    assert_eq!(health.healthy_nodes, 5);
    let info = tokio::time::timeout(Duration::from_secs(1), pool_a.get_masterchain_info())
        .await
        .expect("legitimate mc info hung")
        .expect("legitimate mc info failed");
    assert_eq!(info, fixture.mc_info);
    let state = tokio::time::timeout(
        Duration::from_secs(1),
        pool_a.get_account_state(&info.last, &fixture.account),
    )
    .await
    .expect("legitimate account state hung")
    .expect("legitimate account state failed");
    assert_eq!(state, VerifiedAccountState::Absent);
    assert_eq!(pool_a.health_snapshot().cooldown_nodes, 0);
    pool_a.close_all();
    for s in &cluster_a {
        s.task.abort();
    }

    // Subcase B: 5 honest nodes return the honest proof (raw.id != requested
    // forged block) for a forged untrusted block.
    let mut cluster_b = Vec::new();
    for i in 0..5u8 {
        let s = spawn_mock([0x38 + i; 32], Arc::clone(&fixture), ROLE_HONEST).await;
        s.shared.set_account_mode(2);
        cluster_b.push(s);
    }
    let endpoints_b: Vec<LiteServerEndpoint> =
        cluster_b.iter().map(|s| s.endpoint.clone()).collect();
    let pool_b =
        LiteClientPool::new(GlobalConfig::from_endpoints(endpoints_b), cfg).unwrap();
    let forged2 = BlockIdExt {
        workchain: -1,
        shard: i64::MIN,
        seqno: fixture.mc_info.last.seqno,
        root_hash: [0xF0; 32],
        file_hash: [0xF1; 32],
    };
    let err = pool_b
        .get_account_state(&forged2, &fixture.account)
        .await
        .expect_err("mismatched raw.id for untrusted block must fail");
    assert!(
        matches!(err, CoreError::Protocol(_)),
        "expected protocol error for raw.id mismatch, got {err:?}"
    );
    assert!(
        err.to_string().contains("does not match"),
        "unexpected error: {err}"
    );
    let health = pool_b.health_snapshot();
    assert_eq!(health.total_nodes, 5);
    assert_eq!(health.cooldown_nodes, 0, "honest nodes must not be banned");
    assert_eq!(health.healthy_nodes, 5);
    let info = tokio::time::timeout(Duration::from_secs(1), pool_b.get_masterchain_info())
        .await
        .expect("legitimate mc info hung")
        .expect("legitimate mc info failed");
    assert_eq!(info, fixture.mc_info);
    let state = tokio::time::timeout(
        Duration::from_secs(1),
        pool_b.get_account_state(&info.last, &fixture.account),
    )
    .await
    .expect("legitimate account state hung")
    .expect("legitimate account state failed");
    assert_eq!(state, VerifiedAccountState::Absent);
    assert_eq!(pool_b.health_snapshot().cooldown_nodes, 0);
    pool_b.close_all();
    for s in &cluster_b {
        s.task.abort();
    }
}

// ============================================================================
// Scenario 3: HistoryPruned quorum adversarial voting
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scenario3_history_pruned_quorum_adversarial_voting() {
    let fixture = Arc::new(build_test_fixture());
    let cfg = pool_cfg(5, 1_000, 500, 120, 5, 0, 2);

    // A: 2 nodes claim pruned while 3 honest nodes return verified transactions.
    let mut cluster_a = Vec::new();
    for i in 0..5u8 {
        let s = spawn_mock([0x40 + i; 32], Arc::clone(&fixture), ROLE_HONEST).await;
        match i {
            0 => s.shared.set_tx_mode(2), // empty ids + empty transactions
            1 => s.shared.set_tx_mode(1), // error 651
            _ => s.shared.set_tx_mode(0), // valid verified transactions
        }
        cluster_a.push(s);
    }
    let endpoints_a: Vec<LiteServerEndpoint> =
        cluster_a.iter().map(|s| s.endpoint.clone()).collect();
    let pool_a =
        LiteClientPool::new(GlobalConfig::from_endpoints(endpoints_a), cfg.clone()).unwrap();
    let result = pool_a
        .get_transactions(
            &fixture.tx_account,
            2,
            fixture.tx_start_lt,
            fixture.tx_start_hash,
        )
        .await
        .expect("valid tx list must beat 2 pruned claims");
    match result {
        LiteTxResult::Transactions(txs) => {
            assert_eq!(txs.len(), 2);
            assert_eq!(txs[0].hash, fixture.tx_start_hash);
            assert_eq!(txs[1].hash, fixture.valid_tx_list.ids[1].root_hash);
        }
        LiteTxResult::HistoryPruned => {
            panic!("2 pruned votes must NEVER beat 3 honest verified transactions")
        }
    }
    assert_eq!(cluster_a[0].shared.tx_requests.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_a[1].shared.tx_requests.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_a[2].shared.tx_requests.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_a[3].shared.tx_requests.load(Ordering::SeqCst), 0);
    assert_eq!(cluster_a[4].shared.tx_requests.load(Ordering::SeqCst), 0);
    let health = pool_a.health_snapshot();
    assert_eq!(health.cooldown_nodes, 0);
    assert_eq!(health.healthy_nodes, 5);
    pool_a.close_all();
    for s in &cluster_a {
        s.task.abort();
    }

    // B: 2 nodes claim pruned and 3 nodes fail with Io/timeout -> must Err.
    let mut cluster_b = Vec::new();
    let seed_b = [0x48u8, 0x49, 0x4A, 0x4B, 0x4C];
    for (i, seed_byte) in seed_b.iter().enumerate() {
        let role = match i {
            0 | 1 => ROLE_HONEST,
            2 | 3 => ROLE_DROP,
            _ => ROLE_BLACKHOLE,
        };
        let s = spawn_mock([*seed_byte; 32], Arc::clone(&fixture), role).await;
        if i == 0 {
            s.shared.set_tx_mode(2);
        } else if i == 1 {
            s.shared.set_tx_mode(1);
        }
        cluster_b.push(s);
    }
    let endpoints_b: Vec<LiteServerEndpoint> =
        cluster_b.iter().map(|s| s.endpoint.clone()).collect();
    let pool_b =
        LiteClientPool::new(GlobalConfig::from_endpoints(endpoints_b), cfg.clone()).unwrap();
    let result = pool_b
        .get_transactions(&fixture.tx_account, 1, 7, [0x22; 32])
        .await;
    assert!(
        result.is_err(),
        "2 pruned votes + failures must never return HistoryPruned: {result:?}"
    );
    assert_eq!(cluster_b[0].shared.tx_requests.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_b[1].shared.tx_requests.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_b[2].shared.connections.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_b[3].shared.connections.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_b[4].shared.tx_requests.load(Ordering::SeqCst), 1);
    let health = pool_b.health_snapshot();
    assert_eq!(health.cooldown_nodes, 3);
    assert_eq!(health.healthy_nodes, 2);
    pool_b.close_all();
    for s in &cluster_b {
        s.task.abort();
    }

    // C: mismatched ids=[] + non-empty transactions is penalized; 3 distinct
    // honest pubkeys confirming HistoryPruned still return Ok(HistoryPruned).
    let mut cluster_c = Vec::new();
    for i in 0..5u8 {
        let s = spawn_mock([0x50 + i; 32], Arc::clone(&fixture), ROLE_HONEST).await;
        match i {
            0 => s.shared.set_tx_mode(3), // ids=[] with non-empty transactions
            1 => s.shared.set_tx_mode(2), // empty list
            2 => s.shared.set_tx_mode(1), // 651
            3 => s.shared.set_tx_error(-13, "Cannot Load State"), // message-classified
            _ => s.shared.set_tx_mode(0), // never reached after quorum
        }
        cluster_c.push(s);
    }
    let endpoints_c: Vec<LiteServerEndpoint> =
        cluster_c.iter().map(|s| s.endpoint.clone()).collect();
    let pool_c =
        LiteClientPool::new(GlobalConfig::from_endpoints(endpoints_c), cfg.clone()).unwrap();
    let result = pool_c
        .get_transactions(&fixture.tx_account, 1, 7, [0x22; 32])
        .await
        .expect("3 pruned votes must reach quorum");
    assert_eq!(result, LiteTxResult::HistoryPruned);
    assert_eq!(cluster_c[0].shared.tx_requests.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_c[1].shared.tx_requests.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_c[2].shared.tx_requests.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_c[3].shared.tx_requests.load(Ordering::SeqCst), 1);
    assert_eq!(cluster_c[4].shared.tx_requests.load(Ordering::SeqCst), 0);
    let health = pool_c.health_snapshot();
    assert_eq!(health.cooldown_nodes, 1, "mismatched byzantine node penalized");
    assert_eq!(health.healthy_nodes, 4);
    pool_c.close_all();
    for s in &cluster_c {
        s.task.abort();
    }

    // D1: code 0 / vague errors MUST NOT count as pruned votes.
    let invalid_errors: [(i32, &str); 5] = [
        (0, "empty tx list"),
        (-400, "out of range"),
        (-13, "no transactions"),
        (-13, "cannot find block: 123"),
        (0, "not in db"),
    ];
    let mut cluster_d1 = Vec::new();
    for (i, (code, message)) in invalid_errors.iter().enumerate() {
        let s = spawn_mock(
            [0x58 + i as u8; 32],
            Arc::clone(&fixture),
            ROLE_HONEST,
        )
        .await;
        s.shared.set_tx_error(*code, message);
        cluster_d1.push(s);
    }
    let endpoints_d1: Vec<LiteServerEndpoint> =
        cluster_d1.iter().map(|s| s.endpoint.clone()).collect();
    let pool_d1 =
        LiteClientPool::new(GlobalConfig::from_endpoints(endpoints_d1), cfg.clone()).unwrap();
    let result = pool_d1
        .get_transactions(&fixture.tx_account, 1, 7, [0x22; 32])
        .await;
    assert!(
        result.is_err(),
        "vague/code-0 errors must never classify as HistoryPruned: {result:?}"
    );
    for s in &cluster_d1 {
        assert_eq!(s.shared.tx_requests.load(Ordering::SeqCst), 1);
    }
    let health = pool_d1.health_snapshot();
    assert_eq!(health.cooldown_nodes, 5);
    assert_eq!(health.healthy_nodes, 0);
    pool_d1.close_all();
    for s in &cluster_d1 {
        s.task.abort();
    }

    // D2: 2 pruned + 3 invalid errors -> still Err, never HistoryPruned.
    let mut cluster_d2 = Vec::new();
    for i in 0..5u8 {
        let s = spawn_mock([0x60 + i; 32], Arc::clone(&fixture), ROLE_HONEST).await;
        match i {
            0 => s.shared.set_tx_mode(2),
            1 => s.shared.set_tx_mode(1),
            2 => s.shared.set_tx_error(0, "empty tx list"),
            3 => s.shared.set_tx_error(-400, "out of range"),
            _ => s.shared.set_tx_error(-13, "no transactions"),
        }
        cluster_d2.push(s);
    }
    let endpoints_d2: Vec<LiteServerEndpoint> =
        cluster_d2.iter().map(|s| s.endpoint.clone()).collect();
    let pool_d2 =
        LiteClientPool::new(GlobalConfig::from_endpoints(endpoints_d2), cfg).unwrap();
    let result = pool_d2
        .get_transactions(&fixture.tx_account, 1, 7, [0x22; 32])
        .await;
    assert!(
        result.is_err(),
        "2 pruned + 3 invalid errors must not reach pruned quorum: {result:?}"
    );
    for s in &cluster_d2 {
        assert_eq!(s.shared.tx_requests.load(Ordering::SeqCst), 1);
    }
    let health = pool_d2.health_snapshot();
    assert_eq!(health.cooldown_nodes, 3);
    assert_eq!(health.healthy_nodes, 2);
    pool_d2.close_all();
    for s in &cluster_d2 {
        s.task.abort();
    }
}

// ============================================================================
// Scenario 4: Concurrency storm, cancellation & eviction budget
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scenario4_concurrency_storm_cancellation_and_eviction_budget() {
    let fixture = Arc::new(build_test_fixture());

    // 6 mock servers: 5 honest fast + 1 slow-accept/handshake server.
    let mut servers = Vec::new();
    for i in 0..5u8 {
        servers.push(spawn_mock([0x70 + i; 32], Arc::clone(&fixture), ROLE_HONEST).await);
    }
    let slow = spawn_mock([0x75; 32], Arc::clone(&fixture), ROLE_SLOW_ACCEPT).await;
    slow.shared.set_handshake_delay_ms(5_000);
    servers.push(slow);

    // Main pool: fast servers first, slow server last, budget = 2.
    let endpoints_main: Vec<LiteServerEndpoint> =
        servers.iter().map(|s| s.endpoint.clone()).collect();
    assert_eq!(endpoints_main.len(), 6);
    let main_pool = LiteClientPool::new(
        GlobalConfig::from_endpoints(endpoints_main),
        pool_cfg(2, 3_000, 150, 1_000, 6, 0, 2),
    )
    .unwrap();
    let warmup = tokio::time::timeout(
        Duration::from_secs(2),
        main_pool.get_masterchain_info(),
    )
    .await
    .expect("warmup mc info hung")
    .expect("warmup mc info failed");
    assert_eq!(warmup, fixture.mc_info);

    // Cancellation pool over the same 6 servers, slow server first so every
    // cancelled get_time enters the mid-dial path toward the slow server.
    let mut endpoints_cancel = vec![servers[5].endpoint.clone()];
    for server in &servers[..5] {
        endpoints_cancel.push(server.endpoint.clone());
    }
    let cancel_pool = LiteClientPool::new(
        GlobalConfig::from_endpoints(endpoints_cancel),
        pool_cfg(2, 1_500, 1_000, 1_000, 6, 0, 2),
    )
    .unwrap();
    let slow_conns_before = servers[5].shared.connections.load(Ordering::SeqCst);

    let storm = tokio::time::timeout(Duration::from_secs(15), async {
        let queries = async {
            let mut futs = Vec::new();
            let fixture_ref = fixture.as_ref();
            let pool_ref = &main_pool;
            for i in 0..40usize {
                futs.push(async move {
                    match i % 3 {
                        0 => {
                            let r = pool_ref.get_time().await;
                            let ok = matches!(r, Ok(t) if t == MOCK_NOW as u32);
                            (i, "get_time", ok, format!("{r:?}"))
                        }
                        1 => {
                            let r = pool_ref.get_masterchain_info().await;
                            let ok = matches!(&r, Ok(info) if *info == fixture_ref.mc_info);
                            (i, "get_masterchain_info", ok, format!("{r:?}"))
                        }
                        _ => {
                            let r = pool_ref
                                .get_account_state(&fixture_ref.mc_info.last, &fixture_ref.account)
                                .await;
                            let ok = matches!(r, Ok(VerifiedAccountState::Absent));
                            (i, "get_account_state", ok, format!("{r:?}"))
                        }
                    }
                });
            }
            let results = futures::future::join_all(futs).await;
            for (i, kind, ok, debug) in results {
                assert!(ok, "storm task i={i} kind={kind} failed: {debug}");
            }
            40usize
        };

        let cancellations = async {
            let cancel_ref = &cancel_pool;
            let mut cancelled = 0usize;
            for wave in 0..20usize {
                let first = async {
                    tokio::select! {
                        res = cancel_ref.get_time() => {
                            panic!("wave {wave}: slow server unexpectedly answered get_time: {res:?}")
                        }
                        _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                };
                let second = async {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    tokio::select! {
                        res = cancel_ref.get_time() => {
                            panic!("wave {wave}: slow server unexpectedly answered second get_time: {res:?}")
                        }
                        _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                };
                tokio::join!(first, second);
                cancelled += 2;
            }
            cancelled
        };

        let (completed_queries, cancelled) = tokio::join!(queries, cancellations);
        assert_eq!(completed_queries, 40);
        assert_eq!(cancelled, 40);

        let slow_conns_after = servers[5].shared.connections.load(Ordering::SeqCst);
        assert!(
            slow_conns_after.saturating_sub(slow_conns_before) >= 20,
            "cancellations never reached the slow-accepting server: delta={}",
            slow_conns_after.saturating_sub(slow_conns_before)
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            main_pool.health_snapshot().connected_nodes <= 2,
            "main pool exceeded active connection budget after storm: {:?}",
            main_pool.health_snapshot()
        );
        assert_eq!(
            cancel_pool.health_snapshot().connected_nodes,
            0,
            "cancelled mid-dial futures must not leave connections"
        );
    })
    .await;
    assert!(storm.is_ok(), "storm deadlocked or exceeded 15s");

    // Leak check: if any cancelled dial leaked a `dialing` slot, the 2-slot
    // pool can no longer run the 3-query masterchain batch in parallel; with
    // no leak slow/fast1 (~500ms) overlap and fast2 completes right after,
    // whereas a leaked slot serializes them to >=1000ms (or deadlocks at >=2).
    servers[5].shared.set_role(ROLE_HONEST);
    servers[5].shared.set_query_delay_ms(500);
    servers[0].shared.set_query_delay_ms(500);
    cancel_pool.close_all();
    assert_eq!(cancel_pool.health_snapshot().connected_nodes, 0);
    let started = Instant::now();
    let leak_check = tokio::time::timeout(
        Duration::from_millis(900),
        cancel_pool.get_masterchain_info(),
    )
    .await;
    let elapsed = started.elapsed();
    let leak_info = leak_check
        .expect("leaked dialing slots: capacity 1 serialized the batch past 900ms")
        .expect("post-storm mc info failed");
    assert_eq!(leak_info, fixture.mc_info);
    assert!(elapsed < Duration::from_millis(900));
    cancel_pool.close_all();
    assert_eq!(cancel_pool.health_snapshot().connected_nodes, 0);
    drop(cancel_pool);

    // close_all tears down connections and leaves the pool reusable; Drop is
    // also safe with an active connection.
    for server in &servers {
        server.shared.set_query_delay_ms(0);
    }
    main_pool.close_all();
    assert_eq!(main_pool.health_snapshot().connected_nodes, 0);
    main_pool.close_all(); // idempotent
    let time = tokio::time::timeout(Duration::from_secs(2), main_pool.get_time())
        .await
        .expect("main pool reuse after close_all hung")
        .expect("main pool reuse after close_all failed");
    assert_eq!(time, MOCK_NOW as u32);
    let connected = main_pool.health_snapshot().connected_nodes;
    assert!(
        (1..=2).contains(&connected),
        "reused pool violated connection budget: {connected}"
    );
    drop(main_pool);
    for server in &servers {
        server.task.abort();
    }

    // Deterministic in-flight eviction protection check (max_active = 2):
    // slow node A holds an in-flight get_time; a concurrent masterchain-info
    // batch dials B then C at cap, evicting idle B, never in-flight A.
    let mut inflight_servers = Vec::new();
    for i in 0..3u8 {
        inflight_servers.push(
            spawn_mock([0x78 + i; 32], Arc::clone(&fixture), ROLE_HONEST).await,
        );
    }
    inflight_servers[0].shared.set_query_delay_ms(200);
    let inflight_endpoints: Vec<LiteServerEndpoint> = inflight_servers
        .iter()
        .map(|s| s.endpoint.clone())
        .collect();
    let inflight_pool = LiteClientPool::new(
        GlobalConfig::from_endpoints(inflight_endpoints),
        pool_cfg(2, 1_000, 500, 1_000, 3, 0, 2),
    )
    .unwrap();
    let long_query = async {
        let t = tokio::time::timeout(Duration::from_secs(2), inflight_pool.get_time())
            .await
            .expect("in-flight query hung")
            .expect("in-flight query must not be evicted");
        assert_eq!(t, MOCK_NOW as u32);
    };
    let churn = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            if inflight_servers[0].shared.requests_started.load(Ordering::SeqCst) >= 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "in-flight query never reached slow server"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let info = inflight_pool
            .get_masterchain_info()
            .await
            .expect("masterchain churn failed");
        assert_eq!(info, fixture.mc_info);
        let state = inflight_pool
            .get_account_state(&info.last, &fixture.account)
            .await
            .expect("account state after churn failed");
        assert_eq!(state, VerifiedAccountState::Absent);
    };
    tokio::join!(long_query, churn);
    let health = inflight_pool.health_snapshot();
    assert!(
        health.connected_nodes <= 2,
        "in-flight churn exceeded connection budget: {health:?}"
    );
    assert_eq!(health.cooldown_nodes, 0);
    assert!(inflight_servers[0].shared.time_requests.load(Ordering::SeqCst) >= 1);
    inflight_pool.close_all();
    drop(inflight_pool);
    for server in &inflight_servers {
        server.task.abort();
    }
}

// ============================================================================
// Scenario 5: GlobalConfig SSRF, deduplication & Unix file-safety
// ============================================================================

#[test]
fn scenario5_global_config_ssrf_dedup_and_unix_file_safety() {
    let pk1_bytes = mock_server_public_key(&[0x31; 32]);
    let pk2_bytes = mock_server_public_key(&[0x32; 32]);
    let pk1 = STANDARD.encode(pk1_bytes);
    let pk2 = STANDARD.encode(pk2_bytes);
    assert_ne!(pk1, pk2);

    // All 14 non-global IPv4 ranges (28 boundary addresses).
    let non_global_ips = [
        "0.0.0.0",
        "0.255.255.255",
        "10.0.0.0",
        "10.255.255.255",
        "100.64.0.0",
        "100.127.255.255",
        "127.0.0.0",
        "127.255.255.255",
        "169.254.0.0",
        "169.254.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.0.0.0",
        "192.0.0.255",
        "192.0.2.0",
        "192.0.2.255",
        "192.168.0.0",
        "192.168.255.255",
        "198.18.0.0",
        "198.19.255.255",
        "198.51.100.0",
        "198.51.100.255",
        "203.0.113.0",
        "203.0.113.255",
        "224.0.0.0",
        "239.255.255.255",
        "240.0.0.0",
        "255.255.255.255",
    ];
    assert_eq!(non_global_ips.len(), 14 * 2);
    for ip_str in non_global_ips {
        let ip: Ipv4Addr = ip_str.parse().unwrap();
        let bytes = single_endpoint_config_json(ip, 19949, &pk1);
        let err = GlobalConfig::from_json_bytes(&bytes, false).unwrap_err();
        assert!(
            matches!(err, CoreError::Config(_)),
            "{ip} must be rejected with Config error, got {err:?}"
        );
        assert!(
            err.to_string().contains("not a global IPv4 address"),
            "{ip} unexpected error: {err}"
        );
        let parsed = GlobalConfig::from_json_bytes(&bytes, true).unwrap();
        assert_eq!(parsed.liteservers.len(), 1);
        assert_eq!(parsed.liteservers[0].ip, ip);
    }

    // Adjacent global boundary addresses remain allowed.
    let global_ips = [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.1",
        "192.0.3.1",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.255.255.255",
    ];
    for ip_str in global_ips {
        let ip: Ipv4Addr = ip_str.parse().unwrap();
        let bytes = single_endpoint_config_json(ip, 19949, &pk1);
        let parsed = GlobalConfig::from_json_bytes(&bytes, false)
            .unwrap_or_else(|e| panic!("{ip} should be allowed as global: {e:?}"));
        assert_eq!(parsed.liteservers[0].ip, ip);
    }

    // Port 0 / out of range rejected regardless of private-IP opt-in.
    for port in [0u64, 65_536, 1_000_000] {
        let bytes = single_endpoint_config_json(Ipv4Addr::new(5, 9, 10, 47), port, &pk1);
        for allow in [false, true] {
            let err = GlobalConfig::from_json_bytes(&bytes, allow).unwrap_err();
            assert!(
                matches!(err, CoreError::Config(_)),
                "port {port} allow={allow} must be rejected, got {err:?}"
            );
        }
    }

    // Invalid, wrong-length, small-order and non-canonical pubkeys.
    let identity = {
        let mut k = [0u8; 32];
        k[0] = 1;
        STANDARD.encode(k)
    };
    let order2 = {
        let mut k = [0xFFu8; 32];
        k[0] = 0xEC;
        k[31] = 0x7F;
        STANDARD.encode(k)
    };
    let noncanon_p = {
        let mut k = [0xFFu8; 32];
        k[0] = 0xED;
        k[31] = 0x7F;
        STANDARD.encode(k)
    };
    let noncanon_p1 = {
        let mut k = [0xFFu8; 32];
        k[0] = 0xEE;
        k[31] = 0x7F;
        STANDARD.encode(k)
    };
    let short_key = STANDARD.encode([0x11u8; 31]);
    let long_key = STANDARD.encode([0x11u8; 33]);
    let bad_keys: [(&str, &str); 7] = [
        ("not-base64!!!", "not valid standard base64"),
        (short_key.as_str(), "exactly 32 bytes"),
        (long_key.as_str(), "exactly 32 bytes"),
        (identity.as_str(), "small-order"),
        (order2.as_str(), "small-order"),
        (noncanon_p.as_str(), "non-canonical"),
        (noncanon_p1.as_str(), "non-canonical"),
    ];
    for (key_b64, expected_message) in bad_keys {
        let bytes = single_endpoint_config_json(Ipv4Addr::new(5, 9, 10, 47), 19949, key_b64);
        for allow in [false, true] {
            let err = GlobalConfig::from_json_bytes(&bytes, allow).unwrap_err();
            assert!(
                matches!(err, CoreError::Config(_)),
                "invalid key allow={allow} must be rejected, got {err:?}"
            );
            assert!(
                err.to_string().contains(expected_message),
                "expected error containing {expected_message:?}, got {err}"
            );
        }
    }

    // > 64 liteservers rejected before dedup.
    let duplicate_entry = liteserver_json(Ipv4Addr::new(5, 9, 10, 47), 19949, &pk1);
    let many = vec![duplicate_entry; MAX_LITESERVERS + 1];
    let many_bytes = config_json(&many);
    let err = GlobalConfig::from_json_bytes(&many_bytes, false).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
    assert!(
        err.to_string().contains("exceeding maximum"),
        "unexpected error: {err}"
    );

    // > 2 MiB JSON rejected before parsing.
    let oversized = vec![b' '; MAX_GLOBAL_CONFIG_BYTES + 1];
    let err = GlobalConfig::from_json_bytes(&oversized, false).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
    assert!(
        err.to_string().contains("exceeds maximum size"),
        "unexpected error: {err}"
    );

    // Same-pubkey alias on a different port deduplicated in all constructors.
    let loopback_alias = config_json(&[
        liteserver_json(Ipv4Addr::LOCALHOST, 19949, &pk1),
        liteserver_json(Ipv4Addr::LOCALHOST, 29949, &pk1),
    ]);
    let parsed = GlobalConfig::from_json_bytes(&loopback_alias, true).unwrap();
    assert_eq!(parsed.liteservers.len(), 1);
    assert_eq!(parsed.liteservers[0].port, 19949);
    let ep1 = LiteServerEndpoint {
        ip: Ipv4Addr::LOCALHOST,
        port: 19949,
        pubkey: pk1_bytes,
    };
    let ep2 = LiteServerEndpoint {
        ip: Ipv4Addr::LOCALHOST,
        port: 29949,
        pubkey: pk1_bytes,
    };
    let from_ep = GlobalConfig::from_endpoints(vec![ep1.clone(), ep2.clone()]);
    assert_eq!(from_ep.liteservers, vec![ep1.clone()]);
    let pool = LiteClientPool::new(
        GlobalConfig {
            liteservers: vec![ep1, ep2],
            zero_state: None,
        },
        pool_cfg(2, 500, 500, 500, 2, 0, 1),
    )
    .unwrap();
    assert_eq!(pool.health_snapshot().total_nodes, 1);
    pool.close_all();

    // Duplicate public IP with distinct pubkeys deduplicated only when
    // allow_private_ips = false.
    let same_ip_entries = [
        liteserver_json(Ipv4Addr::new(5, 9, 10, 47), 19949, &pk1),
        liteserver_json(Ipv4Addr::new(5, 9, 10, 47), 29949, &pk2),
    ];
    let same_ip_bytes = config_json(&same_ip_entries);
    let parsed_pub = GlobalConfig::from_json_bytes(&same_ip_bytes, false).unwrap();
    assert_eq!(parsed_pub.liteservers.len(), 1);
    assert_eq!(parsed_pub.liteservers[0].port, 19949);
    assert_eq!(parsed_pub.liteservers[0].pubkey, pk1_bytes);
    let parsed_private = GlobalConfig::from_json_bytes(&same_ip_bytes, true).unwrap();
    assert_eq!(
        parsed_private.liteservers.len(),
        2,
        "allow_private_ips=true keeps distinct pubkeys on same IP"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let valid_path = dir.path().join("global.json");
        let valid_bytes = single_endpoint_config_json(Ipv4Addr::LOCALHOST, 19949, &pk1);
        std::fs::write(&valid_path, &valid_bytes).unwrap();
        let parsed = GlobalConfig::from_file_bounded(&valid_path, true).unwrap();
        assert_eq!(parsed.liteservers.len(), 1);

        let link_path = dir.path().join("global-link.json");
        symlink(&valid_path, &link_path).unwrap();
        let started = Instant::now();
        let err = GlobalConfig::from_file_bounded(&link_path, true).unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(err, CoreError::Io(_)),
            "symlink must fail as Io error, got {err:?}"
        );
        assert!(err.to_string().contains("symlink"), "unexpected error: {err}");
        assert!(
            elapsed < Duration::from_millis(500),
            "symlink rejection too slow: {elapsed:?}"
        );

        let dangling_path = dir.path().join("dangling-link.json");
        symlink(dir.path().join("missing.json"), &dangling_path).unwrap();
        let started = Instant::now();
        let err = GlobalConfig::from_file_bounded(&dangling_path, true).unwrap_err();
        assert!(matches!(err, CoreError::Io(_)));
        assert!(err.to_string().contains("symlink"));
        assert!(started.elapsed() < Duration::from_millis(500));

        let fifo_path = dir.path().join("global-fifo.json");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo command should run");
        assert!(status.success(), "mkfifo failed");
        let fifo_for_thread = fifo_path.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            let result = GlobalConfig::from_file_bounded(&fifo_for_thread, true);
            let _ = tx.send((result, started.elapsed()));
        });
        let (result, elapsed) = rx
            .recv_timeout(Duration::from_millis(500))
            .expect("FIFO open hung past 500ms");
        assert!(
            matches!(result, Err(CoreError::Io(_))),
            "FIFO must be rejected as non-regular file, got {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "FIFO rejection too slow: {elapsed:?}"
        );
    }
}
