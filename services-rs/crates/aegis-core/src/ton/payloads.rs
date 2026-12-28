//! Deterministic TON cell/BOC payload builders matching
//! `contracts/wrappers/{WotsC256,OracleEpoch,IsolatedPool,OracleMerkle}.ts`.

use sha2::{Digest, Sha256};

use crate::address::{Hash32, TonAddress};
use crate::error::{CoreError, CoreResult};
use crate::ton::cell::{Cell, CellBuilder};
use aegis_pq::{OracleProof, WotsSignature};

pub const OP_ORACLE_UPDATE_EPOCH: u32 = 0xae40_0001;
pub const OP_POOL_CLAIM_REFUND: u32 = 0xae30_0001;
pub const OP_WTON_WRAP: u32 = 0xae60_0001;
pub const OP_JETTON_TRANSFER: u32 = 0x0f8a_7ea5;
pub const SUBOP_LIQUIDATE: u8 = 0x04;
/// On-chain `MIN_OP_GAS_LIQ` floor (0.15 TON) required for direct liquidation
/// seize jetton transfers and the pool liquidation notification path.
pub const MIN_OP_GAS_LIQ: u128 = 150_000_000;
/// On-chain `MIN_OP_GAS_CLAIM` ingress floor (0.12 TON) for
/// `OP_POOL_CLAIM_REFUND` (`contracts/common/opcodes.tolk`).
pub const MIN_OP_GAS_CLAIM: u128 = 120_000_000;
/// On-chain `MIN_OP_GAS_ORACLE_BASE` floor (0.06 TON) for
/// `OP_ORACLE_UPDATE_EPOCH` (`contracts/common/opcodes.tolk`).
pub const MIN_OP_GAS_ORACLE_BASE: u128 = 60_000_000;
/// On-chain `MIN_OP_GAS_WOTS_PER_SIG` floor (0.06 TON per verified WOTS+C-256
/// leaf) for `OP_ORACLE_UPDATE_EPOCH` (`contracts/common/opcodes.tolk`).
pub const MIN_OP_GAS_WOTS_PER_SIG: u128 = 60_000_000;
/// On-chain `POOL_PUSH_GAS` (0.025 TON per registered/inline pool push) for
/// `OP_ORACLE_UPDATE_EPOCH` (`contracts/contracts/oracle_epoch.tolk`).
pub const ORACLE_POOL_PUSH_GAS: u128 = 25_000_000;
pub const MAX_QUORUM_SIGS: usize = 32;
pub const MAX_INLINE_POOLS: usize = 32;
pub const MAX_COINS: u128 = (1u128 << 120) - 1;

/// Minimum on-chain TON value for `OP_ORACLE_UPDATE_EPOCH` carrying
/// `sig_count` WOTS signatures (excluding per-pool pushes): `60m + sigCount * 60m`.
pub fn min_oracle_update_gas(sig_count: usize) -> u128 {
    MIN_OP_GAS_ORACLE_BASE
        .saturating_add(MIN_OP_GAS_WOTS_PER_SIG.saturating_mul(sig_count as u128))
}

/// Exact minimum on-chain TON value for `OP_ORACLE_UPDATE_EPOCH` carrying
/// `sig_count` WOTS signatures and pushing to `pool_push_count` (registered +
/// inline) pools: `60m + sigCount * 60m + poolPushCount * 25m` (matching Tolk).
pub fn min_oracle_update_gas_with_pools(sig_count: usize, pool_push_count: usize) -> u128 {
    min_oracle_update_gas(sig_count)
        .saturating_add(ORACLE_POOL_PUSH_GAS.saturating_mul(pool_push_count as u128))
}

#[derive(Clone, Debug)]
pub struct QuorumSigEntry {
    pub signer_id: u8,
    pub signature: WotsSignature,
}

#[derive(Clone, Debug)]
pub struct OracleEpochUpdateParams {
    pub op_id: u64,
    pub new_epoch: u64,
    pub epoch_ts: u32,
    pub epoch_price_root: Hash32,
    pub sigs: Vec<QuorumSigEntry>,
    pub inline_pools: Vec<TonAddress>,
}

#[derive(Clone, Debug)]
pub struct BuiltOracleEpochUpdate {
    pub body: Cell,
    pub payload_hash: Hash32,
    pub inline_pool_cell: Option<Cell>,
    pub inline_pool_cell_hash: Option<Hash32>,
    pub has_inline_pools: bool,
}

fn validate_wots_signature(sig: &WotsSignature) -> CoreResult<()> {
    if sig.chains.len() != aegis_pq::WOTS_L {
        return Err(CoreError::Protocol(format!(
            "WOTS signature chains must have {} entries, got {}",
            aegis_pq::WOTS_L,
            sig.chains.len()
        )));
    }
    if sig.auth_path.len() < 2 || sig.auth_path.len() > 16 {
        return Err(CoreError::Protocol(format!(
            "WOTS authPath length must be in [2, 16], got {}",
            sig.auth_path.len()
        )));
    }
    Ok(())
}

/// Matches `contracts/wrappers/WotsC256.ts::packWotsSignatureCell`:
/// root: counter(32) | ref chainCell(46-cell linked list) | ref authCell.
pub fn pack_wots_signature_cell(sig: &WotsSignature) -> CoreResult<Cell> {
    validate_wots_signature(sig)?;

    let mut chain_builder = CellBuilder::new();
    chain_builder.store_bytes(&sig.chains[135])?;
    let mut chain_cell = chain_builder.build()?;
    for c in (0..45).rev() {
        let mut b = CellBuilder::new();
        b.store_bytes(&sig.chains[3 * c])?;
        b.store_bytes(&sig.chains[3 * c + 1])?;
        b.store_bytes(&sig.chains[3 * c + 2])?;
        b.store_ref(chain_cell)?;
        chain_cell = b.build()?;
    }

    let groups: Vec<&[Hash32]> = sig.auth_path.chunks(3).collect();
    let mut auth_cell: Option<Cell> = None;
    for group in groups.iter().rev() {
        let mut b = CellBuilder::new();
        for sib in *group {
            b.store_bytes(sib)?;
        }
        if let Some(next) = auth_cell {
            b.store_ref(next)?;
        }
        auth_cell = Some(b.build()?);
    }

    let mut root = CellBuilder::new();
    root.store_uint_u64(sig.counter as u64, 32)?;
    root.store_ref(chain_cell)?;
    if let Some(auth) = auth_cell {
        root.store_ref(auth)?;
    }
    root.build()
}

/// Linked list of quorum signature entries (max 32). Each entry cell:
/// signerId(8) | leafIdx(32) | validUntil(32) | ref sigCell | [ref nextEntryCell].
pub fn pack_quorum_sig_list_cell(sigs: &[QuorumSigEntry]) -> CoreResult<Cell> {
    if sigs.is_empty() {
        return Err(CoreError::Protocol(
            "Quorum signature list must be non-empty".to_string(),
        ));
    }
    if sigs.len() > MAX_QUORUM_SIGS {
        return Err(CoreError::Protocol(format!(
            "Quorum signature list exceeds max {MAX_QUORUM_SIGS} signers"
        )));
    }
    let mut cur: Option<Cell> = None;
    for entry in sigs.iter().rev() {
        let sig_cell = pack_wots_signature_cell(&entry.signature)?;
        let mut b = CellBuilder::new();
        b.store_uint_u64(entry.signer_id as u64, 8)?;
        b.store_uint_u64(entry.signature.leaf_idx as u64, 32)?;
        b.store_uint_u64(entry.signature.valid_until as u64, 32)?;
        b.store_ref(sig_cell)?;
        if let Some(next) = cur {
            b.store_ref(next)?;
        }
        cur = Some(b.build()?);
    }
    cur.ok_or_else(|| CoreError::Protocol("Quorum signature list must be non-empty".to_string()))
}

/// Linked list of Basechain addresses (max 32). Each cell:
/// storeAddress(addr) | [ref nextCell]. Rejects masterchain/non-Basechain
/// addresses (T-08).
pub fn pack_address_list_cell(addrs: &[TonAddress]) -> CoreResult<Cell> {
    if addrs.is_empty() {
        return Err(CoreError::Protocol(
            "Address list must be non-empty".to_string(),
        ));
    }
    if addrs.len() > MAX_INLINE_POOLS {
        return Err(CoreError::Protocol(format!(
            "Address list exceeds max {MAX_INLINE_POOLS} entries"
        )));
    }
    for addr in addrs {
        if !addr.is_basechain() {
            return Err(CoreError::Address(format!(
                "inline pool address must be Basechain (wc=0), got wc={}",
                addr.workchain
            )));
        }
    }
    let mut cur: Option<Cell> = None;
    for addr in addrs.iter().rev() {
        let mut b = CellBuilder::new();
        b.store_address(addr)?;
        if let Some(next) = cur {
            b.store_ref(next)?;
        }
        cur = Some(b.build()?);
    }
    cur.ok_or_else(|| CoreError::Protocol("Address list must be non-empty".to_string()))
}

/// Matches `contracts/wrappers/OracleMerkle.ts::packOracleProofCell`.
pub fn pack_oracle_proof_cell(proof: &OracleProof) -> CoreResult<Cell> {
    if proof.steps.len() > 16 {
        return Err(CoreError::Protocol(format!(
            "Oracle proof exceeds max 16 steps: {}",
            proof.steps.len()
        )));
    }
    let mut path_cell: Option<Cell> = None;
    let chunks: Vec<&[aegis_pq::OracleMerkleStep]> = proof.steps.chunks(3).collect();
    for chunk in chunks.iter().rev() {
        let mut b = CellBuilder::new();
        b.store_uint_u64(chunk.len() as u64, 8)?;
        for step in *chunk {
            b.store_bit(step.is_right)?;
            b.store_bytes(&step.sibling)?;
        }
        if let Some(next) = path_cell {
            b.store_ref(next)?;
        }
        path_cell = Some(b.build()?);
    }
    let mut root = CellBuilder::new();
    root.store_uint_u64(proof.feed_id as u64, 16)?;
    root.store_uint_u128(proof.price_wad, 128)?;
    root.store_uint_u128(proof.sigma_wad, 128)?;
    root.store_uint_u64(proof.sample_ts as u64, 32)?;
    root.store_uint_u64(proof.steps.len() as u64, 8)?;
    if let Some(path) = path_cell {
        root.store_ref(path)?;
    }
    root.build()
}

pub fn pack_dual_oracle_proof_cell(
    col_proof: &OracleProof,
    loan_proof: &OracleProof,
) -> CoreResult<Cell> {
    let col = pack_oracle_proof_cell(col_proof)?;
    let loan = pack_oracle_proof_cell(loan_proof)?;
    let mut root = CellBuilder::new();
    root.store_ref(col)?;
    root.store_ref(loan)?;
    root.build()
}

/// `DOM_ORACLE || epochId(64) || epochTs(32) || epochPriceRoot(256)`.
pub fn compute_oracle_epoch_payload_hash(
    epoch_id: u64,
    epoch_ts: u32,
    epoch_price_root: &Hash32,
) -> Hash32 {
    aegis_pq::hash_oracle_epoch_payload(epoch_id, epoch_ts, epoch_price_root)
}

/// `DOM_ORACLE || epochId(64) || epochTs(32) || epochPriceRoot(256) || hash(inlinePoolCell)(256)`.
pub fn compute_oracle_epoch_payload_hash_with_inline_pools(
    epoch_id: u64,
    epoch_ts: u32,
    epoch_price_root: &Hash32,
    inline_pool_cell: &Cell,
) -> Hash32 {
    let mut h = Sha256::new();
    h.update(aegis_pq::DOM_ORACLE);
    h.update(epoch_id.to_be_bytes());
    h.update(epoch_ts.to_be_bytes());
    h.update(epoch_price_root);
    h.update(inline_pool_cell.hash());
    h.finalize().into()
}

/// Builds the exact `OP_ORACLE_UPDATE_EPOCH` body and signed payload hash.
///
/// Layout:
/// `op(32) | opId(64) | newEpoch(64) | epochTs(32) | epochPriceRoot(256) |
///  sigCount(8) | hasInlinePools(bool) | ref sigList | [ref inlinePoolCell]`
pub fn build_oracle_update_epoch(
    params: &OracleEpochUpdateParams,
) -> CoreResult<BuiltOracleEpochUpdate> {
    if params.sigs.is_empty() {
        return Err(CoreError::Protocol(
            "At least one quorum signature is required".to_string(),
        ));
    }
    if params.sigs.len() > MAX_QUORUM_SIGS {
        return Err(CoreError::Protocol(format!(
            "sigCount exceeds max {MAX_QUORUM_SIGS}"
        )));
    }
    if params.inline_pools.len() > MAX_INLINE_POOLS {
        return Err(CoreError::Protocol(format!(
            "inline pool fan-out exceeds max {MAX_INLINE_POOLS}"
        )));
    }
    let sig_list_cell = pack_quorum_sig_list_cell(&params.sigs)?;
    let has_inline = !params.inline_pools.is_empty();
    let inline_cell = if has_inline {
        Some(pack_address_list_cell(&params.inline_pools)?)
    } else {
        None
    };

    let mut b = CellBuilder::new();
    b.store_uint_u64(OP_ORACLE_UPDATE_EPOCH as u64, 32)?;
    b.store_uint_u64(params.op_id, 64)?;
    b.store_uint_u64(params.new_epoch, 64)?;
    b.store_uint_u64(params.epoch_ts as u64, 32)?;
    b.store_bytes(&params.epoch_price_root)?;
    b.store_uint_u64(params.sigs.len() as u64, 8)?;
    b.store_bit(has_inline)?;
    b.store_ref(sig_list_cell)?;
    if let Some(cell) = &inline_cell {
        b.store_ref(cell.clone())?;
    }
    let body = b.build()?;

    let payload_hash = match &inline_cell {
        Some(cell) => compute_oracle_epoch_payload_hash_with_inline_pools(
            params.new_epoch,
            params.epoch_ts,
            &params.epoch_price_root,
            cell,
        ),
        None => compute_oracle_epoch_payload_hash(
            params.new_epoch,
            params.epoch_ts,
            &params.epoch_price_root,
        ),
    };
    let inline_pool_cell_hash = inline_cell.as_ref().map(|c| c.hash());
    Ok(BuiltOracleEpochUpdate {
        body,
        payload_hash,
        inline_pool_cell: inline_cell,
        inline_pool_cell_hash,
        has_inline_pools: has_inline,
    })
}

pub fn build_oracle_update_epoch_body(params: &OracleEpochUpdateParams) -> CoreResult<Cell> {
    Ok(build_oracle_update_epoch(params)?.body)
}

/// Builds the exact `OP_POOL_CLAIM_REFUND` body matching
/// `IsolatedPool.ts::packPoolClaimRefund`: `op(32) | opId(64) | isCol(bool)`.
pub fn build_claim_refund_body(op_id: u64, is_col: bool) -> CoreResult<Cell> {
    let mut b = CellBuilder::new();
    b.store_uint_u64(OP_POOL_CLAIM_REFUND as u64, 32)?;
    b.store_uint_u64(op_id, 64)?;
    b.store_bit(is_col)?;
    b.build()
}

/// Builds the exact TEP-74 `forward_payload` for `SUBOP_LIQUIDATE`:
/// `subop(8)=0x04 | opId(64) | targetOwner(address) | minSeize(coins) | ref dualProof`.
/// Enforces Basechain target owner (T-08) and bounded coins.
pub fn build_liquidate_forward_payload(
    op_id: u64,
    target_owner: &TonAddress,
    min_seize: u128,
    oracle_dual_proof: &Cell,
) -> CoreResult<Cell> {
    if !target_owner.is_basechain() {
        return Err(CoreError::Address(format!(
            "SUBOP_LIQUIDATE targetOwner must be Basechain (wc=0), got wc={}",
            target_owner.workchain
        )));
    }
    if min_seize > MAX_COINS {
        return Err(CoreError::Protocol(
            "minSeize exceeds coins uint120 bound".to_string(),
        ));
    }
    let mut b = CellBuilder::new();
    b.store_uint_u64(SUBOP_LIQUIDATE as u64, 8)?;
    b.store_uint_u64(op_id, 64)?;
    b.store_address(target_owner)?;
    b.store_coins(min_seize)?;
    b.store_ref(oracle_dual_proof.clone())?;
    b.build()
}

/// Builds a complete TEP-74 `OP_JETTON_TRANSFER` body:
/// `op(32) | queryId(64) | amount(Coins) | destination(MsgAddress) |
///  responseDestination(MsgAddress) | customPayload(Maybe ^Cell = 0) |
///  forwardTonAmount(Coins) | forwardPayload(Either Cell ^Cell)`.
///
/// Enforces Basechain destination / response addresses (`T-08`) and `Coins`
/// bounds. When `forward_payload` is provided it is carried by reference
/// (`1` bit + ref) matching `MockJetton.buildJettonTransferBody`.
pub fn build_jetton_transfer_body(
    query_id: u64,
    amount: u128,
    destination: &TonAddress,
    response_destination: &TonAddress,
    forward_ton_amount: u128,
    forward_payload: Option<&Cell>,
) -> CoreResult<Cell> {
    if !destination.is_basechain() {
        return Err(CoreError::Address(format!(
            "OP_JETTON_TRANSFER destination must be Basechain (wc=0), got wc={}",
            destination.workchain
        )));
    }
    if !response_destination.is_basechain() {
        return Err(CoreError::Address(format!(
            "OP_JETTON_TRANSFER responseDestination must be Basechain (wc=0), got wc={}",
            response_destination.workchain
        )));
    }
    if amount > MAX_COINS {
        return Err(CoreError::Protocol(
            "OP_JETTON_TRANSFER amount exceeds coins uint120 bound".to_string(),
        ));
    }
    if forward_ton_amount > MAX_COINS {
        return Err(CoreError::Protocol(
            "OP_JETTON_TRANSFER forwardTonAmount exceeds coins uint120 bound".to_string(),
        ));
    }
    let mut b = CellBuilder::new();
    b.store_uint_u64(OP_JETTON_TRANSFER as u64, 32)?;
    b.store_uint_u64(query_id, 64)?;
    b.store_coins(amount)?;
    b.store_address(destination)?;
    b.store_address(response_destination)?;
    b.store_bit(false)?; // custom_payload = null
    b.store_coins(forward_ton_amount)?;
    match forward_payload {
        Some(payload) => {
            b.store_bit(true)?;
            b.store_ref(payload.clone())?;
        }
        None => {
            b.store_bit(false)?;
        }
    }
    b.build()
}

/// Timestamp bounds matching `assertOracleEpochTimestampBounds` in TS.
pub fn assert_oracle_epoch_timestamp_bounds(
    epoch_ts: u32,
    now_ts: u64,
    prev_epoch_ts: u32,
    max_future_skew_sec: u64,
) -> CoreResult<()> {
    if (epoch_ts as u64) < prev_epoch_ts as u64 {
        return Err(CoreError::Protocol(
            "epochTs is older than previous epoch".to_string(),
        ));
    }
    let limit = now_ts
        .checked_add(max_future_skew_sec)
        .ok_or_else(|| CoreError::overflow("epoch timestamp limit overflow"))?;
    if (epoch_ts as u64) > limit {
        return Err(CoreError::Protocol(
            "epochTs is in the future beyond allowed skew".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_pq::{OracleMerkleTree, OraclePriceLeaf};

    fn dummy_sig() -> WotsSignature {
        WotsSignature {
            leaf_idx: 5,
            valid_until: 1_766_260_000,
            counter: 49_191,
            chains: vec![[0x11u8; 32]; aegis_pq::WOTS_L],
            auth_path: vec![[0x22u8; 32]; 4],
        }
    }

    #[test]
    fn claim_refund_body_matches_wrapper_layout() {
        let cell = build_claim_refund_body(42, true).unwrap();
        assert_eq!(cell.bit_len(), 32 + 64 + 1);
        assert!(cell.refs().is_empty());
        assert_eq!(cell.read_uint_bits(0, 32).unwrap().low_u64(), 0xae30_0001);
        assert_eq!(cell.read_uint_bits(32, 64).unwrap().low_u64(), 42);
        assert_eq!(cell.read_uint_bits(96, 1).unwrap().low_u64(), 1);
        let loan = build_claim_refund_body(7, false).unwrap();
        assert_eq!(loan.read_uint_bits(96, 1).unwrap().low_u64(), 0);
    }

    #[test]
    fn rejects_sigcount_and_fanout_over_32() {
        let sig = dummy_sig();
        let too_many_sigs: Vec<QuorumSigEntry> = (0..33)
            .map(|_| QuorumSigEntry {
                signer_id: 1,
                signature: sig.clone(),
            })
            .collect();
        let err = build_oracle_update_epoch(&OracleEpochUpdateParams {
            op_id: 1,
            new_epoch: 1,
            epoch_ts: 100,
            epoch_price_root: [0x33u8; 32],
            sigs: too_many_sigs,
            inline_pools: vec![],
        })
        .unwrap_err();
        assert!(err.to_string().contains("sigCount exceeds max 32"));

        let too_many_pools: Vec<TonAddress> =
            (0..33).map(|i| TonAddress::new(0, [i as u8; 32])).collect();
        let err = build_oracle_update_epoch(&OracleEpochUpdateParams {
            op_id: 1,
            new_epoch: 1,
            epoch_ts: 100,
            epoch_price_root: [0x33u8; 32],
            sigs: vec![QuorumSigEntry {
                signer_id: 1,
                signature: sig.clone(),
            }],
            inline_pools: too_many_pools,
        })
        .unwrap_err();
        assert!(err.to_string().contains("fan-out exceeds max 32"));

        // 32 is accepted.
        let sigs: Vec<QuorumSigEntry> = (0..32)
            .map(|_| QuorumSigEntry {
                signer_id: 7,
                signature: sig.clone(),
            })
            .collect();
        let pools: Vec<TonAddress> = (0..32).map(|i| TonAddress::new(0, [i as u8; 32])).collect();
        let built = build_oracle_update_epoch(&OracleEpochUpdateParams {
            op_id: 9,
            new_epoch: 10,
            epoch_ts: 123,
            epoch_price_root: [0x44u8; 32],
            sigs,
            inline_pools: pools,
        })
        .unwrap();
        assert!(built.has_inline_pools);
        assert_eq!(built.body.bit_len(), 457);
        assert_eq!(built.body.refs().len(), 2);
    }

    #[test]
    fn oracle_update_epoch_payload_hash_hashes_inline_pool_cell() {
        let sig = QuorumSigEntry {
            signer_id: 2,
            signature: dummy_sig(),
        };
        let params_no_inline = OracleEpochUpdateParams {
            op_id: 1,
            new_epoch: 42,
            epoch_ts: 1_700_000_000,
            epoch_price_root: [0x55u8; 32],
            sigs: vec![sig.clone()],
            inline_pools: vec![],
        };
        let built = build_oracle_update_epoch(&params_no_inline).unwrap();
        assert_eq!(
            built.payload_hash,
            aegis_pq::hash_oracle_epoch_payload(42, 1_700_000_000, &[0x55u8; 32])
        );
        assert!(!built.has_inline_pools);

        let pools = vec![
            TonAddress::new(0, [0x01u8; 32]),
            TonAddress::new(0, [0x02u8; 32]),
        ];
        let params_inline = OracleEpochUpdateParams {
            inline_pools: pools.clone(),
            ..params_no_inline.clone()
        };
        let built_inline = build_oracle_update_epoch(&params_inline).unwrap();
        assert!(built_inline.has_inline_pools);
        assert_ne!(built_inline.payload_hash, built.payload_hash);
        let expected = compute_oracle_epoch_payload_hash_with_inline_pools(
            42,
            1_700_000_000,
            &[0x55u8; 32],
            &pack_address_list_cell(&pools).unwrap(),
        );
        assert_eq!(built_inline.payload_hash, expected);
    }

    #[test]
    fn oracle_update_epoch_rejects_masterchain_inline_pool() {
        let sig = QuorumSigEntry {
            signer_id: 2,
            signature: dummy_sig(),
        };
        let err = build_oracle_update_epoch(&OracleEpochUpdateParams {
            op_id: 1,
            new_epoch: 2,
            epoch_ts: 100,
            epoch_price_root: [0u8; 32],
            sigs: vec![sig],
            inline_pools: vec![TonAddress::new(-1, [0u8; 32])],
        })
        .unwrap_err();
        assert!(err.to_string().contains("Basechain"));
    }

    #[test]
    fn wots_and_proof_cell_packers_match_wrapper_shapes() {
        let sig = dummy_sig();
        let sig_cell = pack_wots_signature_cell(&sig).unwrap();
        // root: 32 bits + 2 refs (chain + auth)
        assert_eq!(sig_cell.bit_len(), 32);
        assert_eq!(sig_cell.refs().len(), 2);
        // chain head: 3*32 bytes = 768 bits + 1 ref
        let chain_head = &sig_cell.refs()[0];
        assert_eq!(chain_head.bit_len(), 768);
        assert_eq!(chain_head.refs().len(), 1);
        // auth path 4 siblings => 2 groups: [3,1]
        let auth_head = &sig_cell.refs()[1];
        assert_eq!(auth_head.bit_len(), 768);
        assert_eq!(auth_head.refs().len(), 1);
        assert_eq!(auth_head.refs()[0].bit_len(), 256);
        assert_eq!(auth_head.refs()[0].refs().len(), 0);

        let leaves = vec![
            OraclePriceLeaf {
                feed_id: 0,
                price_wad: 2_500_000_000_000_000_000,
                sigma_wad: 10_000_000_000_000_000,
                sample_ts: 1_700_000_000,
            },
            OraclePriceLeaf {
                feed_id: 1,
                price_wad: 1_000_000_000_000_000_000,
                sigma_wad: 5_000_000_000_000_000,
                sample_ts: 1_700_000_001,
            },
            OraclePriceLeaf {
                feed_id: 2,
                price_wad: 3_000_000_000_000_000_000,
                sigma_wad: 20_000_000_000_000_000,
                sample_ts: 1_700_000_002,
            },
        ];
        let tree = OracleMerkleTree::new(&leaves).unwrap();
        let proof0 = tree.proof_for_feed(0).unwrap();
        let proof_cell = pack_oracle_proof_cell(&proof0).unwrap();
        // feedId16 + price128 + sigma128 + ts32 + steps8 = 312 bits + ref path
        assert_eq!(proof_cell.bit_len(), 312);
        assert_eq!(proof_cell.refs().len(), 1);
        let dual = pack_dual_oracle_proof_cell(&proof0, &proof0).unwrap();
        assert_eq!(dual.refs().len(), 2);
        assert_eq!(dual.bit_len(), 0);
    }

    #[test]
    fn liquidate_forward_payload_layout_and_t08() {
        let proof_cell = CellBuilder::new().build().unwrap();
        let owner = TonAddress::parse_basechain("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c")
            .unwrap();
        let payload = build_liquidate_forward_payload(77, &owner, 123, &proof_cell).unwrap();
        // 8 + 64 + 267 + (4 + 8 for coins=123) = 351 bits
        assert_eq!(payload.bit_len(), 351);
        assert_eq!(payload.refs().len(), 1);
        let mc = TonAddress::new(-1, [0u8; 32]);
        assert!(build_liquidate_forward_payload(77, &mc, 0, &proof_cell).is_err());
        assert!(build_liquidate_forward_payload(77, &owner, MAX_COINS + 1, &proof_cell).is_err());
    }

    #[test]
    fn golden_vectors_match_ts_wrappers() {
        let sig = dummy_sig();
        let sig_cell = pack_wots_signature_cell(&sig).unwrap();
        assert_eq!(
            sig_cell.hash_hex(),
            "64dfb7ab854a64e1c2fecfcc01fa9e4ebd4e9384a1426ae77a11af80f094d767"
        );
        let sigs = vec![QuorumSigEntry {
            signer_id: 7,
            signature: sig.clone(),
        }];
        let qcell = pack_quorum_sig_list_cell(&sigs).unwrap();
        assert_eq!(
            qcell.hash_hex(),
            "b6861afb758237f51dfdfd5bd5586ea9b5dda056717ad20766643345bf3762bd"
        );
        let pools = vec![
            TonAddress::new(0, [0u8; 32]),
            TonAddress::new(0, [0x01u8; 32]),
        ];
        let inline = build_oracle_update_epoch(&OracleEpochUpdateParams {
            op_id: 1,
            new_epoch: 42,
            epoch_ts: 1_700_000_000,
            epoch_price_root: [0x55u8; 32],
            sigs: sigs.clone(),
            inline_pools: pools.clone(),
        })
        .unwrap();
        assert_eq!(
            inline.body.hash_hex(),
            "1be5870e99115da8ad831b27800bc3c2323d80d53013bc083b38eb35579f4d23"
        );
        assert_eq!(
            hex::encode(inline.inline_pool_cell.as_ref().unwrap().hash()),
            "7c769daf0ba9b8ead385d3cd518bb01ee65cd8b4bc9fe12c0d646b99de0cf846"
        );
        assert_eq!(
            hex::encode(inline.payload_hash),
            "8a3799c62aaff2245ea4819774a3617898b2c99bccea6e54210f317e5f04fa22"
        );
        let no_inline = build_oracle_update_epoch(&OracleEpochUpdateParams {
            op_id: 1,
            new_epoch: 42,
            epoch_ts: 1_700_000_000,
            epoch_price_root: [0x55u8; 32],
            sigs,
            inline_pools: vec![],
        })
        .unwrap();
        assert_eq!(
            no_inline.body.hash_hex(),
            "19e008982d452d40067dde6d035ee156e6f00b0dd166b0205211f32d86a0a3cb"
        );
        assert_eq!(
            hex::encode(no_inline.payload_hash),
            "81f40860e3414f795e48679e88d7e2c5c47011cfe0b1a3ec7eab4272d4a70ca1"
        );
        let proof = aegis_pq::OracleProof {
            feed_id: 0,
            price_wad: 2_500_000_000_000_000_000,
            sigma_wad: 10_000_000_000_000_000,
            sample_ts: 1_700_000_000,
            steps: vec![
                aegis_pq::OracleMerkleStep {
                    is_right: true,
                    sibling: [0xaau8; 32],
                },
                aegis_pq::OracleMerkleStep {
                    is_right: false,
                    sibling: [0xbbu8; 32],
                },
            ],
        };
        let pcell = pack_oracle_proof_cell(&proof).unwrap();
        assert_eq!(
            pcell.hash_hex(),
            "fb5a5dac638fe8ff1516d0b07a472a13d1a040a9a40839055c1ffeecb6667df1"
        );
        let dual = pack_dual_oracle_proof_cell(&proof, &proof).unwrap();
        assert_eq!(
            dual.hash_hex(),
            "0bf2f2ff0161159b3be77effa0434e0b95b51ac99b4017c6ad449821287ca37d"
        );
        let owner = TonAddress::new(0, [0u8; 32]);
        let liq = build_liquidate_forward_payload(77, &owner, 123, &dual).unwrap();
        assert_eq!(
            liq.hash_hex(),
            "c51265396684d74da2f1962adfd2b49d9ed17342052093202b7008699420a881"
        );
        // BOC roundtrip of the built body preserves canonical hash.
        let roots = Cell::from_boc(&inline.body.to_boc()).unwrap();
        assert_eq!(roots[0].hash(), inline.body.hash());
        let roots = Cell::from_boc(&liq.to_boc()).unwrap();
        assert_eq!(roots[0].hash(), liq.hash());
        // Deterministic BOC bytes match @ton/core Cell.toBoc() exactly.
        assert_eq!(
            hex::encode(pcell.to_boc()),
            "b5ee9c7241010201006e00014e0000000000000000000022b1c8c1227a00000000000000000000002386f26fc100006553f1000201008302d5555555555555555555555555555555555555555555555555555555555555552eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee015cda611"
        );
        assert_eq!(
            hex::encode(liq.to_boc()),
            "b5ee9c724101040100a100015704000000000000004d80000000000000000000000000000000000000000000000000000000000000000002f70102000202014e0000000000000000000022b1c8c1227a00000000000000000000002386f26fc100006553f1000203008302d5555555555555555555555555555555555555555555555555555555555555552eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee0ac91f1e6"
        );
    }

    #[test]
    fn epoch_timestamp_bounds_match_ts() {
        assert!(assert_oracle_epoch_timestamp_bounds(100, 100, 0, 5).is_ok());
        assert!(assert_oracle_epoch_timestamp_bounds(99, 100, 100, 5).is_err());
        assert!(assert_oracle_epoch_timestamp_bounds(106, 100, 0, 5).is_err());
        assert!(assert_oracle_epoch_timestamp_bounds(105, 100, 0, 5).is_ok());
    }
    #[test]
    fn jetton_transfer_body_matches_tep74_layout_with_liquidate_forward_payload() {
        use crate::ton::cell::CellBuilder;
        use aegis_pq::{OracleMerkleTree, OraclePriceLeaf};
        let leaves = vec![
            OraclePriceLeaf {
                feed_id: 0,
                price_wad: 2_500_000_000_000_000_000,
                sigma_wad: 10_000_000_000_000_000,
                sample_ts: 1_700_000_000,
            },
            OraclePriceLeaf {
                feed_id: 1,
                price_wad: 1_000_000_000_000_000_000,
                sigma_wad: 5_000_000_000_000_000,
                sample_ts: 1_700_000_001,
            },
            OraclePriceLeaf {
                feed_id: 2,
                price_wad: 3_000_000_000_000_000_000,
                sigma_wad: 20_000_000_000_000_000,
                sample_ts: 1_700_000_002,
            },
        ];
        let tree = OracleMerkleTree::new(&leaves).unwrap();
        let col_proof = tree.proof_for_feed(2).unwrap();
        let loan_proof = tree.proof_for_feed(1).unwrap();
        let dual = pack_dual_oracle_proof_cell(&col_proof, &loan_proof).unwrap();
        let target = TonAddress::new(0, [0x42u8; 32]);
        let forward = build_liquidate_forward_payload(77, &target, 123, &dual).unwrap();
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let response = TonAddress::new(0, [0x22u8; 32]);
        let body = build_jetton_transfer_body(
            77,
            1_234_567,
            &pool,
            &response,
            MIN_OP_GAS_LIQ,
            Some(&forward),
        )
        .unwrap();
        // Independent TEP-74 reference builder byte-for-byte (matches MockJetton.ts).
        let mut expected = CellBuilder::new();
        expected.store_uint_u64(OP_JETTON_TRANSFER as u64, 32).unwrap();
        expected.store_uint_u64(77, 64).unwrap();
        expected.store_coins(1_234_567).unwrap();
        expected.store_address(&pool).unwrap();
        expected.store_address(&response).unwrap();
        expected.store_bit(false).unwrap();
        expected.store_coins(MIN_OP_GAS_LIQ).unwrap();
        expected.store_bit(true).unwrap();
        expected.store_ref(forward.clone()).unwrap();
        let expected = expected.build().unwrap();
        assert_eq!(body.to_boc(), expected.to_boc());
        assert_eq!(body.hash(), expected.hash());
        // Root header fields and ref structure verification.
        assert_eq!(body.read_uint_bits(0, 32).unwrap().low_u64(), OP_JETTON_TRANSFER as u64);
        assert_eq!(body.read_uint_bits(32, 64).unwrap().low_u64(), 77);
        assert_eq!(body.refs().len(), 1);
        let payload = &body.refs()[0];
        assert_eq!(payload.bit_len(), 351);
        assert_eq!(payload.read_uint_bits(0, 8).unwrap().low_u64(), SUBOP_LIQUIDATE as u64);
        assert_eq!(payload.read_uint_bits(8, 64).unwrap().low_u64(), 77);
        assert_eq!(payload.refs().len(), 1);
        let dual_cell = &payload.refs()[0];
        assert_eq!(dual_cell.bit_len(), 0);
        assert_eq!(dual_cell.refs().len(), 2);
        assert_eq!(dual_cell.refs()[0].hash(), pack_oracle_proof_cell(&col_proof).unwrap().hash());
        assert_eq!(dual_cell.refs()[1].hash(), pack_oracle_proof_cell(&loan_proof).unwrap().hash());
        // BOC roundtrip preserves canonical identity.
        let parsed = Cell::from_boc(&body.to_boc()).unwrap();
        assert_eq!(parsed[0].hash(), body.hash());
        // T-08 / bounds rejection on the TEP-74 builder.
        assert!(build_jetton_transfer_body(
            1,
            1,
            &TonAddress::new(-1, [0u8; 32]),
            &response,
            MIN_OP_GAS_LIQ,
            None
        )
        .is_err());
        assert!(build_jetton_transfer_body(1, MAX_COINS + 1, &pool, &response, 0, None).is_err());
        assert!(build_jetton_transfer_body(1, 1, &pool, &response, MAX_COINS + 1, None).is_err());
        let no_payload = build_jetton_transfer_body(1, 1, &pool, &response, 0, None).unwrap();
        assert_eq!(no_payload.refs().len(), 0);
    }

}
