//! Air-gapped verified incident-pause and Oracle epoch cosigning support.
//!
//! This module implements the strict payload verification, WOTS+C commit-before-sign
//! cosigning JSON outputs, and offline quorum combination used by:
//! - `aegis-cli sign-incident`
//! - `aegis-cli combine-pause-sigs`
//! - `aegis-cli sign-oracle-epoch`
//!
//! Wire/hash parity:
//! - Guardian pause preimage (53 bytes, `guardian_timelock.tolk`):
//!   `DOM_GOV[64] || opcode[32] || opId[64] || wc[int8] || targetHash[256]`
//! - Oracle epoch payload (`oracle_epoch.tolk`):
//!   `DOM_ORACLE[64] || epochId[64] || epochTs[32] || root[256]`
//!   and with inline pools:
//!   `DOM_ORACLE[64] || epochId[64] || epochTs[32] || root[256] || inlinePoolCell.hash[256]`

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_pq::Hash32;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    build_msg_hash, checked_alias_field, parse_hash32, parse_strict_json_value,
    read_utf8_file_strict_limited, sign_with_message_fields, verify_signature_json, CliError,
    MessageFields, SignatureJson, MAX_CEREMONY_SIGNERS, MAX_HEIGHT, MAX_JSON_INPUT_BYTES,
    MIN_HEIGHT,
};

pub const OP_GOV_INSTANT_PAUSE: u32 = 0xae50_0001;
pub const OP_GOV_PAUSE_NOW: u32 = OP_GOV_INSTANT_PAUSE;
pub const OP_ORACLE_UPDATE_EPOCH: u32 = 0xae40_0001;
pub const DOM_GOV: &[u8; 8] = b"AEGISGOV";
pub const DOM_ORACLE: &[u8; 8] = b"AEGISORC";
pub const MAX_INLINE_POOLS: usize = 32;

pub const PAUSE_COSIGNER_SCHEMA: &str = "aegis-pq-guardian-pause-cosignature-v1";
pub const PAUSE_QUORUM_SCHEMA: &str = "aegis-pq-guardian-pause-quorum-v1";
pub const ORACLE_COSIGNER_SCHEMA: &str = "aegis-pq-oracle-epoch-cosignature-v1";

pub const DEFAULT_NETWORK_ID: i32 = -239;
pub const DEFAULT_VALID_UNTIL_SEC: u32 = 600;
/// Sane upper bound for relative `--valid-until-sec` durations (30 days).
pub const MAX_VALID_UNTIL_SEC: u32 = 30 * 24 * 60 * 60;

// ============================================================================
// Strict Basechain address parsing
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BasechainAddress {
    pub hash: Hash32,
}

impl BasechainAddress {
    /// Parses a canonical raw Basechain address `<wc>:<64 hex>`.
    ///
    /// When `allow_zero` is false, the all-zero placeholder hash is refused.
    pub fn parse_raw(
        input: &str,
        label: &str,
        allow_zero: bool,
    ) -> Result<Self, CliError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(CliError::invalid(format!(
                "{label}: empty TON address"
            )));
        }
        if trimmed.len() > 128 {
            return Err(CliError::invalid(format!(
                "{label}: TON address exceeds 128 chars"
            )));
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CliError::invalid(format!(
                "{label}: TON address contains whitespace/control characters"
            )));
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("anycast:")
            || lower.starts_with("addr_")
            || lower.starts_with("ton://")
            || lower.starts_with("mc:")
            || lower.contains("placeholder")
            || lower.contains("todo")
            || lower.contains("pending")
            || lower.starts_with('<')
        {
            return Err(CliError::invalid(format!(
                "{label}: invalid or placeholder TON address rejected"
            )));
        }
        let (wc_part, hash_part) = trimmed.split_once(':').ok_or_else(|| {
            CliError::invalid(format!(
                "{label}: invalid TON address {input:?}; expected raw Basechain 0:<64 hex>"
            ))
        })?;
        if hash_part.len() != 64 || !hash_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(CliError::invalid(format!(
                "{label}: raw TON address must be 0:<64 hex chars>"
            )));
        }
        if wc_part.is_empty()
            || !wc_part
                .chars()
                .enumerate()
                .all(|(i, c)| c.is_ascii_digit() || (i == 0 && c == '-'))
        {
            return Err(CliError::invalid(format!(
                "{label}: invalid raw workchain {wc_part:?}"
            )));
        }
        let wc: i16 = wc_part
            .parse()
            .map_err(|_| CliError::invalid(format!("{label}: invalid raw workchain {wc_part:?}")))?;
        if !(-128..=127).contains(&wc) {
            return Err(CliError::invalid(format!(
                "{label}: workchain out of int8 range: {wc}"
            )));
        }
        if wc != 0 {
            if wc == -1 {
                return Err(CliError::invalid(format!(
                    "{label}: masterchain (-1) address rejected; Basechain (wc=0) required"
                )));
            }
            return Err(CliError::invalid(format!(
                "{label}: non-Basechain workchain {wc} rejected; Basechain (wc=0) required"
            )));
        }
        let bytes = hex::decode(hash_part)
            .map_err(|_| CliError::invalid(format!("{label}: invalid raw address hash")))?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        if !allow_zero && hash.iter().all(|&b| b == 0) {
            return Err(CliError::invalid(format!(
                "{label}: placeholder zero address (0:<64 zero hex>) rejected"
            )));
        }
        Ok(Self { hash })
    }

    pub fn to_raw(self) -> String {
        format!("0:{}", hex::encode(self.hash))
    }
}

/// Parses a comma-separated list of raw Basechain addresses (optional flag).
pub fn parse_inline_pools(
    raw: &str,
    allow_zero: bool,
) -> Result<Vec<BasechainAddress>, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for (idx, part) in trimmed.split(',').enumerate() {
        let token = part.trim();
        if token.is_empty() {
            return Err(CliError::invalid(format!(
                "--inline-pools contains an empty address at index {idx}"
            )));
        }
        let addr = BasechainAddress::parse_raw(
            token,
            &format!("--inline-pools[{idx}]"),
            allow_zero,
        )?;
        out.push(addr);
    }
    if out.is_empty() {
        return Err(CliError::invalid(
            "--inline-pools must contain at least one address",
        ));
    }
    if out.len() > MAX_INLINE_POOLS {
        return Err(CliError::invalid(format!(
            "--inline-pools exceeds max {MAX_INLINE_POOLS} entries"
        )));
    }
    let mut seen = HashSet::new();
    for addr in &out {
        if !seen.insert(addr.hash) {
            return Err(CliError::invalid(format!(
                "--inline-pools contains duplicate address {}",
                addr.to_raw()
            )));
        }
    }
    Ok(out)
}

// ============================================================================
// JSON value helpers
// ============================================================================

fn load_json_value_strict(path: &Path, label: &str) -> Result<Value, CliError> {
    let text = read_utf8_file_strict_limited(path, MAX_JSON_INPUT_BYTES, label)?;
    parse_strict_json_value(&text, label).map_err(|e| {
        CliError::invalid(format!("{label} {}: {e}", path.display()))
    })
}

fn parse_u64_value(v: &Value, label: &str) -> Result<u64, CliError> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    if let Some(n) = v.as_i64() {
        if n >= 0 {
            return Ok(n as u64);
        }
        return Err(CliError::invalid(format!(
            "{label} must be an unsigned 64-bit integer, got {n}"
        )));
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if t.is_empty() {
            return Err(CliError::invalid(format!("{label} must not be empty")));
        }
        if let Some(hexpart) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(hexpart, 16)
                .map_err(|_| CliError::invalid(format!("{label} is not valid hex: {t:?}")));
        }
        return t
            .parse::<u64>()
            .map_err(|_| CliError::invalid(format!("{label} must be an unsigned 64-bit integer, got {t:?}")));
    }
    Err(CliError::invalid(format!(
        "{label} must be an unsigned 64-bit integer"
    )))
}

fn parse_u32_value(v: &Value, label: &str) -> Result<u32, CliError> {
    let n = parse_u64_value(v, label)?;
    u32::try_from(n)
        .map_err(|_| CliError::invalid(format!("{label} out of uint32 range: {n}")))
}

fn parse_u8_value(v: &Value, label: &str) -> Result<u8, CliError> {
    let n = parse_u64_value(v, label)?;
    u8::try_from(n)
        .map_err(|_| CliError::invalid(format!("{label} out of uint8 range: {n}")))
}

fn parse_i32_value(v: &Value, label: &str) -> Result<i32, CliError> {
    if let Some(n) = v.as_i64() {
        return i32::try_from(n)
            .map_err(|_| CliError::invalid(format!("{label} out of int32 range: {n}")));
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        let n: i64 = t
            .parse()
            .map_err(|_| CliError::invalid(format!("{label} must be a signed 32-bit integer, got {t:?}")))?;
        return i32::try_from(n)
            .map_err(|_| CliError::invalid(format!("{label} out of int32 range: {n}")));
    }
    Err(CliError::invalid(format!(
        "{label} must be a signed 32-bit integer"
    )))
}

fn parse_hex32_value(v: &Value, label: &str) -> Result<Hash32, CliError> {
    let s = v
        .as_str()
        .ok_or_else(|| CliError::invalid(format!("{label} must be a 64-char hex string")))?;
    parse_hash32(s, label)
}

fn parse_opcode_value(v: &Value, label: &str) -> Result<u32, CliError> {
    if let Some(n) = v.as_u64() {
        return u32::try_from(n)
            .map_err(|_| CliError::invalid(format!("{label} out of uint32 range: {n}")));
    }
    if let Some(n) = v.as_i64() {
        if n >= 0 {
            return u32::try_from(n as u64)
                .map_err(|_| CliError::invalid(format!("{label} out of uint32 range: {n}")));
        }
        return Err(CliError::invalid(format!(
            "{label} must be an unsigned 32-bit opcode, got {n}"
        )));
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if let Some(hexpart) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u32::from_str_radix(hexpart, 16)
                .map_err(|_| CliError::invalid(format!("{label} is not valid hex opcode: {t:?}")));
        }
        if let Ok(decoded) = t.parse::<u32>() {
            return Ok(decoded);
        }
        if !t.is_empty() && t.chars().all(|c| c.is_ascii_hexdigit()) {
            return u32::from_str_radix(t, 16)
                .map_err(|_| CliError::invalid(format!("{label} is not a valid opcode: {t:?}")));
        }
        return Err(CliError::invalid(format!(
            "{label} is not a valid opcode: {t:?}"
        )));
    }
    Err(CliError::invalid(format!(
        "{label} must be a hex string or unsigned integer opcode"
    )))
}

fn require_object<'a>(v: &'a Value, label: &str) -> Result<&'a serde_json::Map<String, Value>, CliError> {
    v.as_object()
        .ok_or_else(|| CliError::invalid(format!("{label} JSON must be an object")))
}

fn field_checked<'a>(
    obj: &'a serde_json::Map<String, Value>,
    names: &[&str],
    label: &str,
) -> Result<Option<&'a Value>, CliError> {
    checked_alias_field(obj, names, label)
}

fn parse_identity_addr_string(v: &Value, label: &str, allow_zero: bool) -> Result<BasechainAddress, CliError> {
    let s = v
        .as_str()
        .ok_or_else(|| CliError::invalid(format!("{label} must be a raw <wc>:<hex> string")))?;
    BasechainAddress::parse_raw(s, label, allow_zero)
}

// ============================================================================
// OP_GOV_INSTANT_PAUSE payload hash parity (53-byte preimage)
// ============================================================================

/// Builds the exact 53-byte preimage hashed by `guardian_timelock.tolk`:
/// `DOM_GOV[64] || opcode[32] || opId[64] || wc[int8] || targetHash[256]`.
pub fn build_gov_pause_preimage(
    opcode: u32,
    op_id: u64,
    target_pool: &Hash32,
) -> [u8; 53] {
    let mut out = [0u8; 53];
    out[0..8].copy_from_slice(DOM_GOV);
    out[8..12].copy_from_slice(&opcode.to_be_bytes());
    out[12..20].copy_from_slice(&op_id.to_be_bytes());
    out[20] = 0u8; // target Basechain workchain 0 as int8
    out[21..53].copy_from_slice(target_pool);
    out
}

pub fn compute_gov_pause_payload_hash(
    opcode: u32,
    op_id: u64,
    target_pool: &Hash32,
) -> Hash32 {
    Sha256::digest(build_gov_pause_preimage(opcode, op_id, target_pool)).into()
}

pub fn compute_gov_instant_pause_payload_hash(
    op_id: u64,
    target_pool: &Hash32,
) -> Hash32 {
    compute_gov_pause_payload_hash(OP_GOV_INSTANT_PAUSE, op_id, target_pool)
}

// ============================================================================
// Sentinel incident verification (4 MiB, symlink/fstat safe)
// ============================================================================

#[derive(Debug, Clone)]
pub struct VerifiedIncident {
    pub op: String,
    pub opcode: u32,
    pub op_id: u64,
    pub target_pool: Hash32,
    pub target_pool_raw: String,
    pub network_id: i32,
    pub payload_hash: Hash32,
    pub payload_hash_hex: String,
    pub preimage: [u8; 53],
}

/// Loads a sentinel incident JSON strictly and independently recomputes the
/// canonical `OP_GOV_INSTANT_PAUSE` 53-byte payload hash.
///
/// This function MUST be called before any keystore leaf reservation so that
/// tampered incidents never burn a stateful WOTS+C leaf.
pub fn load_and_verify_incident(
    path: &Path,
    expected_guardian: &Hash32,
    expected_network_id: i32,
) -> Result<VerifiedIncident, CliError> {
    let value = load_json_value_strict(path, "incident file")?;
    let obj = require_object(&value, "incident")?;

    if let Some(fmt) = obj.get("format").and_then(|v| v.as_str()) {
        if fmt != "aegis-sentinel-incident" {
            return Err(CliError::invalid(format!(
                "unsupported incident format {fmt:?}; expected \"aegis-sentinel-incident\""
            )));
        }
    }
    if let Some(v) = obj.get("version") {
        let ver = parse_u32_value(v, "incident.version")?;
        if ver != 1 {
            return Err(CliError::invalid(format!(
                "unsupported incident version {ver}; expected 1"
            )));
        }
    }

    let op = obj
        .get("op")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::invalid("incident is missing string field 'op'"))?
        .to_string();
    if op != "OP_GOV_INSTANT_PAUSE" {
        return Err(CliError::invalid(format!(
            "incident op {op:?} is not OP_GOV_INSTANT_PAUSE"
        )));
    }

    let opcode = match (obj.get("opcode"), obj.get("opcodeHex")) {
        (Some(v), maybe_hex) => {
            let parsed = parse_opcode_value(v, "incident.opcode")?;
            if let Some(hv) = maybe_hex {
                let hex_parsed = parse_opcode_value(hv, "incident.opcodeHex")?;
                if hex_parsed != parsed {
                    return Err(CliError::invalid(format!(
                        "incident opcode/opcodeHex disagree: {parsed:#010x} vs {hex_parsed:#010x}"
                    )));
                }
            }
            parsed
        }
        (None, Some(hv)) => parse_opcode_value(hv, "incident.opcodeHex")?,
        (None, None) => {
            return Err(CliError::invalid(
                "incident is missing opcode/opcodeHex field",
            ))
        }
    };
    if opcode != OP_GOV_INSTANT_PAUSE {
        return Err(CliError::invalid(format!(
            "incident opcode {opcode:#010x} is not OP_GOV_INSTANT_PAUSE (0xae500001)"
        )));
    }

    let op_id = parse_u64_value(
        field_checked(obj, &["opId", "op_id"], "incident")?
            .ok_or_else(|| CliError::invalid("incident is missing field 'opId'"))?,
        "incident.opId",
    )?;
    if op_id == 0 {
        return Err(CliError::invalid("incident opId must be non-zero"));
    }

    let target_addr = parse_identity_addr_string(
        field_checked(obj, &["targetPool", "target_pool"], "incident")?
            .ok_or_else(|| CliError::invalid("incident is missing field 'targetPool'"))?,
        "incident.targetPool",
        false,
    )?;

    let payload_hash_declared = parse_hex32_value(
        field_checked(obj, &["payloadHashHex", "payload_hash_hex"], "incident")?
            .ok_or_else(|| CliError::invalid("incident is missing field 'payloadHashHex'"))?,
        "incident.payloadHashHex",
    )?;
    let preimage = build_gov_pause_preimage(OP_GOV_INSTANT_PAUSE, op_id, &target_addr.hash);
    let payload_hash: Hash32 = Sha256::digest(preimage).into();
    if payload_hash_declared != payload_hash {
        return Err(CliError::invalid(format!(
            "incident payloadHashHex mismatch: declared {}, independently computed {} (refusing before burning any leaf)",
            hex::encode(payload_hash_declared),
            hex::encode(payload_hash)
        )));
    }

    if let Some(v) = field_checked(
        obj,
        &["payloadPreimageHex", "payload_preimage_hex"],
        "incident",
    )? {
        let declared_pre = v.as_str().ok_or_else(|| {
            CliError::invalid("incident.payloadPreimageHex must be a hex string")
        })?;
        let pre_bytes = hex::decode(declared_pre.trim()).map_err(|_| {
            CliError::invalid("incident.payloadPreimageHex is not valid hex")
        })?;
        if pre_bytes.len() != 53 {
            return Err(CliError::invalid(format!(
                "incident payloadPreimageHex must be 53 bytes, got {}",
                pre_bytes.len()
            )));
        }
        if pre_bytes.as_slice() != preimage.as_slice() {
            return Err(CliError::invalid(
                "incident payloadPreimageHex does not match independently reconstructed 53-byte preimage",
            ));
        }
    }

    let network_id = if let Some(v) = field_checked(obj, &["networkId", "network_id"], "incident")? {
        let parsed = parse_i32_value(v, "incident.networkId")?;
        if parsed != expected_network_id {
            return Err(CliError::invalid(format!(
                "incident networkId {parsed} does not match --network-id {expected_network_id}"
            )));
        }
        parsed
    } else {
        expected_network_id
    };

    if let Some(v) = field_checked(
        obj,
        &["guardianTimelock", "guardian_timelock"],
        "incident",
    )? {
        if !v.is_null() {
            let addr = parse_identity_addr_string(v, "incident.guardianTimelock", false)?;
            if addr.hash != *expected_guardian {
                return Err(CliError::invalid(format!(
                    "incident guardianTimelock {} does not match --guardian-addr 0:{}",
                    addr.to_raw(),
                    hex::encode(expected_guardian)
                )));
            }
        }
    }

    Ok(VerifiedIncident {
        op,
        opcode,
        op_id,
        target_pool: target_addr.hash,
        target_pool_raw: target_addr.to_raw(),
        network_id,
        payload_hash,
        payload_hash_hex: hex::encode(payload_hash),
        preimage,
    })
}

// ============================================================================
// Cosigner / quorum JSON models
// ============================================================================

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PauseCosignature {
    pub schema: String,
    pub op: String,
    pub op_id: u64,
    pub target_pool: String,
    pub guardian_addr: String,
    pub network_id: i32,
    pub valid_until: u32,
    pub payload_hash_hex: String,
    pub signer_root_hex: String,
    pub signer_pk_seed_hex: String,
    pub height: u8,
    pub leaf_idx: u32,
    pub msg_hash_hex: String,
    pub signature: SignatureJson,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PauseQuorum {
    pub schema: String,
    pub op: String,
    pub opcode: u32,
    pub op_id: u64,
    pub target_pool: String,
    pub guardian_addr: String,
    pub network_id: i32,
    pub threshold: u32,
    pub sig_count: usize,
    pub total_signers: usize,
    pub payload_hash_hex: String,
    pub signatures: Vec<PauseCosignature>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleEpochCosignature {
    pub schema: String,
    pub op: String,
    pub opcode: u32,
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub root_hex: String,
    pub oracle_addr: String,
    pub network_id: i32,
    pub valid_until: u32,
    pub payload_hash_hex: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inline_pools: Vec<String>,
    pub signer_id: u8,
    pub signer_root_hex: String,
    pub signer_pk_seed_hex: String,
    pub height: u8,
    pub leaf_idx: u32,
    pub msg_hash_hex: String,
    pub signature: SignatureJson,
}

pub fn now_unix_secs() -> Result<u64, CliError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| CliError::invalid("system clock is before Unix epoch"))
}

pub fn compute_valid_until(valid_until_sec: u32) -> Result<u32, CliError> {
    if valid_until_sec == 0 {
        return Err(CliError::invalid("--valid-until-sec must be >= 1"));
    }
    if valid_until_sec > MAX_VALID_UNTIL_SEC {
        return Err(CliError::invalid(format!(
            "--valid-until-sec must be <= {MAX_VALID_UNTIL_SEC} seconds, got {valid_until_sec}"
        )));
    }
    let now = now_unix_secs()?;
    let target = now
        .checked_add(valid_until_sec as u64)
        .filter(|v| *v <= u32::MAX as u64)
        .ok_or_else(|| CliError::invalid("validUntil overflows uint32"))?;
    Ok(target as u32)
}

// ============================================================================
// Sign + self-verify (commit-before-sign already handled by sign_with_message_fields)
// ============================================================================

pub struct SignedAndVerified {
    pub signature: SignatureJson,
    pub root_hex: String,
    pub pk_seed_hex: String,
    pub height: u8,
    pub leaf_idx: u32,
    pub msg_hash: Hash32,
}

pub fn sign_fields_and_self_verify(
    keystore_path: &Path,
    slot: u8,
    passphrase: &[u8],
    fields: &MessageFields,
) -> Result<SignedAndVerified, CliError> {
    if slot as usize >= crate::SLOT_COUNT {
        return Err(CliError::invalid(format!(
            "slot must be in 0..={}, got {slot}",
            crate::SLOT_COUNT - 1
        )));
    }
    let output = sign_with_message_fields(keystore_path, Some(slot), None, passphrase, fields)?;
    let root = parse_hash32(
        &output.updated_public.root_hex,
        "keystore.public.root_hex",
    )?;
    let pk_seed = parse_hash32(
        &output.updated_public.pk_seed_hex,
        "keystore.public.pk_seed_hex",
    )?;
    let height = output.updated_public.height;
    let expected_msg_hash = build_msg_hash(
        fields.workchain,
        &fields.contract_addr,
        fields.network_id,
        output.signature.leaf_idx,
        fields.valid_until,
        &fields.payload_hash,
    );
    if output.signature.msg_hash.to_ascii_lowercase() != hex::encode(expected_msg_hash) {
        return Err(CliError::crypto(
            "self-verification failed: signature msg_hash does not match message fields",
        ));
    }
    if output.signature.valid_until != fields.valid_until {
        return Err(CliError::crypto(
            "self-verification failed: signature valid_until mismatch",
        ));
    }
    let outcome = verify_signature_json(
        &output.signature,
        &root,
        &pk_seed,
        height,
        Some(&expected_msg_hash),
    )?;
    if !outcome.valid {
        return Err(CliError::crypto(format!(
            "self-verification failed: {}",
            outcome.reason.unwrap_or_default()
        )));
    }
    let leaf_idx = output.signature.leaf_idx;
    Ok(SignedAndVerified {
        signature: output.signature,
        root_hex: hex::encode(root),
        pk_seed_hex: hex::encode(pk_seed),
        height,
        leaf_idx,
        msg_hash: expected_msg_hash,
    })
}

// ============================================================================
// sign-incident cosigner creation
// ============================================================================

pub fn build_pause_cosignature(
    verified: &VerifiedIncident,
    guardian: &BasechainAddress,
    network_id: i32,
    valid_until: u32,
    signed: SignedAndVerified,
) -> PauseCosignature {
    PauseCosignature {
        schema: PAUSE_COSIGNER_SCHEMA.to_string(),
        op: "OP_GOV_INSTANT_PAUSE".to_string(),
        op_id: verified.op_id,
        target_pool: verified.target_pool_raw.clone(),
        guardian_addr: guardian.to_raw(),
        network_id,
        valid_until,
        payload_hash_hex: verified.payload_hash_hex.clone(),
        signer_root_hex: signed.root_hex,
        signer_pk_seed_hex: signed.pk_seed_hex,
        height: signed.height,
        leaf_idx: signed.leaf_idx,
        msg_hash_hex: hex::encode(signed.msg_hash),
        signature: signed.signature,
    }
}

// ============================================================================
// combine-pause-sigs
// ============================================================================

fn parse_pause_cosignature_value(value: &Value) -> Result<PauseCosignature, CliError> {
    let obj = require_object(value, "pause cosignature")?;
    let schema = obj
        .get("schema")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::invalid("cosignature is missing string field 'schema'"))?
        .to_string();
    if schema != PAUSE_COSIGNER_SCHEMA {
        return Err(CliError::invalid(format!(
            "unsupported cosignature schema {schema:?}; expected {PAUSE_COSIGNER_SCHEMA:?}"
        )));
    }
    let op = obj
        .get("op")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::invalid("cosignature is missing string field 'op'"))?
        .to_string();
    let op_id = parse_u64_value(
        field_checked(obj, &["opId", "op_id"], "cosignature")?
            .ok_or_else(|| CliError::invalid("cosignature is missing field 'opId'"))?,
        "cosignature.opId",
    )?;
    let target_pool = parse_identity_addr_string(
        field_checked(obj, &["targetPool", "target_pool"], "cosignature")?
            .ok_or_else(|| CliError::invalid("cosignature is missing field 'targetPool'"))?,
        "cosignature.targetPool",
        false,
    )?
    .to_raw();
    let guardian_addr = parse_identity_addr_string(
        field_checked(obj, &["guardianAddr", "guardian_addr"], "cosignature")?
            .ok_or_else(|| CliError::invalid("cosignature is missing field 'guardianAddr'"))?,
        "cosignature.guardianAddr",
        false,
    )?
    .to_raw();
    let network_id = parse_i32_value(
        field_checked(obj, &["networkId", "network_id"], "cosignature")?
            .ok_or_else(|| CliError::invalid("cosignature is missing field 'networkId'"))?,
        "cosignature.networkId",
    )?;
    let valid_until = parse_u32_value(
        field_checked(obj, &["validUntil", "valid_until"], "cosignature")?
            .ok_or_else(|| CliError::invalid("cosignature is missing field 'validUntil'"))?,
        "cosignature.validUntil",
    )?;
    let payload_hash = parse_hex32_value(
        field_checked(
            obj,
            &["payloadHashHex", "payload_hash_hex"],
            "cosignature",
        )?
        .ok_or_else(|| CliError::invalid("cosignature is missing field 'payloadHashHex'"))?,
        "cosignature.payloadHashHex",
    )?;
    let signer_root = parse_hex32_value(
        field_checked(
            obj,
            &["signerRootHex", "signer_root_hex"],
            "cosignature",
        )?
        .ok_or_else(|| CliError::invalid("cosignature is missing field 'signerRootHex'"))?,
        "cosignature.signerRootHex",
    )?;
    let signer_pk_seed = parse_hex32_value(
        field_checked(
            obj,
            &["signerPkSeedHex", "signer_pk_seed_hex"],
            "cosignature",
        )?
        .ok_or_else(|| CliError::invalid("cosignature is missing field 'signerPkSeedHex'"))?,
        "cosignature.signerPkSeedHex",
    )?;
    let height = parse_u8_value(
        obj.get("height")
            .ok_or_else(|| CliError::invalid("cosignature is missing field 'height'"))?,
        "cosignature.height",
    )?;
    if !(MIN_HEIGHT..=MAX_HEIGHT).contains(&height) {
        return Err(CliError::invalid(format!(
            "cosignature height must be in {MIN_HEIGHT}..={MAX_HEIGHT}, got {height}"
        )));
    }
    let leaf_idx = parse_u32_value(
        field_checked(obj, &["leafIdx", "leaf_idx"], "cosignature")?
            .ok_or_else(|| CliError::invalid("cosignature is missing field 'leafIdx'"))?,
        "cosignature.leafIdx",
    )?;
    let msg_hash = parse_hex32_value(
        field_checked(obj, &["msgHashHex", "msg_hash_hex"], "cosignature")?
            .ok_or_else(|| CliError::invalid("cosignature is missing field 'msgHashHex'"))?,
        "cosignature.msgHashHex",
    )?;
    let sig_val = obj
        .get("signature")
        .ok_or_else(|| CliError::invalid("cosignature is missing field 'signature'"))?;
    let signature: SignatureJson = serde_json::from_value(sig_val.clone())
        .map_err(|e| CliError::invalid(format!("malformed cosignature.signature: {e}")))?;
    Ok(PauseCosignature {
        schema,
        op,
        op_id,
        target_pool,
        guardian_addr,
        network_id,
        valid_until,
        payload_hash_hex: hex::encode(payload_hash),
        signer_root_hex: hex::encode(signer_root),
        signer_pk_seed_hex: hex::encode(signer_pk_seed),
        height,
        leaf_idx,
        msg_hash_hex: hex::encode(msg_hash),
        signature,
    })
}

/// Combines and cryptographically verifies `threshold`-of-`n` Guardian pause
/// cosignatures against the verified incident.
pub fn combine_pause_cosignatures(
    incident_path: &Path,
    sig_paths: &[PathBuf],
    threshold: u32,
    guardian: &BasechainAddress,
    network_id: i32,
) -> Result<PauseQuorum, CliError> {
    let n = sig_paths.len();
    if n == 0 {
        return Err(CliError::invalid("at least 1 signature path is required"));
    }
    if n > MAX_CEREMONY_SIGNERS {
        return Err(CliError::invalid(format!(
            "at most {MAX_CEREMONY_SIGNERS} signers are allowed, got {n}"
        )));
    }
    if threshold < 1 || threshold as usize > n {
        return Err(CliError::invalid(format!(
            "threshold k must satisfy 1 <= k <= n; got k={threshold}, n={n}"
        )));
    }
    if n >= 2 && threshold < 2 {
        return Err(CliError::invalid(format!(
            "weak 1-of-{n} quorum rejected: threshold k must be >= 2 when n >= 2 (got k={threshold}, n={n})"
        )));
    }

    let verified = load_and_verify_incident(incident_path, &guardian.hash, network_id)?;

    let mut cosignatures = Vec::with_capacity(n);
    let mut seen_roots: HashSet<String> = HashSet::new();
    let mut seen_pk_seeds: HashSet<String> = HashSet::new();
    let mut seen_signers: HashSet<(String, String)> = HashSet::new();
    let now = now_unix_secs()?;

    for path in sig_paths {
        let value = load_json_value_strict(path, "cosigner signature file")?;
        let cosig = parse_pause_cosignature_value(&value).map_err(|e| {
            CliError::invalid(format!(
                "cosigner signature {}: {e}",
                path.display()
            ))
        })?;
        if cosig.valid_until == 0 {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: validUntil must be > 0",
                path.display()
            )));
        }
        if u64::from(cosig.valid_until) <= now {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: validUntil {} is expired (current Unix time {now})",
                path.display(),
                cosig.valid_until
            )));
        }
        if cosig.op != "OP_GOV_INSTANT_PAUSE" {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: op {:?} is not OP_GOV_INSTANT_PAUSE",
                path.display(),
                cosig.op
            )));
        }
        if cosig.op_id != verified.op_id {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: opId mismatch (got {}, expected {})",
                path.display(),
                cosig.op_id,
                verified.op_id
            )));
        }
        if cosig.target_pool != verified.target_pool_raw {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: targetPool mismatch (got {}, expected {})",
                path.display(),
                cosig.target_pool,
                verified.target_pool_raw
            )));
        }
        if cosig.guardian_addr != guardian.to_raw() {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: guardianAddr mismatch (got {}, expected {})",
                path.display(),
                cosig.guardian_addr,
                guardian.to_raw()
            )));
        }
        if cosig.network_id != network_id {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: networkId mismatch (got {}, expected {})",
                path.display(),
                cosig.network_id,
                network_id
            )));
        }
        let cosig_payload = parse_hash32(&cosig.payload_hash_hex, "cosignature.payloadHashHex")?;
        if cosig_payload != verified.payload_hash {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: payloadHashHex mismatch (got {}, expected {})",
                path.display(),
                cosig.payload_hash_hex,
                verified.payload_hash_hex
            )));
        }

        let root = parse_hash32(&cosig.signer_root_hex, "cosignature.signerRootHex")?;
        let pk_seed = parse_hash32(&cosig.signer_pk_seed_hex, "cosignature.signerPkSeedHex")?;
        let msg_hash = parse_hash32(&cosig.msg_hash_hex, "cosignature.msgHashHex")?;
        if cosig.signature.leaf_idx != cosig.leaf_idx {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: nested signature leaf_idx {} does not match leafIdx {}",
                path.display(),
                cosig.signature.leaf_idx,
                cosig.leaf_idx
            )));
        }
        if cosig.signature.valid_until != cosig.valid_until {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: nested signature valid_until {} does not match validUntil {}",
                path.display(),
                cosig.signature.valid_until,
                cosig.valid_until
            )));
        }
        let nested_msg_hash = parse_hash32(&cosig.signature.msg_hash, "signature.msg_hash")?;
        if nested_msg_hash != msg_hash {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: nested signature msg_hash does not match msgHashHex",
                path.display()
            )));
        }
        let expected_msg_hash = build_msg_hash(
            0,
            &guardian.hash,
            network_id,
            cosig.leaf_idx,
            cosig.valid_until,
            &verified.payload_hash,
        );
        if msg_hash != expected_msg_hash {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: msgHashHex {} does not match recomputed {} for incident/guardian/network/validUntil/leafIdx",
                path.display(),
                cosig.msg_hash_hex,
                hex::encode(expected_msg_hash)
            )));
        }
        let outcome = verify_signature_json(
            &cosig.signature,
            &root,
            &pk_seed,
            cosig.height,
            Some(&expected_msg_hash),
        )?;
        if !outcome.valid {
            return Err(CliError::invalid(format!(
                "cosigner signature {}: WOTS+C verification failed: {}",
                path.display(),
                outcome.reason.unwrap_or_default()
            )));
        }

        if !seen_roots.insert(cosig.signer_root_hex.clone()) {
            return Err(CliError::invalid(format!(
                "duplicate signer root_hex {} in pause quorum",
                cosig.signer_root_hex
            )));
        }
        if !seen_pk_seeds.insert(cosig.signer_pk_seed_hex.clone()) {
            return Err(CliError::invalid(format!(
                "duplicate signer pk_seed_hex {} in pause quorum",
                cosig.signer_pk_seed_hex
            )));
        }
        if !seen_signers.insert((cosig.signer_root_hex.clone(), cosig.signer_pk_seed_hex.clone())) {
            return Err(CliError::invalid(format!(
                "duplicate signer {} in pause quorum",
                cosig.signer_root_hex
            )));
        }
        cosignatures.push(cosig);
    }

    if (cosignatures.len() as u32) < threshold {
        return Err(CliError::invalid(format!(
            "insufficient valid cosignatures: {} < threshold {}",
            cosignatures.len(),
            threshold
        )));
    }
    cosignatures.sort_by(|a, b| a.signer_root_hex.cmp(&b.signer_root_hex));

    Ok(PauseQuorum {
        schema: PAUSE_QUORUM_SCHEMA.to_string(),
        op: "OP_GOV_INSTANT_PAUSE".to_string(),
        opcode: OP_GOV_INSTANT_PAUSE,
        op_id: verified.op_id,
        target_pool: verified.target_pool_raw,
        guardian_addr: guardian.to_raw(),
        network_id,
        threshold,
        sig_count: cosignatures.len(),
        total_signers: cosignatures.len(),
        payload_hash_hex: verified.payload_hash_hex,
        signatures: cosignatures,
    })
}

// ============================================================================
// Oracle epoch payload hash parity (legacy + inline-pool-cell)
// ============================================================================

/// Computes the standard TON cell hash of the `storeAddress(addr) | [ref next]`
/// linked list cell used on-chain for `inlinePoolCell` and by
/// `aegis_core::ton::payloads::pack_address_list_cell`.
pub fn pack_address_list_cell_hash(addrs: &[Hash32]) -> Result<Hash32, CliError> {
    if addrs.is_empty() {
        return Err(CliError::invalid(
            "inline pool address list must be non-empty",
        ));
    }
    if addrs.len() > MAX_INLINE_POOLS {
        return Err(CliError::invalid(format!(
            "inline pool address list exceeds max {MAX_INLINE_POOLS} entries"
        )));
    }

    // One `storeAddress` writes 267 bits: tag(2)=0b10, anycast(1)=0,
    // workchain int8=0 (8 bits), hash(256 bits). 267 bits => 34 bytes with
    // completion padding bit at bit offset 267 set to 1.
    let cell_hash_for = |addr: &Hash32, child: Option<(Hash32, u16)>| -> (Hash32, u16) {
        let mut cell_data = [0u8; 34];
        let mut set = |pos: usize, value: bool| {
            if value {
                cell_data[pos / 8] |= 1u8 << (7 - (pos % 8));
            }
        };
        set(0, true); // tag 0b10
        for (i, byte) in addr.iter().enumerate() {
            for b in 0..8usize {
                set(11 + i * 8 + b, (byte >> (7 - b)) & 1 != 0);
            }
        }
        set(267, true); // completion padding bit

        let ref_count = if child.is_some() { 1u8 } else { 0u8 };
        let d2 = (cell_data.len() + 267 / 8) as u8;
        let depth = child.map(|(_, d)| d.saturating_add(1)).unwrap_or(0);
        let mut h = Sha256::new();
        h.update([ref_count, d2]);
        h.update(cell_data);
        if let Some((child_hash, child_depth)) = child {
            h.update(child_depth.to_be_bytes());
            h.update(child_hash);
        }
        (h.finalize().into(), depth)
    };

    let mut cur: Option<(Hash32, u16)> = None;
    for addr in addrs.iter().rev() {
        let next = cell_hash_for(addr, cur);
        cur = Some(next);
    }
    Ok(cur.expect("non-empty validated").0)
}

/// `DOM_ORACLE[64] || epochId[64] || epochTs[32] || root[256]`
/// and, when `inline_pool_hashes` is non-empty,
/// `... || pack_address_list_cell(inline_pool_hashes).hash[256]`.
pub fn compute_oracle_epoch_payload_hash(
    epoch_id: u64,
    epoch_ts: u32,
    root: &Hash32,
    inline_pool_hashes: &[Hash32],
) -> Result<Hash32, CliError> {
    let mut h = Sha256::new();
    h.update(DOM_ORACLE);
    h.update(epoch_id.to_be_bytes());
    h.update(epoch_ts.to_be_bytes());
    h.update(root);
    if !inline_pool_hashes.is_empty() {
        let cell_hash = pack_address_list_cell_hash(inline_pool_hashes)?;
        h.update(cell_hash);
    }
    Ok(h.finalize().into())
}

// ============================================================================
// Oracle bundle parsing / cross-checking
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct OracleBundleFields {
    pub epoch_id: Option<u64>,
    pub epoch_ts: Option<u32>,
    pub root: Option<Hash32>,
    pub payload_hash: Option<Hash32>,
    pub inline_pools: Option<Vec<BasechainAddress>>,
}

impl OracleBundleFields {
    pub fn is_empty(&self) -> bool {
        self.epoch_id.is_none()
            && self.epoch_ts.is_none()
            && self.root.is_none()
            && self.payload_hash.is_none()
            && self.inline_pools.is_none()
    }
}

fn parse_inline_pools_value(
    v: &Value,
    label: &str,
) -> Result<Vec<BasechainAddress>, CliError> {
    let items: Vec<String> = if let Some(s) = v.as_str() {
        let t = s.trim();
        if t.is_empty() {
            Vec::new()
        } else {
            t.split(',').map(|p| p.trim().to_string()).collect()
        }
    } else if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let s = item
                .as_str()
                .ok_or_else(|| CliError::invalid(format!("{label}[{i}] must be a string")))?;
            out.push(s.trim().to_string());
        }
        out
    } else {
        return Err(CliError::invalid(format!(
            "{label} must be an array of addresses or a comma-separated string"
        )));
    };
    if items.len() > MAX_INLINE_POOLS {
        return Err(CliError::invalid(format!(
            "{label} exceeds max {MAX_INLINE_POOLS} entries"
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, token) in items.iter().enumerate() {
        if token.is_empty() {
            if items.len() == 1 {
                continue;
            }
            return Err(CliError::invalid(format!(
                "{label}[{i}] is an empty address"
            )));
        }
        out.push(BasechainAddress::parse_raw(
            token,
            &format!("{label}[{i}]"),
            true,
        )?);
    }
    Ok(out)
}

fn has_epoch_bundle_fields(obj: &serde_json::Map<String, Value>) -> bool {
    [
        "epochId",
        "epoch_id",
        "epochTs",
        "epoch_ts",
        "rootHex",
        "root_hex",
        "payloadHashHex",
        "payload_hash_hex",
        "epoch_payload_hash_hex",
        "inlinePools",
        "inline_pools",
    ]
    .iter()
    .any(|k| obj.contains_key(*k))
}

fn parse_bundle_fields_from_value(value: &Value) -> Result<OracleBundleFields, CliError> {
    let obj = require_object(value, "oracle bundle")?;
    let mut out = OracleBundleFields::default();
    if let Some(v) = field_checked(obj, &["epochId", "epoch_id"], "bundle")? {
        out.epoch_id = Some(parse_u64_value(v, "bundle.epochId")?);
    }
    if let Some(v) = field_checked(obj, &["epochTs", "epoch_ts"], "bundle")? {
        out.epoch_ts = Some(parse_u32_value(v, "bundle.epochTs")?);
    }
    if let Some(v) = field_checked(obj, &["rootHex", "root_hex"], "bundle")? {
        out.root = Some(parse_hex32_value(v, "bundle.rootHex")?);
    }
    if let Some(v) = field_checked(
        obj,
        &[
            "payloadHashHex",
            "payload_hash_hex",
            "epoch_payload_hash_hex",
        ],
        "bundle",
    )? {
        out.payload_hash = Some(parse_hex32_value(v, "bundle.payloadHashHex")?);
    }
    if let Some(v) = field_checked(obj, &["inlinePools", "inline_pools"], "bundle")? {
        out.inline_pools = Some(parse_inline_pools_value(v, "bundle.inlinePools")?);
    }
    Ok(out)
}

fn merge_bundle_fields(
    dest: &mut OracleBundleFields,
    src: OracleBundleFields,
    label: &str,
) -> Result<(), CliError> {
    if let Some(v) = src.epoch_id {
        if let Some(existing) = dest.epoch_id {
            if existing != v {
                return Err(CliError::invalid(format!(
                    "bundle contains conflicting epochId values ({existing} vs {v} in {label})"
                )));
            }
        } else {
            dest.epoch_id = Some(v);
        }
    }
    if let Some(v) = src.epoch_ts {
        if let Some(existing) = dest.epoch_ts {
            if existing != v {
                return Err(CliError::invalid(format!(
                    "bundle contains conflicting epochTs values ({existing} vs {v} in {label})"
                )));
            }
        } else {
            dest.epoch_ts = Some(v);
        }
    }
    if let Some(v) = src.root {
        if let Some(existing) = dest.root {
            if existing != v {
                return Err(CliError::invalid(format!(
                    "bundle contains conflicting rootHex values in {label}"
                )));
            }
        } else {
            dest.root = Some(v);
        }
    }
    if let Some(v) = src.payload_hash {
        if let Some(existing) = dest.payload_hash {
            if existing != v {
                return Err(CliError::invalid(format!(
                    "bundle contains conflicting payloadHashHex values in {label}"
                )));
            }
        } else {
            dest.payload_hash = Some(v);
        }
    }
    if let Some(v) = src.inline_pools {
        if let Some(existing) = &dest.inline_pools {
            if existing != &v {
                return Err(CliError::invalid(format!(
                    "bundle contains conflicting inlinePools values in {label}"
                )));
            }
        } else {
            dest.inline_pools = Some(v);
        }
    }
    Ok(())
}

/// Strictly loads a relayer checkpoint or standalone/bundle JSON and extracts
/// the epoch metadata fields that must be cross-checked before signing.
///
/// All epoch-bearing objects present in a checkpoint (`lastUnsignedBundle`,
/// `lastSignedBundle`, top-level summary fields, or standalone bundle fields)
/// are merged; any internal disagreement is itself a hard refusal.
pub fn load_oracle_bundle_fields(path: &Path) -> Result<OracleBundleFields, CliError> {
    let value = load_json_value_strict(path, "oracle bundle file")?;
    let obj = require_object(&value, "oracle bundle")?;

    let mut merged = OracleBundleFields::default();
    let mut found_any = false;

    if has_epoch_bundle_fields(obj) {
        let fields = parse_bundle_fields_from_value(&value)?;
        if !fields.is_empty() {
            merge_bundle_fields(&mut merged, fields, "top-level bundle")?;
            found_any = true;
        }
    }

    let bundle_alias_groups: &[(&str, &str)] = &[
        ("lastUnsignedBundle", "last_unsigned_bundle"),
        ("unsignedBundle", "unsigned_bundle"),
        ("lastSignedBundle", "last_signed_bundle"),
        ("signedBundle", "signed_bundle"),
        ("bundle", "bundle"),
    ];
    for (key, snake) in bundle_alias_groups {
        let aliases: Vec<&str> = if key == snake {
            vec![*key]
        } else {
            vec![*key, *snake]
        };
        if let Some(v) = field_checked(obj, &aliases, "oracle bundle")? {
            if let Some(inner) = v.as_object() {
                if has_epoch_bundle_fields(inner) {
                    let fields = parse_bundle_fields_from_value(v)
                        .map_err(|e| CliError::invalid(format!("bundle.{key}: {e}")))?;
                    merge_bundle_fields(&mut merged, fields, key)?;
                    found_any = true;
                }
            }
        }
    }

    // Relayer checkpoint top-level summary fields.
    let mut summary = OracleBundleFields::default();
    if let Some(v) = field_checked(obj, &["lastEpochId", "last_epoch_id"], "bundle")? {
        summary.epoch_id = Some(parse_u64_value(v, "bundle.lastEpochId")?);
    }
    if let Some(v) = field_checked(obj, &["lastEpochTs", "last_epoch_ts"], "bundle")? {
        summary.epoch_ts = Some(parse_u32_value(v, "bundle.lastEpochTs")?);
    }
    if let Some(v) = field_checked(obj, &["lastRootHex", "last_root_hex"], "bundle")? {
        summary.root = Some(parse_hex32_value(v, "bundle.lastRootHex")?);
    }
    if let Some(v) = field_checked(
        obj,
        &["lastPayloadHashHex", "last_payload_hash_hex"],
        "bundle",
    )? {
        summary.payload_hash = Some(parse_hex32_value(v, "bundle.lastPayloadHashHex")?);
    }
    if !summary.is_empty() {
        merge_bundle_fields(&mut merged, summary, "checkpoint summary")?;
        found_any = true;
    }

    if !found_any {
        return Err(CliError::invalid(
            "oracle bundle JSON does not contain epochId/epochTs/rootHex/payloadHashHex or a lastUnsignedBundle/lastSignedBundle object",
        ));
    }
    Ok(merged)
}

/// Cross-checks bundle-supplied fields against the independently computed
/// values. Any mismatch is a hard refusal before leaf reservation.
pub fn cross_check_oracle_bundle(
    bundle: &OracleBundleFields,
    epoch_id: u64,
    epoch_ts: u32,
    root: &Hash32,
    payload_hash: &Hash32,
    inline_pools: &[BasechainAddress],
) -> Result<(), CliError> {
    if let Some(bid) = bundle.epoch_id {
        if bid != epoch_id {
            return Err(CliError::invalid(format!(
                "bundle epochId mismatch: bundle {bid}, expected {epoch_id} (refusing before burning any leaf)"
            )));
        }
    }
    if let Some(bts) = bundle.epoch_ts {
        if bts != epoch_ts {
            return Err(CliError::invalid(format!(
                "bundle epochTs mismatch: bundle {bts}, expected {epoch_ts} (refusing before burning any leaf)"
            )));
        }
    }
    if let Some(broot) = bundle.root {
        if broot != *root {
            return Err(CliError::invalid(format!(
                "bundle rootHex mismatch: bundle {}, expected {} (refusing before burning any leaf)",
                hex::encode(broot),
                hex::encode(root)
            )));
        }
    }
    if let Some(bpayload) = bundle.payload_hash {
        if bpayload != *payload_hash {
            return Err(CliError::invalid(format!(
                "bundle payloadHashHex mismatch: bundle {}, independently computed {} (refusing before burning any leaf)",
                hex::encode(bpayload),
                hex::encode(payload_hash)
            )));
        }
    }
    if let Some(bpools) = &bundle.inline_pools {
        let requested: Vec<String> = inline_pools.iter().map(|p| p.to_raw()).collect();
        let supplied: Vec<String> = bpools.iter().map(|p| p.to_raw()).collect();
        if requested != supplied {
            return Err(CliError::invalid(format!(
                "bundle inlinePools mismatch: bundle [{}], expected [{}] (refusing before burning any leaf)",
                supplied.join(","),
                requested.join(",")
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_preimage_and_hash_match_53_byte_layout() {
        let pool = [0x44u8; 32];
        let op_id = 0x0102_0304_0506_0708u64;
        let pre = build_gov_pause_preimage(OP_GOV_INSTANT_PAUSE, op_id, &pool);
        assert_eq!(pre.len(), 53);
        assert_eq!(&pre[0..8], b"AEGISGOV");
        assert_eq!(&pre[8..12], &[0xae, 0x50, 0x00, 0x01]);
        assert_eq!(&pre[12..20], &op_id.to_be_bytes());
        assert_eq!(pre[20], 0);
        assert_eq!(&pre[21..53], &pool);
        let expected: Hash32 = Sha256::digest(pre).into();
        assert_eq!(
            compute_gov_instant_pause_payload_hash(op_id, &pool),
            expected
        );
    }

    #[test]
    fn oracle_inline_pool_cell_hash_matches_aegis_core_golden_vector() {
        let pools = [[0x00u8; 32], [0x01u8; 32]];
        let cell_hash = pack_address_list_cell_hash(&pools).unwrap();
        assert_eq!(
            hex::encode(cell_hash),
            "7c769daf0ba9b8ead385d3cd518bb01ee65cd8b4bc9fe12c0d646b99de0cf846"
        );
        let root = [0x55u8; 32];
        let legacy = compute_oracle_epoch_payload_hash(42, 1_700_000_000, &root, &[]).unwrap();
        assert_eq!(
            hex::encode(legacy),
            "81f40860e3414f795e48679e88d7e2c5c47011cfe0b1a3ec7eab4272d4a70ca1"
        );
        let inline =
            compute_oracle_epoch_payload_hash(42, 1_700_000_000, &root, &pools).unwrap();
        assert_eq!(
            hex::encode(inline),
            "8a3799c62aaff2245ea4819774a3617898b2c99bccea6e54210f317e5f04fa22"
        );
    }
}
