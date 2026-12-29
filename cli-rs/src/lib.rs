//! Core library for `aegis-cli`: air-gapped post-quantum keystore, ceremony,
//! offline signer/verifier, rotation checks, and Oracle Epoch Merkle CLI support.
//!
//! Keystore v1 (`aegis-pq-keystore`) format is WebCrypto-compatible:
//! - KDF: PBKDF2-HMAC-SHA256, 310,000 iterations, 16-byte random salt
//! - Cipher: AES-256-GCM, 12-byte random IV, 128-bit tag appended to ciphertext
//! - Plaintext: 32-byte `master_seed`; public metadata is stored in clear so
//!   `inspect` works without the passphrase, and is bound to the ciphertext as
//!   AES-GCM additional authenticated data (AAD).
//! - A fresh salt + IV are generated on every keystore write.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use aegis_pq::{
    compute_msg_hash, hash_oracle_epoch_payload, hash_oracle_leaf, leaf_slot_and_offset,
    verify_with_height, DeviceSlotTracker, Hash32, OracleMerkleStep, OracleMerkleTree,
    OraclePriceLeaf, OracleProof, PqError, SlotState, WotsSignature, XmssTree, WOTS_L,
};
use fs2::FileExt;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEME: &str = "WOTS+C-256-Fast";
pub const KEYSTORE_FORMAT: &str = "aegis-pq-keystore";
pub const KEYSTORE_VERSION: u32 = 1;
pub const KDF_ALGORITHM: &str = "PBKDF2-HMAC-SHA256";
pub const KDF_ITERATIONS: u32 = 310_000;
pub const CIPHER_ALGORITHM: &str = "AES-256-GCM";
pub const SALT_LEN: usize = 16;
pub const IV_LEN: usize = 12;
pub const SEED_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const SLOT_COUNT: usize = 4;
pub const MIN_HEIGHT: u8 = 2;
pub const MAX_HEIGHT: u8 = 16;
pub const DEFAULT_HEIGHT: u8 = 12;
pub const DEFAULT_ROTATION_THRESHOLD_PERCENT: f64 = 10.0;
pub const MAX_CEREMONY_SIGNERS: usize = 5;
/// Strict JSON input cap (4 MiB) for keystores, attestations, feeds, trees.
pub const MAX_JSON_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Strict passphrase file cap (4 KiB).
pub const MAX_PASSPHRASE_BYTES: usize = 4096;
/// Maximum number of leaves accepted from an untrusted Oracle Merkle tree JSON.
pub const MAX_ORACLE_TREE_LEAVES: usize = 1 << 20;
/// Bounded default wait for the advisory keystore lock.
pub const KEYSTORE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

pub mod cosign;

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug)]
pub enum CliError {
    Io(io::Error),
    Json(serde_json::Error),
    Hex(hex::FromHexError),
    Pq(PqError),
    InvalidInput(String),
    Keystore(String),
    Crypto(String),
    Lock(String),
}

impl CliError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::InvalidInput(msg.into())
    }
    pub fn keystore(msg: impl Into<String>) -> Self {
        Self::Keystore(msg.into())
    }
    pub fn crypto(msg: impl Into<String>) -> Self {
        Self::Crypto(msg.into())
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Io(e) => write!(f, "I/O error: {e}"),
            CliError::Json(e) => write!(f, "JSON error: {e}"),
            CliError::Hex(e) => write!(f, "hex error: {e}"),
            CliError::Pq(e) => write!(f, "{e}"),
            CliError::InvalidInput(m) => write!(f, "invalid input: {m}"),
            CliError::Keystore(m) => write!(f, "keystore error: {m}"),
            CliError::Crypto(m) => write!(f, "crypto error: {m}"),
            CliError::Lock(m) => write!(f, "lock error: {m}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<io::Error> for CliError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<serde_json::Error> for CliError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}
impl From<hex::FromHexError> for CliError {
    fn from(e: hex::FromHexError) -> Self {
        Self::Hex(e)
    }
}
impl From<PqError> for CliError {
    fn from(e: PqError) -> Self {
        Self::Pq(e)
    }
}

// ============================================================================
// Volatile zeroization helpers
// ============================================================================

/// Volatile-zeroizes a byte buffer and emits a compiler fence so the write is
/// never optimized away.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, uniquely borrowed mutable `u8`.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

struct Wipe32([u8; 32]);

impl Drop for Wipe32 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// 32-byte secret seed with volatile wipe on drop.
pub struct SecretSeed([u8; 32]);

impl SecretSeed {
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn to_hash32(&self) -> Hash32 {
        self.0
    }
}

impl Drop for SecretSeed {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretSeed(<redacted>)")
    }
}

/// Passphrase buffer with volatile wipe on drop.
pub struct SecretVec(Vec<u8>);

impl SecretVec {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
        self.0.clear();
    }
}

/// Validates a passphrase consistently across all CLI and library entry points.
/// Rejects empty, whitespace-only, and oversized passphrases.
pub fn validate_passphrase(passphrase: &[u8]) -> Result<(), CliError> {
    if passphrase.is_empty() {
        return Err(CliError::invalid("passphrase must not be empty"));
    }
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(CliError::invalid(format!(
            "passphrase exceeds max size {MAX_PASSPHRASE_BYTES} bytes"
        )));
    }
    if passphrase.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(CliError::invalid(
            "passphrase must not be empty or whitespace-only",
        ));
    }
    Ok(())
}

struct WipeBlock([u8; 32]);

impl Drop for WipeBlock {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct AesKey([u8; 32]);

impl Drop for AesKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], CliError> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out)
        .map_err(|e| CliError::crypto(format!("CSPRNG failure: {e}")))?;
    Ok(out)
}

// ============================================================================
// Hex helpers
// ============================================================================

pub fn parse_hash32(s: &str, label: &str) -> Result<Hash32, CliError> {
    let raw = hex::decode(s.trim())
        .map_err(|_| CliError::invalid(format!("{label} must be 64 hex characters")))?;
    if raw.len() != 32 {
        return Err(CliError::invalid(format!(
            "{label} must decode to exactly 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn parse_fixed_hex<const N: usize>(s: &str, label: &str) -> Result<[u8; N], CliError> {
    let raw = hex::decode(s.trim())
        .map_err(|_| CliError::invalid(format!("{label} must be valid hex")))?;
    if raw.len() != N {
        return Err(CliError::invalid(format!(
            "{label} must decode to exactly {N} bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_bitmap(s: &str) -> Result<u64, CliError> {
    let t = s.trim();
    let hexpart = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .ok_or_else(|| CliError::keystore("bitmap must be prefixed with 0x"))?;
    if hexpart.is_empty() || hexpart.len() > 16 || !hexpart.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CliError::keystore(
            "bitmap must be up to 16 hex digits prefixed with 0x",
        ));
    }
    u64::from_str_radix(hexpart, 16)
        .map_err(|_| CliError::keystore("invalid slot bitmap"))
}

fn format_bitmap(v: u64) -> String {
    format!("0x{v:016x}")
}

// ============================================================================
// Strict JSON parsing (duplicate-key rejection + alias consistency)
// ============================================================================

struct StrictJsonValue(serde_json::Value);

impl<'de> serde::Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StrictValueVisitor;

        impl<'de> serde::de::Visitor<'de> for StrictValueVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value with unique object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictJsonValue(serde_json::Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let n = serde_json::Number::from_f64(v)
                    .ok_or_else(|| E::custom("non-finite JSON number"))?;
                Ok(StrictJsonValue(serde_json::Value::Number(n)))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictJsonValue(serde_json::Value::String(v.to_string())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictJsonValue(serde_json::Value::String(v)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictJsonValue(serde_json::Value::Null))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictJsonValue(serde_json::Value::Null))
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                serde::Deserialize::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element::<StrictJsonValue>()? {
                    out.push(v.0);
                }
                Ok(StrictJsonValue(serde_json::Value::Array(out)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut out = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if out.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate JSON object key {key:?}"
                        )));
                    }
                    let value = map.next_value::<StrictJsonValue>()?;
                    out.insert(key, value.0);
                }
                Ok(StrictJsonValue(serde_json::Value::Object(out)))
            }
        }

        deserializer.deserialize_any(StrictValueVisitor)
    }
}

/// Parses untrusted JSON while rejecting duplicate keys in any object.
pub fn parse_strict_json_value(text: &str, label: &str) -> Result<serde_json::Value, CliError> {
    let parsed: StrictJsonValue = serde_json::from_str(text)
        .map_err(|e| CliError::invalid(format!("{label} is not valid JSON: {e}")))?;
    Ok(parsed.0)
}

/// Returns the first present alias field, rejecting two aliases that both exist
/// with differing values (e.g. `epochId` vs `epoch_id`, `feeds` vs `leaves`).
pub fn checked_alias_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    aliases: &[&str],
    label: &str,
) -> Result<Option<&'a serde_json::Value>, CliError> {
    let mut found: Option<(&str, &'a serde_json::Value)> = None;
    for alias in aliases {
        if let Some(value) = obj.get(*alias) {
            if let Some((previous_name, previous_value)) = found {
                if previous_value != value {
                    return Err(CliError::invalid(format!(
                        "{label}: conflicting alias keys {previous_name:?} and {alias:?}"
                    )));
                }
            } else {
                found = Some((*alias, value));
            }
        }
    }
    Ok(found.map(|(_, value)| value))
}

// ============================================================================
// Fingerprint and keystore AAD
// ============================================================================

/// `fingerprint_sha256 = hex(SHA256("AEGIS-PQ-FINGERPRINT-v1" || root[32] || pk_seed[32] || height[u8]))`
pub fn fingerprint_sha256(root: &Hash32, pk_seed: &Hash32, height: u8) -> String {
    let mut h = Sha256::new();
    h.update(b"AEGIS-PQ-FINGERPRINT-v1");
    h.update(root);
    h.update(pk_seed);
    h.update([height]);
    hex::encode(h.finalize())
}

/// Canonical AES-GCM AAD binding the mutable public metadata to the encrypted seed:
///
/// `aegis-pq-keystore:v1:<scheme>:<root_hex>:<pk_seed_hex>:<height>:<slot>:<next_leaf>:<bitmap>|...`
///
/// where slot state entries are emitted in ascending slot order `0..=3`, and
/// `bitmap` is canonical lowercase `0x` + 16 hex digits.
pub fn keystore_aad(public: &PublicMetadata) -> Result<Vec<u8>, CliError> {
    let root = parse_hash32(&public.root_hex, "public.root_hex")?;
    let pk_seed = parse_hash32(&public.pk_seed_hex, "public.pk_seed_hex")?;
    validate_height(public.height)?;
    if public.slots.len() != SLOT_COUNT {
        return Err(CliError::keystore(format!(
            "expected {SLOT_COUNT} slot records, got {}",
            public.slots.len()
        )));
    }
    let mut slot_parts = Vec::with_capacity(SLOT_COUNT);
    for (i, s) in public.slots.iter().enumerate() {
        if s.slot as usize != i {
            return Err(CliError::keystore(format!(
                "slot record {i} has unexpected slot id {}",
                s.slot
            )));
        }
        let bitmap = parse_bitmap(&s.bitmap)?;
        slot_parts.push(format!("{}:{}:{}", s.slot, s.next_leaf, format_bitmap(bitmap)));
    }
    let canonical = format!(
        "aegis-pq-keystore:v{}:{}:{}:{}:{}:{}",
        KEYSTORE_VERSION,
        public.scheme,
        hex::encode(root),
        hex::encode(pk_seed),
        public.height,
        slot_parts.join("|")
    );
    Ok(canonical.into_bytes())
}

fn validate_height(height: u8) -> Result<(), CliError> {
    if !(MIN_HEIGHT..=MAX_HEIGHT).contains(&height) {
        return Err(CliError::invalid(format!(
            "height must be in {MIN_HEIGHT}..={MAX_HEIGHT}, got {height}"
        )));
    }
    Ok(())
}

// ============================================================================
// PBKDF2-HMAC-SHA256 + AES-256-GCM
// ============================================================================

type HmacSha256 = Hmac<Sha256>;

fn derive_aes_key(passphrase: &[u8], salt: &[u8], iterations: u32) -> Result<AesKey, CliError> {
    if iterations == 0 {
        return Err(CliError::crypto("PBKDF2 iteration count must be > 0"));
    }
    // Both PBKDF2 accumulators are volatile-wiped on drop, including every
    // error path (HMAC init failure etc.).
    let mut block = WipeBlock([0u8; 32]);
    let mut u = WipeBlock([0u8; 32]);
    {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(passphrase)
            .map_err(|_| CliError::crypto("HMAC key initialization failed"))?;
        mac.update(salt);
        mac.update(&1u32.to_be_bytes());
        let mut first = mac.finalize().into_bytes();
        u.0.copy_from_slice(&first);
        zeroize_bytes(first.as_mut_slice());
    }
    block.0.copy_from_slice(&u.0);
    for _ in 1..iterations {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(passphrase)
            .map_err(|_| CliError::crypto("HMAC key initialization failed"))?;
        mac.update(&u.0);
        let mut next = mac.finalize().into_bytes();
        u.0.copy_from_slice(&next);
        zeroize_bytes(next.as_mut_slice());
        for i in 0..32 {
            block.0[i] ^= u.0[i];
        }
    }
    Ok(AesKey(block.0))
}

fn validate_public(public: &PublicMetadata) -> Result<(Hash32, Hash32), CliError> {
    if public.scheme != SCHEME {
        return Err(CliError::keystore(format!(
            "unsupported scheme {:?}, expected {SCHEME:?}",
            public.scheme
        )));
    }
    validate_height(public.height)?;
    let root = parse_hash32(&public.root_hex, "public.root_hex")?;
    let pk_seed = parse_hash32(&public.pk_seed_hex, "public.pk_seed_hex")?;
    let expected_leaves = 1u32 << public.height;
    let expected_capacity = 1u32 << (public.height - 2);
    if public.leaf_count != expected_leaves {
        return Err(CliError::keystore(format!(
            "leaf_count {} does not match height {} (expected {})",
            public.leaf_count, public.height, expected_leaves
        )));
    }
    if public.slot_capacity != expected_capacity {
        return Err(CliError::keystore(format!(
            "slot_capacity {} does not match height {} (expected {})",
            public.slot_capacity, public.height, expected_capacity
        )));
    }
    if public.slots.len() != SLOT_COUNT {
        return Err(CliError::keystore(format!(
            "expected {SLOT_COUNT} slot records, got {}",
            public.slots.len()
        )));
    }
    for (i, s) in public.slots.iter().enumerate() {
        if s.slot as usize != i {
            return Err(CliError::keystore(format!(
                "slot record {i} has unexpected slot id {}",
                s.slot
            )));
        }
        if s.capacity != expected_capacity {
            return Err(CliError::keystore(format!(
                "slot {i} capacity {} != expected {expected_capacity}",
                s.capacity
            )));
        }
        if s.next_leaf > s.capacity {
            return Err(CliError::keystore(format!(
                "slot {i} next_leaf {} exceeds capacity {}",
                s.next_leaf, s.capacity
            )));
        }
        let _ = parse_bitmap(&s.bitmap)?;
    }
    let expected_fp = fingerprint_sha256(&root, &pk_seed, public.height);
    if public.fingerprint_sha256.to_ascii_lowercase() != expected_fp {
        return Err(CliError::keystore(
            "public fingerprint_sha256 does not match root/pk_seed/height",
        ));
    }
    Ok((root, pk_seed))
}

fn validate_keystore_header(ks: &Keystore) -> Result<(Hash32, Hash32), CliError> {
    if ks.format != KEYSTORE_FORMAT {
        return Err(CliError::keystore(format!(
            "unsupported keystore format {:?}, expected {KEYSTORE_FORMAT:?}",
            ks.format
        )));
    }
    if ks.version != KEYSTORE_VERSION {
        return Err(CliError::keystore(format!(
            "unsupported keystore version {}, expected {KEYSTORE_VERSION}",
            ks.version
        )));
    }
    if ks.kdf != KDF_ALGORITHM {
        return Err(CliError::keystore(format!(
            "unsupported KDF {:?}, expected {KDF_ALGORITHM:?}",
            ks.kdf
        )));
    }
    if ks.kdf_iterations != KDF_ITERATIONS {
        return Err(CliError::keystore(format!(
            "unsupported KDF iteration count {}, expected {KDF_ITERATIONS}",
            ks.kdf_iterations
        )));
    }
    if ks.cipher != CIPHER_ALGORITHM {
        return Err(CliError::keystore(format!(
            "unsupported cipher {:?}, expected {CIPHER_ALGORITHM:?}",
            ks.cipher
        )));
    }
    let (root, pk_seed) = validate_public(&ks.public)?;
    let aad = keystore_aad(&ks.public)?;
    let mut aad_hash = Sha256::new();
    aad_hash.update(&aad);
    let expected_aad_hash = hex::encode(aad_hash.finalize());
    if ks.crypto.aad_sha256_hex.to_ascii_lowercase() != expected_aad_hash {
        return Err(CliError::keystore(
            "public metadata AAD hash mismatch (keystore was modified)",
        ));
    }
    Ok((root, pk_seed))
}

// ============================================================================
// Keystore schema and persistence
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlotInfo {
    pub slot: u8,
    pub capacity: u32,
    pub next_leaf: u32,
    pub bitmap: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicMetadata {
    pub scheme: String,
    pub root_hex: String,
    pub pk_seed_hex: String,
    pub height: u8,
    pub leaf_count: u32,
    pub slot_capacity: u32,
    pub slots: Vec<SlotInfo>,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CryptoSection {
    pub salt_hex: String,
    pub iv_hex: String,
    pub ciphertext_hex: String,
    pub aad_sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Keystore {
    pub format: String,
    pub version: u32,
    pub kdf: String,
    pub kdf_iterations: u32,
    pub cipher: String,
    pub public: PublicMetadata,
    pub crypto: CryptoSection,
}

pub fn make_public_metadata(
    root: &Hash32,
    pk_seed: &Hash32,
    height: u8,
) -> Result<PublicMetadata, CliError> {
    validate_height(height)?;
    let leaf_count = 1u32 << height;
    let slot_capacity = 1u32 << (height - 2);
    let slots = (0..SLOT_COUNT)
        .map(|slot| SlotInfo {
            slot: slot as u8,
            capacity: slot_capacity,
            next_leaf: 0,
            bitmap: format_bitmap(0),
        })
        .collect();
    Ok(PublicMetadata {
        scheme: SCHEME.to_string(),
        root_hex: hex::encode(root),
        pk_seed_hex: hex::encode(pk_seed),
        height,
        leaf_count,
        slot_capacity,
        slots,
        fingerprint_sha256: fingerprint_sha256(root, pk_seed, height),
    })
}

fn encrypt_master_seed(
    master_seed: &Hash32,
    public: &PublicMetadata,
    passphrase: &[u8],
) -> Result<CryptoSection, CliError> {
    let salt = random_bytes::<SALT_LEN>()?;
    let iv = random_bytes::<IV_LEN>()?;
    let aad = keystore_aad(public)?;
    validate_passphrase(passphrase)?;
    let key = derive_aes_key(passphrase, &salt, KDF_ITERATIONS)?;
    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|_| CliError::crypto("AES-256-GCM key initialization failed"))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: master_seed,
                aad: &aad,
            },
        )
        .map_err(|_| CliError::crypto("AES-256-GCM encryption failed"))?;
    drop(cipher);
    drop(key);
    let mut aad_hash = Sha256::new();
    aad_hash.update(&aad);
    Ok(CryptoSection {
        salt_hex: hex::encode(salt),
        iv_hex: hex::encode(iv),
        ciphertext_hex: hex::encode(ct),
        aad_sha256_hex: hex::encode(aad_hash.finalize()),
    })
}

fn build_keystore(
    master_seed: &Hash32,
    public: PublicMetadata,
    passphrase: &[u8],
) -> Result<Keystore, CliError> {
    validate_passphrase(passphrase)?;
    validate_public(&public)?;
    let crypto = encrypt_master_seed(master_seed, &public, passphrase)?;
    Ok(Keystore {
        format: KEYSTORE_FORMAT.to_string(),
        version: KEYSTORE_VERSION,
        kdf: KDF_ALGORITHM.to_string(),
        kdf_iterations: KDF_ITERATIONS,
        cipher: CIPHER_ALGORITHM.to_string(),
        public,
        crypto,
    })
}

/// Decrypts the 32-byte `master_seed` from a validated keystore.
/// The returned [`SecretSeed`] is volatile-zeroized on drop.
pub fn decrypt_master_seed(
    ks: &Keystore,
    passphrase: &[u8],
) -> Result<SecretSeed, CliError> {
    validate_passphrase(passphrase)?;
    validate_keystore_header(ks)?;
    let salt = parse_fixed_hex::<SALT_LEN>(&ks.crypto.salt_hex, "crypto.salt_hex")
        .map_err(|_| CliError::keystore("crypto.salt_hex must be 16 bytes of hex"))?;
    let iv = parse_fixed_hex::<IV_LEN>(&ks.crypto.iv_hex, "crypto.iv_hex")
        .map_err(|_| CliError::keystore("crypto.iv_hex must be 12 bytes of hex"))?;
    let ct = hex::decode(ks.crypto.ciphertext_hex.trim())
        .map_err(|_| CliError::keystore("crypto.ciphertext_hex is not valid hex"))?;
    if ct.len() != SEED_LEN + TAG_LEN {
        return Err(CliError::keystore(format!(
            "ciphertext must be {} bytes (32-byte seed + 16-byte GCM tag), got {}",
            SEED_LEN + TAG_LEN,
            ct.len()
        )));
    }
    let aad = keystore_aad(&ks.public)?;
    let stored_aad_hash =
        parse_hash32(&ks.crypto.aad_sha256_hex, "crypto.aad_sha256_hex")
            .map_err(|_| CliError::keystore("crypto.aad_sha256_hex must be 64 hex characters"))?;
    let mut aad_hash = Sha256::new();
    aad_hash.update(&aad);
    let computed_aad_hash: Hash32 = aad_hash.finalize().into();
    if stored_aad_hash != computed_aad_hash {
        return Err(CliError::keystore(
            "public metadata AAD hash mismatch (keystore was modified)",
        ));
    }
    let key = derive_aes_key(passphrase, &salt, ks.kdf_iterations)?;
    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|_| CliError::crypto("AES-256-GCM key initialization failed"))?;
    let decrypt_result = cipher.decrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: &ct,
            aad: &aad,
        },
    );
    drop(cipher);
    drop(key);
    let mut plaintext = decrypt_result.map_err(|_| {
        CliError::crypto("decryption failed: wrong passphrase or corrupted keystore")
    })?;
    if plaintext.len() != SEED_LEN {
        zeroize_bytes(&mut plaintext);
        return Err(CliError::keystore(
            "decrypted master_seed has unexpected length",
        ));
    }
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&plaintext);
    zeroize_bytes(&mut plaintext);
    Ok(SecretSeed(seed))
}

pub fn serialize_keystore(ks: &Keystore) -> Result<String, CliError> {
    let mut s = serde_json::to_string_pretty(ks)?;
    s.push('\n');
    Ok(s)
}

#[cfg(unix)]
fn same_file_and_not_symlink(path: &Path, file: &File, label: &str) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt;
    let path_meta = fs::symlink_metadata(path)?;
    if path_meta.file_type().is_symlink() {
        return Err(CliError::keystore(format!(
            "refusing symlink {label} path {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CliError::keystore(format!(
            "{label} path is not a regular file: {}",
            path.display()
        )));
    }
    let file_meta = file.metadata()?;
    if path_meta.dev() != file_meta.dev() || path_meta.ino() != file_meta.ino() {
        return Err(CliError::keystore(format!(
            "{label} path changed while opening (symlink/TOCTOU refused)"
        )));
    }
    if path_meta.nlink() > 1 || file_meta.nlink() > 1 {
        return Err(CliError::keystore(format!(
            "refusing hardlink {label} path {} (nlink={}); hardlink aliases can bypass locking",
            path.display(),
            file_meta.nlink().max(path_meta.nlink())
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn same_file_and_not_symlink(path: &Path, _file: &File, label: &str) -> Result<(), CliError> {
    let path_meta = fs::symlink_metadata(path)?;
    if path_meta.file_type().is_symlink() {
        return Err(CliError::keystore(format!(
            "refusing symlink {label} path {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CliError::keystore(format!(
            "{label} path is not a regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

fn reject_symlink_target(path: &Path, label: &str) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() => Err(CliError::keystore(format!(
            "refusing symlink {label} path {}",
            path.display()
        ))),
        Ok(md) if !md.file_type().is_file() => Err(CliError::keystore(format!(
            "{label} path is not a regular file: {}",
            path.display()
        ))),
        Ok(md) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if md.nlink() > 1 {
                    return Err(CliError::keystore(format!(
                        "refusing hardlink {label} path {} (nlink={})",
                        path.display(),
                        md.nlink()
                    )));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::Io(e)),
    }
}

fn canonical_output_candidate(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Some(canon);
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let canon_parent = fs::canonicalize(parent).ok()?;
    let name = path.file_name()?;
    Some(canon_parent.join(name))
}

fn is_default_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

fn has_reserved_lock_suffix(name: &std::ffi::OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    if bytes.len() >= 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".lock") {
        return true;
    }
    // Unicode case-folding (for example APFS folds U+212A KELVIN SIGN to
    // ASCII 'k') plus stripping default-ignorable/format characters such as
    // zero-width space and BOM before checking the reserved suffix.
    let folded: String = name
        .to_string_lossy()
        .chars()
        .filter(|c| !is_default_ignorable(*c))
        .flat_map(char::to_lowercase)
        .collect();
    folded.ends_with(".lock")
}

fn path_has_reserved_lock_suffix(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| has_reserved_lock_suffix(name))
}

/// Preflight for every CLI `--out` target BEFORE any passphrase read or
/// stateful leaf reservation:
/// - refuses symlink, non-regular, and hardlinked existing targets;
/// - requires the parent directory to already exist and be writable;
/// - refuses to overwrite any existing file;
/// - refuses a path that aliases any input file or its derived `<input>.lock`
///   keystore-lock sidecar by canonical path or `(dev, ino)`;
/// - refuses output paths using the reserved `.lock` suffix (raw-byte ASCII
///   case-insensitive plus Unicode case-folded with default-ignorable
///   characters stripped, matching APFS `U+212A` Kelvin-sign folding and
///   other case/normalization-insensitive filesystems).
pub fn preflight_output_path(out: &Path, input_paths: &[&Path]) -> Result<(), CliError> {
    if out.as_os_str().is_empty() {
        return Err(CliError::invalid("output path must not be empty"));
    }
    if out.file_name().is_none() {
        return Err(CliError::invalid(format!(
            "invalid output path {}",
            out.display()
        )));
    }
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::metadata(parent).map_err(|e| {
        CliError::invalid(format!(
            "output directory {} does not exist or is not accessible: {e}",
            parent.display()
        ))
    })?;
    if !parent_meta.is_dir() {
        return Err(CliError::invalid(format!(
            "output parent {} is not a directory",
            parent.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = parent_meta.permissions().mode();
        if mode & 0o222 == 0 || mode & 0o111 == 0 {
            return Err(CliError::invalid(format!(
                "output directory {} is not writable (mode {:o})",
                parent.display(),
                mode & 0o777
            )));
        }
    }
    #[cfg(not(unix))]
    {
        if parent_meta.permissions().readonly() {
            return Err(CliError::invalid(format!(
                "output directory {} is not writable",
                parent.display()
            )));
        }
    }
    let out_meta = match fs::symlink_metadata(out) {
        Ok(md) => Some(md),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(CliError::Io(e)),
    };
    if let Some(md) = &out_meta {
        if md.file_type().is_symlink() {
            return Err(CliError::keystore(format!(
                "refusing symlink output path {}",
                out.display()
            )));
        }
        if !md.file_type().is_file() {
            return Err(CliError::keystore(format!(
                "output path is not a regular file: {}",
                out.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if md.nlink() > 1 {
                return Err(CliError::keystore(format!(
                    "refusing hardlink output path {} (nlink={})",
                    out.display(),
                    md.nlink()
                )));
            }
        }
    }
    let out_canonical = canonical_output_candidate(out);
    #[cfg(unix)]
    let out_identity = out_meta.as_ref().map(|md| {
        use std::os::unix::fs::MetadataExt;
        (md.dev(), md.ino())
    });
    for input in input_paths {
        // Protect both the input itself and its derived `<keystore>.lock`
        // sidecar. The sidecar usually does not exist yet when preflight runs,
        // so compare via the parent directory canonical candidate rather than
        // relying only on `fs::canonicalize(input)`.
        let input_lock = append_suffix(input, ".lock");
        for (protected, label) in [(*input, "input"), (input_lock.as_path(), "keystore lock")] {
            if protected == out {
                return Err(CliError::invalid(format!(
                    "refusing --out {}: same path as {label} {}",
                    out.display(),
                    protected.display()
                )));
            }
            let protected_canonical = canonical_output_candidate(protected);
            if let (Some(out_canon), Some(protected_canon)) =
                (&out_canonical, &protected_canonical)
            {
                if out_canon == protected_canon {
                    return Err(CliError::invalid(format!(
                        "refusing --out {}: same canonical path as {label} {}",
                        out.display(),
                        protected.display()
                    )));
                }
            }
            #[cfg(unix)]
            {
                if let (Some((out_dev, out_ino)), Ok(protected_md)) =
                    (out_identity, fs::metadata(protected))
                {
                    use std::os::unix::fs::MetadataExt;
                    if protected_md.dev() == out_dev && protected_md.ino() == out_ino {
                        return Err(CliError::invalid(format!(
                            "refusing --out {}: same file identity (dev, ino) as {label} {}",
                            out.display(),
                            protected.display()
                        )));
                    }
                }
            }
        }
    }
    // The `.lock` suffix is reserved for `KeystoreLock` sidecars; also covers
    // `keygen`, whose keystore is the output path itself (no input keystore).
    // Match ASCII case-insensitively and also after Unicode case-folding with
    // default-ignorable/format characters stripped, because default APFS/HFS+
    // and Windows volumes treat `ks.json.LOCK`, `ks.json.loc\u{212A}` (Kelvin
    // sign folding to `k`), and zero-width-obfuscated variants as aliases of
    // `ks.json.lock`. Check both the literal final component and the
    // canonicalized candidate so trailing `/`, `/.`, `.` and `..` components
    // collapse before the check.
    if path_has_reserved_lock_suffix(out)
        || out_canonical
            .as_deref()
            .is_some_and(path_has_reserved_lock_suffix)
    {
        return Err(CliError::invalid(format!(
            "refusing --out {}: output path must not use the reserved .lock keystore-lock suffix",
            out.display()
        )));
    }
    if out_meta.is_some() {
        return Err(CliError::invalid(format!(
            "refusing to overwrite existing output file {}",
            out.display()
        )));
    }
    Ok(())
}

fn read_bounded_bytes(
    path: &Path,
    max_bytes: usize,
    label: &str,
    reject_symlink: bool,
    require_private_mode: bool,
) -> Result<Vec<u8>, CliError> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = if reject_symlink {
            libc::O_NOFOLLOW | libc::O_NONBLOCK
        } else {
            libc::O_NONBLOCK
        };
        match OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if reject_symlink && e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(CliError::keystore(format!(
                    "refusing symlink {label} path {}",
                    path.display()
                )));
            }
            Err(e) => {
                return Err(CliError::Io(io::Error::new(
                    e.kind(),
                    format!("failed to open {label} {}: {e}", path.display()),
                )));
            }
        }
    };
    #[cfg(not(unix))]
    let file = File::open(path).map_err(|e| {
        CliError::Io(io::Error::new(
            e.kind(),
            format!("failed to open {label} {}: {e}", path.display()),
        ))
    })?;
    let meta = file.metadata().map_err(|e| {
        CliError::Io(io::Error::new(
            e.kind(),
            format!("failed to stat {label} {}: {e}", path.display()),
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(CliError::invalid(format!(
            "{label} path is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(CliError::invalid(format!(
                "refusing hardlink {label} path {} (nlink={})",
                path.display(),
                meta.nlink()
            )));
        }
        if require_private_mode {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(CliError::invalid(format!(
                    "{label} {} has insecure permissions {:o}; expected 0600 (no group/other access)",
                    path.display(),
                    mode
                )));
            }
        }
    }
    if reject_symlink {
        same_file_and_not_symlink(path, &file, label)?;
    }
    if meta.len() > max_bytes as u64 {
        return Err(CliError::invalid(format!(
            "{label} exceeds max size {max_bytes} bytes"
        )));
    }
    let mut bytes = Vec::new();
    if let Err(e) = file.take(max_bytes as u64 + 1).read_to_end(&mut bytes) {
        zeroize_bytes(&mut bytes);
        return Err(CliError::Io(e));
    }
    if bytes.len() > max_bytes {
        zeroize_bytes(&mut bytes);
        return Err(CliError::invalid(format!(
            "{label} exceeds max size {max_bytes} bytes"
        )));
    }
    Ok(bytes)
}

pub fn read_utf8_file_limited(path: &Path, max_bytes: usize) -> Result<String, CliError> {
    let bytes = read_bounded_bytes(path, max_bytes, "input file", false, false)?;
    String::from_utf8(bytes)
        .map_err(|_| CliError::invalid(format!("{} is not valid UTF-8", path.display())))
}

/// Strict bounded UTF-8 loader for untrusted JSON inputs: 4 MiB cap by caller,
/// symlink refusal, and post-open `fstat` identity verification against the path.
pub fn read_utf8_file_strict_limited(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, CliError> {
    let bytes = read_bounded_bytes(path, max_bytes, label, true, false)?;
    String::from_utf8(bytes)
        .map_err(|_| CliError::invalid(format!("{label} {} is not valid UTF-8", path.display())))
}

pub fn read_stdin_text_limited(max_bytes: usize) -> Result<String, CliError> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        zeroize_bytes(&mut bytes);
        return Err(CliError::invalid(format!(
            "stdin input exceeds max size {max_bytes} bytes"
        )));
    }
    String::from_utf8(bytes).map_err(|_| CliError::invalid("stdin input is not valid UTF-8"))
}

pub fn load_passphrase_file(path: &Path) -> Result<SecretVec, CliError> {
    let mut bytes =
        read_bounded_bytes(path, MAX_PASSPHRASE_BYTES, "passphrase file", true, true)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if let Err(e) = validate_passphrase(&bytes) {
        zeroize_bytes(&mut bytes);
        return Err(e);
    }
    Ok(SecretVec::new(bytes))
}

pub fn load_keystore(path: &Path) -> Result<Keystore, CliError> {
    let bytes = read_bounded_bytes(path, MAX_JSON_INPUT_BYTES, "keystore", true, false)?;
    let text = String::from_utf8(bytes).map_err(|_| {
        CliError::keystore(format!("keystore {} is not valid UTF-8", path.display()))
    })?;
    let value = parse_strict_json_value(&text, "keystore")?;
    let ks: Keystore = serde_json::from_value(value)?;
    validate_keystore_header(&ks)?;
    Ok(ks)
}

pub fn load_keystore_public(path: &Path) -> Result<PublicMetadata, CliError> {
    let ks = load_keystore(path)?;
    Ok(ks.public)
}

/// Creates a keystore from explicit seeds (used for deterministic test vectors
/// and air-gapped imports). On native platforms the caller owns zeroization of
/// its seed buffers; inside the CLI the seeds are wrapped in wipe-on-drop guards.
pub fn create_keystore_from_seeds(
    master_seed: &Hash32,
    pk_seed: &Hash32,
    height: u8,
    passphrase: &[u8],
) -> Result<Keystore, CliError> {
    validate_height(height)?;
    let tree = XmssTree::new(*master_seed, *pk_seed, height)?;
    let root = tree.root();
    drop(tree);
    let public = make_public_metadata(&root, pk_seed, height)?;
    build_keystore(master_seed, public, passphrase)
}

// ============================================================================
// Persistent atomic keystore writes + exclusive lock
// ============================================================================

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// Exclusive advisory lock over `<keystore>.lock` (mode 0600 on Unix), held
/// across the read-modify-write reservation cycle to prevent concurrent leaf reuse.
pub struct KeystoreLock {
    file: File,
}

impl KeystoreLock {
    pub fn acquire(path: &Path) -> Result<Self, CliError> {
        Self::acquire_with_timeout(path, KEYSTORE_LOCK_TIMEOUT)
    }

    pub fn acquire_with_timeout(path: &Path, timeout: Duration) -> Result<Self, CliError> {
        let lock_path = append_suffix(path, ".lock");
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(unix)]
        let file = match opts.open(&lock_path) {
            Ok(file) => file,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(CliError::keystore(format!(
                    "refusing symlink keystore lock path {}",
                    lock_path.display()
                )));
            }
            Err(e) => {
                return Err(CliError::Io(io::Error::new(
                    e.kind(),
                    format!("failed to open keystore lock {}: {e}", lock_path.display()),
                )));
            }
        };
        #[cfg(not(unix))]
        let file = opts.open(&lock_path).map_err(|e| {
            CliError::Io(io::Error::new(
                e.kind(),
                format!("failed to open keystore lock {}: {e}", lock_path.display()),
            ))
        })?;
        same_file_and_not_symlink(&lock_path, &file, "keystore lock")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let started = Instant::now();
        loop {
            match FileExt::try_lock_exclusive(&file) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if started.elapsed() >= timeout {
                        return Err(CliError::Lock(format!(
                            "timed out after {:?} waiting for keystore lock {}",
                            timeout,
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(CliError::Lock(format!(
                        "failed to lock {}: {e}",
                        lock_path.display()
                    )))
                }
            }
        }
        Ok(Self { file })
    }
}

impl Drop for KeystoreLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_path(path: &Path) -> PathBuf {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("keystore");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let counter = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let name = format!(".{base}.{pid}.{nanos}.{counter}.tmp");
    match parent {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(name),
        _ => PathBuf::from(name),
    }
}

fn write_bytes_atomic_to_tmp(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    tmp_path: &Path,
) -> Result<(), CliError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    reject_symlink_target(path, "output")?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut created = false;
    let result = (|| -> Result<(), CliError> {
        let mut file = opts.open(tmp_path)?;
        created = true;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            if mode != 0o600 {
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        reject_symlink_target(path, "output")?;
        fs::rename(tmp_path, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let final_meta = fs::symlink_metadata(path)?;
            if final_meta.file_type().is_symlink() || !final_meta.file_type().is_file() {
                return Err(CliError::keystore(
                    "output path became a symlink/non-file after rename",
                ));
            }
            if final_meta.nlink() > 1 {
                return Err(CliError::keystore(format!(
                    "output path became hardlinked after rename (nlink={})",
                    final_meta.nlink()
                )));
            }
            if final_meta.permissions().mode() & 0o777 != mode & 0o777 {
                return Err(CliError::keystore(format!(
                    "output final mode is {:o}, expected {:o}",
                    final_meta.permissions().mode() & 0o777,
                    mode & 0o777
                )));
            }
            let dir_handle = match parent {
                Some(dir) => File::open(dir)?,
                None => File::open(".")?,
            };
            dir_handle.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(tmp_path);
    }
    result
}

/// Atomic write using unique `create_new` temp files (never follows a
/// pre-planted symlink), enforcing mode `mode` (0600) on temp and final files.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CliError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        fs::create_dir_all(dir)?;
    }
    let tmp_path = unique_tmp_path(path);
    write_bytes_atomic_to_tmp(path, bytes, mode, &tmp_path)
}

/// Atomic write of a keystore to `path`: `<path>.tmp` + `sync_all()` + `rename`,
/// followed by parent directory fsync, with mode 0600 on Unix. Caller must hold
/// the keystore lock when modifying an existing keystore.
pub fn write_keystore_atomic(path: &Path, ks: &Keystore) -> Result<(), CliError> {
    validate_keystore_header(ks)?;
    let text = serialize_keystore(ks)?;
    write_bytes_atomic(path, text.as_bytes(), 0o600)
}

/// Acquires the keystore lock and writes atomically.
pub fn save_keystore(path: &Path, ks: &Keystore) -> Result<(), CliError> {
    let _lock = KeystoreLock::acquire(path)?;
    write_keystore_atomic(path, ks)
}

// ============================================================================
// keygen
// ============================================================================

pub struct GeneratedKey {
    pub keystore: Keystore,
    pub root: Hash32,
    pub fingerprint_sha256: String,
}

/// Generates a fresh CSPRNG `master_seed` + `pk_seed`, builds the full XMSS tree
/// of height `height` (`2..=16`, default 12), and encrypts the seed into a
/// version-1 keystore.
pub fn keygen(height: u8, passphrase: &[u8]) -> Result<GeneratedKey, CliError> {
    validate_height(height)?;
    validate_passphrase(passphrase)?;
    let master = Wipe32(random_bytes::<SEED_LEN>()?);
    let pk_seed = random_bytes::<SEED_LEN>()?;
    let tree = XmssTree::new(master.0, pk_seed, height)?;
    let root = tree.root();
    drop(tree);
    let public = make_public_metadata(&root, &pk_seed, height)?;
    let fingerprint = public.fingerprint_sha256.clone();
    let keystore = build_keystore(&master.0, public, passphrase)?;
    Ok(GeneratedKey {
        keystore,
        root,
        fingerprint_sha256: fingerprint,
    })
}

// ============================================================================
// Slot tracker conversion, inspect, rotate-check
// ============================================================================

pub fn slots_to_tracker(public: &PublicMetadata) -> Result<DeviceSlotTracker, CliError> {
    validate_public(public)?;
    let mut tracker = DeviceSlotTracker::new(public.height)?;
    for (i, s) in public.slots.iter().enumerate() {
        let bitmap = parse_bitmap(&s.bitmap)?;
        tracker.slots[i] = SlotState {
            next_leaf: s.next_leaf as u16,
            bitmap,
        };
    }
    Ok(tracker)
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectSlot {
    pub slot: u8,
    pub capacity: u32,
    pub used: u32,
    pub remaining: u32,
    pub next_leaf: u32,
    pub next_leaf_index: Option<u32>,
    pub first_leaf: u32,
    pub last_leaf: u32,
    pub bitmap: String,
    pub exhausted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectOutput {
    pub format: String,
    pub version: u32,
    pub scheme: String,
    pub root_hex: String,
    pub pk_seed_hex: String,
    pub height: u8,
    pub leaf_count: u32,
    pub slot_capacity: u32,
    pub fingerprint_sha256: String,
    pub total_remaining: u64,
    pub slots: Vec<InspectSlot>,
}

/// Displays public metadata and per-slot remaining leaf counts WITHOUT the
/// passphrase and without ever decrypting `master_seed`.
pub fn inspect_keystore(path: &Path) -> Result<InspectOutput, CliError> {
    let public = load_keystore_public(path)?;
    let capacity = public.slot_capacity;
    let mut slots = Vec::with_capacity(SLOT_COUNT);
    let mut total_remaining = 0u64;
    for s in &public.slots {
        let used = s.next_leaf;
        let remaining = capacity.saturating_sub(used);
        let first_leaf = s.slot as u32 * capacity;
        let last_leaf = first_leaf + capacity.saturating_sub(1);
        let next_leaf_index = if remaining > 0 {
            Some(first_leaf + used)
        } else {
            None
        };
        total_remaining += remaining as u64;
        slots.push(InspectSlot {
            slot: s.slot,
            capacity,
            used,
            remaining,
            next_leaf: used,
            next_leaf_index,
            first_leaf,
            last_leaf,
            bitmap: format_bitmap(parse_bitmap(&s.bitmap)?),
            exhausted: remaining == 0,
        });
    }
    Ok(InspectOutput {
        format: KEYSTORE_FORMAT.to_string(),
        version: KEYSTORE_VERSION,
        scheme: public.scheme,
        root_hex: public.root_hex,
        pk_seed_hex: public.pk_seed_hex,
        height: public.height,
        leaf_count: public.leaf_count,
        slot_capacity: public.slot_capacity,
        fingerprint_sha256: public.fingerprint_sha256,
        total_remaining,
        slots,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RotateSlot {
    pub slot: u8,
    pub capacity: u32,
    pub used: u32,
    pub remaining: u32,
    pub remaining_percent: f64,
    pub needs_rotation: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RotateCheckOutput {
    pub rotation_needed: bool,
    pub threshold_percent: f64,
    pub height: u8,
    pub slot_capacity: u32,
    pub slots: Vec<RotateSlot>,
    pub triggering_slots: Vec<u8>,
}

/// Rotation is needed if ANY slot's remaining budget is
/// `<= threshold_percent` of that slot's capacity (default 10%).
pub fn rotate_check(path: &Path, threshold_percent: f64) -> Result<RotateCheckOutput, CliError> {
    if !threshold_percent.is_finite() || !(0.0..=100.0).contains(&threshold_percent) {
        return Err(CliError::invalid(
            "rotation threshold must be a finite percentage in 0..=100",
        ));
    }
    let public = load_keystore_public(path)?;
    let capacity = public.slot_capacity;
    let mut slots = Vec::with_capacity(SLOT_COUNT);
    let mut triggering = Vec::new();
    for s in &public.slots {
        let used = s.next_leaf;
        let remaining = capacity.saturating_sub(used);
        let remaining_percent = (remaining as f64) * 100.0 / (capacity as f64);
        let needs_rotation =
            (remaining as f64) * 100.0 <= threshold_percent * (capacity as f64);
        if needs_rotation {
            triggering.push(s.slot);
        }
        slots.push(RotateSlot {
            slot: s.slot,
            capacity,
            used,
            remaining,
            remaining_percent,
            needs_rotation,
        });
    }
    Ok(RotateCheckOutput {
        rotation_needed: !triggering.is_empty(),
        threshold_percent,
        height: public.height,
        slot_capacity: capacity,
        slots,
        triggering_slots: triggering,
    })
}

// ============================================================================
// Offline sign (reserve/commit BEFORE emitting signature) and verify
// ============================================================================

pub struct Reservation {
    pub leaf_idx: u32,
    pub slot: u8,
    pub slot_offset: u32,
    pub updated_public: PublicMetadata,
    pub master_seed: SecretSeed,
}

/// Reserves the next sequential unused leaf in the requested slot (or validates
/// an explicit `--leaf`), atomically commits the updated monotonic slot state
/// and re-encrypted keystore to disk under an exclusive lock, and ONLY THEN
/// returns the decrypted seed for offline signature generation.
///
/// The NIST SP 800-208 / RFC 8391 stateful safety rule requires the state
/// commit to be durable before a signature is emitted. If signing fails after
/// this point, the leaf remains consumed (never reused).
pub fn reserve_leaf(
    keystore_path: &Path,
    slot_arg: Option<u8>,
    requested_leaf: Option<u32>,
    passphrase: &[u8],
) -> Result<Reservation, CliError> {
    if slot_arg.is_none() && requested_leaf.is_none() {
        return Err(CliError::invalid(
            "either --slot (0..=3) or --leaf <index> is required",
        ));
    }
    if let Some(s) = slot_arg {
        if s as usize >= SLOT_COUNT {
            return Err(CliError::invalid(format!(
                "slot must be in 0..={}, got {s}",
                SLOT_COUNT - 1
            )));
        }
    }
    let _lock = KeystoreLock::acquire(keystore_path)?;
    let ks = load_keystore(keystore_path)?;
    let master_seed = decrypt_master_seed(&ks, passphrase)?;
    let height = ks.public.height;
    let capacity = 1u32 << (height - 2);
    let mut tracker = slots_to_tracker(&ks.public)?;

    let (slot_idx, requested_offset) = match requested_leaf {
        Some(leaf) => {
            let (derived_slot, derived_offset) = leaf_slot_and_offset(leaf, height)?;
            if let Some(requested_slot) = slot_arg {
                if requested_slot as usize != derived_slot {
                    return Err(CliError::invalid(format!(
                        "leaf {leaf} belongs to slot {derived_slot}, not requested slot {requested_slot}"
                    )));
                }
            }
            (derived_slot, derived_offset as u32)
        }
        None => {
            let s = slot_arg.expect("validated above") as usize;
            (s, tracker.slots[s].next_leaf as u32)
        }
    };
    let leaf_idx = (slot_idx as u32) << (height - 2) | requested_offset;
    let next_leaf = tracker.slots[slot_idx].next_leaf as u32;

    if next_leaf >= capacity {
        if requested_leaf.is_some() && requested_offset < next_leaf {
            let back = next_leaf - 1 - requested_offset;
            let state = tracker.slots[slot_idx];
            if back >= 64 || (state.bitmap & (1u64 << back)) != 0 {
                return Err(CliError::invalid(format!(
                    "leaf reuse refused: leaf {leaf_idx} (slot {slot_idx} offset {requested_offset}) was already consumed"
                )));
            }
        }
        return Err(CliError::invalid(format!(
            "slot {slot_idx} is exhausted: {next_leaf}/{capacity} leaves consumed"
        )));
    }
    // Apply the spec's atomic SlotState transition. With `--slot` this always
    // reserves the next unused leaf (`offset == next_leaf`). With explicit
    // `--leaf`, reused leaves are rejected by SlotState (`LeafReused`) and
    // forward/back-window allocations follow spec §4.
    if let Err(e) = tracker.accept_leaf(leaf_idx) {
        return match e {
            PqError::LeafReused(_) => Err(CliError::invalid(format!(
                "leaf reuse refused: leaf {leaf_idx} (slot {slot_idx} offset {requested_offset}) was already consumed"
            ))),
            other => Err(CliError::from(other)),
        };
    }
    let reserved_offset = requested_offset;

    let mut updated_public = ks.public.clone();
    for (i, s) in updated_public.slots.iter_mut().enumerate() {
        s.next_leaf = tracker.slots[i].next_leaf as u32;
        s.bitmap = format_bitmap(tracker.slots[i].bitmap);
    }
    let seed_copy = Wipe32(master_seed.to_hash32());
    let new_ks = build_keystore(&seed_copy.0, updated_public.clone(), passphrase)?;
    // Durable state commit happens here, BEFORE any signature is produced/emitted.
    write_keystore_atomic(keystore_path, &new_ks)?;
    drop(_lock);
    Ok(Reservation {
        leaf_idx,
        slot: slot_idx as u8,
        slot_offset: reserved_offset,
        updated_public,
        master_seed,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureJson {
    #[serde(default = "default_signature_format")]
    pub format: String,
    #[serde(default = "default_signature_version")]
    pub version: u32,
    #[serde(default = "default_signature_scheme")]
    pub scheme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk_seed_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_offset: Option<u32>,
    pub leaf_idx: u32,
    pub counter: u32,
    #[serde(default)]
    pub valid_until: u32,
    pub msg_hash: String,
    pub chains: Vec<String>,
    pub auth_path: Vec<String>,
}

fn default_signature_format() -> String {
    "aegis-pq-signature".to_string()
}
fn default_signature_version() -> u32 {
    1
}
fn default_signature_scheme() -> String {
    SCHEME.to_string()
}

pub struct SignedOutput {
    pub signature: SignatureJson,
    pub slot: u8,
    pub slot_offset: u32,
    pub updated_public: PublicMetadata,
}

/// Message fields that bind a WOTS signature via `compute_msg_hash`.
#[derive(Debug, Clone)]
pub struct MessageFields {
    pub workchain: i8,
    pub contract_addr: Hash32,
    pub network_id: i32,
    pub valid_until: u32,
    pub payload_hash: Hash32,
}

fn sign_reserved(
    reservation: Reservation,
    valid_until: u32,
    msg_hash: &Hash32,
) -> Result<SignedOutput, CliError> {
    let (root, pk_seed) = validate_public(&reservation.updated_public)?;
    let height = reservation.updated_public.height;
    let seed_copy = Wipe32(reservation.master_seed.to_hash32());
    let tree = XmssTree::new(seed_copy.0, pk_seed, height)?;
    if tree.root() != root {
        return Err(CliError::keystore(
            "keystore public root does not match the tree derived from master_seed",
        ));
    }
    let wots_sig = tree.sign(reservation.leaf_idx, valid_until, msg_hash)?;
    if !tree.verify(&wots_sig, msg_hash) {
        return Err(CliError::crypto(
            "internal error: generated signature failed self-verification",
        ));
    }
    drop(tree);
    let signature = SignatureJson {
        format: default_signature_format(),
        version: default_signature_version(),
        scheme: default_signature_scheme(),
        root_hex: Some(hex::encode(root)),
        pk_seed_hex: Some(hex::encode(pk_seed)),
        height: Some(height),
        slot: Some(reservation.slot),
        slot_offset: Some(reservation.slot_offset),
        leaf_idx: wots_sig.leaf_idx,
        counter: wots_sig.counter,
        valid_until: wots_sig.valid_until,
        msg_hash: hex::encode(msg_hash),
        chains: wots_sig.chains.iter().map(hex::encode).collect(),
        auth_path: wots_sig.auth_path.iter().map(hex::encode).collect(),
    };
    Ok(SignedOutput {
        signature,
        slot: reservation.slot,
        slot_offset: reservation.slot_offset,
        updated_public: reservation.updated_public,
    })
}

/// Rejects zero or non-future `valid_until` timestamps before any stateful
/// leaf reservation occurs. The comparison is done in `u64` so u32/unix-time
/// width differences cannot wrap.
pub fn validate_valid_until_future(valid_until: u32) -> Result<(), CliError> {
    if valid_until == 0 {
        return Err(CliError::invalid(
            "--valid-until must be > 0 and in the future (got 0)",
        ));
    }
    let now = cosign::now_unix_secs()?;
    if u64::from(valid_until) <= now {
        return Err(CliError::invalid(format!(
            "--valid-until {valid_until} is expired: must be greater than current Unix time {now}"
        )));
    }
    Ok(())
}

/// Reserves + durably commits the next leaf, then signs a precomputed
/// `msg_hash` offline with `WOTS+C-256-Fast` using the committed leaf index.
pub fn sign_and_commit(
    keystore_path: &Path,
    slot_arg: Option<u8>,
    requested_leaf: Option<u32>,
    passphrase: &[u8],
    valid_until: u32,
    msg_hash: &Hash32,
) -> Result<SignedOutput, CliError> {
    validate_valid_until_future(valid_until)?;
    let reservation = reserve_leaf(keystore_path, slot_arg, requested_leaf, passphrase)?;
    sign_reserved(reservation, valid_until, msg_hash)
}

/// Reserves + durably commits the next leaf, computes
/// `msg_hash = compute_msg_hash(..., committed_leaf_idx, ...)`, then signs
/// offline. The committed leaf index is bound into the message hash.
pub fn sign_with_message_fields(
    keystore_path: &Path,
    slot_arg: Option<u8>,
    requested_leaf: Option<u32>,
    passphrase: &[u8],
    fields: &MessageFields,
) -> Result<SignedOutput, CliError> {
    validate_valid_until_future(fields.valid_until)?;
    let reservation = reserve_leaf(keystore_path, slot_arg, requested_leaf, passphrase)?;
    let msg_hash = compute_msg_hash(
        fields.workchain,
        &fields.contract_addr,
        fields.network_id,
        reservation.leaf_idx,
        fields.valid_until,
        &fields.payload_hash,
    );
    sign_reserved(reservation, fields.valid_until, &msg_hash)
}

pub fn build_msg_hash(
    workchain: i8,
    contract_addr: &Hash32,
    network_id: i32,
    leaf_idx: u32,
    valid_until: u32,
    payload_hash: &Hash32,
) -> Hash32 {
    compute_msg_hash(
        workchain,
        contract_addr,
        network_id,
        leaf_idx,
        valid_until,
        payload_hash,
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyOutcome {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub leaf_idx: u32,
    pub counter: u32,
    pub msg_hash: String,
    pub root_hex: String,
    pub pk_seed_hex: String,
    pub height: u8,
}

/// Offline verification of a signature JSON against explicit public parameters.
/// Embedded public fields in the signature (if present) must match the supplied
/// parameters or the result is `valid: false`.
pub fn verify_signature_json(
    sig_json: &SignatureJson,
    root: &Hash32,
    pk_seed: &Hash32,
    height: u8,
    msg_hash_override: Option<&Hash32>,
) -> Result<VerifyOutcome, CliError> {
    let root_hex = hex::encode(root);
    let pk_seed_hex = hex::encode(pk_seed);
    let embedded_msg_hash = parse_hash32(&sig_json.msg_hash, "signature.msg_hash")?;
    let outcome_invalid = |reason: String, msg_hash: &Hash32| VerifyOutcome {
        valid: false,
        reason: Some(reason),
        leaf_idx: sig_json.leaf_idx,
        counter: sig_json.counter,
        msg_hash: hex::encode(msg_hash),
        root_hex: root_hex.clone(),
        pk_seed_hex: pk_seed_hex.clone(),
        height,
    };
    if let Some(over) = msg_hash_override {
        if embedded_msg_hash != *over {
            return Ok(outcome_invalid(
                "signature embedded msg_hash does not match supplied message hash".to_string(),
                over,
            ));
        }
    }
    let msg_hash_bytes = if let Some(over) = msg_hash_override {
        *over
    } else {
        embedded_msg_hash
    };
    if sig_json.format != default_signature_format() {
        return Ok(outcome_invalid(
            format!("unexpected signature format {:?}", sig_json.format),
            &msg_hash_bytes,
        ));
    }
    if sig_json.version != 1 {
        return Ok(outcome_invalid(
            format!("unexpected signature version {}", sig_json.version),
            &msg_hash_bytes,
        ));
    }
    if sig_json.scheme != SCHEME {
        return Ok(outcome_invalid(
            format!("unexpected signature scheme {:?}", sig_json.scheme),
            &msg_hash_bytes,
        ));
    }
    if !(MIN_HEIGHT..=MAX_HEIGHT).contains(&height) {
        return Err(CliError::invalid(format!(
            "height must be in {MIN_HEIGHT}..={MAX_HEIGHT}"
        )));
    }
    if let Some(embedded_root) = &sig_json.root_hex {
        match parse_hash32(embedded_root, "signature.root_hex") {
            Ok(r) if r == *root => {}
            _ => {
                return Ok(outcome_invalid(
                    "signature embedded root_hex does not match supplied root".to_string(),
                    &msg_hash_bytes,
                ))
            }
        }
    }
    if let Some(embedded_pk) = &sig_json.pk_seed_hex {
        match parse_hash32(embedded_pk, "signature.pk_seed_hex") {
            Ok(p) if p == *pk_seed => {}
            _ => {
                return Ok(outcome_invalid(
                    "signature embedded pk_seed_hex does not match supplied pk_seed".to_string(),
                    &msg_hash_bytes,
                ))
            }
        }
    }
    if let Some(embedded_height) = sig_json.height {
        if embedded_height != height {
            return Ok(outcome_invalid(
                format!(
                    "signature embedded height {embedded_height} does not match supplied height {height}"
                ),
                &msg_hash_bytes,
            ));
        }
    }
    if sig_json.chains.len() != WOTS_L {
        return Ok(outcome_invalid(
            format!(
                "signature has {} chains, expected {WOTS_L}",
                sig_json.chains.len()
            ),
            &msg_hash_bytes,
        ));
    }
    let mut chains = Vec::with_capacity(WOTS_L);
    for (i, c) in sig_json.chains.iter().enumerate() {
        match parse_hash32(c, &format!("signature.chains[{i}]")) {
            Ok(h) => chains.push(h),
            Err(e) => return Err(CliError::invalid(format!("malformed signature chain {i}: {e}"))),
        }
    }
    let mut auth_path = Vec::with_capacity(sig_json.auth_path.len());
    for (i, a) in sig_json.auth_path.iter().enumerate() {
        match parse_hash32(a, &format!("signature.auth_path[{i}]")) {
            Ok(h) => auth_path.push(h),
            Err(e) => {
                return Err(CliError::invalid(format!(
                    "malformed signature auth_path[{i}]: {e}"
                )))
            }
        }
    }
    let wots_sig = WotsSignature {
        leaf_idx: sig_json.leaf_idx,
        valid_until: sig_json.valid_until,
        counter: sig_json.counter,
        chains,
        auth_path,
    };
    let valid = verify_with_height(&wots_sig, &msg_hash_bytes, pk_seed, root, height);
    let reason = if valid {
        None
    } else {
        Some("signature failed WOTS+C-256-Fast / XMSS verification".to_string())
    };
    Ok(VerifyOutcome {
        valid,
        reason,
        leaf_idx: sig_json.leaf_idx,
        counter: sig_json.counter,
        msg_hash: hex::encode(msg_hash_bytes),
        root_hex,
        pk_seed_hex,
        height,
    })
}

/// Verifies a signature against explicit message fields, enforcing that the
/// signature JSON's embedded `valid_until` and `msg_hash` match the supplied
/// fields before performing WOTS+C verification.
pub fn verify_signature_json_with_fields(
    sig_json: &SignatureJson,
    root: &Hash32,
    pk_seed: &Hash32,
    height: u8,
    fields: &MessageFields,
) -> Result<VerifyOutcome, CliError> {
    let computed_msg_hash = build_msg_hash(
        fields.workchain,
        &fields.contract_addr,
        fields.network_id,
        sig_json.leaf_idx,
        fields.valid_until,
        &fields.payload_hash,
    );
    if sig_json.valid_until != fields.valid_until {
        return Ok(VerifyOutcome {
            valid: false,
            reason: Some(format!(
                "signature embedded valid_until {} does not match supplied valid-until {}",
                sig_json.valid_until, fields.valid_until
            )),
            leaf_idx: sig_json.leaf_idx,
            counter: sig_json.counter,
            msg_hash: hex::encode(computed_msg_hash),
            root_hex: hex::encode(root),
            pk_seed_hex: hex::encode(pk_seed),
            height,
        });
    }
    verify_signature_json(
        sig_json,
        root,
        pk_seed,
        height,
        Some(&computed_msg_hash),
    )
}

// ============================================================================
// Air-gapped ceremony (Oracle Quorum k-of-n / Guardian Timelock)
// ============================================================================

pub const ATTESTATION_FORMAT: &str = "aegis-pq-attestation";
pub const MANIFEST_FORMAT: &str = "aegis-pq-deployment-manifest";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Attestation {
    #[serde(default = "default_attestation_format")]
    pub format: String,
    #[serde(default = "default_attestation_version")]
    pub version: u32,
    pub signer_id: String,
    pub role: String,
    pub height: u8,
    pub root_hex: String,
    pub pk_seed_hex: String,
    pub fingerprint_sha256: String,
}

fn default_attestation_format() -> String {
    ATTESTATION_FORMAT.to_string()
}
fn default_attestation_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestSigner {
    pub signer_id: String,
    pub role: String,
    pub height: u8,
    pub root_hex: String,
    pub pk_seed_hex: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeploymentManifest {
    pub format: String,
    pub version: u32,
    pub scheme: String,
    pub role: String,
    pub threshold: u32,
    pub total_signers: usize,
    pub height: u8,
    pub signers: Vec<ManifestSigner>,
    pub checksum_sha256: String,
}

pub fn normalize_role(role: &str) -> Result<String, CliError> {
    let r = role.trim().to_ascii_lowercase();
    match r.as_str() {
        "oracle" | "guardian" => Ok(r),
        _ => Err(CliError::invalid(format!(
            "role must be 'oracle' or 'guardian', got {role:?}"
        ))),
    }
}

pub fn validate_signer_id(signer_id: &str) -> Result<String, CliError> {
    let s = signer_id.trim();
    if s.is_empty() {
        return Err(CliError::invalid("signer_id must not be empty"));
    }
    if s.len() > 128 {
        return Err(CliError::invalid("signer_id must be <= 128 bytes"));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
    {
        return Err(CliError::invalid(
            "signer_id may contain only ASCII alphanumerics and _ - . @",
        ));
    }
    Ok(s.to_string())
}

pub fn build_attestation(
    signer_id: &str,
    role: &str,
    root: &Hash32,
    pk_seed: &Hash32,
    height: u8,
) -> Result<Attestation, CliError> {
    validate_height(height)?;
    let signer_id = validate_signer_id(signer_id)?;
    let role = normalize_role(role)?;
    Ok(Attestation {
        format: ATTESTATION_FORMAT.to_string(),
        version: 1,
        signer_id,
        role,
        height,
        root_hex: hex::encode(root),
        pk_seed_hex: hex::encode(pk_seed),
        fingerprint_sha256: fingerprint_sha256(root, pk_seed, height),
    })
}

pub fn validate_attestation(att: &Attestation) -> Result<Attestation, CliError> {
    if att.format != ATTESTATION_FORMAT {
        return Err(CliError::invalid(format!(
            "unsupported attestation format {:?}",
            att.format
        )));
    }
    if att.version != 1 {
        return Err(CliError::invalid(format!(
            "unsupported attestation version {}",
            att.version
        )));
    }
    validate_height(att.height)?;
    let signer_id = validate_signer_id(&att.signer_id)?;
    let role = normalize_role(&att.role)?;
    let root = parse_hash32(&att.root_hex, "attestation.root_hex")?;
    let pk_seed = parse_hash32(&att.pk_seed_hex, "attestation.pk_seed_hex")?;
    let expected_fp = fingerprint_sha256(&root, &pk_seed, att.height);
    if att.fingerprint_sha256.to_ascii_lowercase() != expected_fp {
        return Err(CliError::invalid(format!(
            "attestation for signer {:?} has fingerprint_sha256 mismatch",
            att.signer_id
        )));
    }
    Ok(Attestation {
        format: ATTESTATION_FORMAT.to_string(),
        version: 1,
        signer_id,
        role,
        height: att.height,
        root_hex: hex::encode(root),
        pk_seed_hex: hex::encode(pk_seed),
        fingerprint_sha256: expected_fp,
    })
}

pub fn load_attestation(path: &Path) -> Result<Attestation, CliError> {
    let text = read_utf8_file_limited(path, MAX_JSON_INPUT_BYTES)?;
    let value = parse_strict_json_value(&text, "attestation")?;
    let att: Attestation = serde_json::from_value(value)?;
    validate_attestation(&att)
}

/// Canonical SHA-256 checksum over the compact JSON of the manifest body
/// (all fields except `checksum_sha256`). Signers are sorted by `signer_id`.
pub fn manifest_checksum(manifest: &DeploymentManifest) -> String {
    #[derive(Serialize)]
    struct ManifestBody<'a> {
        format: &'a str,
        version: u32,
        scheme: &'a str,
        role: &'a str,
        threshold: u32,
        total_signers: usize,
        height: u8,
        signers: &'a [ManifestSigner],
    }
    let body = ManifestBody {
        format: &manifest.format,
        version: manifest.version,
        scheme: &manifest.scheme,
        role: &manifest.role,
        threshold: manifest.threshold,
        total_signers: manifest.total_signers,
        height: manifest.height,
        signers: &manifest.signers,
    };
    let canonical = serde_json::to_vec(&body).expect("manifest body serialization is infallible");
    let mut h = Sha256::new();
    h.update(&canonical);
    hex::encode(h.finalize())
}

pub fn verify_manifest_checksum(manifest: &DeploymentManifest) -> bool {
    manifest.checksum_sha256 == manifest_checksum(manifest)
}

/// Combines `n` public-only signer attestations into a deterministic Deployment
/// Manifest for a `k`-of-`n` Oracle Quorum or Guardian Timelock ceremony.
pub fn combine_attestations(
    attestation_paths: &[PathBuf],
    threshold: u32,
    expected_role: Option<&str>,
) -> Result<DeploymentManifest, CliError> {
    if attestation_paths.is_empty() {
        return Err(CliError::invalid("at least 1 attestation is required"));
    }
    if attestation_paths.len() > MAX_CEREMONY_SIGNERS {
        return Err(CliError::invalid(format!(
            "at most {MAX_CEREMONY_SIGNERS} signers are allowed, got {}",
            attestation_paths.len()
        )));
    }
    if threshold < 1 || threshold as usize > attestation_paths.len() {
        return Err(CliError::invalid(format!(
            "threshold k must satisfy 1 <= k <= n; got k={threshold}, n={}",
            attestation_paths.len()
        )));
    }
    let expected_role = match expected_role {
        Some(r) => Some(normalize_role(r)?),
        None => None,
    };
    let mut attestations = Vec::with_capacity(attestation_paths.len());
    for path in attestation_paths {
        attestations.push(load_attestation(path)?);
    }
    let role = attestations[0].role.clone();
    let height = attestations[0].height;
    let mut seen_ids = HashSet::new();
    let mut seen_roots = HashSet::new();
    let mut seen_pk_seeds = HashSet::new();
    for att in &attestations {
        if let Some(exp) = &expected_role {
            if &att.role != exp {
                return Err(CliError::invalid(format!(
                    "attestation {:?} has role {:?}, expected {exp:?}",
                    att.signer_id, att.role
                )));
            }
        }
        if att.role != role {
            return Err(CliError::invalid(format!(
                "mixed roles in ceremony: {:?} has {:?}, expected {:?}",
                att.signer_id, att.role, role
            )));
        }
        if att.height != height {
            return Err(CliError::invalid(format!(
                "mixed heights in ceremony: {:?} has {}, expected {}",
                att.signer_id, att.height, height
            )));
        }
        if !seen_ids.insert(att.signer_id.clone()) {
            return Err(CliError::invalid(format!(
                "duplicate signer_id {:?}",
                att.signer_id
            )));
        }
        if !seen_roots.insert(att.root_hex.clone()) {
            return Err(CliError::invalid(format!(
                "duplicate root_hex {} in ceremony",
                att.root_hex
            )));
        }
        if !seen_pk_seeds.insert(att.pk_seed_hex.clone()) {
            return Err(CliError::invalid(format!(
                "duplicate pk_seed_hex {} in ceremony",
                att.pk_seed_hex
            )));
        }
    }
    let n = attestation_paths.len();
    if n >= 2 && threshold < 2 {
        return Err(CliError::invalid(format!(
            "weak 1-of-{n} quorum rejected: threshold k must be >= 2 when n >= 2 (got k={threshold}, n={n})"
        )));
    }
    attestations.sort_by(|a, b| a.signer_id.cmp(&b.signer_id));
    let signers: Vec<ManifestSigner> = attestations
        .into_iter()
        .map(|a| ManifestSigner {
            signer_id: a.signer_id,
            role: a.role,
            height: a.height,
            root_hex: a.root_hex,
            pk_seed_hex: a.pk_seed_hex,
            fingerprint_sha256: a.fingerprint_sha256,
        })
        .collect();
    let mut manifest = DeploymentManifest {
        format: MANIFEST_FORMAT.to_string(),
        version: 1,
        scheme: SCHEME.to_string(),
        role,
        threshold,
        total_signers: signers.len(),
        height,
        signers,
        checksum_sha256: String::new(),
    };
    manifest.checksum_sha256 = manifest_checksum(&manifest);
    Ok(manifest)
}

// ============================================================================
// Oracle Epoch Merkle tree CLI support
// ============================================================================

pub const ORACLE_TREE_FORMAT: &str = "aegis-pq-oracle-merkle";

pub mod u128_serde {
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(value: &u128, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<u128, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct U128Visitor;
        impl<'de> serde::de::Visitor<'de> for U128Visitor {
            type Value = u128;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-negative decimal string, 0x-hex string, or integer for u128")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<u128, E> {
                let s = v.trim();
                if let Some(hexpart) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u128::from_str_radix(hexpart, 16).map_err(E::custom)
                } else {
                    s.parse::<u128>().map_err(E::custom)
                }
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<u128, E> {
                Ok(v as u128)
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<u128, E> {
                if v < 0 {
                    Err(E::custom("negative value for u128"))
                } else {
                    Ok(v as u128)
                }
            }
            fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<u128, E> {
                Ok(v)
            }
        }
        deserializer.deserialize_any(U128Visitor)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedInput {
    pub feed_id: u16,
    #[serde(with = "u128_serde")]
    pub price_wad: u128,
    #[serde(with = "u128_serde")]
    pub sigma_wad: u128,
    pub sample_ts: u32,
}

impl FeedInput {
    pub fn to_oracle_leaf(&self) -> OraclePriceLeaf {
        OraclePriceLeaf {
            feed_id: self.feed_id,
            price_wad: self.price_wad,
            sigma_wad: self.sigma_wad,
            sample_ts: self.sample_ts,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OracleProofStepJson {
    pub is_right: bool,
    pub sibling_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OracleProofJson {
    pub feed_id: u16,
    #[serde(with = "u128_serde")]
    pub price_wad: u128,
    #[serde(with = "u128_serde")]
    pub sigma_wad: u128,
    pub sample_ts: u32,
    pub leaf_hash_hex: String,
    pub steps: Vec<OracleProofStepJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleTreeOutput {
    pub format: String,
    pub version: u32,
    pub leaf_count: usize,
    pub padded_leaf_count: usize,
    pub root_hex: String,
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub epoch_payload_hash_hex: String,
    pub proofs: Vec<OracleProofJson>,
}

/// Accepts either a top-level JSON array of feed objects or an object with
/// `"feeds"` / `"leaves"` array. u128 fields accept decimal strings or numbers.
pub fn parse_feeds_json(text: &str) -> Result<Vec<FeedInput>, CliError> {
    let value = parse_strict_json_value(text, "feed JSON")?;
    let arr = if let Some(a) = value.as_array() {
        a.clone()
    } else if let Some(obj) = value.as_object() {
        let aliased = checked_alias_field(obj, &["feeds", "leaves"], "feed JSON")?;
        match aliased.and_then(|v| v.as_array()) {
            Some(a) => a.clone(),
            None => {
                return Err(CliError::invalid(
                    "feed JSON must be an array or an object with a 'feeds' or 'leaves' array",
                ));
            }
        }
    } else {
        return Err(CliError::invalid(
            "feed JSON must be an array or an object with a 'feeds' or 'leaves' array",
        ));
    };
    let mut feeds = Vec::with_capacity(arr.len());
    for (i, item) in arr.into_iter().enumerate() {
        if let Some(obj) = item.as_object() {
            let label = format!("feed[{i}]");
            for (camel, snake) in [
                ("feedId", "feed_id"),
                ("priceWad", "price_wad"),
                ("sigmaWad", "sigma_wad"),
                ("sampleTs", "sample_ts"),
            ] {
                let _ = checked_alias_field(obj, &[camel, snake], &label)?;
            }
        }
        let feed: FeedInput = serde_json::from_value(item)
            .map_err(|e| CliError::invalid(format!("invalid feed[{i}]: {e}")))?;
        feeds.push(feed);
    }
    Ok(feeds)
}

pub fn load_feeds_file(path: &Path) -> Result<Vec<FeedInput>, CliError> {
    let text = read_utf8_file_limited(path, MAX_JSON_INPUT_BYTES)?;
    parse_feeds_json(&text)
}

pub fn build_oracle_tree(
    feeds: &[FeedInput],
    epoch_id: u64,
    epoch_ts: u32,
) -> Result<OracleTreeOutput, CliError> {
    if feeds.is_empty() {
        return Err(CliError::invalid("OracleMerkleTree requires >= 1 feed"));
    }
    let leaves: Vec<OraclePriceLeaf> = feeds.iter().map(FeedInput::to_oracle_leaf).collect();
    let tree = OracleMerkleTree::new(&leaves)?;
    let root = tree.root();
    let padded = feeds
        .len()
        .checked_next_power_of_two()
        .ok_or_else(|| CliError::invalid("too many feed leaves for Oracle Merkle tree"))?;
    let epoch_payload = hash_oracle_epoch_payload(epoch_id, epoch_ts, &root);
    let mut proofs = Vec::with_capacity(feeds.len());
    for feed in feeds {
        let proof = tree.proof_for_feed(feed.feed_id)?;
        let leaf_hash = hash_oracle_leaf(&feed.to_oracle_leaf());
        proofs.push(OracleProofJson {
            feed_id: proof.feed_id,
            price_wad: proof.price_wad,
            sigma_wad: proof.sigma_wad,
            sample_ts: proof.sample_ts,
            leaf_hash_hex: hex::encode(leaf_hash),
            steps: proof
                .steps
                .into_iter()
                .map(|s| OracleProofStepJson {
                    is_right: s.is_right,
                    sibling_hex: hex::encode(s.sibling),
                })
                .collect(),
        });
    }
    Ok(OracleTreeOutput {
        format: ORACLE_TREE_FORMAT.to_string(),
        version: 1,
        leaf_count: feeds.len(),
        padded_leaf_count: padded,
        root_hex: hex::encode(root),
        epoch_id,
        epoch_ts,
        epoch_payload_hash_hex: hex::encode(epoch_payload),
        proofs,
    })
}

pub fn load_oracle_tree_file(path: &Path) -> Result<OracleTreeOutput, CliError> {
    let text = read_utf8_file_limited(path, MAX_JSON_INPUT_BYTES)?;
    let value = parse_strict_json_value(&text, "oracle tree")?;
    let tree: OracleTreeOutput = serde_json::from_value(value)?;
    if tree.format != ORACLE_TREE_FORMAT {
        return Err(CliError::invalid(format!(
            "unsupported Oracle Merkle output format {:?}",
            tree.format
        )));
    }
    if tree.version != 1 {
        return Err(CliError::invalid(format!(
            "unsupported Oracle Merkle output version {}",
            tree.version
        )));
    }
    Ok(tree)
}

#[derive(Debug, Clone, Serialize)]
pub struct OracleVerifyOutcome {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub root_hex: String,
    pub verified_feed_ids: Vec<u16>,
    pub epoch_payload_hash_hex: String,
}

/// Verifies the Oracle Epoch Merkle tree output (root, epoch payload hash, and
/// either all per-feed proofs or a single `feed_filter` proof). If
/// `input_feeds` is supplied, the tree is rebuilt from those feeds and leaf
/// values + root parity are enforced.
pub fn verify_oracle_tree(
    tree: &OracleTreeOutput,
    input_feeds: Option<&[FeedInput]>,
    root_override: Option<&Hash32>,
    feed_filter: Option<u16>,
) -> Result<OracleVerifyOutcome, CliError> {
    let invalid = |reason: String, root_hex: String, payload_hex: String| OracleVerifyOutcome {
        valid: false,
        reason: Some(reason),
        root_hex,
        verified_feed_ids: Vec::new(),
        epoch_payload_hash_hex: payload_hex,
    };
    if tree.format != ORACLE_TREE_FORMAT {
        return Err(CliError::invalid(format!(
            "unsupported Oracle Merkle output format {:?}",
            tree.format
        )));
    }
    if tree.version != 1 {
        return Err(CliError::invalid(format!(
            "unsupported Oracle Merkle output version {}",
            tree.version
        )));
    }
    let root = match parse_hash32(&tree.root_hex, "oracle.root_hex") {
        Ok(r) => r,
        Err(e) => return Ok(invalid(format!("invalid root_hex: {e}"), tree.root_hex.clone(), tree.epoch_payload_hash_hex.clone())),
    };
    let root_hex = hex::encode(root);
    let computed_payload = hash_oracle_epoch_payload(tree.epoch_id, tree.epoch_ts, &root);
    let computed_payload_hex = hex::encode(computed_payload);
    if tree.epoch_payload_hash_hex.to_ascii_lowercase() != computed_payload_hex {
        return Ok(invalid(
            "epoch_payload_hash_hex does not match epoch_id/epoch_ts/root".to_string(),
            root_hex,
            computed_payload_hex,
        ));
    }
    if let Some(expected_root) = root_override {
        if expected_root != &root {
            return Ok(invalid(
                "root does not match supplied --root".to_string(),
                root_hex,
                computed_payload_hex,
            ));
        }
    }
    if tree.leaf_count == 0 {
        return Ok(invalid(
            "Oracle Merkle tree has zero leaves".to_string(),
            root_hex,
            computed_payload_hex,
        ));
    }
    if tree.leaf_count > MAX_ORACLE_TREE_LEAVES {
        return Ok(invalid(
            format!(
                "leaf_count {} exceeds maximum supported {MAX_ORACLE_TREE_LEAVES}",
                tree.leaf_count
            ),
            root_hex,
            computed_payload_hex,
        ));
    }
    if tree.proofs.len() != tree.leaf_count {
        return Ok(invalid(
            format!(
                "expected {} proofs, got {}",
                tree.leaf_count,
                tree.proofs.len()
            ),
            root_hex,
            computed_payload_hex,
        ));
    }
    let expected_padded = match tree.leaf_count.checked_next_power_of_two() {
        Some(padded) => padded,
        None => {
            return Ok(invalid(
                "leaf_count overflows padded leaf count calculation".to_string(),
                root_hex,
                computed_payload_hex,
            ));
        }
    };
    if tree.padded_leaf_count != expected_padded {
        return Ok(invalid(
            "padded_leaf_count is inconsistent with leaf_count".to_string(),
            root_hex,
            computed_payload_hex,
        ));
    }
    let expected_depth = expected_padded.trailing_zeros() as usize;
    let mut seen_feeds = HashSet::new();
    for p in &tree.proofs {
        if !seen_feeds.insert(p.feed_id) {
            return Ok(invalid(
                format!("duplicate proof for feed_id {}", p.feed_id),
                root_hex,
                computed_payload_hex,
            ));
        }
    }
    if let Some(feeds) = input_feeds {
        if feeds.len() != tree.leaf_count {
            return Ok(invalid(
                format!(
                    "input feed count {} does not match tree leaf_count {}",
                    feeds.len(),
                    tree.leaf_count
                ),
                root_hex,
                computed_payload_hex,
            ));
        }
        let leaves: Vec<OraclePriceLeaf> = feeds.iter().map(FeedInput::to_oracle_leaf).collect();
        match OracleMerkleTree::new(&leaves) {
            Ok(rebuild) => {
                if rebuild.root() != root {
                    return Ok(invalid(
                        "rebuilt tree root from --input feeds does not match root_hex".to_string(),
                        root_hex,
                        computed_payload_hex,
                    ));
                }
            }
            Err(e) => {
                return Ok(invalid(
                    format!("could not rebuild tree from --input feeds: {e}"),
                    root_hex,
                    computed_payload_hex,
                ))
            }
        }
        let input_map: BTreeMap<u16, &FeedInput> = feeds.iter().map(|f| (f.feed_id, f)).collect();
        for p in &tree.proofs {
            match input_map.get(&p.feed_id) {
                Some(input) => {
                    if input.price_wad != p.price_wad
                        || input.sigma_wad != p.sigma_wad
                        || input.sample_ts != p.sample_ts
                    {
                        return Ok(invalid(
                            format!(
                                "proof leaf values for feed {} do not match input feeds",
                                p.feed_id
                            ),
                            root_hex,
                            computed_payload_hex,
                        ));
                    }
                }
                None => {
                    return Ok(invalid(
                        format!("proof feed {} is missing from input feeds", p.feed_id),
                        root_hex,
                        computed_payload_hex,
                    ))
                }
            }
        }
    }
    let selected: Vec<&OracleProofJson> = match feed_filter {
        Some(id) => {
            let filtered: Vec<&OracleProofJson> = tree.proofs.iter().filter(|p| p.feed_id == id).collect();
            if filtered.is_empty() {
                return Ok(invalid(
                    format!("feed_id {id} not found in proofs"),
                    root_hex,
                    computed_payload_hex,
                ));
            }
            filtered
        }
        None => tree.proofs.iter().collect(),
    };
    let mut verified_feed_ids = Vec::with_capacity(selected.len());
    for p in selected {
        if p.steps.len() != expected_depth {
            return Ok(invalid(
                format!(
                    "proof for feed {} has {} steps, expected depth {}",
                    p.feed_id,
                    p.steps.len(),
                    expected_depth
                ),
                root_hex,
                computed_payload_hex,
            ));
        }
        let steps: Result<Vec<OracleMerkleStep>, CliError> = p
            .steps
            .iter()
            .map(|s| {
                Ok(OracleMerkleStep {
                    is_right: s.is_right,
                    sibling: parse_hash32(&s.sibling_hex, "oracle proof sibling_hex")?,
                })
            })
            .collect();
        let steps = match steps {
            Ok(s) => s,
            Err(e) => {
                return Ok(invalid(
                    format!("malformed proof steps for feed {}: {e}", p.feed_id),
                    root_hex,
                    computed_payload_hex,
                ))
            }
        };
        let proof = OracleProof {
            feed_id: p.feed_id,
            price_wad: p.price_wad,
            sigma_wad: p.sigma_wad,
            sample_ts: p.sample_ts,
            steps,
        };
        let leaf = OraclePriceLeaf {
            feed_id: p.feed_id,
            price_wad: p.price_wad,
            sigma_wad: p.sigma_wad,
            sample_ts: p.sample_ts,
        };
        let computed_leaf_hash = hex::encode(hash_oracle_leaf(&leaf));
        if !p.leaf_hash_hex.eq_ignore_ascii_case(&computed_leaf_hash) {
            return Ok(invalid(
                format!("leaf_hash_hex mismatch for feed {}", p.feed_id),
                root_hex,
                computed_payload_hex,
            ));
        }
        if !OracleMerkleTree::verify_proof(&proof, &root) {
            return Ok(invalid(
                format!("inclusion proof failed for feed {}", p.feed_id),
                root_hex,
                computed_payload_hex,
            ));
        }
        verified_feed_ids.push(p.feed_id);
    }
    Ok(OracleVerifyOutcome {
        valid: true,
        reason: None,
        root_hex,
        verified_feed_ids,
        epoch_payload_hash_hex: computed_payload_hex,
    })
}

/// Reads all bytes from a path or stdin when `path == "-"`.
pub fn read_input_bytes(path: &str) -> Result<Vec<u8>, CliError> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .lock()
            .take(MAX_JSON_INPUT_BYTES as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_JSON_INPUT_BYTES {
            zeroize_bytes(&mut buf);
            return Err(CliError::invalid(format!(
                "stdin input exceeds max size {MAX_JSON_INPUT_BYTES} bytes"
            )));
        }
        Ok(buf)
    } else {
        read_bounded_bytes(
            Path::new(path),
            MAX_JSON_INPUT_BYTES,
            "input file",
            false,
            false,
        )
    }
}

#[cfg(test)]
mod security_hardening_tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(unix)]
    fn make_private(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn symlink_keystore_lock_and_output_paths_are_refused() {
        let dir = tempdir().unwrap();
        let master = [0x11u8; 32];
        let pk = [0x22u8; 32];
        let ks = create_keystore_from_seeds(&master, &pk, 2, b"pass").unwrap();
        let real = dir.path().join("real.json");
        write_keystore_atomic(&real, &ks).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.path().join("link.json");
            symlink(&real, &link).unwrap();
            let err = load_keystore(&link).err().unwrap();
            assert!(err.to_string().contains("symlink"), "{err}");
            let victim = dir.path().join("victim");
            fs::write(&victim, b"untouched").unwrap();
            let vlink = dir.path().join("vlink");
            symlink(&victim, &vlink).unwrap();
            let err = write_keystore_atomic(&vlink, &ks).err().unwrap();
            assert!(err.to_string().contains("symlink"), "{err}");
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
            // Lock symlink refused.
            let lock_real = dir.path().join("lock-real");
            fs::write(&lock_real, b"x").unwrap();
            let lock_path = dir.path().join("ks.json");
            let lock_link = dir.path().join("ks.json.lock");
            symlink(&lock_real, &lock_link).unwrap();
            let err = KeystoreLock::acquire(&lock_path).err().unwrap();
            assert!(err.to_string().contains("symlink"), "{err}");
            // Passphrase file symlink refused.
            let p_real = dir.path().join("p-real");
            fs::write(&p_real, b"secret").unwrap();
            let p_link = dir.path().join("p-link");
            symlink(&p_real, &p_link).unwrap();
            let err = load_passphrase_file(&p_link).err().unwrap();
            assert!(err.to_string().contains("symlink"), "{err}");
        }
    }

    #[test]
    fn oversized_json_inputs_and_passphrase_files_are_rejected() {
        let dir = tempdir().unwrap();
        let big = dir.path().join("big.json");
        fs::write(&big, vec![b' '; MAX_JSON_INPUT_BYTES + 1]).unwrap();
        assert!(load_keystore(&big).is_err());
        assert!(load_attestation(&big).is_err());
        assert!(load_feeds_file(&big).is_err());
        assert!(load_oracle_tree_file(&big).is_err());
        assert!(read_input_bytes(big.to_str().unwrap()).is_err());
        let big_pass = dir.path().join("big.pass");
        fs::write(&big_pass, vec![b'x'; MAX_PASSPHRASE_BYTES + 1]).unwrap();
        #[cfg(unix)]
        make_private(&big_pass);
        let err = load_passphrase_file(&big_pass).err().unwrap();
        assert!(err.to_string().contains("exceeds max size"), "{err}");
        let ok_pass = dir.path().join("ok.pass");
        fs::write(&ok_pass, b"pw\r\n").unwrap();
        #[cfg(unix)]
        make_private(&ok_pass);
        assert_eq!(load_passphrase_file(&ok_pass).unwrap().as_bytes(), b"pw");
    }

    #[test]
    fn atomic_keystore_write_uses_0600_unique_temp_and_no_leftovers() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ks.json");
        let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], 2, b"pass").unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn zero_or_expired_valid_until_never_reserves_a_leaf() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ks.json");
        let ks = create_keystore_from_seeds(&[0x33u8; 32], &[0x44u8; 32], 3, b"pass").unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        let before = fs::read(&path).unwrap();
        let now_u32 = u32::try_from(crate::cosign::now_unix_secs().unwrap()).unwrap_or(u32::MAX);
        for valid_until in [0u32, now_u32] {
            let err = sign_and_commit(
                &path,
                Some(0),
                None,
                b"pass",
                valid_until,
                &[0x55u8; 32],
            )
            .err()
            .unwrap();
            assert!(
                err.to_string().contains("valid-until"),
                "unexpected error: {err}"
            );
            let fields = MessageFields {
                workchain: 0,
                contract_addr: [0x66u8; 32],
                network_id: -239,
                valid_until,
                payload_hash: [0x77u8; 32],
            };
            let err = sign_with_message_fields(&path, Some(0), None, b"pass", &fields)
                .err()
                .unwrap();
            assert!(
                err.to_string().contains("valid-until"),
                "unexpected error: {err}"
            );
            let after = load_keystore(&path).unwrap();
            assert_eq!(after.public.slots[0].next_leaf, 0);
            assert_eq!(fs::read(&path).unwrap(), before);
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_fifo_input_is_refused_nonblocking_and_regular_file_is_enforced() {
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("input.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo must succeed");
        // Opening a FIFO without O_NONBLOCK would block forever; these must
        // return promptly with a regular-file refusal.
        let err = load_keystore(&fifo).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        let err = load_passphrase_file(&fifo).err().unwrap();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        let err = read_utf8_file_limited(&fifo, MAX_JSON_INPUT_BYTES).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        let err =
            read_utf8_file_strict_limited(&fifo, MAX_JSON_INPUT_BYTES, "keystore").unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");

        // Strict readers refuse symlinks via O_NOFOLLOW/ELOOP before reading.
        let real = dir.path().join("real.json");
        fs::write(&real, b"{}").unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = load_keystore(&link).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        let err =
            read_utf8_file_strict_limited(&link, MAX_JSON_INPUT_BYTES, "keystore").unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_keystore_passphrase_lock_and_output_targets_are_refused() {
        let dir = tempdir().unwrap();
        let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], 2, b"pass").unwrap();

        // Keystore hardlink alias refused.
        let ks_real = dir.path().join("ks.json");
        write_keystore_atomic(&ks_real, &ks).unwrap();
        let ks_alias = dir.path().join("ks-alias.json");
        fs::hard_link(&ks_real, &ks_alias).unwrap();
        let err = load_keystore(&ks_alias).err().unwrap();
        assert!(err.to_string().contains("hardlink"), "{err}");
        let err = load_keystore(&ks_real).err().unwrap();
        assert!(err.to_string().contains("hardlink"), "{err}");

        // Passphrase hardlink alias refused.
        let p_real = dir.path().join("pass.txt");
        fs::write(&p_real, b"secret-pass").unwrap();
        make_private(&p_real);
        let p_alias = dir.path().join("pass-alias.txt");
        fs::hard_link(&p_real, &p_alias).unwrap();
        let err = load_passphrase_file(&p_alias).err().unwrap();
        assert!(err.to_string().contains("hardlink"), "{err}");

        // Lock hardlink refused.
        let lock_source = dir.path().join("lock-source");
        fs::write(&lock_source, b"").unwrap();
        let lock_path = dir.path().join("ks2.json.lock");
        fs::hard_link(&lock_source, &lock_path).unwrap();
        let err = KeystoreLock::acquire(&dir.path().join("ks2.json"))
            .err()
            .unwrap();
        assert!(err.to_string().contains("hardlink"), "{err}");

        // Output target hardlink refused and victim preserved.
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();
        let out_alias = dir.path().join("out-alias.json");
        fs::hard_link(&victim, &out_alias).unwrap();
        let err = write_bytes_atomic(&out_alias, b"overwrite", 0o600)
            .err()
            .unwrap();
        assert!(err.to_string().contains("hardlink"), "{err}");
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        let err = preflight_output_path(&out_alias, &[]).err().unwrap();
        assert!(err.to_string().contains("hardlink"), "{err}");
    }

    #[test]
    fn passphrase_permissions_whitespace_and_entry_points_are_consistent() {
        let dir = tempdir().unwrap();
        let pass_path = dir.path().join("pass.txt");
        fs::write(&pass_path, b"secret-pass\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pass_path, fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_passphrase_file(&pass_path).err().unwrap();
            let msg = err.to_string();
            assert!(msg.contains("permissions") || msg.contains("0600"), "{msg}");
            make_private(&pass_path);
        }
        assert_eq!(
            load_passphrase_file(&pass_path).unwrap().as_bytes(),
            b"secret-pass"
        );

        let ws_path = dir.path().join("ws.txt");
        fs::write(&ws_path, b" \t\r\n").unwrap();
        #[cfg(unix)]
        make_private(&ws_path);
        let err = load_passphrase_file(&ws_path).err().unwrap();
        assert!(err.to_string().contains("whitespace"), "{err}");

        let err = keygen(2, b" \t\n").err().unwrap();
        assert!(err.to_string().contains("whitespace"), "{err}");
        let err = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], 2, b"   ")
            .err()
            .unwrap();
        assert!(err.to_string().contains("whitespace"), "{err}");
        let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], 2, b"pass").unwrap();
        let err = decrypt_master_seed(&ks, b"\t \n").err().unwrap();
        assert!(err.to_string().contains("whitespace"), "{err}");
    }

    #[test]
    fn oracle_tree_huge_leaf_count_and_wrong_proof_depth_are_rejected_without_panic() {
        let feeds = vec![
            FeedInput {
                feed_id: 0,
                price_wad: 1,
                sigma_wad: 2,
                sample_ts: 3,
            },
            FeedInput {
                feed_id: 1,
                price_wad: 4,
                sigma_wad: 5,
                sample_ts: 6,
            },
            FeedInput {
                feed_id: 2,
                price_wad: 7,
                sigma_wad: 8,
                sample_ts: 9,
            },
        ];
        let tree = build_oracle_tree(&feeds, 42, 100).unwrap();
        let ok = verify_oracle_tree(&tree, None, None, None).unwrap();
        assert!(ok.valid);

        let mut huge = tree.clone();
        huge.leaf_count = usize::MAX;
        huge.padded_leaf_count = usize::MAX;
        let outcome = verify_oracle_tree(&huge, None, None, None).unwrap();
        assert!(!outcome.valid);
        assert!(outcome
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("leaf_count"));

        let mut wrong_depth = tree.clone();
        wrong_depth.proofs[0].steps.pop();
        let outcome = verify_oracle_tree(&wrong_depth, None, None, None).unwrap();
        assert!(!outcome.valid);
        assert!(outcome
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("expected depth"));
    }

    #[test]
    fn keystore_header_rejects_public_metadata_aad_tampering_for_public_commands() {
        let dir = tempdir().unwrap();
        let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], 3, b"pass").unwrap();
        let mut tampered = ks.clone();
        tampered.public.slots[0].next_leaf = 1;
        let err = validate_keystore_header(&tampered).err().unwrap();
        assert!(err.to_string().contains("AAD hash mismatch"), "{err}");

        let path = dir.path().join("tampered.json");
        let mut text = serde_json::to_string_pretty(&tampered).unwrap();
        text.push('\n');
        fs::write(&path, text).unwrap();
        let err = load_keystore(&path).err().unwrap();
        assert!(err.to_string().contains("AAD hash mismatch"), "{err}");
        let err = load_keystore_public(&path).err().unwrap();
        assert!(err.to_string().contains("AAD hash mismatch"), "{err}");
        let err = inspect_keystore(&path).err().unwrap();
        assert!(err.to_string().contains("AAD hash mismatch"), "{err}");
    }

    #[test]
    fn lock_contention_times_out_with_lock_error() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ks.json");
        let _held = KeystoreLock::acquire(&path).unwrap();
        let started = Instant::now();
        let err = KeystoreLock::acquire_with_timeout(&path, Duration::from_millis(120))
            .err()
            .unwrap();
        assert!(matches!(err, CliError::Lock(_)), "unexpected error: {err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "lock timeout must be bounded"
        );
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[test]
    fn write_bytes_atomic_already_exists_never_deletes_preexisting_tmp_file() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("out.json");
        let tmp_path = dir.path().join(".out.json.preexisting.tmp");
        fs::write(&tmp_path, b"keep-me").unwrap();
        let err = write_bytes_atomic_to_tmp(&target, b"new-data", 0o600, &tmp_path)
            .err()
            .unwrap();
        assert!(matches!(err, CliError::Io(_)), "unexpected error: {err}");
        assert_eq!(fs::read(&tmp_path).unwrap(), b"keep-me");
        assert!(!target.exists());
    }

    #[test]
    fn reserved_lock_suffix_matches_ascii_unicode_folding_and_ignorables() {
        for name in [
            ".lock",
            ".LOCK",
            ".loc\u{212A}",
            ".lo\u{200B}ck",
            ".loc\u{FEFF}\u{212A}",
            "ks.json.LOC\u{212A}",
        ] {
            assert!(
                has_reserved_lock_suffix(std::ffi::OsStr::new(name)),
                "{name:?} must be rejected as a reserved .lock suffix"
            );
        }
        for name in [".json", ".locked", ".loc", "ks.json"] {
            assert!(
                !has_reserved_lock_suffix(std::ffi::OsStr::new(name)),
                "{name:?} must not be treated as a reserved .lock suffix"
            );
        }
    }

    #[test]
    fn preflight_output_rejects_input_alias_symlink_existing_and_missing_parent() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("input.json");
        fs::write(&input, b"{}").unwrap();
        let err = preflight_output_path(&input, &[input.as_path()])
            .err()
            .unwrap();
        assert!(err.to_string().contains("same"), "{err}");

        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&input, &link).unwrap();
            let err = preflight_output_path(&link, &[]).err().unwrap();
            assert!(err.to_string().contains("symlink"), "{err}");
        }

        let existing = dir.path().join("existing.json");
        fs::write(&existing, b"old").unwrap();
        let err = preflight_output_path(&existing, &[]).err().unwrap();
        assert!(err.to_string().contains("overwrite"), "{err}");

        let missing_parent = dir.path().join("missing").join("out.json");
        let err = preflight_output_path(&missing_parent, &[]).err().unwrap();
        assert!(
            err.to_string().contains("does not exist") || err.to_string().contains("directory"),
            "{err}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_dir = dir.path().join("ro-dir");
            fs::create_dir(&ro_dir).unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let err = preflight_output_path(&ro_dir.join("out.json"), &[]).err().unwrap();
            assert!(
                err.to_string().contains("not writable"),
                "unexpected error: {err}"
            );
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}
