//! Stateful post-quantum signer keystore with exact interoperability with
//! `cli-rs` `aegis-pq-keystore` v1 JSON + AES-GCM AAD schema.
//!
//! NIST SP 800-208 safety: the next monotonic leaf is durably committed
//! (`tmp + sync_all + rename`) BEFORE any WOTS+C-256 signature is emitted.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aegis_pq::{
    compute_msg_hash, leaf_slot_and_offset, DeviceSlotTracker, Hash32, PqError, SlotState,
    WotsSignature, XmssTree, WOTS_L,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use fs2::FileExt;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, CoreResult};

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
/// Strict upper bound for keystore JSON input files (prevents OOM DoS).
pub const MAX_KEYSTORE_BYTES: usize = 4 * 1024 * 1024;
/// Strict upper bound for passphrase files.
pub const MAX_PASSPHRASE_BYTES: usize = 4096;
pub const MIN_HEIGHT: u8 = 2;
pub const MAX_HEIGHT: u8 = 16;
pub const DEFAULT_HEIGHT: u8 = 12;

/// Shared passphrase validation across every keystore entry point.
/// Rejects empty, whitespace-only, and oversized passphrases.
pub fn validate_passphrase(passphrase: &[u8]) -> CoreResult<()> {
    if passphrase.is_empty() {
        return Err(CoreError::invalid("passphrase must not be empty"));
    }
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(CoreError::invalid(format!(
            "passphrase exceeds max size {MAX_PASSPHRASE_BYTES} bytes"
        )));
    }
    if passphrase.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(CoreError::invalid(
            "passphrase must not be empty or whitespace-only",
        ));
    }
    Ok(())
}

// ============================================================================
// Volatile zeroization helpers
// ============================================================================

/// Volatile-zeroizes a byte buffer and emits a compiler fence so the write is
/// never optimized away.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, uniquely borrowed mutable u8.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// 32-byte secret seed with volatile wipe on drop.
pub struct SecretSeed([u8; SEED_LEN]);

impl SecretSeed {
    pub fn expose(&self) -> &[u8; SEED_LEN] {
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

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretVec(<redacted>)")
    }
}

struct WipeBlock([u8; SEED_LEN]);

impl Drop for WipeBlock {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct AesKey([u8; SEED_LEN]);

impl Drop for AesKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl fmt::Debug for AesKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AesKey(<redacted>)")
    }
}

fn random_bytes<const N: usize>() -> CoreResult<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out)
        .map_err(|e| CoreError::crypto(format!("CSPRNG failure: {e}")))?;
    Ok(out)
}

// ============================================================================
// Hex / bitmap helpers
// ============================================================================

pub fn parse_hash32(s: &str, label: &str) -> CoreResult<Hash32> {
    let raw = hex::decode(s.trim())
        .map_err(|_| CoreError::invalid(format!("{label} must be 64 hex characters")))?;
    if raw.len() != 32 {
        return Err(CoreError::invalid(format!(
            "{label} must decode to exactly 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn parse_fixed_hex<const N: usize>(s: &str, label: &str) -> CoreResult<[u8; N]> {
    let raw = hex::decode(s.trim())
        .map_err(|_| CoreError::invalid(format!("{label} must be valid hex")))?;
    if raw.len() != N {
        return Err(CoreError::invalid(format!(
            "{label} must decode to exactly {N} bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_bitmap(s: &str) -> CoreResult<u64> {
    let t = s.trim();
    let hexpart = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .ok_or_else(|| CoreError::keystore("bitmap must be prefixed with 0x"))?;
    if hexpart.is_empty() || hexpart.len() > 16 || !hexpart.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CoreError::keystore(
            "bitmap must be up to 16 hex digits prefixed with 0x",
        ));
    }
    u64::from_str_radix(hexpart, 16).map_err(|_| CoreError::keystore("invalid slot bitmap"))
}

pub fn format_bitmap(v: u64) -> String {
    format!("0x{v:016x}")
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

/// Canonical AES-GCM AAD string (UTF-8):
/// `aegis-pq-keystore:v1:<scheme>:<root_hex>:<pk_seed_hex>:<height>:<slot>:<next_leaf>:<bitmap>|...`
pub fn keystore_aad(public: &PublicMetadata) -> CoreResult<Vec<u8>> {
    let root = parse_hash32(&public.root_hex, "public.root_hex")?;
    let pk_seed = parse_hash32(&public.pk_seed_hex, "public.pk_seed_hex")?;
    validate_height(public.height)?;
    if public.slots.len() != SLOT_COUNT {
        return Err(CoreError::keystore(format!(
            "expected {SLOT_COUNT} slot records, got {}",
            public.slots.len()
        )));
    }
    let mut slot_parts = Vec::with_capacity(SLOT_COUNT);
    for (i, s) in public.slots.iter().enumerate() {
        if s.slot as usize != i {
            return Err(CoreError::keystore(format!(
                "slot record {i} has unexpected slot id {}",
                s.slot
            )));
        }
        let bitmap = parse_bitmap(&s.bitmap)?;
        slot_parts.push(format!(
            "{}:{}:{}",
            s.slot,
            s.next_leaf,
            format_bitmap(bitmap)
        ));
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

pub fn validate_height(height: u8) -> CoreResult<()> {
    if !(MIN_HEIGHT..=MAX_HEIGHT).contains(&height) {
        return Err(CoreError::invalid(format!(
            "height must be in {MIN_HEIGHT}..={MAX_HEIGHT}, got {height}"
        )));
    }
    Ok(())
}

// ============================================================================
// PBKDF2-HMAC-SHA256 + AES-256-GCM
// ============================================================================

type HmacSha256 = Hmac<Sha256>;

fn derive_aes_key(passphrase: &[u8], salt: &[u8], iterations: u32) -> CoreResult<AesKey> {
    if iterations == 0 {
        return Err(CoreError::crypto("PBKDF2 iteration count must be > 0"));
    }
    // Both PBKDF2 accumulators are wipe-on-drop guards, so every error path
    // (HMAC failure etc.) volatile-zeroizes derived key material.
    let mut block = WipeBlock([0u8; SEED_LEN]);
    let mut u = WipeBlock([0u8; SEED_LEN]);
    {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(passphrase)
            .map_err(|_| CoreError::crypto("HMAC key initialization failed"))?;
        mac.update(salt);
        mac.update(&1u32.to_be_bytes());
        let mut first = mac.finalize().into_bytes();
        u.0.copy_from_slice(&first);
        zeroize_bytes(first.as_mut_slice());
    }
    block.0.copy_from_slice(&u.0);
    for _ in 1..iterations {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(passphrase)
            .map_err(|_| CoreError::crypto("HMAC key initialization failed"))?;
        mac.update(&u.0);
        let mut next = mac.finalize().into_bytes();
        u.0.copy_from_slice(&next);
        zeroize_bytes(next.as_mut_slice());
        for i in 0..SEED_LEN {
            block.0[i] ^= u.0[i];
        }
    }
    Ok(AesKey(block.0))
}

fn validate_public(public: &PublicMetadata) -> CoreResult<(Hash32, Hash32)> {
    if public.scheme != SCHEME {
        return Err(CoreError::keystore(format!(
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
        return Err(CoreError::keystore(format!(
            "leaf_count {} does not match height {} (expected {})",
            public.leaf_count, public.height, expected_leaves
        )));
    }
    if public.slot_capacity != expected_capacity {
        return Err(CoreError::keystore(format!(
            "slot_capacity {} does not match height {} (expected {})",
            public.slot_capacity, public.height, expected_capacity
        )));
    }
    if public.slots.len() != SLOT_COUNT {
        return Err(CoreError::keystore(format!(
            "expected {SLOT_COUNT} slot records, got {}",
            public.slots.len()
        )));
    }
    for (i, s) in public.slots.iter().enumerate() {
        if s.slot as usize != i {
            return Err(CoreError::keystore(format!(
                "slot record {i} has unexpected slot id {}",
                s.slot
            )));
        }
        if s.capacity != expected_capacity {
            return Err(CoreError::keystore(format!(
                "slot {i} capacity {} != expected {expected_capacity}",
                s.capacity
            )));
        }
        if s.next_leaf > s.capacity {
            return Err(CoreError::keystore(format!(
                "slot {i} next_leaf {} exceeds capacity {}",
                s.next_leaf, s.capacity
            )));
        }
        let _ = parse_bitmap(&s.bitmap)?;
    }
    let expected_fp = fingerprint_sha256(&root, &pk_seed, public.height);
    if public.fingerprint_sha256.to_ascii_lowercase() != expected_fp {
        return Err(CoreError::keystore(
            "public fingerprint_sha256 does not match root/pk_seed/height",
        ));
    }
    Ok((root, pk_seed))
}

fn validate_keystore_header(ks: &Keystore) -> CoreResult<(Hash32, Hash32)> {
    if ks.format != KEYSTORE_FORMAT {
        return Err(CoreError::keystore(format!(
            "unsupported keystore format {:?}, expected {KEYSTORE_FORMAT:?}",
            ks.format
        )));
    }
    if ks.version != KEYSTORE_VERSION {
        return Err(CoreError::keystore(format!(
            "unsupported keystore version {}, expected {KEYSTORE_VERSION}",
            ks.version
        )));
    }
    if ks.kdf != KDF_ALGORITHM {
        return Err(CoreError::keystore(format!(
            "unsupported KDF {:?}, expected {KDF_ALGORITHM:?}",
            ks.kdf
        )));
    }
    if ks.kdf_iterations != KDF_ITERATIONS {
        return Err(CoreError::keystore(format!(
            "unsupported KDF iteration count {}, expected {KDF_ITERATIONS}",
            ks.kdf_iterations
        )));
    }
    if ks.cipher != CIPHER_ALGORITHM {
        return Err(CoreError::keystore(format!(
            "unsupported cipher {:?}, expected {CIPHER_ALGORITHM:?}",
            ks.cipher
        )));
    }
    let (root, pk_seed) = validate_public(&ks.public)?;
    let aad = keystore_aad(&ks.public)?;
    let stored_aad_hash = parse_hash32(&ks.crypto.aad_sha256_hex, "crypto.aad_sha256_hex")
        .map_err(|_| CoreError::keystore("crypto.aad_sha256_hex must be 64 hex characters"))?;
    let mut aad_hash = Sha256::new();
    aad_hash.update(&aad);
    let computed_aad_hash: Hash32 = aad_hash.finalize().into();
    if stored_aad_hash != computed_aad_hash {
        return Err(CoreError::keystore(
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
) -> CoreResult<PublicMetadata> {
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
) -> CoreResult<CryptoSection> {
    let salt = random_bytes::<SALT_LEN>()?;
    let iv = random_bytes::<IV_LEN>()?;
    let aad = keystore_aad(public)?;
    let key = derive_aes_key(passphrase, &salt, KDF_ITERATIONS)?;
    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|_| CoreError::crypto("AES-256-GCM key initialization failed"))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: master_seed,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::crypto("AES-256-GCM encryption failed"))?;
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
) -> CoreResult<Keystore> {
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

/// Decrypts the 32-byte `master_seed` from a validated keystore. Returned
/// seed is volatile-zeroized on drop.
pub fn decrypt_master_seed(ks: &Keystore, passphrase: &[u8]) -> CoreResult<SecretSeed> {
    validate_passphrase(passphrase)?;
    validate_keystore_header(ks)?;
    let salt = parse_fixed_hex::<SALT_LEN>(&ks.crypto.salt_hex, "crypto.salt_hex")
        .map_err(|_| CoreError::keystore("crypto.salt_hex must be 16 bytes of hex"))?;
    let iv = parse_fixed_hex::<IV_LEN>(&ks.crypto.iv_hex, "crypto.iv_hex")
        .map_err(|_| CoreError::keystore("crypto.iv_hex must be 12 bytes of hex"))?;
    let ct = hex::decode(ks.crypto.ciphertext_hex.trim())
        .map_err(|_| CoreError::keystore("crypto.ciphertext_hex is not valid hex"))?;
    if ct.len() != SEED_LEN + TAG_LEN {
        return Err(CoreError::keystore(format!(
            "ciphertext must be {} bytes (32-byte seed + 16-byte GCM tag), got {}",
            SEED_LEN + TAG_LEN,
            ct.len()
        )));
    }
    let aad = keystore_aad(&ks.public)?;
    let stored_aad_hash = parse_hash32(&ks.crypto.aad_sha256_hex, "crypto.aad_sha256_hex")
        .map_err(|_| CoreError::keystore("crypto.aad_sha256_hex must be 64 hex characters"))?;
    let mut aad_hash = Sha256::new();
    aad_hash.update(&aad);
    let computed_aad_hash: Hash32 = aad_hash.finalize().into();
    if stored_aad_hash != computed_aad_hash {
        return Err(CoreError::keystore(
            "public metadata AAD hash mismatch (keystore was modified)",
        ));
    }
    let key = derive_aes_key(passphrase, &salt, ks.kdf_iterations)?;
    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|_| CoreError::crypto("AES-256-GCM key initialization failed"))?;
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
        CoreError::crypto("decryption failed: wrong passphrase or corrupted keystore")
    })?;
    if plaintext.len() != SEED_LEN {
        zeroize_bytes(&mut plaintext);
        return Err(CoreError::keystore(
            "decrypted master_seed has unexpected length",
        ));
    }
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&plaintext);
    zeroize_bytes(&mut plaintext);
    Ok(SecretSeed(seed))
}

pub fn serialize_keystore(ks: &Keystore) -> CoreResult<String> {
    let mut s = serde_json::to_string_pretty(ks)?;
    s.push('\n');
    Ok(s)
}

#[cfg(unix)]
fn same_file_and_not_symlink(path: &Path, file: &File) -> CoreResult<()> {
    use std::os::unix::fs::MetadataExt;
    let path_meta = fs::symlink_metadata(path)?;
    if path_meta.file_type().is_symlink() {
        return Err(CoreError::keystore(format!(
            "refusing symlink keystore path {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CoreError::keystore(format!(
            "keystore path is not a regular file: {}",
            path.display()
        )));
    }
    let file_meta = file.metadata()?;
    if path_meta.dev() != file_meta.dev() || path_meta.ino() != file_meta.ino() {
        return Err(CoreError::keystore(
            "keystore path changed while opening (symlink/TOCTOU refused)".to_string(),
        ));
    }
    if path_meta.nlink() > 1 || file_meta.nlink() > 1 {
        return Err(CoreError::keystore(format!(
            "refusing hardlink keystore path {} (nlink={}); hardlink aliases can bypass locking",
            path.display(),
            file_meta.nlink().max(path_meta.nlink())
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn same_file_and_not_symlink(path: &Path, _file: &File) -> CoreResult<()> {
    let path_meta = fs::symlink_metadata(path)?;
    if path_meta.file_type().is_symlink() {
        return Err(CoreError::keystore(format!(
            "refusing symlink keystore path {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CoreError::keystore(format!(
            "keystore path is not a regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

fn reject_symlink_target(path: &Path, label: &str) -> CoreResult<()> {
    match fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() => Err(CoreError::keystore(format!(
            "refusing symlink {label} path {}",
            path.display()
        ))),
        Ok(md) if !md.file_type().is_file() => {
            // Existing non-regular targets (FIFO/device/directory) are never valid.
            let _ = md;
            Err(CoreError::keystore(format!(
                "{label} path is not a regular file: {}",
                path.display()
            )))
        }
        Ok(md) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if md.nlink() > 1 {
                    return Err(CoreError::keystore(format!(
                        "refusing hardlink {label} path {} (nlink={})",
                        path.display(),
                        md.nlink()
                    )));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CoreError::Io(e.to_string())),
    }
}

fn read_bounded_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
    require_private_mode: bool,
) -> CoreResult<Vec<u8>> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(CoreError::keystore(format!(
                    "refusing symlink {label} path {}",
                    path.display()
                )));
            }
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed to open {label} {}: {err}",
                    path.display()
                )));
            }
        }
    };
    #[cfg(not(unix))]
    let file = File::open(path).map_err(|e| {
        CoreError::Io(format!("failed to open {label} {}: {e}", path.display()))
    })?;
    let meta = file.metadata().map_err(|err| {
        CoreError::Io(format!(
            "failed to stat {label} {}: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(CoreError::keystore(format!(
            "{label} path is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(CoreError::keystore(format!(
                "refusing hardlink {label} path {} (nlink={})",
                path.display(),
                meta.nlink()
            )));
        }
        if require_private_mode {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(CoreError::keystore(format!(
                    "{label} {} has insecure permissions {:o}; expected 0600 (no group/other access)",
                    path.display(),
                    mode
                )));
            }
        }
    }
    same_file_and_not_symlink(path, &file)?;
    if meta.len() > max_bytes as u64 {
        return Err(CoreError::keystore(format!(
            "{label} exceeds max size {max_bytes} bytes"
        )));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(max_bytes as u64 + 1);
    limited.read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        zeroize_bytes(&mut bytes);
        return Err(CoreError::keystore(format!(
            "{label} exceeds max size {max_bytes} bytes"
        )));
    }
    Ok(bytes)
}

pub fn load_keystore(path: &Path) -> CoreResult<Keystore> {
    let bytes = read_bounded_file(path, MAX_KEYSTORE_BYTES, "keystore file", false)?;
    let text = String::from_utf8(bytes).map_err(|_| {
        CoreError::keystore(format!("keystore {} is not valid UTF-8", path.display()))
    })?;
    let ks: Keystore = serde_json::from_str(&text)?;
    validate_keystore_header(&ks)?;
    Ok(ks)
}

pub fn load_keystore_public(path: &Path) -> CoreResult<PublicMetadata> {
    let ks = load_keystore(path)?;
    Ok(ks.public)
}

/// Read-only preflight for a keystore signer: validates header, decrypts the
/// master seed (proves readability + passphrase correctness), and verifies the
/// requested slot still has capacity, WITHOUT reserving/burning any leaf.
pub fn validate_signer_slot(
    keystore_path: &Path,
    slot: u8,
    passphrase: &[u8],
) -> CoreResult<()> {
    if slot as usize >= SLOT_COUNT {
        return Err(CoreError::invalid(format!(
            "slot must be in 0..={}, got {slot}",
            SLOT_COUNT - 1
        )));
    }
    validate_passphrase(passphrase)?;
    let ks = load_keystore(keystore_path)?;
    let _seed = decrypt_master_seed(&ks, passphrase)?;
    let tracker = slots_to_tracker(&ks.public)?;
    let capacity = 1u32 << (ks.public.height - 2);
    let state = tracker
        .slots
        .get(slot as usize)
        .ok_or_else(|| CoreError::keystore(format!("slot {slot} out of range")))?;
    if state.next_leaf as u32 >= capacity {
        return Err(CoreError::invalid(format!(
            "slot {slot} is exhausted: {}/{capacity} leaves consumed",
            state.next_leaf
        )));
    }
    Ok(())
}

/// Creates a keystore from explicit seeds (deterministic test vectors /
/// air-gapped imports). Callers own zeroization of their seed buffers.
pub fn create_keystore_from_seeds(
    master_seed: &Hash32,
    pk_seed: &Hash32,
    height: u8,
    passphrase: &[u8],
) -> CoreResult<Keystore> {
    validate_passphrase(passphrase)?;
    validate_height(height)?;
    let tree = XmssTree::new(*master_seed, *pk_seed, height)?;
    let root = tree.root();
    drop(tree);
    let public = make_public_metadata(&root, pk_seed, height)?;
    build_keystore(master_seed, public, passphrase)
}

pub struct GeneratedKey {
    pub keystore: Keystore,
    pub root: Hash32,
    pub fingerprint_sha256: String,
}

pub fn keygen(height: u8, passphrase: &[u8]) -> CoreResult<GeneratedKey> {
    validate_height(height)?;
    validate_passphrase(passphrase)?;
    let master = SecretSeed(random_bytes::<SEED_LEN>()?);
    let pk_seed = random_bytes::<SEED_LEN>()?;
    let tree = XmssTree::new(master.to_hash32(), pk_seed, height)?;
    let root = tree.root();
    drop(tree);
    let public = make_public_metadata(&root, &pk_seed, height)?;
    let fingerprint = public.fingerprint_sha256.clone();
    let keystore = build_keystore(master.expose(), public, passphrase)?;
    Ok(GeneratedKey {
        keystore,
        root,
        fingerprint_sha256: fingerprint,
    })
}

// ============================================================================
// Persistent atomic keystore writes + exclusive lock
// ============================================================================

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

const KEYSTORE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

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
    // Unicode case-folding (e.g. APFS folds U+212A KELVIN SIGN to 'k') plus
    // stripping default-ignorable/format characters before checking `.lock`.
    let folded: String = name
        .to_string_lossy()
        .chars()
        .filter(|c| !is_default_ignorable(*c))
        .flat_map(char::to_lowercase)
        .collect();
    folded.ends_with(".lock")
}

fn path_has_reserved_lock_suffix(path: &Path) -> bool {
    path.file_name().is_some_and(has_reserved_lock_suffix)
}

fn canonical_path_candidate(path: &Path) -> Option<PathBuf> {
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

fn reject_reserved_lock_suffix(path: &Path, label: &str) -> CoreResult<()> {
    let literal_reserved = path_has_reserved_lock_suffix(path);
    let canonical_reserved = canonical_path_candidate(path)
        .as_deref()
        .is_some_and(path_has_reserved_lock_suffix);
    if literal_reserved || canonical_reserved {
        return Err(CoreError::keystore(format!(
            "refusing {label} {}: path must not use the reserved .lock keystore-lock suffix",
            path.display()
        )));
    }
    Ok(())
}

/// Exclusive advisory lock over `<keystore>.lock` (mode 0600 on Unix), held
/// across the read-modify-write reservation cycle to prevent concurrent leaf
/// reuse.
pub struct KeystoreLock {
    file: File,
}

impl KeystoreLock {
    pub fn acquire(path: &Path) -> CoreResult<Self> {
        reject_reserved_lock_suffix(path, "keystore path")?;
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
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(CoreError::keystore(format!(
                    "refusing symlink keystore lock path {}",
                    lock_path.display()
                )));
            }
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed to open keystore lock {}: {err}",
                    lock_path.display()
                )));
            }
        };
        #[cfg(not(unix))]
        let file = opts.open(&lock_path).map_err(|err| {
            CoreError::Io(format!(
                "failed to open keystore lock {}: {err}",
                lock_path.display()
            ))
        })?;
        // Refuse symlink/hardlink/TOCTOU lock paths before tightening permissions.
        same_file_and_not_symlink(&lock_path, &file)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let started = Instant::now();
        loop {
            match FileExt::try_lock_exclusive(&file) {
                Ok(()) => break,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if started.elapsed() >= KEYSTORE_LOCK_TIMEOUT {
                        return Err(CoreError::Lock(format!(
                            "timed out after {:?} waiting for keystore lock {}",
                            KEYSTORE_LOCK_TIMEOUT,
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => {
                    return Err(CoreError::Lock(format!(
                        "failed to lock {}: {err}",
                        lock_path.display()
                    )));
                }
            }
        }
        // Revalidate lock identity (dev, ino) and single-link status after
        // acquiring the lock so a path replaced while waiting is refused.
        same_file_and_not_symlink(&lock_path, &file)?;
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

/// Atomic write using unpredictable temp file names opened with `create_new`
/// (never follows pre-planted symlinks), enforcing Unix mode `mode` (0600 for
/// keystores) on BOTH the temp file before writing and the final renamed file.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> CoreResult<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        fs::create_dir_all(dir)?;
    }
    reject_reserved_lock_suffix(path, "keystore path")?;
    reject_symlink_target(path, "keystore")?;
    let tmp_path = unique_tmp_path(path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut created = false;
    let result = (|| -> CoreResult<()> {
        let mut file = opts.open(&tmp_path)?;
        created = true;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Temp file is always created 0600; tighten to requested mode.
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            if mode != 0o600 {
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        reject_symlink_target(path, "keystore")?;
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let final_meta = fs::symlink_metadata(path)?;
            if final_meta.file_type().is_symlink() || !final_meta.file_type().is_file() {
                return Err(CoreError::keystore(
                    "keystore path became a symlink/non-file after rename".to_string(),
                ));
            }
            {
                use std::os::unix::fs::MetadataExt;
                if final_meta.nlink() > 1 {
                    return Err(CoreError::keystore(format!(
                        "refusing hardlink keystore path {} after rename (nlink={})",
                        path.display(),
                        final_meta.nlink()
                    )));
                }
            }
            if final_meta.permissions().mode() & 0o777 != mode & 0o777 {
                return Err(CoreError::keystore(format!(
                    "keystore final mode is {:o}, expected {:o}",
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
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

/// Atomic write of a keystore to `path`: `<path>.tmp` + `sync_all()` + `rename`,
/// followed by parent-directory fsync, mode 0600 on Unix.
pub fn write_keystore_atomic(path: &Path, ks: &Keystore) -> CoreResult<()> {
    validate_keystore_header(ks)?;
    let text = serialize_keystore(ks)?;
    write_atomic(path, text.as_bytes(), 0o600)
}

pub fn save_keystore(path: &Path, ks: &Keystore) -> CoreResult<()> {
    let _lock = KeystoreLock::acquire(path)?;
    write_keystore_atomic(path, ks)
}

// ============================================================================
// Slot tracker conversion, reservation and offline signing
// ============================================================================

pub fn slots_to_tracker(public: &PublicMetadata) -> CoreResult<DeviceSlotTracker> {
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

#[derive(Debug)]
pub struct Reservation {
    pub leaf_idx: u32,
    pub slot: u8,
    pub slot_offset: u32,
    pub updated_public: PublicMetadata,
    pub master_seed: SecretSeed,
}

/// Reserves the next sequential unused leaf in the requested slot (or
/// validates an explicit leaf), atomically commits the updated monotonic slot
/// state and freshly encrypted keystore under an exclusive lock, and ONLY THEN
/// returns the decrypted seed. If signing fails afterwards, the leaf remains
/// consumed (never reused).
pub fn reserve_leaf(
    keystore_path: &Path,
    slot_arg: Option<u8>,
    requested_leaf: Option<u32>,
    passphrase: &[u8],
) -> CoreResult<Reservation> {
    validate_passphrase(passphrase)?;
    if slot_arg.is_none() && requested_leaf.is_none() {
        return Err(CoreError::invalid(
            "either slot (0..=3) or explicit leaf index is required",
        ));
    }
    if let Some(s) = slot_arg {
        if s as usize >= SLOT_COUNT {
            return Err(CoreError::invalid(format!(
                "slot must be in 0..={}, got {s}",
                SLOT_COUNT - 1
            )));
        }
    }
    let lock = KeystoreLock::acquire(keystore_path)?;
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
                    return Err(CoreError::invalid(format!(
                        "leaf {leaf} belongs to slot {derived_slot}, not requested slot {requested_slot}"
                    )));
                }
            }
            (derived_slot, derived_offset as u32)
        }
        None => {
            let Some(slot_u8) = slot_arg else {
                return Err(CoreError::invalid(
                    "either slot or requested_leaf must be specified",
                ));
            };
            let s = slot_u8 as usize;
            if s >= tracker.slots.len() {
                return Err(CoreError::invalid(format!(
                    "slot {s} out of range (expected 0..{})",
                    tracker.slots.len()
                )));
            }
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
                return Err(CoreError::invalid(format!(
                    "leaf reuse refused: leaf {leaf_idx} (slot {slot_idx} offset {requested_offset}) was already consumed"
                )));
            }
            // Parity with wotsc256.tolk consumeSlotLeaf: an explicit offset
            // inside the 64-leaf sliding window whose bitmap bit is still
            // clear remains allocatable even after next_leaf reached capacity.
        } else {
            return Err(CoreError::invalid(format!(
                "slot {slot_idx} is exhausted: {next_leaf}/{capacity} leaves consumed"
            )));
        }
    }
    if let Err(e) = tracker.accept_leaf(leaf_idx) {
        return match e {
            PqError::LeafReused(_) => Err(CoreError::invalid(format!(
                "leaf reuse refused: leaf {leaf_idx} (slot {slot_idx} offset {requested_offset}) was already consumed"
            ))),
            other => Err(CoreError::from(other)),
        };
    }
    let reserved_offset = requested_offset;

    let mut updated_public = ks.public.clone();
    for (i, s) in updated_public.slots.iter_mut().enumerate() {
        s.next_leaf = tracker.slots[i].next_leaf as u32;
        s.bitmap = format_bitmap(tracker.slots[i].bitmap);
    }
    let new_ks = build_keystore(master_seed.expose(), updated_public.clone(), passphrase)?;
    // Durable commit BEFORE any signature is produced/emitted.
    write_keystore_atomic(keystore_path, &new_ks)?;
    drop(lock);
    Ok(Reservation {
        leaf_idx,
        slot: slot_idx as u8,
        slot_offset: reserved_offset,
        updated_public,
        master_seed,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureJson {
    #[serde(default = "default_signature_format")]
    pub format: String,
    #[serde(default = "default_signature_version")]
    pub version: u32,
    #[serde(default = "default_signature_scheme")]
    pub scheme: String,
    #[serde(default, alias = "rootHex", skip_serializing_if = "Option::is_none")]
    pub root_hex: Option<String>,
    #[serde(default, alias = "pkSeedHex", skip_serializing_if = "Option::is_none")]
    pub pk_seed_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    #[serde(default, alias = "slotOffset", skip_serializing_if = "Option::is_none")]
    pub slot_offset: Option<u32>,
    #[serde(alias = "leafIdx")]
    pub leaf_idx: u32,
    pub counter: u32,
    #[serde(default, alias = "validUntil")]
    pub valid_until: u32,
    #[serde(alias = "msgHash")]
    pub msg_hash: String,
    pub chains: Vec<String>,
    #[serde(alias = "authPath")]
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
) -> CoreResult<SignedOutput> {
    let (root, pk_seed) = validate_public(&reservation.updated_public)?;
    let height = reservation.updated_public.height;
    let tree = XmssTree::new(reservation.master_seed.to_hash32(), pk_seed, height)?;
    if tree.root() != root {
        return Err(CoreError::keystore(
            "keystore public root does not match the tree derived from master_seed",
        ));
    }
    let wots_sig = tree.sign(reservation.leaf_idx, valid_until, msg_hash)?;
    if !tree.verify(&wots_sig, msg_hash) {
        return Err(CoreError::crypto(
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

/// Reserves + durably commits the next leaf, then signs a precomputed
/// `msg_hash` offline with `WOTS+C-256-Fast`.
pub fn sign_and_commit(
    keystore_path: &Path,
    slot_arg: Option<u8>,
    requested_leaf: Option<u32>,
    passphrase: &[u8],
    valid_until: u32,
    msg_hash: &Hash32,
) -> CoreResult<SignedOutput> {
    let reservation = reserve_leaf(keystore_path, slot_arg, requested_leaf, passphrase)?;
    sign_reserved(reservation, valid_until, msg_hash)
}

/// Reserves + durably commits the next leaf, computes `msg_hash` binding the
/// committed `leaf_idx` with the provided message fields, then signs offline.
pub fn sign_with_message_fields(
    keystore_path: &Path,
    slot_arg: Option<u8>,
    requested_leaf: Option<u32>,
    passphrase: &[u8],
    fields: &MessageFields,
) -> CoreResult<SignedOutput> {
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

/// Converts a serialized signature JSON into the in-memory WOTS signature
/// consumed by payload builders.
pub fn signature_json_to_wots(sig: &SignatureJson) -> CoreResult<WotsSignature> {
    if sig.chains.len() != WOTS_L {
        return Err(CoreError::invalid(format!(
            "signature chains must have {WOTS_L} entries, got {}",
            sig.chains.len()
        )));
    }
    if sig.auth_path.is_empty() || sig.auth_path.len() > 16 {
        return Err(CoreError::invalid(
            "signature auth_path length must be in 1..=16",
        ));
    }
    let mut chains = Vec::with_capacity(WOTS_L);
    for (i, c) in sig.chains.iter().enumerate() {
        chains.push(parse_hash32(c, &format!("signature.chains[{i}]"))?);
    }
    let mut auth_path = Vec::with_capacity(sig.auth_path.len());
    for (i, a) in sig.auth_path.iter().enumerate() {
        auth_path.push(parse_hash32(a, &format!("signature.auth_path[{i}]"))?);
    }
    Ok(WotsSignature {
        leaf_idx: sig.leaf_idx,
        valid_until: sig.valid_until,
        counter: sig.counter,
        chains,
        auth_path,
    })
}

/// Reads a passphrase file and strips a single trailing newline (LF/CRLF),
/// returning a volatile-wiped buffer.
pub fn load_passphrase_file(path: &Path) -> CoreResult<SecretVec> {
    let mut bytes = read_bounded_file(
        path,
        MAX_PASSPHRASE_BYTES,
        "passphrase file",
        true,
    )?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if let Err(err) = validate_passphrase(&bytes) {
        zeroize_bytes(&mut bytes);
        return Err(err);
    }
    Ok(SecretVec::new(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_pq::verify_with_height;
    use tempfile::tempdir;

    const FIXTURE: &str = include_str!("../tests/fixtures/cli_keystore_v1.json");
    const FIXTURE_PASSPHRASE: &[u8] = b"correct horse battery staple";

    fn write_private_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn aad_and_fingerprint_match_cli_rs_schema() {
        let ks: Keystore = serde_json::from_str(FIXTURE).unwrap();
        validate_keystore_header(&ks).unwrap();
        let aad = keystore_aad(&ks.public).unwrap();
        let aad_str = String::from_utf8(aad.clone()).unwrap();
        assert!(aad_str.starts_with(
            "aegis-pq-keystore:v1:WOTS+C-256-Fast:d4104503a4c69f7cfd318ea4b0b64e2d16a89fbfb3d7b074eb1efa8a7cd31284:44d6f1ef27a6e5c7299374703664c0ce8175a6c0a4ecba1e1b244b0d3359f29e:3:"
        ));
        assert!(aad_str.contains(":3:0:0:0x0000000000000000|1:0:0x0000000000000000|2:0:0x0000000000000000|3:0:0x0000000000000000"));
        let mut h = Sha256::new();
        h.update(&aad);
        assert_eq!(hex::encode(h.finalize()), ks.crypto.aad_sha256_hex);
        let root = parse_hash32(&ks.public.root_hex, "root").unwrap();
        let pk = parse_hash32(&ks.public.pk_seed_hex, "pk").unwrap();
        assert_eq!(
            fingerprint_sha256(&root, &pk, ks.public.height),
            ks.public.fingerprint_sha256
        );
    }

    #[test]
    fn cli_rs_fixture_roundtrips_and_decrypts_to_matching_root() {
        let ks: Keystore = serde_json::from_str(FIXTURE).unwrap();
        let seed = decrypt_master_seed(&ks, FIXTURE_PASSPHRASE).unwrap();
        let root = parse_hash32(&ks.public.root_hex, "root").unwrap();
        let pk = parse_hash32(&ks.public.pk_seed_hex, "pk").unwrap();
        let tree = XmssTree::new(seed.to_hash32(), pk, ks.public.height).unwrap();
        assert_eq!(tree.root(), root);
        // Wrong passphrase fails.
        assert!(decrypt_master_seed(&ks, b"wrong passphrase").is_err());
        // Re-serializing preserves exact schema fields.
        let json = serde_json::to_value(&ks).unwrap();
        assert_eq!(json["format"], "aegis-pq-keystore");
        assert_eq!(json["version"], 1);
        assert_eq!(json["kdf"], "PBKDF2-HMAC-SHA256");
        assert_eq!(json["kdf_iterations"], 310000);
        assert_eq!(json["cipher"], "AES-256-GCM");
        assert_eq!(json["public"]["scheme"], "WOTS+C-256-Fast");
    }

    #[test]
    fn our_keystore_roundtrip_and_aad_tamper_rejection() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ks.json");
        let master = [0x11u8; 32];
        let pk = [0x22u8; 32];
        let ks = create_keystore_from_seeds(&master, &pk, 3, b"test-pass").unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = load_keystore(&path).unwrap();
        let seed = decrypt_master_seed(&loaded, b"test-pass").unwrap();
        assert_eq!(seed.to_hash32(), master);
        // Every write must use fresh salt + IV.
        let ks2 = create_keystore_from_seeds(&master, &pk, 3, b"test-pass").unwrap();
        assert_ne!(ks.crypto.salt_hex, ks2.crypto.salt_hex);
        assert_ne!(ks.crypto.iv_hex, ks2.crypto.iv_hex);
        assert_ne!(ks.crypto.ciphertext_hex, ks2.crypto.ciphertext_hex);

        // Tamper slot state while keeping fingerprint valid (fingerprint does
        // not cover slots) => AAD hash mismatch must reject decryption.
        let mut tampered = loaded.clone();
        tampered.public.slots[0].next_leaf = 1;
        assert!(decrypt_master_seed(&tampered, b"test-pass").is_err());
        // Tamper ciphertext => GCM auth failure.
        let mut ct_tampered = loaded.clone();
        let mut ct = hex::decode(&ct_tampered.crypto.ciphertext_hex).unwrap();
        ct[0] ^= 1;
        ct_tampered.crypto.ciphertext_hex = hex::encode(ct);
        assert!(decrypt_master_seed(&ct_tampered, b"test-pass").is_err());
        // Tamper public root without updating fingerprint => header validation fails.
        let mut root_tampered = loaded.clone();
        root_tampered.public.root_hex = "00".repeat(32);
        assert!(decrypt_master_seed(&root_tampered, b"test-pass").is_err());
    }

    #[test]
    fn atomic_commit_before_sign_and_anti_reuse_across_invocations() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ks.json");
        let master = [0x33u8; 32];
        let pk = [0x44u8; 32];
        let ks = create_keystore_from_seeds(&master, &pk, 4, b"sign-pass").unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        let fields = |payload: u8| MessageFields {
            workchain: 0,
            contract_addr: [0x55u8; 32],
            network_id: -239,
            valid_until: 1_766_260_000,
            payload_hash: [payload; 32],
        };
        // Reserve commits state BEFORE any signature is generated.
        {
            let res = reserve_leaf(&path, Some(0), None, b"sign-pass").unwrap();
            assert_eq!(res.leaf_idx, 0);
            assert_eq!(res.slot, 0);
            assert_eq!(res.slot_offset, 0);
            let after = load_keystore(&path).unwrap();
            assert_eq!(after.public.slots[0].next_leaf, 1);
            assert_eq!(after.public.slots[0].bitmap, "0x0000000000000001");
            // Dropping reservation without signing still leaves leaf consumed.
        }
        // Next invocation gets leaf 1, then signs and verifies.
        let out =
            sign_with_message_fields(&path, Some(0), None, b"sign-pass", &fields(0xaa)).unwrap();
        assert_eq!(out.signature.leaf_idx, 1);
        assert_eq!(out.slot, 0);
        assert_eq!(out.slot_offset, 1);
        let msg_hash = parse_hash32(&out.signature.msg_hash, "msg_hash").unwrap();
        let wots = signature_json_to_wots(&out.signature).unwrap();
        let pk_seed = [0x44u8; 32];
        assert!(verify_with_height(
            &wots,
            &msg_hash,
            &pk_seed,
            &out.updated_public_root_for_test(),
            4
        ));
        let after = load_keystore(&path).unwrap();
        assert_eq!(after.public.slots[0].next_leaf, 2);
        assert_eq!(after.public.slots[0].bitmap, "0x0000000000000003");
        // Explicit reuse of leaf 0 or 1 is hard-refused and keystore unchanged.
        let before_bytes = fs::read(&path).unwrap();
        for reused in [0u32, 1u32] {
            let err = reserve_leaf(&path, None, Some(reused), b"sign-pass").unwrap_err();
            assert!(err.to_string().contains("leaf reuse refused"), "{err}");
        }
        assert_eq!(fs::read(&path).unwrap(), before_bytes);
        // Forward explicit leaf 2 in slot 0 works (within capacity 4) and jumps next_leaf.
        let out2 = sign_and_commit(
            &path,
            Some(0),
            Some(2),
            b"sign-pass",
            1_766_260_000,
            &[0xbbu8; 32],
        )
        .unwrap();
        assert_eq!(out2.signature.leaf_idx, 2);
        let after2 = load_keystore(&path).unwrap();
        assert_eq!(after2.public.slots[0].next_leaf, 3);
        // Out-of-range slot and wrong-slot explicit leaf rejected.
        assert!(reserve_leaf(&path, Some(4), None, b"sign-pass").is_err());
        let err = reserve_leaf(&path, Some(1), Some(2), b"sign-pass").unwrap_err();
        assert!(err.to_string().contains("belongs to slot 0"));
        // Exhaust slot 0 (leaf 3), then refuse further allocations.
        let _ = reserve_leaf(&path, Some(0), None, b"sign-pass").unwrap();
        let err = reserve_leaf(&path, Some(0), None, b"sign-pass").unwrap_err();
        assert!(err.to_string().contains("exhausted"), "{err}");
        // Other slots are independent.
        let res = reserve_leaf(&path, Some(3), None, b"sign-pass").unwrap();
        assert_eq!(res.leaf_idx, 3u32 << 2);
    }

    impl SignedOutput {
        fn updated_public_root_for_test(&self) -> Hash32 {
            parse_hash32(self.signature.root_hex.as_ref().unwrap(), "root").unwrap()
        }
    }

    #[test]
    fn explicit_backfill_leaf_allowed_at_slot_capacity_boundary() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ks.json");
        let ks = create_keystore_from_seeds(&[0x35u8; 32], &[0x45u8; 32], 4, b"boundary-pass")
            .unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        // height 4 => slot capacity 4 (offsets 0..=3). Consume offset 0 then
        // jump to offset 3 so next_leaf == capacity with offsets 1/2 skipped.
        let _ = reserve_leaf(&path, Some(0), None, b"boundary-pass").unwrap();
        let res = reserve_leaf(&path, Some(0), Some(3), b"boundary-pass").unwrap();
        assert_eq!(res.leaf_idx, 3);
        let after = load_keystore(&path).unwrap();
        assert_eq!(after.public.slots[0].next_leaf, 4);
        assert_eq!(after.public.slots[0].bitmap, "0x0000000000000009");
        // Automatic sequential allocation at next_leaf == capacity is exhausted.
        let err = reserve_leaf(&path, Some(0), None, b"boundary-pass").unwrap_err();
        assert!(err.to_string().contains("exhausted"), "{err}");
        // Explicit backfill inside the 64-leaf window with bitmap bit clear is
        // allowed even at capacity (matches wotsc256.tolk consumeSlotLeaf).
        let res = reserve_leaf(&path, None, Some(1), b"boundary-pass").unwrap();
        assert_eq!(res.leaf_idx, 1);
        let after = load_keystore(&path).unwrap();
        assert_eq!(after.public.slots[0].next_leaf, 4);
        assert_eq!(after.public.slots[0].bitmap, "0x000000000000000d");
        // Reusing any already-set bit is still refused.
        for reused in [0u32, 1, 3] {
            let err = reserve_leaf(&path, None, Some(reused), b"boundary-pass").unwrap_err();
            assert!(err.to_string().contains("leaf reuse refused"), "{err}");
        }
        // Out-of-window backfill (back >= 64) cannot be checked at height 4,
        // but other slots remain independent and still start fresh.
        let res = reserve_leaf(&path, Some(1), None, b"boundary-pass").unwrap();
        assert_eq!(res.leaf_idx, 1u32 << 2);
    }

    #[test]
    fn signature_json_matches_cli_rs_shape() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ks.json");
        let master = [0x66u8; 32];
        let pk = [0x77u8; 32];
        let ks = create_keystore_from_seeds(&master, &pk, 2, b"p").unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        let out = sign_with_message_fields(
            &path,
            Some(1),
            None,
            b"p",
            &MessageFields {
                workchain: 0,
                contract_addr: [0x88u8; 32],
                network_id: -239,
                valid_until: 1_766_260_000,
                payload_hash: [0x99u8; 32],
            },
        )
        .unwrap();
        let v = serde_json::to_value(&out.signature).unwrap();
        assert_eq!(v["format"], "aegis-pq-signature");
        assert_eq!(v["version"], 1);
        assert_eq!(v["scheme"], "WOTS+C-256-Fast");
        assert_eq!(v["slot"], 1);
        assert_eq!(v["slot_offset"], 0);
        assert_eq!(v["leaf_idx"], 1);
        assert_eq!(v["chains"].as_array().unwrap().len(), 136);
        assert_eq!(v["auth_path"].as_array().unwrap().len(), 2);
        assert_eq!(v["msg_hash"].as_str().unwrap().len(), 64);
        let wots = signature_json_to_wots(&out.signature).unwrap();
        assert_eq!(wots.leaf_idx, 1);
        assert_eq!(wots.chains.len(), 136);
    }

    #[test]
    fn zeroize_bytes_wipes_secret_buffers() {
        let mut buf = [0xAAu8; 32];
        zeroize_bytes(&mut buf);
        assert_eq!(buf, [0u8; 32]);
        let mut v = vec![1u8, 2, 3, 4];
        zeroize_bytes(&mut v);
        assert_eq!(v, vec![0u8; 4]);
    }

    #[test]
    fn keygen_and_passphrase_file_roundtrip() {
        let dir = tempdir().unwrap();
        let pfile = dir.path().join("pass.txt");
        write_private_file(&pfile, b"my secret pass\n");
        let pass = load_passphrase_file(&pfile).unwrap();
        assert_eq!(pass.as_bytes(), b"my secret pass");
        let generated = keygen(2, pass.as_bytes()).unwrap();
        assert_eq!(generated.keystore.public.height, 2);
        assert_eq!(generated.keystore.public.leaf_count, 4);
        let seed = decrypt_master_seed(&generated.keystore, pass.as_bytes()).unwrap();
        let root = parse_hash32(&generated.keystore.public.root_hex, "root").unwrap();
        assert_eq!(generated.root, root);
        let pk = parse_hash32(&generated.keystore.public.pk_seed_hex, "pk").unwrap();
        let tree = XmssTree::new(seed.to_hash32(), pk, 2).unwrap();
        assert_eq!(tree.root(), root);
        // Debug output never exposes secrets.
        let dbg = format!("{:?}", pass);
        assert!(dbg.contains("redacted"));
        assert!(!dbg.contains("secret"));
    }
    #[test]
    fn rejects_symlink_keystore_and_oversized_inputs_and_bounds_passphrase() {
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
            let err = load_keystore(&link).unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
            // Writing to a symlink target is refused and victim remains intact.
            let victim = dir.path().join("victim.json");
            fs::write(&victim, b"untouched").unwrap();
            let victim_link = dir.path().join("victim-link.json");
            symlink(&victim, &victim_link).unwrap();
            let err = write_keystore_atomic(&victim_link, &ks).unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
            // Pre-planted lock symlink is refused.
            let lock_dir = dir.path().join("locktest");
            fs::create_dir_all(&lock_dir).unwrap();
            let lock_target = lock_dir.join("target");
            fs::write(&lock_target, b"x").unwrap();
            let lock_path = lock_dir.join("ks.json");
            let lock_link = lock_dir.join("ks.json.lock");
            symlink(&lock_target, &lock_link).unwrap();
            let err = KeystoreLock::acquire(&lock_path).err().unwrap();
            assert!(err.to_string().contains("symlink"), "{err}");
        }
        // Oversized keystore JSON rejected before parsing.
        let big = dir.path().join("big.json");
        fs::write(&big, vec![b' '; MAX_KEYSTORE_BYTES + 1]).unwrap();
        let err = load_keystore(&big).unwrap_err();
        assert!(err.to_string().contains("exceeds max size"), "{err}");
        // Oversized passphrase file rejected.
        let big_pass = dir.path().join("big.pass");
        write_private_file(&big_pass, &vec![b'x'; MAX_PASSPHRASE_BYTES + 1]);
        let err = load_passphrase_file(&big_pass).unwrap_err();
        assert!(err.to_string().contains("exceeds max size"), "{err}");
        // Valid passphrase file still works.
        let pfile = dir.path().join("pass.txt");
        write_private_file(&pfile, b"secret\r\n");
        let p = load_passphrase_file(&pfile).unwrap();
        assert_eq!(p.as_bytes(), b"secret");
    }

    #[test]
    fn write_atomic_is_0600_with_unique_temp_and_no_leftovers() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ks.json");
        let master = [0x11u8; 32];
        let pk = [0x22u8; 32];
        let ks = create_keystore_from_seeds(&master, &pk, 2, b"pass").unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        write_keystore_atomic(&path, &ks).unwrap();
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        assert_eq!(load_keystore(&path).unwrap(), ks);
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_file_rejects_fifo_without_blocking() {
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("pass.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should execute");
        assert!(status.success(), "mkfifo failed");
        let started = std::time::Instant::now();
        let (tx, rx) = std::sync::mpsc::channel();
        let fifo_path = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(load_keystore(&fifo_path));
        });
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("FIFO open must not block");
        assert!(result.is_err(), "FIFO keystore path must be rejected");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "FIFO rejection must complete in < 1s"
        );
        // Atomic write to an existing FIFO target is rejected uniformly.
        let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], 2, b"p").unwrap();
        let err = write_keystore_atomic(&fifo, &ks).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[test]
    fn validate_signer_slot_checks_decryption_and_capacity_without_burning_leaf() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ks.json");
        let ks = create_keystore_from_seeds(&[0x31u8; 32], &[0x41u8; 32], 2, b"slot-pass").unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        validate_signer_slot(&path, 0, b"slot-pass").unwrap();
        assert_eq!(load_keystore(&path).unwrap().public.slots[0].next_leaf, 0);
        // Wrong passphrase / wrong slot rejected without changing keystore.
        assert!(validate_signer_slot(&path, 0, b"wrong").is_err());
        assert!(validate_signer_slot(&path, 4, b"slot-pass").is_err());
        assert_eq!(load_keystore(&path).unwrap().public.slots[0].next_leaf, 0);
        // Exhaust slot 0 (height 2 => capacity 1) then preflight rejects it.
        let _ = reserve_leaf(&path, Some(0), None, b"slot-pass").unwrap();
        let err = validate_signer_slot(&path, 0, b"slot-pass").unwrap_err();
        assert!(err.to_string().contains("exhausted"), "{err}");
        assert!(validate_signer_slot(&path, 1, b"slot-pass").is_ok());
    }

    #[test]
    fn hardlink_alias_cannot_load_reserve_sign_or_overwrite_keystore() {
        let dir = tempdir().unwrap();
        let real = dir.path().join("ks.json");
        let alias = dir.path().join("alias.json");
        let master = [0x12u8; 32];
        let pk = [0x34u8; 32];
        let ks = create_keystore_from_seeds(&master, &pk, 3, b"hardlink-pass").unwrap();
        write_keystore_atomic(&real, &ks).unwrap();
        #[cfg(unix)]
        {
            // Loading a hardlink alias must fail closed.
            fs::hard_link(&real, &alias).unwrap();
            let err = load_keystore(&alias).unwrap_err();
            assert!(err.to_string().contains("hardlink"), "{err}");
            let err = reserve_leaf(&alias, Some(0), None, b"hardlink-pass").unwrap_err();
            assert!(err.to_string().contains("hardlink"), "{err}");
            let err = sign_and_commit(
                &alias,
                Some(0),
                None,
                b"hardlink-pass",
                1_760_000_000,
                &[0x55u8; 32],
            )
            .err()
            .expect("hardlink alias sign must fail");
            assert!(err.to_string().contains("hardlink"), "{err}");
            // Overwriting via hardlink alias is refused and content preserved.
            let before = fs::read(&real).unwrap();
            let err = write_keystore_atomic(&alias, &ks).unwrap_err();
            assert!(err.to_string().contains("hardlink"), "{err}");
            assert_eq!(fs::read(&real).unwrap(), before);
            fs::remove_file(&alias).unwrap();
            // Alias attempts did not consume a leaf in the real keystore.
            assert_eq!(load_keystore(&real).unwrap().public.slots[0].next_leaf, 0);
            // Lock sidecar hardlinks are also refused.
            let lock_dir = dir.path().join("lock-hardlink");
            fs::create_dir_all(&lock_dir).unwrap();
            let ks_path = lock_dir.join("ks.json");
            let lock_path = lock_dir.join("ks.json.lock");
            let lock_alias = lock_dir.join("other.json.lock");
            fs::write(&lock_path, b"lock").unwrap();
            fs::hard_link(&lock_path, &lock_alias).unwrap();
            let err = KeystoreLock::acquire(&ks_path).err().unwrap();
            assert!(err.to_string().contains("hardlink"), "{err}");
        }
        let _ = alias;
    }

    #[test]
    fn reserved_lock_suffix_rejected_on_literal_and_canonical_paths() {
        let dir = tempdir().unwrap();
        let names = [
            "ks.lock",
            "ks.LOCK",
            "ks.LoCK",
            "ks.loc\u{212A}",
            "ks.lo\u{200B}ck",
            "ks.\u{FEFF}lock",
        ];
        for name in names {
            let path = dir.path().join(name);
            let err = KeystoreLock::acquire(&path).err().unwrap();
            assert!(err.to_string().contains("reserved .lock"), "{name}: {err}");
        }
        #[cfg(unix)]
        {
            // Canonical path check: safe-looking symlink resolving to a
            // reserved-suffix target must still be rejected.
            use std::os::unix::fs::symlink;
            let target = dir.path().join("real.lock");
            fs::write(&target, b"x").unwrap();
            let alias = dir.path().join("safe.json");
            symlink(&target, &alias).unwrap();
            let err = KeystoreLock::acquire(&alias).err().unwrap();
            assert!(err.to_string().contains("reserved .lock"), "{err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn keystore_lock_contention_times_out_bounded() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("lock-timeout.json");
        let _held = KeystoreLock::acquire(&path).unwrap();
        let started = Instant::now();
        let err = KeystoreLock::acquire(&path).err().unwrap();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() >= Duration::from_secs(4));
        assert!(started.elapsed() < Duration::from_secs(8));
    }

    #[test]
    fn tampered_public_slots_rejected_by_header_validation() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tampered.json");
        let ks = create_keystore_from_seeds(&[0x21u8; 32], &[0x22u8; 32], 3, b"aad-pass").unwrap();
        write_keystore_atomic(&path, &ks).unwrap();
        let mut tampered = ks.clone();
        tampered.public.slots[0].next_leaf = 1;
        tampered.public.slots[0].bitmap = "0x0000000000000001".to_string();
        let bytes = serialize_keystore(&tampered).unwrap();
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        for result in [
            load_keystore(&path).map(|_| ()),
            load_keystore_public(&path).map(|_| ()),
        ] {
            let err = result.unwrap_err();
            assert!(err.to_string().contains("AAD hash mismatch"), "{err}");
        }
        let err = decrypt_master_seed(&tampered, b"aad-pass").unwrap_err();
        assert!(err.to_string().contains("AAD hash mismatch"), "{err}");
    }

    #[test]
    fn shared_passphrase_validation_and_private_passphrase_files() {
        assert!(validate_passphrase(b"").is_err());
        assert!(validate_passphrase(b" \t\r\n").is_err());
        assert!(validate_passphrase(&vec![b'x'; MAX_PASSPHRASE_BYTES + 1]).is_err());
        assert!(validate_passphrase(b"valid").is_ok());

        let dir = tempdir().unwrap();
        let master = [0x41u8; 32];
        let pk = [0x42u8; 32];
        assert!(create_keystore_from_seeds(&master, &pk, 2, b"   ").is_err());
        assert!(keygen(2, b" \t ").is_err());
        let ks = create_keystore_from_seeds(&master, &pk, 2, b"ok-pass").unwrap();
        assert!(decrypt_master_seed(&ks, b"  ").is_err());

        let ks_path = dir.path().join("ks.json");
        write_keystore_atomic(&ks_path, &ks).unwrap();
        let before = fs::read(&ks_path).unwrap();
        for pass in [b"".as_slice(), b"   ".as_slice(), b"\n\t".as_slice()] {
            assert!(validate_signer_slot(&ks_path, 0, pass).is_err());
            assert!(reserve_leaf(&ks_path, Some(0), None, pass).is_err());
            assert!(sign_and_commit(&ks_path, Some(0), None, pass, 1, &[0u8; 32]).is_err());
        }
        assert_eq!(fs::read(&ks_path).unwrap(), before);

        let pfile = dir.path().join("pass.txt");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            // Insecure group/other-readable modes rejected.
            fs::write(&pfile, b"pass").unwrap();
            fs::set_permissions(&pfile, fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_passphrase_file(&pfile).unwrap_err();
            assert!(err.to_string().contains("insecure permissions"), "{err}");
            fs::set_permissions(&pfile, fs::Permissions::from_mode(0o640)).unwrap();
            assert!(load_passphrase_file(&pfile).is_err());
            // Hardlink rejected.
            write_private_file(&pfile, b"pass");
            let hard = dir.path().join("pass-hard.txt");
            fs::hard_link(&pfile, &hard).unwrap();
            let err = load_passphrase_file(&pfile).unwrap_err();
            assert!(err.to_string().contains("hardlink"), "{err}");
            fs::remove_file(&hard).unwrap();
            // Symlink rejected with O_NOFOLLOW.
            let link = dir.path().join("pass-link.txt");
            symlink(&pfile, &link).unwrap();
            let err = load_passphrase_file(&link).unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
            // Whitespace-only passphrase file rejected.
            write_private_file(&pfile, b"   \n");
            assert!(load_passphrase_file(&pfile).is_err());
            // Valid private file accepted and newline stripped.
            write_private_file(&pfile, b"good-pass\n");
            assert_eq!(load_passphrase_file(&pfile).unwrap().as_bytes(), b"good-pass");
        }
        let _ = pfile;
    }

}
