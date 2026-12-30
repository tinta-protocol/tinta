//! Built-in pure-Rust TON Wallet v4r2 Ed25519 signer and strict signed-BOC
//! structural validator.
//!
//! Zero external crypto dependencies beyond the already-vendored
//! `curve25519-dalek`, `sha2`, `zeroize` and `base64` crates.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;

use base64::Engine;
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::address::TonAddress;
use crate::env::EnvMap;
use crate::error::{CoreError, CoreResult};
use crate::ton::cell::{Cell, CellBuilder};
use crate::ton::rpc::TonRpcTransport;
use crate::ton::stack::StackValue;

pub const WALLET_V4R2_DEFAULT_SUBWALLET_ID: u32 = 698_983_191;
pub const MAX_WALLET_SEED_FILE_BYTES: usize = 4096;
pub const MAX_SIGNED_WALLET_BOC_BYTES: usize = 4 * 1024 * 1024;

/// Standard TON Wallet v4r2 code cell BOC (base64). Its representation hash
/// is pinned by unit test to `feb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0`.
const WALLET_V4R2_CODE_BOC_BASE64: &str = "te6ccgECFAEAAtQAART/APSkE/S88sgLAQIBIAIDAgFIBAUE+PKDCNcYINMf0x/THwL4I7vyZO1E0NMf0x/T//QE0VFDuvKhUVG68qIF+QFUEGT5EPKj+AAkpMjLH1JAyx9SMMv/UhD0AMntVPgPAdMHIcAAn2xRkyDXSpbTB9QC+wDoMOAhwAHjACHAAuMAAcADkTDjDQOkyMsfEssfy/8QERITAubQAdDTAyFxsJJfBOAi10nBIJJfBOAC0x8hghBwbHVnvSKCEGRzdHK9sJJfBeAD+kAwIPpEAcjKB8v/ydDtRNCBAUDXIfQEMFyBAQj0Cm+hMbOSXwfgBdM/yCWCEHBsdWe6kjgw4w0DghBkc3RyupJfBuMNBgcCASAICQB4AfoA9AQw+CdvIjBQCqEhvvLgUIIQcGx1Z4MesXCAGFAEywUmzxZY+gIZ9ADLaRfLH1Jgyz8gyYBA+wAGAIpQBIEBCPRZMO1E0IEBQNcgyAHPFvQAye1UAXKwjiOCEGRzdHKDHrFwgBhQBcsFUAPPFiP6AhPLassfyz/JgED7AJJfA+ICASAKCwBZvSQrb2omhAgKBrkPoCGEcNQICEekk30pkQzmkD6f+YN4EoAbeBAUiYcVnzGEAgFYDA0AEbjJftRNDXCx+AA9sp37UTQgQFA1yH0BDACyMoHy//J0AGBAQj0Cm+hMYAIBIA4PABmtznaiaEAga5Drhf/AABmvHfaiaEAQa5DrhY/AAG7SB/oA1NQi+QAFyMoHFcv/ydB3dIAYyMsFywIizxZQBfoCFMtrEszMyXP7AMhAFIEBCPRR8qcCAHCBAQjXGPoA0z/IVCBHgQEI9FHyp4IQbm90ZXB0gBjIywXLAlAGzxZQBPoCFMtqEssfyz/Jc/sAAgBsgQEI1xj6ANM/MFIkgQEI9Fnyp4IQZHN0cnB0gBjIywXLAlAFzxZQA/oCE8tqyx8Syz/Jc/sAAAr0AMntVA==";

/// Environment variable names accepted for direct hex/base64 wallet seeds.
pub const WALLET_SEED_ENV_NAMES: &[&str] = &[
    "AEGIS_WALLET_SEED",
    "AEGIS_WALLET_SEED_HEX",
    "AEGIS_WALLET_SEED_BASE64",
    "TON_WALLET_V4R2_SEED",
    "TON_WALLET_V4R2_SEED_HEX",
    "TON_WALLET_V4R2_SEED_BASE64",
    "TON_WALLET_SEED",
    "WALLET_V4R2_SEED",
    "WALLET_SEED",
];

/// Environment variable names accepted for 0600-guarded seed files.
pub const WALLET_SEED_FILE_ENV_NAMES: &[&str] = &[
    "AEGIS_WALLET_SEED_FILE",
    "TON_WALLET_V4R2_SEED_FILE",
    "TON_WALLET_SEED_FILE",
    "WALLET_V4R2_SEED_FILE",
    "WALLET_SEED_FILE",
];

// ============================================================================
// RFC 8032 Ed25519
// ============================================================================

/// Derives the RFC 8032 Ed25519 public key from a 32-byte seed.
pub fn ed25519_public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha512::digest(seed);
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(&hash[..32]);
    zeroize::Zeroize::zeroize(&mut hash[..]);
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 127;
    scalar_bytes[31] |= 64;
    let public_key = EdwardsPoint::mul_base_clamped(scalar_bytes)
        .compress()
        .to_bytes();
    scalar_bytes.zeroize();
    public_key
}

/// Signs `msg` with the RFC 8032 Ed25519 pure variant (Section 5.1.6).
pub fn ed25519_sign_rfc8032(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut hash = Zeroizing::new([0u8; 64]);
    hash.copy_from_slice(&Sha512::digest(seed));

    let mut scalar_bytes = Zeroizing::new([0u8; 32]);
    scalar_bytes.copy_from_slice(&hash[..32]);
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 127;
    scalar_bytes[31] |= 64;
    let secret_scalar = Scalar::from_bytes_mod_order(*scalar_bytes);
    let public_key = (ED25519_BASEPOINT_TABLE * &secret_scalar)
        .compress()
        .to_bytes();

    let mut r_hasher = Sha512::new();
    r_hasher.update(&hash[32..]);
    r_hasher.update(msg);
    let mut r_hash = Zeroizing::new([0u8; 64]);
    r_hash.copy_from_slice(&r_hasher.finalize());
    let r_scalar = Scalar::from_bytes_mod_order_wide(&r_hash);
    let r_point = (ED25519_BASEPOINT_TABLE * &r_scalar)
        .compress()
        .to_bytes();

    let mut k_hasher = Sha512::new();
    k_hasher.update(r_point);
    k_hasher.update(public_key);
    k_hasher.update(msg);
    let mut k_hash = Zeroizing::new([0u8; 64]);
    k_hash.copy_from_slice(&k_hasher.finalize());
    let k_scalar = Scalar::from_bytes_mod_order_wide(&k_hash);

    let s = r_scalar + k_scalar * secret_scalar;
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r_point);
    signature[32..].copy_from_slice(&s.to_bytes());
    signature
}

// ============================================================================
// Seed parsing / secure loading
// ============================================================================

fn parse_seed_bytes(raw: &[u8], label: &str) -> CoreResult<Zeroizing<[u8; 32]>> {
    if raw.len() != 32 {
        return Err(CoreError::invalid(format!(
            "{label} must decode to exactly 32 bytes"
        )));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(raw);
    Ok(seed)
}

/// Parses a 32-byte seed encoded as 64 hex characters (optional `0x` prefix).
pub fn parse_wallet_seed_hex(raw: &str) -> CoreResult<Zeroizing<[u8; 32]>> {
    let text = raw.trim();
    let hexpart = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if hexpart.len() != 64 || !hexpart.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::invalid(
            "invalid wallet seed hex (expected 64 hex chars)",
        ));
    }
    let mut decoded = hex::decode(hexpart)
        .map_err(|_| CoreError::invalid("invalid wallet seed hex"))?;
    let parsed = parse_seed_bytes(&decoded, "wallet seed");
    decoded.zeroize();
    parsed
}

/// Parses a 32-byte seed encoded as base64 (standard or URL-safe, padded or raw).
pub fn parse_wallet_seed_base64(raw: &str) -> CoreResult<Zeroizing<[u8; 32]>> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(CoreError::invalid(
            "invalid wallet seed base64 (expected 32 bytes)",
        ));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(text))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(text))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text))
        .map(Zeroizing::new)
        .map_err(|_| {
            CoreError::invalid("invalid wallet seed base64 (expected 32 bytes)")
        })?;
    parse_seed_bytes(&decoded, "wallet seed")
}

/// Parses a 32-byte seed encoded as either hex or base64.
pub fn parse_wallet_seed_text(raw: &str) -> CoreResult<Zeroizing<[u8; 32]>> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(CoreError::invalid(
            "invalid wallet seed (expected 32-byte hex or base64)",
        ));
    }
    if let Ok(seed) = parse_wallet_seed_hex(text) {
        return Ok(seed);
    }
    parse_wallet_seed_base64(text)
}

#[cfg(unix)]
fn read_wallet_seed_file(path: &Path) -> CoreResult<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let path_meta = fs::symlink_metadata(path).map_err(|e| {
        CoreError::Io(format!(
            "failed to stat wallet seed file {}: {e}",
            path.display()
        ))
    })?;
    if path_meta.file_type().is_symlink() {
        return Err(CoreError::invalid(format!(
            "refusing symlink wallet seed file {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CoreError::invalid(format!(
            "wallet seed path is not a regular file: {}",
            path.display()
        )));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                CoreError::invalid(format!(
                    "refusing symlink wallet seed file {}",
                    path.display()
                ))
            } else {
                CoreError::Io(format!(
                    "failed to open wallet seed file {}: {e}",
                    path.display()
                ))
            }
        })?;
    let meta = file.metadata().map_err(|e| {
        CoreError::Io(format!(
            "failed to stat wallet seed file {}: {e}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(CoreError::invalid(format!(
            "wallet seed path is not a regular file: {}",
            path.display()
        )));
    }
    if meta.dev() != path_meta.dev() || meta.ino() != path_meta.ino() {
        return Err(CoreError::invalid(
            "wallet seed path changed while opening (symlink/TOCTOU refused)",
        ));
    }
    if meta.nlink() > 1 || path_meta.nlink() > 1 {
        return Err(CoreError::invalid(format!(
            "refusing hardlink wallet seed file {} (nlink={})",
            path.display(),
            meta.nlink().max(path_meta.nlink())
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(CoreError::invalid(format!(
            "wallet seed file {} has insecure permissions {:o}; expected 0600 (no group/other access)",
            path.display(),
            mode
        )));
    }
    if meta.len() > MAX_WALLET_SEED_FILE_BYTES as u64 {
        return Err(CoreError::invalid(format!(
            "wallet seed file exceeds max size {MAX_WALLET_SEED_FILE_BYTES} bytes"
        )));
    }
    read_limited_seed_file(file)
}

#[cfg(not(unix))]
fn read_wallet_seed_file(path: &Path) -> CoreResult<Vec<u8>> {
    let path_meta = fs::symlink_metadata(path).map_err(|e| {
        CoreError::Io(format!(
            "failed to stat wallet seed file {}: {e}",
            path.display()
        ))
    })?;
    if path_meta.file_type().is_symlink() {
        return Err(CoreError::invalid(format!(
            "refusing symlink wallet seed file {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CoreError::invalid(format!(
            "wallet seed path is not a regular file: {}",
            path.display()
        )));
    }
    if path_meta.len() > MAX_WALLET_SEED_FILE_BYTES as u64 {
        return Err(CoreError::invalid(format!(
            "wallet seed file exceeds max size {MAX_WALLET_SEED_FILE_BYTES} bytes"
        )));
    }
    let file = File::open(path).map_err(|e| {
        CoreError::Io(format!(
            "failed to open wallet seed file {}: {e}",
            path.display()
        ))
    })?;
    read_limited_seed_file(file)
}

fn read_limited_seed_file(file: File) -> CoreResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_WALLET_SEED_FILE_BYTES as u64 + 1);
    limited.read_to_end(&mut bytes)?;
    if bytes.len() > MAX_WALLET_SEED_FILE_BYTES {
        bytes.zeroize();
        return Err(CoreError::invalid(format!(
            "wallet seed file exceeds max size {MAX_WALLET_SEED_FILE_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

/// Loads a 32-byte hex/base64 wallet seed from a 0600-guarded regular file.
pub fn load_wallet_seed_file(path: &Path) -> CoreResult<Zeroizing<[u8; 32]>> {
    let mut bytes = read_wallet_seed_file(path)?;
    let parsed = match std::str::from_utf8(&bytes) {
        Ok(text) => parse_wallet_seed_text(text),
        Err(_) => Err(CoreError::invalid(
            "wallet seed file is not valid UTF-8",
        )),
    };
    bytes.zeroize();
    parsed
}

// ============================================================================
// Wallet v4r2 code / StateInit / address derivation
// ============================================================================

pub fn wallet_v4r2_code_boc() -> CoreResult<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(WALLET_V4R2_CODE_BOC_BASE64)
        .map_err(|_| CoreError::Protocol("embedded wallet v4r2 code BOC is invalid".to_string()))
}

pub fn wallet_v4r2_code_cell() -> CoreResult<Cell> {
    let bytes = wallet_v4r2_code_boc()?;
    let mut roots = Cell::from_boc(&bytes)?;
    if roots.len() != 1 {
        return Err(CoreError::Protocol(format!(
            "embedded wallet v4r2 code BOC must contain exactly 1 root, got {}",
            roots.len()
        )));
    }
    roots
        .pop()
        .ok_or_else(|| CoreError::Protocol("embedded wallet v4r2 code BOC is empty".to_string()))
}

fn build_wallet_v4r2_data(
    seqno: u32,
    subwallet_id: u32,
    public_key: &[u8; 32],
) -> CoreResult<Cell> {
    let mut builder = CellBuilder::new();
    builder.store_uint_u64(u64::from(seqno), 32)?;
    builder.store_uint_u64(u64::from(subwallet_id), 32)?;
    builder.store_bytes(public_key)?;
    builder.store_bit(false)?; // empty plugins dict
    builder.build()
}

/// Builds Wallet v4r2 `StateInit` for `(public_key, subwallet_id)`.
pub fn build_wallet_v4r2_state_init(
    public_key: &[u8; 32],
    subwallet_id: u32,
) -> CoreResult<Cell> {
    let code = wallet_v4r2_code_cell()?;
    let data = build_wallet_v4r2_data(0, subwallet_id, public_key)?;
    let mut builder = CellBuilder::new();
    builder.store_bit(false)?; // split_depth:Nothing
    builder.store_bit(false)?; // special:Nothing
    builder.store_bit(true)?; // code:Just
    builder.store_ref(code)?;
    builder.store_bit(true)?; // data:Just
    builder.store_ref(data)?;
    builder.store_bit(false)?; // library:empty
    builder.build()
}

// ============================================================================
// WalletV4R2Signer
// ============================================================================

pub struct WalletV4R2Signer {
    seed: Zeroizing<[u8; 32]>,
    public_key: [u8; 32],
    subwallet_id: u32,
    address: TonAddress,
}

impl fmt::Debug for WalletV4R2Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletV4R2Signer")
            .field("address", &self.address.to_raw_string())
            .field("public_key", &hex::encode(self.public_key))
            .field("subwallet_id", &self.subwallet_id)
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for WalletV4R2Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WalletV4R2Signer({})", self.address.to_raw_string())
    }
}

impl WalletV4R2Signer {
    /// Constructs a signer from a 32-byte seed (array, slice, `Zeroizing`, etc.)
    /// using the default TON Wallet v4r2 subwallet id.
    pub fn from_seed(seed: impl AsRef<[u8]>) -> CoreResult<Self> {
        Self::from_seed_with_subwallet_id(seed, WALLET_V4R2_DEFAULT_SUBWALLET_ID)
    }

    pub fn from_seed_with_subwallet_id(
        seed: impl AsRef<[u8]>,
        subwallet_id: u32,
    ) -> CoreResult<Self> {
        let raw = seed.as_ref();
        let seed = parse_seed_bytes(raw, "wallet seed")?;
        let public_key = ed25519_public_key_from_seed(&seed);
        let state_init = build_wallet_v4r2_state_init(&public_key, subwallet_id)?;
        let address = TonAddress::new(0, state_init.hash());
        Ok(Self {
            seed,
            public_key,
            subwallet_id,
            address,
        })
    }

    pub fn new(seed: impl AsRef<[u8]>) -> CoreResult<Self> {
        Self::from_seed(seed)
    }

    pub fn from_seed_hex(raw: &str) -> CoreResult<Self> {
        Self::from_seed(parse_wallet_seed_hex(raw)?)
    }

    pub fn from_seed_base64(raw: &str) -> CoreResult<Self> {
        Self::from_seed(parse_wallet_seed_base64(raw)?)
    }

    pub fn from_seed_text(raw: &str) -> CoreResult<Self> {
        Self::from_seed(parse_wallet_seed_text(raw)?)
    }

    pub fn from_file(path: &Path) -> CoreResult<Self> {
        Self::from_seed(load_wallet_seed_file(path)?)
    }

    pub fn load_from_file(path: &Path) -> CoreResult<Self> {
        Self::from_file(path)
    }

    pub fn from_env(env: &EnvMap) -> CoreResult<Self> {
        for name in WALLET_SEED_ENV_NAMES {
            if let Some(raw) = env.get(*name) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    if trimmed.len() > MAX_WALLET_SEED_FILE_BYTES {
                        return Err(CoreError::Config(format!(
                            "Environment variable {name} exceeds max length"
                        )));
                    }
                    let seed = parse_wallet_seed_text(trimmed)?;
                    return Self::from_seed(seed);
                }
            }
        }
        for name in WALLET_SEED_FILE_ENV_NAMES {
            if let Some(raw) = env.get(*name) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    if trimmed.len() > 512
                        || trimmed.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
                    {
                        return Err(CoreError::Config(format!(
                            "Invalid path for {name}"
                        )));
                    }
                    return Self::from_file(Path::new(trimmed));
                }
            }
        }
        Err(CoreError::Config(
            "Missing required wallet seed: set a wallet seed env var or seed file env var".to_string(),
        ))
    }

    pub fn from_process_env() -> CoreResult<Self> {
        Self::from_env(&crate::env::env_from_process())
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key)
    }

    pub fn subwallet_id(&self) -> u32 {
        self.subwallet_id
    }

    pub fn wallet_id(&self) -> u32 {
        self.subwallet_id
    }

    pub fn address(&self) -> TonAddress {
        self.address
    }

    pub fn state_init_cell(&self) -> CoreResult<Cell> {
        build_wallet_v4r2_state_init(&self.public_key, self.subwallet_id)
    }

    /// Builds a signed Wallet v4r2 external-in transfer BOC for a single
    /// internal message to `dest`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_signed_v4r2_transfer_boc(
        &self,
        dest: &TonAddress,
        ton_amount_nano: u128,
        body: Cell,
        seqno: u32,
        valid_until: u32,
        send_mode: u8,
        attach_state_init: bool,
    ) -> CoreResult<Vec<u8>> {
        if !dest.is_basechain() {
            return Err(CoreError::Address(format!(
                "wallet transfer destination must be Basechain (wc=0); rejected workchain {}",
                dest.workchain
            )));
        }
        let internal_msg = build_internal_transfer_cell(dest, ton_amount_nano, body)?;
        let signing_payload = build_signing_payload_cell(
            self.subwallet_id,
            valid_until,
            seqno,
            send_mode,
            &internal_msg,
        )?;
        let signature =
            ed25519_sign_rfc8032(&self.seed, &signing_payload.hash());

        let mut body_builder = CellBuilder::new();
        body_builder.store_bytes(&signature)?;
        body_builder.store_uint_u64(u64::from(self.subwallet_id), 32)?;
        body_builder.store_uint_u64(u64::from(valid_until), 32)?;
        body_builder.store_uint_u64(u64::from(seqno), 32)?;
        body_builder.store_uint_u64(0, 8)?; // extended action op: sendMsg
        body_builder.store_uint_u64(u64::from(send_mode), 8)?;
        body_builder.store_ref(internal_msg)?;
        let wallet_body = body_builder.build()?;

        let mut outer = CellBuilder::new();
        outer.store_uint_u64(0b10, 2)?; // ext_in_msg_info$10
        outer.store_uint_u64(0, 2)?; // src:addr_none
        outer.store_address(&self.address)?;
        outer.store_coins(0)?; // import_fee
        if attach_state_init {
            let state_init = self.state_init_cell()?;
            outer.store_bit(true)?; // init:Just
            outer.store_bit(true)?; // Either right: ^StateInit
            outer.store_ref(state_init)?;
        } else {
            outer.store_bit(false)?; // init:Nothing
        }
        outer.store_bit(true)?; // body Either right: ^X
        outer.store_ref(wallet_body)?;
        Ok(outer.build()?.to_boc())
    }
}

fn build_internal_transfer_cell(
    dest: &TonAddress,
    ton_amount_nano: u128,
    body: Cell,
) -> CoreResult<Cell> {
    let mut builder = CellBuilder::new();
    builder.store_bit(false)?; // int_msg_info$0
    builder.store_bit(true)?; // ihr_disabled
    builder.store_bit(true)?; // bounce
    builder.store_bit(false)?; // bounced
    builder.store_uint_u64(0, 2)?; // src:addr_none
    builder.store_address(dest)?;
    builder.store_coins(ton_amount_nano)?;
    builder.store_bit(false)?; // other:ExtraCurrencyCollection empty
    builder.store_coins(0)?; // ihr_fee
    builder.store_coins(0)?; // fwd_fee
    builder.store_uint_u64(0, 64)?; // created_lt
    builder.store_uint_u64(0, 32)?; // created_at
    builder.store_bit(false)?; // init:Nothing
    builder.store_bit(true)?; // body Either right: ^body
    builder.store_ref(body)?;
    builder.build()
}

fn build_signing_payload_cell(
    subwallet_id: u32,
    valid_until: u32,
    seqno: u32,
    send_mode: u8,
    internal_msg: &Cell,
) -> CoreResult<Cell> {
    let mut builder = CellBuilder::new();
    builder.store_uint_u64(u64::from(subwallet_id), 32)?;
    builder.store_uint_u64(u64::from(valid_until), 32)?;
    builder.store_uint_u64(u64::from(seqno), 32)?;
    builder.store_uint_u64(0, 8)?; // op: 0 (sendMsg)
    builder.store_uint_u64(u64::from(send_mode), 8)?;
    builder.store_ref(internal_msg.clone())?;
    builder.build()
}

// ============================================================================
// Seqno fetch + strict signed-BOC validator
// ============================================================================

/// Fetches Wallet v4r2 `seqno()` via `run_get_method`, failing cleanly on a
/// non-zero TVM exit code or an uninitialized/empty account stack.
pub async fn fetch_wallet_seqno(
    transport: &dyn TonRpcTransport,
    wallet_addr: &TonAddress,
) -> CoreResult<u32> {
    if !wallet_addr.is_basechain() {
        return Err(CoreError::Address(format!(
            "wallet address must be Basechain (wc=0); rejected workchain {}",
            wallet_addr.workchain
        )));
    }
    let res = transport
        .run_get_method(wallet_addr, "seqno", Vec::new())
        .await?;
    if res.exit_code != 0 {
        return Err(CoreError::Rpc {
            method: "seqno".to_string(),
            exit_code: res.exit_code,
        });
    }
    match res.stack.as_slice() {
        [StackValue::Int(value)] => value.to_u32().map_err(|e| {
            CoreError::Protocol(format!("wallet seqno getter returned invalid value: {e}"))
        }),
        [] => Err(CoreError::Protocol(
            "wallet seqno getter returned empty stack (uninitialized wallet account?)".to_string(),
        )),
        _ => Err(CoreError::Protocol(
            "wallet seqno getter returned malformed stack".to_string(),
        )),
    }
}

struct WalletCellCursor<'a> {
    cell: &'a Cell,
    bit: usize,
    ref_idx: usize,
}

impl<'a> WalletCellCursor<'a> {
    fn new(cell: &'a Cell) -> Self {
        Self {
            cell,
            bit: 0,
            ref_idx: 0,
        }
    }

    fn remaining_bits(&self) -> usize {
        self.cell.bit_len().saturating_sub(self.bit)
    }

    fn remaining_refs(&self) -> usize {
        self.cell.refs().len().saturating_sub(self.ref_idx)
    }

    fn read_bit(&mut self) -> CoreResult<bool> {
        if self.bit >= self.cell.bit_len() {
            return Err(CoreError::Protocol(
                "truncated signed wallet BOC cell".to_string(),
            ));
        }
        let byte = self.cell.data()[self.bit / 8];
        let bit = ((byte >> (7 - (self.bit % 8))) & 1) != 0;
        self.bit += 1;
        Ok(bit)
    }

    fn read_u64(&mut self, bits: usize) -> CoreResult<u64> {
        if bits > 64 {
            return Err(CoreError::Protocol(
                "invalid signed wallet BOC bit read width".to_string(),
            ));
        }
        let mut out = 0u64;
        for _ in 0..bits {
            out = (out << 1) | u64::from(self.read_bit()?);
        }
        Ok(out)
    }

    fn read_u128(&mut self, bits: usize) -> CoreResult<u128> {
        if bits > 128 {
            return Err(CoreError::Protocol(
                "invalid signed wallet BOC bit read width".to_string(),
            ));
        }
        let mut out = 0u128;
        for _ in 0..bits {
            out = (out << 1) | u128::from(self.read_bit()?);
        }
        Ok(out)
    }

    fn skip_bits(&mut self, bits: usize) -> CoreResult<()> {
        let end = self.bit.checked_add(bits).ok_or_else(|| {
            CoreError::Protocol("signed wallet BOC bit offset overflow".to_string())
        })?;
        if end > self.cell.bit_len() {
            return Err(CoreError::Protocol(
                "truncated signed wallet BOC cell".to_string(),
            ));
        }
        self.bit = end;
        Ok(())
    }

    fn read_ref(&mut self) -> CoreResult<&'a Cell> {
        let child = self.cell.refs().get(self.ref_idx).ok_or_else(|| {
            CoreError::Protocol("missing signed wallet BOC cell reference".to_string())
        })?;
        self.ref_idx += 1;
        Ok(child)
    }

    fn read_coins(&mut self) -> CoreResult<u128> {
        let len = self.read_u64(4)? as usize;
        if len > 15 {
            return Err(CoreError::Protocol(
                "signed wallet BOC Coins length exceeds 15 bytes".to_string(),
            ));
        }
        self.read_u128(len * 8)
    }

    fn skip_msg_address(&mut self) -> CoreResult<()> {
        let tag = self.read_u64(2)?;
        match tag {
            0 => Ok(()), // addr_none
            2 => {
                if self.read_bit()? {
                    return Err(CoreError::Protocol(
                        "anycast source address is not allowed".to_string(),
                    ));
                }
                self.skip_bits(8 + 256)
            }
            other => Err(CoreError::Protocol(format!(
                "unsupported message address tag {other}"
            ))),
        }
    }

    fn read_basechain_address(&mut self) -> CoreResult<TonAddress> {
        let tag = self.read_u64(2)?;
        if tag != 2 {
            return Err(CoreError::Address(format!(
                "expected addr_std message destination, got tag {tag}"
            )));
        }
        if self.read_bit()? {
            return Err(CoreError::Address(
                "anycast destination address is not allowed".to_string(),
            ));
        }
        let wc_raw = self.read_u64(8)? as u8;
        let wc = wc_raw as i8;
        if wc != 0 {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {wc}"
            )));
        }
        let mut hash = [0u8; 32];
        for chunk in hash.chunks_mut(8) {
            let word = self.read_u64(64)?;
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        Ok(TonAddress::new(0, hash))
    }

    fn skip_state_init_inline(&mut self) -> CoreResult<()> {
        if self.read_bit()? {
            self.skip_bits(5)?; // split_depth
        }
        if self.read_bit()? {
            self.skip_bits(2)?; // special: TickTock
        }
        if self.read_bit()? {
            let _ = self.read_ref()?; // code
        }
        if self.read_bit()? {
            let _ = self.read_ref()?; // data
        }
        if self.read_bit()? {
            let _ = self.read_ref()?; // library root
        }
        Ok(())
    }

    fn skip_maybe_state_init(&mut self) -> CoreResult<()> {
        if self.read_bit()? {
            if self.read_bit()? {
                let _ = self.read_ref()?; // ^StateInit
            } else {
                self.skip_state_init_inline()?;
            }
        }
        Ok(())
    }

    fn remaining_cell(&self) -> CoreResult<Cell> {
        let bit_len = self.remaining_bits();
        let mut data = vec![0u8; bit_len.div_ceil(8)];
        for i in 0..bit_len {
            let pos = self.bit + i;
            let byte = self.cell.data()[pos / 8];
            if ((byte >> (7 - (pos % 8))) & 1) != 0 {
                data[i / 8] |= 1u8 << (7 - (i % 8));
            }
        }
        let refs = self.cell.refs()[self.ref_idx..].to_vec();
        Cell::new(&data, bit_len, refs)
    }
}

fn internal_message_matches(
    cell: &Cell,
    expected_dest: &TonAddress,
    min_ton_nano: u128,
    expected_body_hash: &[u8; 32],
) -> CoreResult<()> {
    let mut cursor = WalletCellCursor::new(cell);
    if cursor.read_bit()? {
        return Err(CoreError::Protocol(
            "expected int_msg_info$0 direct wallet child".to_string(),
        ));
    }
    let _ihr_disabled = cursor.read_bit()?;
    let _bounce = cursor.read_bit()?;
    let _bounced = cursor.read_bit()?;
    cursor.skip_msg_address()?; // src
    let dest = cursor.read_basechain_address()?;
    if dest != *expected_dest {
        return Err(CoreError::Address(
            "internal message destination mismatch".to_string(),
        ));
    }
    let value = cursor.read_coins()?;
    if value < min_ton_nano {
        return Err(CoreError::Protocol(format!(
            "internal message value {value} below minimum {min_ton_nano}"
        )));
    }
    if cursor.read_bit()? {
        let _ = cursor.read_ref()?; // extra currencies dict
    }
    let _ihr_fee = cursor.read_coins()?;
    let _fwd_fee = cursor.read_coins()?;
    let _created_lt = cursor.read_u64(64)?;
    let _created_at = cursor.read_u64(32)?;
    cursor.skip_maybe_state_init()?;
    let body_is_ref = cursor.read_bit()?;
    let body_cell = if body_is_ref {
        let cell = cursor.read_ref()?.clone();
        if cursor.remaining_bits() != 0 || cursor.remaining_refs() != 0 {
            return Err(CoreError::Protocol(
                "unexpected trailing bits/refs after internal message body ref".to_string(),
            ));
        }
        cell
    } else {
        cursor.remaining_cell()?
    };
    if body_cell.hash() != *expected_body_hash {
        return Err(CoreError::Protocol(
            "internal message body hash mismatch".to_string(),
        ));
    }
    Ok(())
}

/// Only `send_mode=3` (PAY_GAS_SEPARATELY | IGNORE_ERRORS) is accepted in
/// signed wallet external-in bodies; carry-all-balance (`128`) and
/// self-destruct/other modes are rejected structurally.
const SIGNED_WALLET_ALLOWED_SEND_MODE: u8 = 3;

fn validate_signed_wallet_external_boc_fields(
    boc: &[u8],
    expected_wallet: Option<&TonAddress>,
    expected_dest: &TonAddress,
    min_ton_nano: u128,
    expected_body_hash: &[u8; 32],
) -> CoreResult<(u32, u32)> {
    if boc.is_empty() {
        return Err(CoreError::Protocol(
            "signed wallet BOC is empty".to_string(),
        ));
    }
    if boc.len() > MAX_SIGNED_WALLET_BOC_BYTES {
        return Err(CoreError::Protocol(format!(
            "signed wallet BOC exceeds max size {MAX_SIGNED_WALLET_BOC_BYTES} bytes"
        )));
    }
    let roots = Cell::from_boc(boc)?;
    if roots.len() != 1 {
        return Err(CoreError::Protocol(format!(
            "signed wallet BOC must contain exactly 1 root, got {}",
            roots.len()
        )));
    }
    let root = roots
        .first()
        .ok_or_else(|| CoreError::Protocol("signed wallet BOC is empty".to_string()))?;
    let mut cursor = WalletCellCursor::new(root);
    let tag = cursor.read_u64(2)?;
    if tag != 0b10 {
        return Err(CoreError::Protocol(format!(
            "expected ext_in_msg_info$10 root, got tag {tag}"
        )));
    }
    cursor.skip_msg_address()?; // src: addr_none or valid address
    let dest = cursor.read_basechain_address()?;
    if let Some(expected_wallet) = expected_wallet {
        if dest != *expected_wallet {
            return Err(CoreError::Address(
                "signed wallet external message destination does not match expected wallet"
                    .to_string(),
            ));
        }
    }
    let _import_fee = cursor.read_coins()?;
    cursor.skip_maybe_state_init()?;
    let body_is_ref = cursor.read_bit()?;
    let wallet_body = if body_is_ref {
        cursor.read_ref()?.clone()
    } else {
        cursor.remaining_cell()?
    };
    if body_is_ref && (cursor.remaining_bits() != 0 || cursor.remaining_refs() != 0) {
        return Err(CoreError::Protocol(
            "unexpected trailing bits/refs in signed wallet external message".to_string(),
        ));
    }
    let [only_child] = wallet_body.refs() else {
        return Err(CoreError::Protocol(format!(
            "signed wallet body must contain exactly 1 direct internal message ref, got {}",
            wallet_body.refs().len()
        )));
    };
    let mut body_cursor = WalletCellCursor::new(&wallet_body);
    let (subwallet_id, valid_until) = match wallet_body.bit_len() {
        // Wallet v4r2 single-send: sig(512) + subwallet_id(32) + valid_until(32)
        // + seqno(32) + op(8) + send_mode(8); only op=0 (sendMsg) is allowed.
        624 => {
            body_cursor.skip_bits(512)?;
            let subwallet_id = u32::try_from(body_cursor.read_u64(32)?).map_err(|_| {
                CoreError::Protocol("signed wallet v4r2 subwallet_id out of range".to_string())
            })?;
            let valid_until = u32::try_from(body_cursor.read_u64(32)?).map_err(|_| {
                CoreError::Protocol("signed wallet v4r2 valid_until out of range".to_string())
            })?;
            let _seqno = body_cursor.read_u64(32)?;
            let op = body_cursor.read_u64(8)?;
            if op != 0 {
                return Err(CoreError::Protocol(format!(
                    "signed wallet v4r2 body has unsupported extended action op {op}; only sendMsg op=0 is allowed"
                )));
            }
            let send_mode = body_cursor.read_u64(8)? as u8;
            if send_mode != SIGNED_WALLET_ALLOWED_SEND_MODE {
                return Err(CoreError::Protocol(format!(
                    "signed wallet v4r2 body has unsupported send_mode {send_mode}; only send_mode={SIGNED_WALLET_ALLOWED_SEND_MODE} (PAY_GAS_SEPARATELY|IGNORE_ERRORS) is allowed"
                )));
            }
            if valid_until == 0 {
                return Err(CoreError::Protocol(
                    "signed wallet v4r2 body has valid_until=0".to_string(),
                ));
            }
            (subwallet_id, valid_until)
        }
        // Wallet v3r2 single-send: sig(512) + subwallet_id(32) + valid_until(32)
        // + seqno(32) + send_mode(8).
        616 => {
            body_cursor.skip_bits(512)?;
            let subwallet_id = u32::try_from(body_cursor.read_u64(32)?).map_err(|_| {
                CoreError::Protocol("signed wallet v3r2 subwallet_id out of range".to_string())
            })?;
            let valid_until = u32::try_from(body_cursor.read_u64(32)?).map_err(|_| {
                CoreError::Protocol("signed wallet v3r2 valid_until out of range".to_string())
            })?;
            let _seqno = body_cursor.read_u64(32)?;
            let send_mode = body_cursor.read_u64(8)? as u8;
            if send_mode != SIGNED_WALLET_ALLOWED_SEND_MODE {
                return Err(CoreError::Protocol(format!(
                    "signed wallet v3r2 body has unsupported send_mode {send_mode}; only send_mode={SIGNED_WALLET_ALLOWED_SEND_MODE} (PAY_GAS_SEPARATELY|IGNORE_ERRORS) is allowed"
                )));
            }
            if valid_until == 0 {
                return Err(CoreError::Protocol(
                    "signed wallet v3r2 body has valid_until=0".to_string(),
                ));
            }
            (subwallet_id, valid_until)
        }
        bit_len => {
            return Err(CoreError::Protocol(format!(
                "signed wallet body has unsupported bit length {bit_len}; expected 624 (v4r2) or 616 (v3r2)"
            )));
        }
    };
    if body_cursor.remaining_bits() != 0 {
        return Err(CoreError::Protocol(
            "unexpected trailing bits in signed wallet body".to_string(),
        ));
    }
    internal_message_matches(
        only_child,
        expected_dest,
        min_ton_nano,
        expected_body_hash,
    )
    .map_err(|err| {
        CoreError::Protocol(format!(
            "signed wallet body direct internal message failed validation: {err}"
        ))
    })?;
    Ok((subwallet_id, valid_until))
}

/// Strictly validates a signed Wallet v4r2/v3r2 external-in BOC structurally:
/// exactly one `ext_in_msg_info` root, optional wallet init, a single-send
/// wallet body with exactly one direct child ref, and an exact wallet body bit
/// layout: 512-bit signature + 32-bit subwallet_id + 32-bit valid_until +
/// 32-bit seqno + 8-bit send_mode (616 bits, Wallet v3r2) or the same plus an
/// 8-bit extended-action `op` that must be `0` for sendMsg (624 bits, Wallet
/// v4r2). `send_mode` must be exactly `3` and `valid_until` must be non-zero.
/// Truncated or trailing bits are rejected. The sole direct child ref must
/// parse as an `int_msg_info` to `expected_dest` with value
/// >= `min_ton_nano` and body hash == `expected_body_hash`.
pub fn validate_signed_wallet_external_boc(
    boc: &[u8],
    expected_wallet: Option<&TonAddress>,
    expected_dest: &TonAddress,
    min_ton_nano: u128,
    expected_body_hash: &[u8; 32],
) -> CoreResult<()> {
    validate_signed_wallet_external_boc_fields(
        boc,
        expected_wallet,
        expected_dest,
        min_ton_nano,
        expected_body_hash,
    )
    .map(|_| ())
}

/// Structural validation plus optional policy checks: when
/// `expected_subwallet_id` is provided the wallet body subwallet id must
/// match, and when `now_ts` is provided `valid_until` must satisfy
/// `now < valid_until <= now + max_valid_until_skew_sec`.
#[allow(clippy::too_many_arguments)]
pub fn validate_signed_wallet_external_boc_with_policy(

    boc: &[u8],
    expected_wallet: Option<&TonAddress>,
    expected_dest: &TonAddress,
    min_ton_nano: u128,
    expected_body_hash: &[u8; 32],
    expected_subwallet_id: Option<u32>,
    now_ts: Option<u64>,
    max_valid_until_skew_sec: u64,
) -> CoreResult<()> {
    let (subwallet_id, valid_until) = validate_signed_wallet_external_boc_fields(
        boc,
        expected_wallet,
        expected_dest,
        min_ton_nano,
        expected_body_hash,
    )?;
    if let Some(expected) = expected_subwallet_id {
        if subwallet_id != expected {
            return Err(CoreError::Protocol(format!(
                "signed wallet body subwallet_id {subwallet_id} does not match expected {expected}"
            )));
        }
    }
    if let Some(now) = now_ts {
        let valid_until_u64 = u64::from(valid_until);
        let max_valid_until = now.saturating_add(max_valid_until_skew_sec);
        if valid_until_u64 <= now || valid_until_u64 > max_valid_until {
            return Err(CoreError::Protocol(format!(
                "signed wallet body valid_until {valid_until} outside allowed window ({now} < valid_until <= {max_valid_until})"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ton::stack::{GetMethodResult, SendBocResult};
    use async_trait::async_trait;
    use std::sync::Mutex;
    use tempfile::tempdir;

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    fn hex64(s: &str) -> [u8; 64] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    fn test_dest() -> TonAddress {
        TonAddress::new(0, [0x22; 32])
    }

    fn test_body() -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint_u64(0xdead_beef, 32).unwrap();
        b.store_uint_u64(42, 64).unwrap();
        b.build().unwrap()
    }

    #[test]
    fn ed25519_matches_rfc8032_test_vectors_one_through_three() {
        // RFC 8032 Section 7.1 TEST 1 (empty message).
        let seed1 = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pub1 = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig1 = hex64("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        assert_eq!(ed25519_public_key_from_seed(&seed1), pub1);
        assert_eq!(ed25519_sign_rfc8032(&seed1, b""), sig1);

        // RFC 8032 Section 7.1 TEST 2 (1-byte message).
        let seed2 = hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pub2 = hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let msg2 = [0x72u8];
        let sig2 = hex64("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        assert_eq!(ed25519_public_key_from_seed(&seed2), pub2);
        assert_eq!(ed25519_sign_rfc8032(&seed2, &msg2), sig2);

        // RFC 8032 Section 7.1 TEST 3 (2-byte message).
        let seed3 = hex32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let pub3 = hex32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let msg3 = [0xafu8, 0x82u8];
        let sig3 = hex64("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
        assert_eq!(ed25519_public_key_from_seed(&seed3), pub3);
        assert_eq!(ed25519_sign_rfc8032(&seed3, &msg3), sig3);
    }

    #[test]
    fn wallet_v4r2_code_hash_and_address_match_standard_wallet() {
        let code = wallet_v4r2_code_cell().unwrap();
        assert_eq!(
            code.hash_hex(),
            "feb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0"
        );
        let seed = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let signer = WalletV4R2Signer::from_seed(seed).unwrap();
        assert_eq!(signer.subwallet_id(), WALLET_V4R2_DEFAULT_SUBWALLET_ID);
        assert_eq!(
            signer.public_key(),
            hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        assert_eq!(
            signer.address().to_raw_string(),
            "0:cdac97c9162b2e141ad4463828b2a70efdf8762b97e83563f352becf902e88a6"
        );
        assert!(signer.address().is_basechain());
    }

    #[test]
    fn signed_transfer_boc_validates_and_rejects_tampering() {
        let seed = hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let signer = WalletV4R2Signer::from_seed(seed).unwrap();
        let dest = test_dest();
        let body = test_body();
        let body_hash = body.hash();
        let boc = signer
            .build_signed_v4r2_transfer_boc(&dest, 250_000_000, body.clone(), 3, 1_700_000_060, 3, false)
            .unwrap();
        validate_signed_wallet_external_boc(
            &boc,
            Some(&signer.address()),
            &dest,
            250_000_000,
            &body_hash,
        )
        .unwrap();

        // attach_state_init path also validates.
        let boc_init = signer
            .build_signed_v4r2_transfer_boc(&dest, 250_000_000, body.clone(), 4, 1_700_000_060, 3, true)
            .unwrap();
        validate_signed_wallet_external_boc(
            &boc_init,
            Some(&signer.address()),
            &dest,
            1_000,
            &body_hash,
        )
        .unwrap();

        // Wrong expected wallet.
        let other_wallet = WalletV4R2Signer::from_seed([0x77u8; 32]).unwrap().address();
        assert!(validate_signed_wallet_external_boc(
            &boc,
            Some(&other_wallet),
            &dest,
            250_000_000,
            &body_hash,
        )
        .is_err());

        // Tampered destination.
        let other_dest = TonAddress::new(0, [0x33; 32]);
        assert!(validate_signed_wallet_external_boc(
            &boc,
            Some(&signer.address()),
            &other_dest,
            250_000_000,
            &body_hash,
        )
        .is_err());

        // Tampered body hash.
        let wrong_body_hash = test_body_other().hash();
        assert!(validate_signed_wallet_external_boc(
            &boc,
            Some(&signer.address()),
            &dest,
            250_000_000,
            &wrong_body_hash,
        )
        .is_err());

        // Insufficient TON amount.
        assert!(validate_signed_wallet_external_boc(
            &boc,
            Some(&signer.address()),
            &dest,
            250_000_001,
            &body_hash,
        )
        .is_err());
    }

    fn test_body_other() -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint_u64(0x1234, 32).unwrap();
        b.build().unwrap()
    }

    fn wrap_external_with_wallet_body(
        wallet: &TonAddress,
        wallet_body: Cell,
        attach_state_init: Option<Cell>,
    ) -> Vec<u8> {
        let mut outer = CellBuilder::new();
        outer.store_uint_u64(0b10, 2).unwrap();
        outer.store_uint_u64(0, 2).unwrap();
        outer.store_address(wallet).unwrap();
        outer.store_coins(0).unwrap();
        if let Some(init) = attach_state_init {
            outer.store_bit(true).unwrap();
            outer.store_bit(true).unwrap();
            outer.store_ref(init).unwrap();
        } else {
            outer.store_bit(false).unwrap();
        }
        outer.store_bit(true).unwrap();
        outer.store_ref(wallet_body).unwrap();
        outer.build().unwrap().to_boc()
    }

    fn manual_wallet_body_with_direct_refs(refs: Vec<Cell>) -> Cell {
        manual_v4r2_wallet_body_with_op(refs, 0)
    }

    fn manual_v4r2_wallet_body_with_op(refs: Vec<Cell>, op: u8) -> Cell {
        let mut wb = CellBuilder::new();
        wb.store_bytes(&[0u8; 64]).unwrap(); // 512-bit signature placeholder
        wb.store_uint_u64(u64::from(WALLET_V4R2_DEFAULT_SUBWALLET_ID), 32)
            .unwrap();
        wb.store_uint_u64(1_700_000_060, 32).unwrap();
        wb.store_uint_u64(1, 32).unwrap();
        wb.store_uint_u64(u64::from(op), 8).unwrap();
        wb.store_uint_u64(3, 8).unwrap();
        for r in refs {
            wb.store_ref(r).unwrap();
        }
        wb.build().unwrap()
    }

    fn manual_v3r2_wallet_body_with_direct_refs(refs: Vec<Cell>) -> Cell {
        let mut wb = CellBuilder::new();
        wb.store_bytes(&[0u8; 64]).unwrap(); // 512-bit signature placeholder
        wb.store_uint_u64(u64::from(WALLET_V4R2_DEFAULT_SUBWALLET_ID), 32)
            .unwrap();
        wb.store_uint_u64(1_700_000_060, 32).unwrap();
        wb.store_uint_u64(1, 32).unwrap();
        wb.store_uint_u64(3, 8).unwrap(); // send_mode only (no op byte)
        for r in refs {
            wb.store_ref(r).unwrap();
        }
        wb.build().unwrap()
    }

    fn manual_v4r2_wallet_body_custom(
        refs: Vec<Cell>,
        subwallet_id: u32,
        valid_until: u32,
        seqno: u32,
        op: u8,
        send_mode: u8,
    ) -> Cell {
        let mut wb = CellBuilder::new();
        wb.store_bytes(&[0u8; 64]).unwrap(); // 512-bit signature placeholder
        wb.store_uint_u64(u64::from(subwallet_id), 32).unwrap();
        wb.store_uint_u64(u64::from(valid_until), 32).unwrap();
        wb.store_uint_u64(u64::from(seqno), 32).unwrap();
        wb.store_uint_u64(u64::from(op), 8).unwrap();
        wb.store_uint_u64(u64::from(send_mode), 8).unwrap();
        for r in refs {
            wb.store_ref(r).unwrap();
        }
        wb.build().unwrap()
    }

    fn manual_v3r2_wallet_body_custom(
        refs: Vec<Cell>,
        subwallet_id: u32,
        valid_until: u32,
        send_mode: u8,
    ) -> Cell {
        let mut wb = CellBuilder::new();
        wb.store_bytes(&[0u8; 64]).unwrap(); // 512-bit signature placeholder
        wb.store_uint_u64(u64::from(subwallet_id), 32).unwrap();
        wb.store_uint_u64(u64::from(valid_until), 32).unwrap();
        wb.store_uint_u64(1, 32).unwrap();
        wb.store_uint_u64(u64::from(send_mode), 8).unwrap();
        for r in refs {
            wb.store_ref(r).unwrap();
        }
        wb.build().unwrap()
    }

    fn manual_truncated_wallet_body_with_direct_refs(refs: Vec<Cell>) -> Cell {
        let mut wb = CellBuilder::new();
        wb.store_bytes(&[0u8; 64]).unwrap(); // truncated at 512-bit signature
        for r in refs {
            wb.store_ref(r).unwrap();
        }
        wb.build().unwrap()
    }

    #[test]
    fn validator_rejects_multi_ref_decoy_op_and_truncated_wallet_bodies() {
        let dest = test_dest();
        let body = test_body();
        let body_hash = body.hash();
        let valid_internal = build_internal_transfer_cell(&dest, 1_000_000_000, body).unwrap();
        let decoy_dest = TonAddress::new(0, [0x99; 32]);
        let decoy_internal =
            build_internal_transfer_cell(&decoy_dest, 1_000_000_000, test_body_other()).unwrap();
        let wallet = TonAddress::new(0, [0x44; 32]);

        // Zero direct refs is rejected.
        let wb_zero = manual_wallet_body_with_direct_refs(Vec::new());
        let boc_zero = wrap_external_with_wallet_body(&wallet, wb_zero, None);
        assert!(validate_signed_wallet_external_boc(
            &boc_zero,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .is_err());

        // Sibling direct refs are rejected even when one is the legitimate child.
        for refs in [
            vec![decoy_internal.clone(), valid_internal.clone()],
            vec![valid_internal.clone(), decoy_internal],
        ] {
            let wb = manual_wallet_body_with_direct_refs(refs);
            let boc = wrap_external_with_wallet_body(&wallet, wb, None);
            let err = validate_signed_wallet_external_boc(
                &boc,
                Some(&wallet),
                &dest,
                1,
                &body_hash,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("exactly 1 direct internal message"),
                "{err}"
            );
        }

        // v4r2 extended-action op != 0 (e.g. plugin op) is rejected.
        let wb_op = manual_v4r2_wallet_body_with_op(vec![valid_internal.clone()], 1);
        let boc_op = wrap_external_with_wallet_body(&wallet, wb_op, None);
        let err = validate_signed_wallet_external_boc(
            &boc_op,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .unwrap_err();
        assert!(err.to_string().contains("op 1"), "{err}");

        // Exact v3r2 616-bit single-send layout with one direct ref is accepted.
        let wb_v3 = manual_v3r2_wallet_body_with_direct_refs(vec![valid_internal.clone()]);
        assert_eq!(wb_v3.bit_len(), 616);
        let boc_v3 = wrap_external_with_wallet_body(&wallet, wb_v3, None);
        validate_signed_wallet_external_boc(
            &boc_v3,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .unwrap();

        // Truncated 512-bit body (no seqno/op/send_mode) is rejected.
        let wb_trunc = manual_truncated_wallet_body_with_direct_refs(vec![valid_internal]);
        assert_eq!(wb_trunc.bit_len(), 512);
        let boc_trunc = wrap_external_with_wallet_body(&wallet, wb_trunc, None);
        assert!(validate_signed_wallet_external_boc(
            &boc_trunc,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .is_err());
    }

    #[test]
    fn validator_enforces_send_mode_3_and_nonzero_valid_until_and_policy_bounds() {
        let dest = test_dest();
        let body = test_body();
        let body_hash = body.hash();
        let internal = build_internal_transfer_cell(&dest, 1_000_000_000, body).unwrap();
        let wallet = TonAddress::new(0, [0x44; 32]);
        let mk_v4 = |subwallet_id: u32, valid_until: u32, send_mode: u8| {
            let wb = manual_v4r2_wallet_body_custom(
                vec![internal.clone()],
                subwallet_id,
                valid_until,
                1,
                0,
                send_mode,
            );
            wrap_external_with_wallet_body(&wallet, wb, None)
        };
        // send_mode=3 with a valid non-zero valid_until passes.
        let good = mk_v4(WALLET_V4R2_DEFAULT_SUBWALLET_ID, 1_700_000_060, 3);
        validate_signed_wallet_external_boc(
            &good,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .unwrap();
        // Carry-all-balance (128), ignore-errors-only (64), destroy (32), and
        // plain (0) send modes are all rejected structurally.
        for bad_mode in [128u8, 64, 32, 0] {
            let boc = mk_v4(
                WALLET_V4R2_DEFAULT_SUBWALLET_ID,
                1_700_000_060,
                bad_mode,
            );
            let err = validate_signed_wallet_external_boc(
                &boc,
                Some(&wallet),
                &dest,
                1,
                &body_hash,
            )
            .unwrap_err();
            assert!(err.to_string().contains("send_mode"), "{bad_mode}: {err}");
        }
        // valid_until == 0 is rejected even with send_mode=3.
        let zero_valid = mk_v4(WALLET_V4R2_DEFAULT_SUBWALLET_ID, 0, 3);
        let err = validate_signed_wallet_external_boc(
            &zero_valid,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .unwrap_err();
        assert!(err.to_string().contains("valid_until"), "{err}");
        // v3r2 branch enforces the same send_mode and valid_until rules.
        let v3_bad_mode = manual_v3r2_wallet_body_custom(
            vec![internal.clone()],
            WALLET_V4R2_DEFAULT_SUBWALLET_ID,
            1_700_000_060,
            128,
        );
        let v3_bad_mode_boc = wrap_external_with_wallet_body(&wallet, v3_bad_mode, None);
        let err = validate_signed_wallet_external_boc(
            &v3_bad_mode_boc,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .unwrap_err();
        assert!(err.to_string().contains("send_mode"), "{err}");
        let v3_zero_valid = manual_v3r2_wallet_body_custom(
            vec![internal],
            WALLET_V4R2_DEFAULT_SUBWALLET_ID,
            0,
            3,
        );
        let v3_zero_valid_boc = wrap_external_with_wallet_body(&wallet, v3_zero_valid, None);
        let err = validate_signed_wallet_external_boc(
            &v3_zero_valid_boc,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .unwrap_err();
        assert!(err.to_string().contains("valid_until"), "{err}");

        // Policy helper: exact subwallet id and time-window checks.
        validate_signed_wallet_external_boc_with_policy(
            &good,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
            Some(WALLET_V4R2_DEFAULT_SUBWALLET_ID),
            Some(1_700_000_000),
            60,
        )
        .unwrap();
        let err = validate_signed_wallet_external_boc_with_policy(
            &good,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
            Some(42),
            None,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("subwallet_id"), "{err}");
        // valid_until == now is rejected (requires > now).
        let err = validate_signed_wallet_external_boc_with_policy(
            &good,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
            None,
            Some(1_700_000_060),
            60,
        )
        .unwrap_err();
        assert!(err.to_string().contains("valid_until"), "{err}");
        // valid_until > now + max skew is rejected.
        let err = validate_signed_wallet_external_boc_with_policy(
            &good,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
            None,
            Some(1_700_000_000),
            59,
        )
        .unwrap_err();
        assert!(err.to_string().contains("valid_until"), "{err}");
    }

    #[test]
    fn validator_rejects_non_external_root_and_nested_decoy_internal_message() {
        let dest = test_dest();
        let body = test_body();
        let body_hash = body.hash();
        let internal = build_internal_transfer_cell(&dest, 1_000_000_000, body).unwrap();

        // Non-ext_in root (int_msg_info root starts with 0, ext_in needs 10).
        let bad_root = internal.to_boc();
        assert!(validate_signed_wallet_external_boc(
            &bad_root,
            None,
            &dest,
            1,
            &body_hash,
        )
        .is_err());

        // A valid-looking internal message nested one level below a direct
        // wallet-body child must NOT be accepted (no recursive decoy scan).
        let mut decoy = CellBuilder::new();
        decoy.store_bit(true).unwrap();
        decoy.store_ref(internal.clone()).unwrap();
        let decoy = decoy.build().unwrap();
        let wallet = TonAddress::new(0, [0x44; 32]);
        let wb = manual_wallet_body_with_direct_refs(vec![decoy]);
        let boc = wrap_external_with_wallet_body(&wallet, wb, None);
        assert!(validate_signed_wallet_external_boc(
            &boc,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .is_err());

        // Same structure but with the internal message as a direct wallet-body
        // ref is structurally accepted.
        let wb_direct = manual_wallet_body_with_direct_refs(vec![internal]);
        let boc_direct = wrap_external_with_wallet_body(&wallet, wb_direct, None);
        validate_signed_wallet_external_boc(
            &boc_direct,
            Some(&wallet),
            &dest,
            1,
            &body_hash,
        )
        .unwrap();
    }

    #[test]
    fn seed_parsers_and_safe_file_loading() {
        let seed = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let seed_hex = hex::encode(seed);
        let seed_b64 = base64::engine::general_purpose::STANDARD.encode(seed);
        assert_eq!(*parse_wallet_seed_hex(&seed_hex).unwrap(), seed);
        assert_eq!(*parse_wallet_seed_hex(&format!("0x{seed_hex}")).unwrap(), seed);
        assert_eq!(*parse_wallet_seed_base64(&seed_b64).unwrap(), seed);
        assert_eq!(*parse_wallet_seed_text(&seed_hex).unwrap(), seed);
        assert_eq!(*parse_wallet_seed_text(&seed_b64).unwrap(), seed);
        assert!(parse_wallet_seed_text("not-a-seed").is_err());
        assert!(parse_wallet_seed_hex(&seed_hex[..62]).is_err());

        let dir = tempdir().unwrap();
        let path = dir.path().join("wallet.seed");
        std::fs::write(&path, format!("{seed_hex}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let signer = WalletV4R2Signer::from_file(&path).unwrap();
        assert_eq!(
            signer.address().to_raw_string(),
            "0:cdac97c9162b2e141ad4463828b2a70efdf8762b97e83563f352becf902e88a6"
        );
        // Debug/Display must never echo the seed.
        let debug = format!("{signer:?}");
        let display = format!("{signer}");
        assert!(!debug.contains(&seed_hex));
        assert!(!debug.contains(&seed_b64));
        assert!(!display.contains(&seed_hex));
        assert!(debug.contains("<redacted>"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Group/world permissions rejected.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = WalletV4R2Signer::from_file(&path).unwrap_err();
            assert!(err.to_string().contains("insecure permissions"), "{err}");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

            // Symlink rejected.
            let link = dir.path().join("wallet.link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            let err = WalletV4R2Signer::from_file(&link).unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");

            // Hardlink (nlink > 1) rejected.
            let hard = dir.path().join("wallet.hard");
            std::fs::hard_link(&path, &hard).unwrap();
            let err = WalletV4R2Signer::from_file(&path).unwrap_err();
            assert!(err.to_string().contains("hardlink"), "{err}");
            std::fs::remove_file(&hard).unwrap();
        }

        // Oversize seed file rejected.
        let big = dir.path().join("big.seed");
        std::fs::write(&big, vec![b'a'; MAX_WALLET_SEED_FILE_BYTES + 1]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(WalletV4R2Signer::from_file(&big).is_err());

        // Base64 seed file accepted.
        let b64_path = dir.path().join("wallet.b64");
        std::fs::write(&b64_path, &seed_b64).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&b64_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            WalletV4R2Signer::from_file(&b64_path).unwrap().address(),
            signer.address()
        );

        // Env var direct seed and seed file.
        let mut env = EnvMap::new();
        env.insert("TON_WALLET_SEED".to_string(), seed_hex.clone());
        assert_eq!(
            WalletV4R2Signer::from_env(&env).unwrap().address(),
            signer.address()
        );
        let mut file_env = EnvMap::new();
        file_env.insert(
            "TON_WALLET_SEED_FILE".to_string(),
            path.to_string_lossy().to_string(),
        );
        assert_eq!(
            WalletV4R2Signer::from_env(&file_env).unwrap().address(),
            signer.address()
        );
        assert!(WalletV4R2Signer::from_env(&EnvMap::new()).is_err());
    }

    struct MockSeqnoTransport {
        calls: Mutex<Vec<(String, String)>>,
        response: CoreResult<GetMethodResult>,
    }

    #[async_trait]
    impl TonRpcTransport for MockSeqnoTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            self.calls
                .lock()
                .unwrap()
                .push((address.to_raw_string(), method.to_string()));
            self.response.clone()
        }

        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Ok(SendBocResult {
                accepted: true,
                hash: None,
            })
        }
    }

    #[tokio::test]
    async fn fetch_wallet_seqno_handles_success_nonzero_exit_and_uninitialized() {
        let wallet = WalletV4R2Signer::from_seed([0x11u8; 32]).unwrap().address();
        let ok = MockSeqnoTransport {
            calls: Mutex::new(Vec::new()),
            response: Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![StackValue::int(7)],
                gas_used: None,
            }),
        };
        assert_eq!(fetch_wallet_seqno(&ok, &wallet).await.unwrap(), 7);
        {
            let calls = ok.calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, wallet.to_raw_string());
            assert_eq!(calls[0].1, "seqno");
        }

        let nonzero = MockSeqnoTransport {
            calls: Mutex::new(Vec::new()),
            response: Ok(GetMethodResult {
                exit_code: -13,
                stack: Vec::new(),
                gas_used: None,
            }),
        };
        let err = fetch_wallet_seqno(&nonzero, &wallet).await.unwrap_err();
        assert!(
            matches!(&err, CoreError::Rpc { method, exit_code } if method == "seqno" && *exit_code == -13),
            "{err:?}"
        );

        let uninitialized = MockSeqnoTransport {
            calls: Mutex::new(Vec::new()),
            response: Ok(GetMethodResult {
                exit_code: 0,
                stack: Vec::new(),
                gas_used: None,
            }),
        };
        let err = fetch_wallet_seqno(&uninitialized, &wallet)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("uninitialized"), "{err}");

        let masterchain = TonAddress::new(-1, [0u8; 32]);
        assert!(fetch_wallet_seqno(&ok, &masterchain).await.is_err());
    }
}
