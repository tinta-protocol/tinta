//! Pooled ADNL liteserver client with cryptographic proof verification.
//!
//! Implements TON Foundation global-config parsing (with SSRF and file-safety
//! hardening), a multi-node [`LiteClientPool`] with health scoring, cooldowns,
//! bounded failover, connection budgeting and a short-lived `getMasterchainInfo`
//! cache, and the [`LiteClientTrait`] direct LiteClient interface.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;
use tokio::sync::{Mutex as TokioMutex, Notify};

use crate::address::TonAddress;
use crate::daemon::log_warn;
use crate::error::{CoreError, CoreResult};
use crate::ton::adnl::{validate_ed25519_pubkey, AdnlTcpConnection};
use crate::ton::boc_proof::{verify_and_extract_account_state, VerifiedAccountState};
use crate::ton::cell::Cell;
use crate::ton::stack::{decode_vm_stack, GetMethodResult};
use crate::ton::tl::{
    self, decode_account_state, decode_current_time, decode_lite_response, decode_masterchain_info,
    decode_run_method_result, decode_send_msg_status, decode_transaction_list,
    encode_get_account_state, encode_get_masterchain_info, encode_get_time,
    encode_get_transactions, encode_run_smc_method, encode_send_message, AccountId, BlockIdExt,
    LiteResponse, LiteServerError, MasterchainInfo, ZeroStateIdExt, TL_LITESERVER_ACCOUNT_STATE,
    TL_LITESERVER_CURRENT_TIME, TL_LITESERVER_MASTERCHAIN_INFO, TL_LITESERVER_RUN_METHOD_RESULT,
    TL_LITESERVER_SEND_MSG_STATUS, TL_LITESERVER_TRANSACTION_LIST,
};
use crate::ton::tlb_tx::{verify_and_parse_transaction_list, ParsedTlbTransaction};

/// Maximum number of transactions returned per `liteServer.getTransactions` call.
pub const MAX_LITESERVER_TX_COUNT: u32 = 16;

/// Maximum accepted size of a message or `runSmcMethod` params BOC sent over ADNL.
pub const MAX_LITE_MESSAGE_BOC_BYTES: usize = 64 * 1024;

/// Supported TON networks and their canonical global IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TonNetwork {
    Mainnet,
    Testnet,
}

impl TonNetwork {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
        }
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mainnet" => Ok(Self::Mainnet),
            "testnet" => Ok(Self::Testnet),
            other => Err(CoreError::config(format!(
                "unknown TON network {other:?}, expected \"mainnet\" or \"testnet\""
            ))),
        }
    }

    pub fn network_id(&self) -> i32 {
        match self {
            Self::Mainnet => -239,
            Self::Testnet => -3,
        }
    }

    pub fn from_network_id(id: i32) -> Option<Self> {
        match id {
            -239 => Some(Self::Mainnet),
            -3 => Some(Self::Testnet),
            _ => None,
        }
    }
}

impl std::fmt::Display for TonNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Maximum accepted size of a TON global config JSON document.
pub const MAX_GLOBAL_CONFIG_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of liteserver endpoints accepted from a global config.
pub const MAX_LITESERVERS: usize = 64;

/// Verified official TON Foundation mainnet global config liteservers.
pub const DEFAULT_MAINNET_GLOBAL_CONFIG_JSON: &str = r#"{
  "@type": "config.global",
  "liteservers": [
    {
      "ip": 84478511,
      "port": 19949,
      "id": {
        "@type": "pub.ed25519",
        "key": "n4VDnSCUuSpjnCyUk9e3QOOd6o0ItSWYbTnW3Wnn8wk="
      }
    },
    {
      "ip": 84478479,
      "port": 48014,
      "id": {
        "@type": "pub.ed25519",
        "key": "3XO67K/qi+gu3T9v8G2hx1yNmWZhccL3O7SoosFo8G0="
      }
    },
    {
      "ip": -2018135749,
      "port": 53312,
      "id": {
        "@type": "pub.ed25519",
        "key": "aF91CuUHuuOv9rm2W5+O/4h38M3sRm40DtSdRxQhmtQ="
      }
    },
    {
      "ip": -2018145068,
      "port": 13206,
      "id": {
        "@type": "pub.ed25519",
        "key": "K0t3+IWLOXHYMvMcrGZDPs+pn58a17LFbnXoQkKc2xw="
      }
    },
    {
      "ip": -2018145059,
      "port": 46995,
      "id": {
        "@type": "pub.ed25519",
        "key": "wQE0MVhXNWUXpWiW5Bk8cAirIh5NNG3cZM1/fSVKIts="
      }
    },
    {
      "ip": 1091931625,
      "port": 30131,
      "id": {
        "@type": "pub.ed25519",
        "key": "wrQaeIFispPfHndEBc0s0fx7GSp8UFFvebnytQQfc6A="
      }
    },
    {
      "ip": 1091931590,
      "port": 47160,
      "id": {
        "@type": "pub.ed25519",
        "key": "vOe1Xqt/1AQ2Z56Pr+1Rnw+f0NmAA7rNCZFIHeChB7o="
      }
    },
    {
      "ip": 1091931623,
      "port": 17728,
      "id": {
        "@type": "pub.ed25519",
        "key": "BYSVpL7aPk0kU5CtlsIae/8mf2B/NrBi7DKmepcjX6Q="
      }
    },
    {
      "ip": 1091931589,
      "port": 13570,
      "id": {
        "@type": "pub.ed25519",
        "key": "iVQH71cymoNgnrhOT35tl/Y7k86X5iVuu5Vf68KmifQ="
      }
    },
    {
      "ip": -1539021362,
      "port": 52995,
      "id": {
        "@type": "pub.ed25519",
        "key": "QnGFe9kihW+TKacEvvxFWqVXeRxCB6ChjjhNTrL7+/k="
      }
    },
    {
      "ip": -1539021936,
      "port": 20334,
      "id": {
        "@type": "pub.ed25519",
        "key": "gyLh12v4hBRtyBygvvbbO2HqEtgl+ojpeRJKt4gkMq0="
      }
    },
    {
      "ip": -1136338705,
      "port": 19925,
      "id": {
        "@type": "pub.ed25519",
        "key": "ucho5bEkufbKN1JR1BGHpkObq602whJn3Q3UwhtgSo4="
      }
    },
    {
      "ip": 868465979,
      "port": 19434,
      "id": {
        "@type": "pub.ed25519",
        "key": "J5CwYXuCZWVPgiFPW+NY2roBwDWpRRtANHSTYTRSVtI="
      }
    },
    {
      "ip": 868466060,
      "port": 23067,
      "id": {
        "@type": "pub.ed25519",
        "key": "vX8d0i31zB0prVuZK8fBkt37WnEpuEHrb7PElk4FJ1o="
      }
    },
    {
      "ip": -2018147130,
      "port": 53560,
      "id": {
        "@type": "pub.ed25519",
        "key": "NlYhh/xf4uQpE+7EzgorPHqIaqildznrpajJTRRH2HU="
      }
    },
    {
      "ip": -2018147075,
      "port": 46529,
      "id": {
        "@type": "pub.ed25519",
        "key": "jLO6yoooqUQqg4/1QXflpv2qGCoXmzZCR+bOsYJ2hxw="
      }
    },
    {
      "ip": 908566172,
      "port": 51565,
      "id": {
        "@type": "pub.ed25519",
        "key": "TDg+ILLlRugRB4Kpg3wXjPcoc+d+Eeb7kuVe16CS9z8="
      }
    },
    {
      "ip": -1185526007,
      "port": 4701,
      "id": {
        "@type": "pub.ed25519",
        "key": "G6cNAr6wXBBByWDzddEWP5xMFsAcp6y13fXA8Q7EJlM="
      }
    }
  ],
  "validator": {
    "zero_state": {
      "workchain": -1,
      "shard": -9223372036854775808,
      "seqno": 0,
      "root_hash": "F6OpKZKqvqeFp6CQmFomXNMfMj2EnaUSOXN+Mh+wVWk=",
      "file_hash": "XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24="
    }
  }
}"#;

/// Verified official TON Foundation testnet global config liteservers.
pub const DEFAULT_TESTNET_GLOBAL_CONFIG_JSON: &str = r#"{
  "@type": "config.global",
  "liteservers": [
    { "ip": 822907680, "port": 27842, "id": { "@type": "pub.ed25519", "key": "sU7QavX2F964iI9oToP9gffQpCQIoOLppeqL/pdPvpM=" } },
    { "ip": -1468571697, "port": 27787, "id": { "@type": "pub.ed25519", "key": "Y/QVf6G5VDiKTZOKitbFVm067WsuocTN8Vg036A4zGk=" } },
    { "ip": -1184568700, "port": 34724, "id": { "@type": "pub.ed25519", "key": "7ywfGd/K8DE43eBZuNfceAF0FZDqMLWuAn2e8T1sjMc=" } },
    { "ip": -737609461, "port": 58742, "id": { "@type": "pub.ed25519", "key": "yoTE89L4QUQbm82Z6TJtc2y76dhTaOhrAnr0sWV8haI=" } },
    { "ip": 1495755372, "port": 36414, "id": { "@type": "pub.ed25519", "key": "pknFID61xW6bLJu/oh3LfD9waCN3boHhlLAgLm2oAD8=" } },
    { "ip": 1047529523, "port": 36005, "id": { "@type": "pub.ed25519", "key": "39EIFy/IaCjgJSu1WvHJjD/mNbGI0c+bM/hrkCjzfrw=" } },
    { "ip": 1608092977, "port": 17439, "id": { "@type": "pub.ed25519", "key": "0MIADpLH4VQn+INHfm0FxGiuZZAA8JfTujRqQugkkA8=" } },
    { "ip": 1091956407, "port": 16351, "id": { "@type": "pub.ed25519", "key": "Mf/JGvcWAvcrN3oheze8RF/ps6p7oL6ifrIzFmGQFQ8=" } }
  ],
  "validator": {
    "zero_state": {
      "workchain": -1,
      "shard": -9223372036854775808,
      "seqno": 0,
      "root_hash": "gj+B8wb/AmlPk1z1AhVI484rhrUpgSr2oSFIh56VoSg=",
      "file_hash": "Z+IKwYS54DmmJmesw/nAD5DzWadnOCMzee+kdgSYDOg="
    }
  }
}"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiteTxResult {
    Transactions(Vec<ParsedTlbTransaction>),
    /// Account has no transactions at/before the requested cursor, or history is pruned beyond liteserver retention.
    HistoryPruned,
}

#[async_trait]
pub trait LiteClientTrait: Send + Sync {
    async fn get_time(&self) -> CoreResult<u32>;
    async fn get_masterchain_info(&self) -> CoreResult<MasterchainInfo>;
    async fn get_account_state(
        &self,
        block: &BlockIdExt,
        account: &TonAddress,
    ) -> CoreResult<VerifiedAccountState>;
    async fn get_transactions(
        &self,
        account: &TonAddress,
        count: u32,
        lt: u64,
        hash: [u8; 32],
    ) -> CoreResult<LiteTxResult>;

    async fn send_message(&self, _body_boc: &[u8]) -> CoreResult<i32> {
        Err(CoreError::Protocol(
            "send_message not supported by this lite client".to_string(),
        ))
    }

    async fn run_smc_method(
        &self,
        _block: &BlockIdExt,
        _account: &TonAddress,
        _method_id: i64,
        _params_boc: &[u8],
    ) -> CoreResult<GetMethodResult> {
        Err(CoreError::Protocol(
            "run_smc_method not supported by this lite client".to_string(),
        ))
    }
}

// ============================================================================
// Global config parsing
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LiteServerEndpoint {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub pubkey: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalConfig {
    pub liteservers: Vec<LiteServerEndpoint>,
    pub zero_state: Option<ZeroStateIdExt>,
}

impl GlobalConfig {
    /// Convenience constructor for tests / programmatic endpoint lists. Deduplicates
    /// endpoints by public key while preserving order; callers running against untrusted
    /// input should prefer [`GlobalConfig::from_json_bytes`] / [`GlobalConfig::from_file_bounded`].
    pub fn from_endpoints(endpoints: Vec<LiteServerEndpoint>) -> Self {
        let mut seen_pubkeys = HashSet::new();
        let mut liteservers = Vec::new();
        for endpoint in endpoints {
            if seen_pubkeys.insert(endpoint.pubkey) {
                liteservers.push(endpoint);
            }
        }
        Self {
            liteservers,
            zero_state: None,
        }
    }

    /// Parse a TON Foundation `config.global` JSON document.
    pub fn from_json_bytes(bytes: &[u8], allow_private_ips: bool) -> CoreResult<Self> {
        if bytes.len() > MAX_GLOBAL_CONFIG_BYTES {
            return Err(CoreError::config(format!(
                "global config exceeds maximum size of {MAX_GLOBAL_CONFIG_BYTES} bytes"
            )));
        }
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|e| CoreError::Json(format!("invalid global config JSON: {e}")))?;
        let obj = value
            .as_object()
            .ok_or_else(|| CoreError::config("global config must be a JSON object"))?;
        let servers = obj
            .get("liteservers")
            .ok_or_else(|| CoreError::config("global config missing liteservers array"))?
            .as_array()
            .ok_or_else(|| CoreError::config("global config liteservers must be an array"))?;
        if servers.len() > MAX_LITESERVERS {
            return Err(CoreError::config(format!(
                "global config has {} liteservers, exceeding maximum {MAX_LITESERVERS}",
                servers.len()
            )));
        }
        let zero_state = match obj.get("validator") {
            None | Some(Value::Null) => None,
            Some(validator_value) => {
                let validator = validator_value.as_object().ok_or_else(|| {
                    CoreError::config("global config validator must be an object")
                })?;
                match validator.get("zero_state") {
                    None | Some(Value::Null) => None,
                    Some(zs) => Some(parse_zero_state_id(zs)?),
                }
            }
        };
        let mut seen_pubkeys = HashSet::new();
        let mut seen_ips = HashSet::new();
        let mut liteservers = Vec::new();
        for (index, entry) in servers.iter().enumerate() {
            let endpoint = parse_liteserver_endpoint(entry, allow_private_ips)
                .map_err(|e| CoreError::config(format!("liteservers[{index}]: {e}")))?;
            if !allow_private_ips && !seen_ips.insert(endpoint.ip) {
                continue;
            }
            if seen_pubkeys.insert(endpoint.pubkey) {
                liteservers.push(endpoint);
            }
        }
        if liteservers.is_empty() {
            return Err(CoreError::config(
                "global config contains no valid liteservers",
            ));
        }
        Ok(Self {
            liteservers,
            zero_state,
        })
    }

    /// Read a global config file after rejecting symlinks, non-regular files and
    /// files larger than [`MAX_GLOBAL_CONFIG_BYTES`].
    pub fn from_file_bounded(path: &Path, allow_private_ips: bool) -> CoreResult<Self> {
        use std::io::Read;

        let pre_meta = fs::symlink_metadata(path).map_err(|e| {
            CoreError::Io(format!(
                "failed to stat global config {}: {e}",
                path.display()
            ))
        })?;
        if pre_meta.file_type().is_symlink() {
            return Err(CoreError::Io(format!(
                "refusing symlink global config path {}",
                path.display()
            )));
        }
        if !pre_meta.file_type().is_file() {
            return Err(CoreError::Io(format!(
                "global config path is not a regular file: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|e| {
                    CoreError::Io(format!(
                        "failed to open global config {}: {e}",
                        path.display()
                    ))
                })?
        };
        #[cfg(not(unix))]
        let file = fs::File::open(path).map_err(|e| {
            CoreError::Io(format!(
                "failed to open global config {}: {e}",
                path.display()
            ))
        })?;
        let file_meta = file.metadata().map_err(|e| {
            CoreError::Io(format!(
                "failed to stat global config {}: {e}",
                path.display()
            ))
        })?;
        if !file_meta.file_type().is_file() {
            return Err(CoreError::Io(format!(
                "global config path is not a regular file: {}",
                path.display()
            )));
        }
        same_file_and_not_symlink(path, &file)?;
        let mut bytes = Vec::new();
        let limit = (MAX_GLOBAL_CONFIG_BYTES as u64) + 1;
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(|e| {
                CoreError::Io(format!(
                    "failed to read global config {}: {e}",
                    path.display()
                ))
            })?;
        if bytes.len() > MAX_GLOBAL_CONFIG_BYTES {
            return Err(CoreError::config(format!(
                "global config exceeds maximum size of {MAX_GLOBAL_CONFIG_BYTES} bytes"
            )));
        }
        Self::from_json_bytes(&bytes, allow_private_ips)
    }

    /// Embedded official TON Foundation mainnet liteserver list (18 endpoints)
    /// with the official pinned mainnet zero-state identity.
    pub fn default_mainnet() -> Self {
        match Self::from_json_bytes(DEFAULT_MAINNET_GLOBAL_CONFIG_JSON.as_bytes(), false) {
            Ok(config) => config,
            Err(_) => Self {
                liteservers: Vec::new(),
                zero_state: None,
            },
        }
    }

    /// Embedded official TON Foundation testnet liteserver list (8 endpoints)
    /// with the official pinned testnet zero-state identity.
    pub fn default_testnet() -> CoreResult<Self> {
        Self::from_json_bytes(DEFAULT_TESTNET_GLOBAL_CONFIG_JSON.as_bytes(), false)
    }

    /// Embedded official TON Foundation global config for the specified network.
    pub fn default_for_network(network: TonNetwork) -> CoreResult<Self> {
        match network {
            TonNetwork::Mainnet => {
                Self::from_json_bytes(DEFAULT_MAINNET_GLOBAL_CONFIG_JSON.as_bytes(), false)
            }
            TonNetwork::Testnet => Self::default_testnet(),
        }
    }

    /// Returns the official pinned zero-state identity for `network`.
    pub fn expected_zero_state(network: TonNetwork) -> CoreResult<ZeroStateIdExt> {
        let config = Self::default_for_network(network)?;
        config.zero_state.ok_or_else(|| {
            CoreError::Config(format!(
                "embedded {network} global config is missing validator.zero_state"
            ))
        })
    }

    /// Fails closed unless this config pins the official zero-state identity
    /// for `network`.
    pub fn validate_for_network(&self, network: TonNetwork) -> CoreResult<()> {
        let expected = Self::expected_zero_state(network)?;
        match &self.zero_state {
            None => Err(CoreError::Config(format!(
                "global config for {network} is missing validator.zero_state"
            ))),
            Some(actual) if *actual != expected => Err(CoreError::Config(format!(
                "global config zero_state does not match pinned {network} zero_state"
            ))),
            Some(_) => Ok(()),
        }
    }
}

fn parse_base64_hash(value: Option<&Value>, field: &str) -> CoreResult<[u8; 32]> {
    let encoded = value
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::config(format!("zero_state {field} must be a base64 string")))?;
    let bytes = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| CoreError::config(format!("zero_state {field} is not valid standard base64")))?;
    if bytes.len() != 32 {
        return Err(CoreError::config(format!(
            "zero_state {field} must decode to exactly 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    if out == [0u8; 32] {
        return Err(CoreError::config(format!(
            "zero_state {field} must be nonzero"
        )));
    }
    Ok(out)
}

fn parse_zero_state_id(value: &Value) -> CoreResult<ZeroStateIdExt> {
    let obj = value
        .as_object()
        .ok_or_else(|| CoreError::config("validator.zero_state must be an object"))?;
    let workchain = obj
        .get("workchain")
        .and_then(Value::as_i64)
        .ok_or_else(|| CoreError::config("zero_state workchain must be an integer"))?;
    let shard = obj
        .get("shard")
        .and_then(Value::as_i64)
        .ok_or_else(|| CoreError::config("zero_state shard must be an integer"))?;
    let seqno = obj
        .get("seqno")
        .and_then(Value::as_i64)
        .ok_or_else(|| CoreError::config("zero_state seqno must be an integer"))?;
    if workchain != -1 {
        return Err(CoreError::config(format!(
            "zero_state workchain must be -1, got {workchain}"
        )));
    }
    if shard != i64::MIN {
        return Err(CoreError::config(format!(
            "zero_state shard must be {}, got {shard}",
            i64::MIN
        )));
    }
    if seqno != 0 {
        return Err(CoreError::config(format!(
            "zero_state seqno must be 0, got {seqno}"
        )));
    }
    let root_hash = parse_base64_hash(obj.get("root_hash"), "root_hash")?;
    let file_hash = parse_base64_hash(obj.get("file_hash"), "file_hash")?;
    Ok(ZeroStateIdExt {
        workchain: -1,
        root_hash,
        file_hash,
    })
}

fn parse_liteserver_endpoint(entry: &Value, allow_private_ips: bool) -> CoreResult<LiteServerEndpoint> {
    let obj = entry
        .as_object()
        .ok_or_else(|| CoreError::config("liteserver entry must be an object"))?;
    let ip_value = obj
        .get("ip")
        .ok_or_else(|| CoreError::config("missing ip field"))?;
    let ip_raw = parse_ip_field(ip_value)?;
    let ip = Ipv4Addr::from(ip_raw);
    if !allow_private_ips && !is_global_ipv4(ip) {
        return Err(CoreError::config(format!(
            "liteserver IP {ip} is not a global IPv4 address"
        )));
    }
    let port_value = obj
        .get("port")
        .ok_or_else(|| CoreError::config("missing port field"))?;
    let port_u64 = port_value
        .as_u64()
        .ok_or_else(|| CoreError::config("port must be an unsigned integer"))?;
    if port_u64 == 0 || port_u64 > u64::from(u16::MAX) {
        return Err(CoreError::config(format!(
            "port {port_u64} outside valid range 1..=65535"
        )));
    }
    let port = port_u64 as u16;

    let id = obj
        .get("id")
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::config("missing id object"))?;
    let id_type = id
        .get("@type")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::config("missing id.@type"))?;
    if id_type != "pub.ed25519" {
        return Err(CoreError::config(format!(
            "unsupported liteserver id.@type {id_type:?}, expected \"pub.ed25519\""
        )));
    }
    let key_b64 = id
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::config("missing id.key string"))?;
    let key_bytes = STANDARD
        .decode(key_b64.as_bytes())
        .map_err(|_| CoreError::config("id.key is not valid standard base64"))?;
    if key_bytes.len() != 32 {
        return Err(CoreError::config(format!(
            "pub.ed25519 key must decode to exactly 32 bytes, got {}",
            key_bytes.len()
        )));
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&key_bytes);
    validate_ed25519_pubkey(&pubkey)
        .map_err(|e| CoreError::config(format!("invalid pub.ed25519 key: {e}")))?;

    Ok(LiteServerEndpoint { ip, port, pubkey })
}

fn parse_ip_field(value: &Value) -> CoreResult<u32> {
    if let Some(u) = value.as_u64() {
        if u <= u64::from(u32::MAX) {
            return Ok(u as u32);
        }
        return Err(CoreError::config(
            "ip integer exceeds u32 range",
        ));
    }
    if let Some(i) = value.as_i64() {
        if i >= i64::from(i32::MIN) && i <= i64::from(i32::MAX) {
            return Ok((i as i32) as u32);
        }
        return Err(CoreError::config(
            "ip integer is outside i32/u32 range",
        ));
    }
    Err(CoreError::config(
        "ip must be a JSON integer (signed i32 or unsigned u32)",
    ))
}

/// Reject all non-global IPv4 ranges (SSRF defense).
fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    !(a == 0
        || a == 10
        || (a == 100 && (b & 0xC0) == 64)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0xF0) == 16)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 168)
        || (a == 198 && (b & 0xFE) == 18)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

#[cfg(unix)]
fn same_file_and_not_symlink(path: &Path, file: &fs::File) -> CoreResult<()> {
    use std::os::unix::fs::MetadataExt;

    let path_meta = fs::symlink_metadata(path).map_err(|e| {
        CoreError::Io(format!(
            "failed to stat global config {}: {e}",
            path.display()
        ))
    })?;
    if path_meta.file_type().is_symlink() {
        return Err(CoreError::Io(format!(
            "refusing symlink global config path {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CoreError::Io(format!(
            "global config path is not a regular file: {}",
            path.display()
        )));
    }
    let file_meta = file.metadata()?;
    if path_meta.dev() != file_meta.dev() || path_meta.ino() != file_meta.ino() {
        return Err(CoreError::Io(format!(
            "global config path changed while opening (symlink/TOCTOU refused): {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn same_file_and_not_symlink(path: &Path, file: &fs::File) -> CoreResult<()> {
    let path_meta = fs::symlink_metadata(path).map_err(|e| {
        CoreError::Io(format!(
            "failed to stat global config {}: {e}",
            path.display()
        ))
    })?;
    if path_meta.file_type().is_symlink() {
        return Err(CoreError::Io(format!(
            "refusing symlink global config path {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CoreError::Io(format!(
            "global config path is not a regular file: {}",
            path.display()
        )));
    }
    if !file.metadata()?.is_file() {
        return Err(CoreError::Io(format!(
            "global config handle is not a regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

// ============================================================================
// LiteClientPool configuration and health
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiteClientPoolConfig {
    pub max_active_connections: usize,
    pub connect_timeout_ms: u64,
    pub handshake_timeout_ms: u64,
    pub query_timeout_ms: u64,
    pub max_failover_attempts: usize,
    pub mc_info_cache_ttl_ms: u64,
    pub mc_info_quorum: usize,
    /// Optional quorum override for `runSmcMethod` consensus. When `None`,
    /// `mc_info_quorum` is used.
    pub smc_method_quorum: Option<usize>,
}

impl Default for LiteClientPoolConfig {
    fn default() -> Self {
        Self {
            max_active_connections: 6,
            connect_timeout_ms: 5_000,
            handshake_timeout_ms: 5_000,
            query_timeout_ms: 10_000,
            max_failover_attempts: 5,
            mc_info_cache_ttl_ms: 2_000,
            mc_info_quorum: 2,
            smc_method_quorum: None,
        }
    }
}

impl LiteClientPoolConfig {
    pub fn validate(&self) -> CoreResult<()> {
        if self.max_active_connections == 0 || self.max_active_connections > 20 {
            return Err(CoreError::invalid(format!(
                "max_active_connections must be in 1..=20, got {}",
                self.max_active_connections
            )));
        }
        if self.mc_info_quorum == 0 || self.mc_info_quorum > 5 {
            return Err(CoreError::invalid(format!(
                "mc_info_quorum must be in 1..=5, got {}",
                self.mc_info_quorum
            )));
        }
        if let Some(quorum) = self.smc_method_quorum {
            if quorum == 0 || quorum > 5 {
                return Err(CoreError::invalid(format!(
                    "smc_method_quorum must be in 1..=5, got {quorum}"
                )));
            }
        }
        if !(100..=60_000).contains(&self.connect_timeout_ms) {
            return Err(CoreError::invalid(format!(
                "connect_timeout_ms must be in 100..=60000, got {}",
                self.connect_timeout_ms
            )));
        }
        if !(100..=60_000).contains(&self.handshake_timeout_ms) {
            return Err(CoreError::invalid(format!(
                "handshake_timeout_ms must be in 100..=60000, got {}",
                self.handshake_timeout_ms
            )));
        }
        if !(100..=60_000).contains(&self.query_timeout_ms) {
            return Err(CoreError::invalid(format!(
                "query_timeout_ms must be in 100..=60000, got {}",
                self.query_timeout_ms
            )));
        }
        if self.max_failover_attempts == 0 || self.max_failover_attempts > 64 {
            return Err(CoreError::invalid(format!(
                "max_failover_attempts must be in 1..=64, got {}",
                self.max_failover_attempts
            )));
        }
        if self.mc_info_cache_ttl_ms > 60_000 {
            return Err(CoreError::invalid(format!(
                "mc_info_cache_ttl_ms must be in 0..=60000, got {}",
                self.mc_info_cache_ttl_ms
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LitePoolHealth {
    pub total_nodes: usize,
    pub connected_nodes: usize,
    pub healthy_nodes: usize,
    pub cooldown_nodes: usize,
}

// ============================================================================
// Pool internals
// ============================================================================

const INITIAL_WEIGHT: i32 = 700;
const MAX_WEIGHT: i32 = 1_000;
const SUCCESS_WEIGHT_BONUS: i32 = 35;
const TRANSIENT_WEIGHT_PENALTY: i32 = 180;
const BYZANTINE_WEIGHT_PENALTY: i32 = 500;
const BASE_COOLDOWN_SECS: u64 = 15;
const MAX_COOLDOWN_SECS: u64 = 900;

struct McInfoCacheEntry {
    info: MasterchainInfo,
    fetched_at: Instant,
}

struct McVote {
    pubkey: [u8; 32],
    info: MasterchainInfo,
    elapsed: Duration,
    generation: u64,
}

struct SmcVote {
    idx: usize,
    pubkey: [u8; 32],
    result: GetMethodResult,
    elapsed: Duration,
    generation: u64,
}

const MAX_TRUSTED_MC_BLOCKS: usize = 32;

struct NodeState {
    endpoint: LiteServerEndpoint,
    weight: i32,
    ewma_latency_us: Option<u64>,
    strikes: u32,
    cooldown_until: Option<Instant>,
    quarantine_generation: u64,
    conn: Option<Arc<AdnlTcpConnection>>,
    dial_lock: Arc<TokioMutex<()>>,
    in_flight: usize,
}

impl NodeState {
    fn new(endpoint: LiteServerEndpoint) -> Self {
        Self {
            endpoint,
            weight: INITIAL_WEIGHT,
            ewma_latency_us: None,
            strikes: 0,
            cooldown_until: None,
            quarantine_generation: 0,
            conn: None,
            dial_lock: Arc::new(TokioMutex::new(())),
            in_flight: 0,
        }
    }

    fn is_in_cooldown(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| until > now)
    }

    fn is_connected(&self) -> bool {
        self.conn.as_ref().is_some_and(|conn| !conn.is_closed())
    }
}

struct PoolState {
    nodes: Vec<NodeState>,
    dialing: usize,
    mc_info_cache: Option<McInfoCacheEntry>,
    zero_state: Option<ZeroStateIdExt>,
    last_verified_mc_seqno: i32,
    trusted_mc_blocks: VecDeque<BlockIdExt>,
}

impl PoolState {
    fn is_quorum_verified_mc_block(&self, block: &BlockIdExt) -> bool {
        self.trusted_mc_blocks.iter().any(|b| b == block)
    }
}

struct DialingGuard<'a> {
    pool: &'a LiteClientPool,
    active: bool,
}

impl Drop for DialingGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let mut state = self.pool.lock_state();
            state.dialing = state.dialing.saturating_sub(1);
            drop(state);
            self.pool.slot_notify.notify_waiters();
        }
    }
}

struct ConnectionLease<'a> {
    pool: &'a LiteClientPool,
    idx: usize,
    conn: Arc<AdnlTcpConnection>,
    quarantine_generation: u64,
}

impl Drop for ConnectionLease<'_> {
    fn drop(&mut self) {
        let mut evicted = Vec::new();
        {
            let mut state = self.pool.lock_state();
            if let Some(node) = state.nodes.get_mut(self.idx) {
                node.in_flight = node.in_flight.saturating_sub(1);
            }
            let max_conn = self.pool.pool_config.max_active_connections;
            while state.nodes.iter().filter(|n| n.is_connected()).count() > max_conn {
                match LiteClientPool::pick_eviction_victim(&state, None) {
                    Some(victim) => {
                        if let Some(conn) = state.nodes[victim].conn.take() {
                            evicted.push(conn);
                        }
                    }
                    None => break,
                }
            }
        }
        self.pool.slot_notify.notify_waiters();
        for conn in evicted {
            conn.close();
        }
    }
}

/// Pooled direct ADNL liteserver client with bounded failover and health scoring.
pub struct LiteClientPool {
    pool_config: LiteClientPoolConfig,
    state: StdMutex<PoolState>,
    slot_notify: Arc<Notify>,
    mc_info_fetch_lock: TokioMutex<()>,
}

fn validate_masterchain_block_id(block: &BlockIdExt) -> CoreResult<()> {
    if block.workchain != -1
        || block.shard != i64::MIN
        || block.seqno <= 0
        || block.root_hash == [0u8; 32]
        || block.file_hash == [0u8; 32]
    {
        return Err(CoreError::Protocol(
            "invalid masterchain block id".to_string(),
        ));
    }
    Ok(())
}

fn validate_masterchain_info(
    info: &MasterchainInfo,
    pinned_zero_state: Option<&ZeroStateIdExt>,
) -> CoreResult<()> {
    validate_masterchain_block_id(&info.last)?;
    if info.state_root_hash == [0u8; 32] {
        return Err(CoreError::Protocol(
            "masterchain info state_root_hash must be nonzero".to_string(),
        ));
    }
    if info.init.workchain != -1
        || info.init.root_hash == [0u8; 32]
        || info.init.file_hash == [0u8; 32]
    {
        return Err(CoreError::Protocol(
            "masterchain info init zero-state identity is invalid".to_string(),
        ));
    }
    if let Some(pinned) = pinned_zero_state {
        if info.init != *pinned {
            return Err(CoreError::Protocol(
                "masterchain info zero_state does not match pinned zero_state".to_string(),
            ));
        }
    }
    Ok(())
}

impl LiteClientPool {
    pub fn new(config: GlobalConfig, pool_config: LiteClientPoolConfig) -> CoreResult<Self> {
        pool_config.validate()?;
        if config.liteservers.is_empty() {
            return Err(CoreError::config(
                "liteserver pool requires at least one endpoint",
            ));
        }
        if config.liteservers.len() > MAX_LITESERVERS {
            return Err(CoreError::config(format!(
                "liteserver pool has {} endpoints, exceeding maximum {MAX_LITESERVERS}",
                config.liteservers.len()
            )));
        }
        let mut seen_pubkeys = HashSet::new();
        let mut nodes = Vec::new();
        for endpoint in config.liteservers {
            if endpoint.port == 0 {
                return Err(CoreError::config(format!(
                    "liteserver {} has invalid port 0",
                    endpoint.ip
                )));
            }
            validate_ed25519_pubkey(&endpoint.pubkey).map_err(|e| {
                CoreError::config(format!(
                    "liteserver {} has invalid public key: {e}",
                    endpoint.ip
                ))
            })?;
            if seen_pubkeys.insert(endpoint.pubkey) {
                nodes.push(NodeState::new(endpoint));
            }
        }
        if nodes.is_empty() {
            return Err(CoreError::config(
                "liteserver pool requires at least one endpoint",
            ));
        }
        let distinct_pubkeys = nodes.len();
        if distinct_pubkeys < pool_config.mc_info_quorum {
            return Err(CoreError::config(format!(
                "liteserver pool has {distinct_pubkeys} distinct public key(s), fewer than mc_info_quorum {}",
                pool_config.mc_info_quorum
            )));
        }
        let effective_smc_quorum = pool_config
            .smc_method_quorum
            .unwrap_or(pool_config.mc_info_quorum);
        if distinct_pubkeys < effective_smc_quorum {
            return Err(CoreError::config(format!(
                "liteserver pool has {distinct_pubkeys} distinct public key(s), fewer than smc_method_quorum {effective_smc_quorum}"
            )));
        }
        Ok(Self {
            pool_config,
            state: StdMutex::new(PoolState {
                nodes,
                dialing: 0,
                mc_info_cache: None,
                zero_state: config.zero_state,
                last_verified_mc_seqno: 0,
                trusted_mc_blocks: VecDeque::new(),
            }),
            slot_notify: Arc::new(Notify::new()),
            mc_info_fetch_lock: TokioMutex::new(()),
        })
    }

    pub fn health_snapshot(&self) -> LitePoolHealth {
        let now = Instant::now();
        let state = self.lock_state();
        let total_nodes = state.nodes.len();
        let mut connected_nodes = 0usize;
        let mut healthy_nodes = 0usize;
        let mut cooldown_nodes = 0usize;
        for node in &state.nodes {
            if node.is_connected() {
                connected_nodes += 1;
            }
            if node.is_in_cooldown(now) {
                cooldown_nodes += 1;
            } else {
                healthy_nodes += 1;
            }
        }
        LitePoolHealth {
            total_nodes,
            connected_nodes,
            healthy_nodes,
            cooldown_nodes,
        }
    }

    pub fn close_all(&self) {
        let conns = {
            let mut state = self.lock_state();
            state.mc_info_cache = None;
            let mut conns = Vec::new();
            for node in &mut state.nodes {
                if let Some(conn) = node.conn.take() {
                    conns.push(conn);
                }
            }
            conns
        };
        for conn in conns {
            conn.close();
        }
    }

    // ------------------------------------------------------------------
    // LiteClientTrait inherent surface
    // ------------------------------------------------------------------

    pub async fn get_time(&self) -> CoreResult<u32> {
        self.get_time_impl().await
    }

    pub async fn get_masterchain_info(&self) -> CoreResult<MasterchainInfo> {
        self.get_masterchain_info_impl().await
    }

    pub async fn get_account_state(
        &self,
        block: &BlockIdExt,
        account: &TonAddress,
    ) -> CoreResult<VerifiedAccountState> {
        self.get_account_state_impl(block, account).await
    }

    pub async fn get_transactions(
        &self,
        account: &TonAddress,
        count: u32,
        lt: u64,
        hash: [u8; 32],
    ) -> CoreResult<LiteTxResult> {
        self.get_transactions_impl(account, count, lt, hash).await
    }

    pub async fn send_message(&self, body_boc: &[u8]) -> CoreResult<i32> {
        self.send_message_impl(body_boc).await
    }

    pub async fn run_smc_method(
        &self,
        block: &BlockIdExt,
        account: &TonAddress,
        method_id: i64,
        params_boc: &[u8],
    ) -> CoreResult<GetMethodResult> {
        self.run_smc_method_impl(block, account, method_id, params_boc)
            .await
    }

    // ------------------------------------------------------------------
    // Internal helpers (never hold StdMutex across .await)
    // ------------------------------------------------------------------

    fn lock_state(&self) -> MutexGuard<'_, PoolState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn cached_masterchain_info(&self, now: Instant) -> Option<MasterchainInfo> {
        let ttl_ms = self.pool_config.mc_info_cache_ttl_ms;
        if ttl_ms == 0 {
            return None;
        }
        let state = self.lock_state();
        let entry = state.mc_info_cache.as_ref()?;
        let elapsed = now.saturating_duration_since(entry.fetched_at);
        if elapsed < Duration::from_millis(ttl_ms) {
            Some(entry.info.clone())
        } else {
            None
        }
    }

    fn invalidate_masterchain_info_cache_if_matches(&self, block: &BlockIdExt) {
        let mut state = self.lock_state();
        if state
            .mc_info_cache
            .as_ref()
            .is_some_and(|entry| entry.info.last == *block)
        {
            state.mc_info_cache = None;
        }
    }

    fn is_quorum_verified_mc_block(&self, block: &BlockIdExt) -> bool {
        self.lock_state().is_quorum_verified_mc_block(block)
    }

    fn select_next_candidate(&self, tried: &HashSet<usize>, now: Instant) -> Option<usize> {
        let state = self.lock_state();
        let mut best_connected: Option<(usize, i32, u64)> = None;
        let mut best_unconnected: Option<(usize, i32, u64)> = None;
        for (idx, node) in state.nodes.iter().enumerate() {
            if tried.contains(&idx) || node.is_in_cooldown(now) {
                continue;
            }
            let latency = node.ewma_latency_us.unwrap_or(u64::MAX);
            let candidate = (idx, node.weight, latency);
            let slot = if node.is_connected() {
                &mut best_connected
            } else {
                &mut best_unconnected
            };
            let better = match *slot {
                None => true,
                Some((best_idx, best_weight, best_latency)) => {
                    candidate.1 > best_weight
                        || (candidate.1 == best_weight
                            && (candidate.2 < best_latency
                                || (candidate.2 == best_latency && candidate.0 < best_idx)))
                }
            };
            if better {
                *slot = Some(candidate);
            }
        }
        best_connected.or(best_unconnected).map(|(idx, _, _)| idx)
    }

    fn pick_eviction_victim(state: &PoolState, exclude: Option<usize>) -> Option<usize> {
        let mut victim: Option<(usize, i32, u64)> = None;
        for (idx, node) in state.nodes.iter().enumerate() {
            if Some(idx) == exclude || !node.is_connected() || node.in_flight > 0 {
                continue;
            }
            let latency = node.ewma_latency_us.unwrap_or(u64::MAX);
            let candidate = (idx, node.weight, latency);
            let worse = match victim {
                None => true,
                Some((victim_idx, victim_weight, victim_latency)) => {
                    candidate.1 < victim_weight
                        || (candidate.1 == victim_weight
                            && (candidate.2 > victim_latency
                                || (candidate.2 == victim_latency && candidate.0 > victim_idx)))
                }
            };
            if worse {
                victim = Some(candidate);
            }
        }
        victim.map(|(idx, _, _)| idx)
    }

    async fn ensure_connection_leased(&self, idx: usize) -> CoreResult<ConnectionLease<'_>> {
        // Fast path: reuse an already-live connection and take an in-use lease.
        let existing = {
            let mut state = self.lock_state();
            let node = state.nodes.get_mut(idx).ok_or_else(|| {
                CoreError::invalid(format!("liteserver index {idx} out of range"))
            })?;
            match node.conn.as_ref() {
                Some(conn) if !conn.is_closed() => {
                    node.in_flight = node.in_flight.saturating_add(1);
                    Some((Arc::clone(conn), node.quarantine_generation))
                }
                _ => None,
            }
        };
        if let Some((conn, quarantine_generation)) = existing {
            return Ok(ConnectionLease {
                pool: self,
                idx,
                conn,
                quarantine_generation,
            });
        }

        let dial_lock = {
            let state = self.lock_state();
            let node = state.nodes.get(idx).ok_or_else(|| {
                CoreError::invalid(format!("liteserver index {idx} out of range"))
            })?;
            Arc::clone(&node.dial_lock)
        };
        let _dial_lock_guard = dial_lock.lock().await;

        // Re-check after waiting for the per-node dial lock.
        let existing = {
            let mut state = self.lock_state();
            let node = state.nodes.get_mut(idx).ok_or_else(|| {
                CoreError::invalid(format!("liteserver index {idx} out of range"))
            })?;
            match node.conn.as_ref() {
                Some(conn) if !conn.is_closed() => {
                    node.in_flight = node.in_flight.saturating_add(1);
                    Some((Arc::clone(conn), node.quarantine_generation))
                }
                _ => {
                    node.conn = None;
                    None
                }
            }
        };
        if let Some((conn, quarantine_generation)) = existing {
            return Ok(ConnectionLease {
                pool: self,
                idx,
                conn,
                quarantine_generation,
            });
        }

        let endpoint = {
            let state = self.lock_state();
            state.nodes[idx].endpoint.clone()
        };

        let connect_timeout = Duration::from_millis(self.pool_config.connect_timeout_ms);
        let slot_deadline = tokio::time::Instant::now() + connect_timeout;
        let mut dialing_guard = loop {
            let notified = self.slot_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.lock_state();
                let max_conn = self.pool_config.max_active_connections;
                let in_use_connected = state
                    .nodes
                    .iter()
                    .filter(|n| n.is_connected() && n.in_flight > 0)
                    .count();
                if in_use_connected.saturating_add(state.dialing) < max_conn {
                    state.dialing += 1;
                    break DialingGuard {
                        pool: self,
                        active: true,
                    };
                }
            }
            let now = tokio::time::Instant::now();
            if now >= slot_deadline
                || tokio::time::timeout_at(slot_deadline, notified)
                    .await
                    .is_err()
            {
                return Err(CoreError::Timeout(format!(
                    "timed out waiting for connection slot for liteserver index {idx}"
                )));
            }
        };

        let addr = SocketAddr::new(IpAddr::V4(endpoint.ip), endpoint.port);
        let connect_result = AdnlTcpConnection::connect(
            addr,
            endpoint.pubkey,
            connect_timeout,
            Duration::from_millis(self.pool_config.handshake_timeout_ms),
        )
        .await;

        let mut to_close: Vec<Arc<AdnlTcpConnection>> = Vec::new();
        let result = {
            let mut state = self.lock_state();
            if dialing_guard.active {
                dialing_guard.active = false;
                state.dialing = state.dialing.saturating_sub(1);
            }
            match connect_result {
                Ok(conn) => {
                    let conn = Arc::new(conn);
                    let mut installed = false;
                    let mut quarantine_generation = 0;
                    if let Some(node) = state.nodes.get_mut(idx) {
                        if let Some(old) = node.conn.replace(Arc::clone(&conn)) {
                            if !Arc::ptr_eq(&old, &conn) {
                                to_close.push(old);
                            }
                        }
                        node.in_flight = node.in_flight.saturating_add(1);
                        quarantine_generation = node.quarantine_generation;
                        installed = true;
                    }
                    if installed {
                        let max_conn = self.pool_config.max_active_connections;
                        loop {
                            let live = state.nodes.iter().filter(|n| n.is_connected()).count();
                            if live <= max_conn {
                                break;
                            }
                            match Self::pick_eviction_victim(&state, None) {
                                Some(victim) => {
                                    if let Some(victim_conn) = state.nodes[victim].conn.take() {
                                        to_close.push(victim_conn);
                                    }
                                }
                                None => break,
                            }
                        }
                        Ok((conn, quarantine_generation))
                    } else {
                        Err(CoreError::invalid(format!(
                            "liteserver index {idx} out of range"
                        )))
                    }
                }
                Err(err) => Err(err),
            }
        };
        drop(dialing_guard);
        self.slot_notify.notify_waiters();
        for conn in to_close {
            conn.close();
        }
        match result {
            Ok((conn, quarantine_generation)) => Ok(ConnectionLease {
                pool: self,
                idx,
                conn,
                quarantine_generation,
            }),
            Err(err) => Err(err),
        }
    }

    #[cfg(test)]
    async fn ensure_connection(&self, idx: usize) -> CoreResult<Arc<AdnlTcpConnection>> {
        let lease = self.ensure_connection_leased(idx).await?;
        Ok(Arc::clone(&lease.conn))
    }

    async fn query_node_raw(
        &self,
        idx: usize,
        request: &[u8],
    ) -> (CoreResult<(Vec<u8>, Duration)>, u64) {
        let lease = match self.ensure_connection_leased(idx).await {
            Ok(lease) => lease,
            Err(err) => {
                let generation = self
                    .lock_state()
                    .nodes
                    .get(idx)
                    .map(|n| n.quarantine_generation)
                    .unwrap_or(0);
                return (Err(err), generation);
            }
        };
        let generation = lease.quarantine_generation;
        let started = Instant::now();
        let result = lease
            .conn
            .query_lite(
                request,
                Duration::from_millis(self.pool_config.query_timeout_ms),
            )
            .await;
        (result.map(|raw| (raw, started.elapsed())), generation)
    }

    fn record_success(&self, idx: usize, elapsed: Duration, generation: u64) {
        let mut state = self.lock_state();
        if let Some(node) = state.nodes.get_mut(idx) {
            // NA-1: a completion from a query started before a quarantine was
            // imposed (stale generation) must never clear the quarantine.
            if node.quarantine_generation != generation {
                return;
            }
            node.weight = (node.weight + SUCCESS_WEIGHT_BONUS).clamp(0, MAX_WEIGHT);
            node.strikes = 0;
            if !node.is_in_cooldown(Instant::now()) {
                node.cooldown_until = None;
            }
            let sample_us = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
            node.ewma_latency_us = Some(match node.ewma_latency_us {
                None => sample_us,
                Some(old) => old
                    .saturating_mul(3)
                    .saturating_add(sample_us)
                    / 4,
            });
        }
    }

    fn record_transient_failure(&self, idx: usize, close_conn: bool, generation: u64) {
        let now = Instant::now();
        let conn_to_close = {
            let mut state = self.lock_state();
            let Some(node) = state.nodes.get_mut(idx) else {
                return;
            };
            if node.quarantine_generation == generation {
                node.weight = node
                    .weight
                    .saturating_sub(TRANSIENT_WEIGHT_PENALTY)
                    .clamp(0, MAX_WEIGHT);
                node.strikes = node.strikes.saturating_add(1);
                let exp = node.strikes.saturating_sub(1).min(20);
                let cooldown_secs = BASE_COOLDOWN_SECS
                    .saturating_mul(1u64 << exp)
                    .min(MAX_COOLDOWN_SECS);
                let new_until = now + Duration::from_secs(cooldown_secs);
                // Monotonic quarantine: never shorten an existing (e.g.
                // Byzantine 900s) cooldown.
                node.cooldown_until = Some(match node.cooldown_until {
                    Some(existing) if existing > new_until => existing,
                    _ => new_until,
                });
                node.quarantine_generation = node.quarantine_generation.wrapping_add(1);
            }
            let conn_closed = node
                .conn
                .as_ref()
                .is_some_and(|conn| conn.is_closed());
            if close_conn || conn_closed {
                node.conn.take()
            } else {
                None
            }
        };
        if let Some(conn) = conn_to_close {
            conn.close();
        }
    }

    fn record_byzantine_failure(&self, idx: usize, reason: &str) {
        let (conn_to_close, ip, port) = {
            let mut state = self.lock_state();
            let Some(node) = state.nodes.get_mut(idx) else {
                return;
            };
            node.weight = node
                .weight
                .saturating_sub(BYZANTINE_WEIGHT_PENALTY)
                .clamp(0, MAX_WEIGHT);
            let new_until = Instant::now() + Duration::from_secs(MAX_COOLDOWN_SECS);
            node.cooldown_until = Some(match node.cooldown_until {
                Some(existing) if existing > new_until => existing,
                _ => new_until,
            });
            node.quarantine_generation = node.quarantine_generation.wrapping_add(1);
            (node.conn.take(), node.endpoint.ip, node.endpoint.port)
        };
        if let Some(conn) = conn_to_close {
            conn.close();
        }
        let reason = tl::sanitize_error_message(reason, 200);
        log_warn(
            "lite",
            &format!(
                "event=liteserver_byzantine ip={ip} port={port} reason={reason}"
            ),
        );
    }

    fn finish_transient_failure(&self, idx: usize, err: &CoreError, generation: u64) {
        let close_conn = matches!(
            err,
            CoreError::Io(_) | CoreError::Protocol(_) | CoreError::Timeout(_)
        );
        self.record_transient_failure(idx, close_conn, generation);
    }

    // ------------------------------------------------------------------
    // Trait implementation bodies
    // ------------------------------------------------------------------

    async fn get_time_impl(&self) -> CoreResult<u32> {
        let mut tried = HashSet::new();
        let mut attempts = 0usize;
        let mut last_error: Option<CoreError> = None;
        while attempts < self.pool_config.max_failover_attempts {
            let now = Instant::now();
            let Some(idx) = self.select_next_candidate(&tried, now) else {
                break;
            };
            tried.insert(idx);
            attempts += 1;
            let (raw, elapsed, generation) = match self.query_node_raw(idx, &encode_get_time()).await {
                (Ok((raw, elapsed)), generation) => (raw, elapsed, generation),
                (Err(err), generation) => {
                    self.finish_transient_failure(idx, &err, generation);
                    last_error = Some(err);
                    continue;
                }
            };
            match decode_lite_response(&raw, TL_LITESERVER_CURRENT_TIME, decode_current_time) {
                Ok(LiteResponse::Ok(now_i32)) => match u32::try_from(now_i32) {
                    Ok(time) => {
                        self.record_success(idx, elapsed, generation);
                        return Ok(time);
                    }
                    Err(_) => {
                        let err = CoreError::Protocol(format!(
                            "liteserver returned negative current time {now_i32}"
                        ));
                        self.record_transient_failure(idx, true, generation);
                        last_error = Some(err);
                    }
                },
                Ok(LiteResponse::ServerError(server_err)) => {
                    self.record_transient_failure(idx, false, generation);
                    last_error = Some(server_error_to_core(server_err));
                }
                Err(err) => {
                    self.finish_transient_failure(idx, &err, generation);
                    last_error = Some(err);
                }
            }
        }
        Err(last_error.unwrap_or_else(no_healthy_node_error))
    }

    async fn get_masterchain_info_impl(&self) -> CoreResult<MasterchainInfo> {
        if let Some(cached) = self.cached_masterchain_info(Instant::now()) {
            return Ok(cached);
        }
        let _fetch_guard = self.mc_info_fetch_lock.lock().await;
        if let Some(cached) = self.cached_masterchain_info(Instant::now()) {
            return Ok(cached);
        }
        let pinned_zero_state = self.lock_state().zero_state.clone();
        let quorum = self.pool_config.mc_info_quorum;
        let max_attempts = self.pool_config.max_failover_attempts.max(quorum);
        let batch_size = quorum.max(3);
        let request = encode_get_masterchain_info();
        let mut tried = HashSet::new();
        let mut attempts = 0usize;
        let mut last_error: Option<CoreError> = None;
        let mut votes: HashMap<[u8; 32], McVote> = HashMap::new();
        let mut reached_any_valid = false;

        while attempts < max_attempts {
            let remaining_attempts = max_attempts - attempts;
            let want = batch_size.min(remaining_attempts);
            let mut batch_indices = Vec::with_capacity(want);
            while batch_indices.len() < want {
                let now = Instant::now();
                let Some(idx) = self.select_next_candidate(&tried, now) else {
                    break;
                };
                tried.insert(idx);
                batch_indices.push(idx);
            }
            if batch_indices.is_empty() {
                break;
            }
            attempts += batch_indices.len();
            let results = futures::future::join_all(batch_indices.iter().map(|&idx| {
                let request = request.clone();
                async move { (idx, self.query_node_raw(idx, &request).await) }
            }))
            .await;
            for (idx, (result, generation)) in results {
                let (raw, elapsed) = match result {
                    Ok((raw, elapsed)) => (raw, elapsed),
                    Err(err) => {
                        self.finish_transient_failure(idx, &err, generation);
                        last_error = Some(err);
                        continue;
                    }
                };
                match decode_lite_response(
                    &raw,
                    TL_LITESERVER_MASTERCHAIN_INFO,
                    decode_masterchain_info,
                ) {
                    Ok(LiteResponse::Ok(info)) => {
                        let pubkey = {
                            let state = self.lock_state();
                            state.nodes.get(idx).map(|n| n.endpoint.pubkey)
                        };
                        let Some(pubkey) = pubkey else {
                            continue;
                        };
                        if let Err(err) =
                            validate_masterchain_info(&info, pinned_zero_state.as_ref())
                        {
                            self.record_byzantine_failure(
                                idx,
                                &format!("invalid masterchain info: {err}"),
                            );
                            last_error = Some(err);
                            continue;
                        }
                        let floor = {
                            let state = self.lock_state();
                            state.last_verified_mc_seqno.saturating_sub(100)
                        };
                        if info.last.seqno < floor {
                            let err = CoreError::Protocol(format!(
                                "masterchain info rollback: seqno {} below verified floor {floor}",
                                info.last.seqno
                            ));
                            self.record_byzantine_failure(
                                idx,
                                &format!("stale/rollback masterchain info: {err}"),
                            );
                            last_error = Some(err);
                            continue;
                        }
                        reached_any_valid = true;
                        votes.entry(pubkey).or_insert(McVote {
                            pubkey,
                            info,
                            elapsed,
                            generation,
                        });
                    }
                    Ok(LiteResponse::ServerError(server_err)) => {
                        self.record_transient_failure(idx, false, generation);
                        last_error = Some(server_error_to_core(server_err));
                    }
                    Err(err) => {
                        self.finish_transient_failure(idx, &err, generation);
                        last_error = Some(err);
                    }
                }
            }

            let mut groups: Vec<(MasterchainInfo, Vec<[u8; 32]>)> = Vec::new();
            for vote in votes.values() {
                let key = vote.info.clone();
                if let Some((_, members)) = groups.iter_mut().find(|(k, _)| *k == key) {
                    if !members.contains(&vote.pubkey) {
                        members.push(vote.pubkey);
                    }
                } else {
                    groups.push((key, vec![vote.pubkey]));
                }
            }
            let winner_key = groups
                .iter()
                .find(|(_, members)| members.len() >= quorum)
                .map(|(k, _)| k.clone());
            if let Some(winner_key) = winner_key {
                let Some(winner_vote) = votes
                    .values()
                    .find(|v| v.info == winner_key)
                else {
                    continue;
                };
                let winner_info = winner_vote.info.clone();
                let winner_seqno = winner_info.last.seqno;
                let mut agreeing: Vec<(usize, Duration, u64)> = Vec::new();
                let mut equivocating: Vec<usize> = Vec::new();
                {
                    let state = self.lock_state();
                    for vote in votes.values() {
                        let Some(idx) = state
                            .nodes
                            .iter()
                            .position(|n| n.endpoint.pubkey == vote.pubkey)
                        else {
                            continue;
                        };
                        if vote.info.last.seqno == winner_seqno {
                            if vote.info == winner_info {
                                agreeing.push((idx, vote.elapsed, vote.generation));
                            } else {
                                equivocating.push(idx);
                            }
                        }
                    }
                }
                for idx in equivocating {
                    self.record_byzantine_failure(
                        idx,
                        "masterchain info equivocation at same seqno",
                    );
                }
                for (idx, elapsed, generation) in agreeing {
                    self.record_success(idx, elapsed, generation);
                }
                let now = Instant::now();
                {
                    let mut state = self.lock_state();
                    state.last_verified_mc_seqno =
                        state.last_verified_mc_seqno.max(winner_info.last.seqno);
                    if !state
                        .trusted_mc_blocks
                        .iter()
                        .any(|b| *b == winner_info.last)
                    {
                        state.trusted_mc_blocks.push_back(winner_info.last.clone());
                        while state.trusted_mc_blocks.len() > MAX_TRUSTED_MC_BLOCKS {
                            state.trusted_mc_blocks.pop_front();
                        }
                    }
                    if self.pool_config.mc_info_cache_ttl_ms > 0 {
                        state.mc_info_cache = Some(McInfoCacheEntry {
                            info: winner_info.clone(),
                            fetched_at: now,
                        });
                    }
                }
                return Ok(winner_info);
            }
        }
        if let Some(err) = last_error {
            Err(err)
        } else if reached_any_valid {
            Err(CoreError::Protocol(format!(
                "masterchain info quorum {quorum} not reached"
            )))
        } else {
            Err(no_healthy_node_error())
        }
    }

    async fn get_account_state_impl(
        &self,
        block: &BlockIdExt,
        account: &TonAddress,
    ) -> CoreResult<VerifiedAccountState> {
        if account.workchain != 0 && account.workchain != -1 {
            return Err(CoreError::invalid(format!(
                "unsupported workchain {} for get_account_state",
                account.workchain
            )));
        }
        validate_masterchain_block_id(block)?;
        let block_is_trusted = self.is_quorum_verified_mc_block(block);
        let account_id = AccountId {
            workchain: i32::from(account.workchain),
            id: account.hash,
        };
        let request = encode_get_account_state(block, &account_id);
        let mut tried = HashSet::new();
        let mut attempts = 0usize;
        let mut last_error: Option<CoreError> = None;
        while attempts < self.pool_config.max_failover_attempts {
            let now = Instant::now();
            let Some(idx) = self.select_next_candidate(&tried, now) else {
                break;
            };
            tried.insert(idx);
            attempts += 1;
            let (raw, elapsed, generation) = match self.query_node_raw(idx, &request).await {
                (Ok((raw, elapsed)), generation) => (raw, elapsed, generation),
                (Err(err), generation) => {
                    self.finish_transient_failure(idx, &err, generation);
                    last_error = Some(err);
                    continue;
                }
            };
            match decode_lite_response(&raw, TL_LITESERVER_ACCOUNT_STATE, decode_account_state) {
                Ok(LiteResponse::Ok(raw_state)) => {
                    match verify_and_extract_account_state(block, &raw_state, account) {
                        Ok(verified) => {
                            self.record_success(idx, elapsed, generation);
                            return Ok(verified);
                        }
                        Err(err) => {
                            if block_is_trusted {
                                self.record_byzantine_failure(
                                    idx,
                                    &format!("account state proof verification failed: {err}"),
                                );
                            }
                            self.invalidate_masterchain_info_cache_if_matches(block);
                            last_error = Some(err);
                        }
                    }
                }
                Ok(LiteResponse::ServerError(server_err)) => {
                    if is_block_unavailable_error(&server_err) {
                        // Block-unavailable errors are transient propagation lag,
                        // even when the block is quorum-trusted: never Byzantine-ban
                        // an honest liteserver that simply has not applied it yet.
                        if block_is_trusted {
                            self.record_transient_failure(idx, false, generation);
                        }
                        last_error = Some(server_error_to_core(server_err));
                        continue;
                    }
                    self.invalidate_masterchain_info_cache_if_matches(block);
                    self.record_transient_failure(idx, false, generation);
                    last_error = Some(server_error_to_core(server_err));
                }
                Err(err) => {
                    self.finish_transient_failure(idx, &err, generation);
                    last_error = Some(err);
                }
            }
        }
        Err(last_error.unwrap_or_else(no_healthy_node_error))
    }

    async fn get_transactions_impl(
        &self,
        account: &TonAddress,
        count: u32,
        lt: u64,
        hash: [u8; 32],
    ) -> CoreResult<LiteTxResult> {
        if count == 0 || count > MAX_LITESERVER_TX_COUNT {
            return Err(CoreError::invalid(format!(
                "get_transactions count must be in 1..={MAX_LITESERVER_TX_COUNT}, got {count}"
            )));
        }
        if lt == 0 {
            return Err(CoreError::invalid(
                "get_transactions lt must be nonzero",
            ));
        }
        let account_id = AccountId {
            workchain: i32::from(account.workchain),
            id: account.hash,
        };
        let request = encode_get_transactions(count, &account_id, lt, hash);
        let total_distinct_pubkeys = {
            let state = self.lock_state();
            let mut pubkeys = HashSet::new();
            for node in &state.nodes {
                pubkeys.insert(node.endpoint.pubkey);
            }
            pubkeys.len()
        };
        let required_pruned_quorum = 3usize.min(total_distinct_pubkeys);
        let mut pruned_voters: HashSet<[u8; 32]> = HashSet::new();
        let mut tried = HashSet::new();
        let mut attempts = 0usize;
        let mut last_error: Option<CoreError> = None;
        while attempts < self.pool_config.max_failover_attempts {
            let now = Instant::now();
            let Some(idx) = self.select_next_candidate(&tried, now) else {
                break;
            };
            tried.insert(idx);
            attempts += 1;
            let pubkey = {
                let state = self.lock_state();
                state.nodes.get(idx).map(|n| n.endpoint.pubkey)
            };
            let (raw, elapsed, generation) = match self.query_node_raw(idx, &request).await {
                (Ok((raw, elapsed)), generation) => (raw, elapsed, generation),
                (Err(err), generation) => {
                    self.finish_transient_failure(idx, &err, generation);
                    last_error = Some(err);
                    continue;
                }
            };
            match decode_lite_response(&raw, TL_LITESERVER_TRANSACTION_LIST, decode_transaction_list)
            {
                Ok(LiteResponse::Ok(list)) => {
                    let ids_empty = list.ids.is_empty();
                    let txs_empty = list.transactions.is_empty();
                    if ids_empty && txs_empty {
                        if let Some(pk) = pubkey {
                            pruned_voters.insert(pk);
                        }
                        if pruned_voters.len() >= required_pruned_quorum {
                            return Ok(LiteTxResult::HistoryPruned);
                        }
                        continue;
                    }
                    if ids_empty != txs_empty {
                        let err = CoreError::Protocol(
                            "transaction list ids/transactions emptiness mismatch".to_string(),
                        );
                        self.record_byzantine_failure(
                            idx,
                            &format!("transaction list verification failed: {err}"),
                        );
                        last_error = Some(err);
                        continue;
                    }
                    match verify_and_parse_transaction_list(
                        &list.transactions,
                        account,
                        lt,
                        &hash,
                        count as usize,
                    ) {
                        Ok(txs) => {
                            if list.ids.len() != txs.len() {
                                let err = CoreError::Protocol(format!(
                                    "transaction list has {} ids but {} transactions",
                                    list.ids.len(),
                                    txs.len()
                                ));
                                self.record_byzantine_failure(
                                    idx,
                                    &format!("transaction list verification failed: {err}"),
                                );
                                last_error = Some(err);
                                continue;
                            }
                            self.record_success(idx, elapsed, generation);
                            return Ok(LiteTxResult::Transactions(txs));
                        }
                        Err(err) => {
                            self.record_byzantine_failure(
                                idx,
                                &format!("transaction list verification failed: {err}"),
                            );
                            last_error = Some(err);
                        }
                    }
                }
                Ok(LiteResponse::ServerError(server_err)) => {
                    if is_history_pruned_error(&server_err) {
                        if let Some(pk) = pubkey {
                            pruned_voters.insert(pk);
                        }
                        if pruned_voters.len() >= required_pruned_quorum {
                            return Ok(LiteTxResult::HistoryPruned);
                        }
                    } else {
                        self.record_transient_failure(idx, false, generation);
                        last_error = Some(server_error_to_core(server_err));
                    }
                }
                Err(err) => {
                    self.finish_transient_failure(idx, &err, generation);
                    last_error = Some(err);
                }
            }
        }
        if let Some(err) = last_error {
            Err(err)
        } else if pruned_voters.len() >= required_pruned_quorum {
            Ok(LiteTxResult::HistoryPruned)
        } else if !pruned_voters.is_empty() {
            Err(CoreError::Protocol(format!(
                "history pruned quorum {required_pruned_quorum} not reached (got {})",
                pruned_voters.len()
            )))
        } else {
            Err(no_healthy_node_error())
        }
    }

    async fn send_message_impl(&self, body_boc: &[u8]) -> CoreResult<i32> {
        if body_boc.is_empty() {
            return Err(CoreError::invalid("send_message body BOC must be non-empty"));
        }
        if body_boc.len() > MAX_LITE_MESSAGE_BOC_BYTES {
            return Err(CoreError::invalid(format!(
                "send_message body BOC length {} exceeds maximum {MAX_LITE_MESSAGE_BOC_BYTES}",
                body_boc.len()
            )));
        }
        let roots = Cell::from_boc(body_boc)?;
        if roots.len() != 1 {
            return Err(CoreError::invalid(format!(
                "send_message body BOC must contain exactly 1 root, got {}",
                roots.len()
            )));
        }
        let request = encode_send_message(body_boc)?;
        let mut tried = HashSet::new();
        let mut attempts = 0usize;
        let mut last_error: Option<CoreError> = None;
        while attempts < self.pool_config.max_failover_attempts {
            let now = Instant::now();
            let Some(idx) = self.select_next_candidate(&tried, now) else {
                break;
            };
            tried.insert(idx);
            attempts += 1;
            let (raw, elapsed, generation) = match self.query_node_raw(idx, &request).await {
                (Ok((raw, elapsed)), generation) => (raw, elapsed, generation),
                (Err(err), generation) => {
                    self.finish_transient_failure(idx, &err, generation);
                    last_error = Some(err);
                    continue;
                }
            };
            match decode_lite_response(&raw, TL_LITESERVER_SEND_MSG_STATUS, decode_send_msg_status) {
                Ok(LiteResponse::Ok(status)) => {
                    if status == 1 {
                        self.record_success(idx, elapsed, generation);
                        return Ok(status);
                    }
                    self.record_transient_failure(idx, false, generation);
                    last_error = Some(CoreError::Protocol(format!(
                        "liteserver sendMessage returned status {status}"
                    )));
                    continue;
                }
                Ok(LiteResponse::ServerError(server_err)) => {
                    // Valid liteServer.error message rejection must not Byzantine-ban honest nodes.
                    // Transient server-side conditions fail over instead of failing the send.
                    if is_block_unavailable_error(&server_err)
                        || is_transient_send_error(&server_err)
                    {
                        self.record_transient_failure(idx, false, generation);
                        last_error = Some(server_error_to_core(server_err));
                        continue;
                    }
                    return Err(server_error_to_core(server_err));
                }
                Err(err) => {
                    self.finish_transient_failure(idx, &err, generation);
                    last_error = Some(err);
                }
            }
        }
        Err(last_error.unwrap_or_else(no_healthy_node_error))
    }

    async fn run_smc_method_impl(
        &self,
        block: &BlockIdExt,
        account: &TonAddress,
        method_id: i64,
        params_boc: &[u8],
    ) -> CoreResult<GetMethodResult> {
        if account.workchain != 0 && account.workchain != -1 {
            return Err(CoreError::invalid(format!(
                "unsupported workchain {} for run_smc_method",
                account.workchain
            )));
        }
        validate_masterchain_block_id(block)?;
        if params_boc.len() > MAX_LITE_MESSAGE_BOC_BYTES {
            return Err(CoreError::invalid(format!(
                "run_smc_method params BOC length {} exceeds maximum {MAX_LITE_MESSAGE_BOC_BYTES}",
                params_boc.len()
            )));
        }
        if !params_boc.is_empty() {
            let roots = Cell::from_boc(params_boc)?;
            if roots.len() != 1 {
                return Err(CoreError::invalid(format!(
                    "run_smc_method params BOC must contain exactly 1 root, got {}",
                    roots.len()
                )));
            }
        }
        let block_is_trusted = self.is_quorum_verified_mc_block(block);
        let account_id = AccountId {
            workchain: i32::from(account.workchain),
            id: account.hash,
        };
        let request = encode_run_smc_method(4, block, &account_id, method_id, params_boc)?;
        let required_quorum = self
            .pool_config
            .smc_method_quorum
            .unwrap_or(self.pool_config.mc_info_quorum);
        let max_attempts = self.pool_config.max_failover_attempts;
        let mut tried = HashSet::new();
        let mut attempts = 0usize;
        let mut last_error: Option<CoreError> = None;
        let mut votes: HashMap<[u8; 32], SmcVote> = HashMap::new();
        while attempts < max_attempts {
            let remaining_attempts = max_attempts - attempts;
            let want = required_quorum.min(remaining_attempts);
            if want == 0 {
                break;
            }
            let mut batch_indices = Vec::with_capacity(want);
            while batch_indices.len() < want {
                let now = Instant::now();
                let Some(idx) = self.select_next_candidate(&tried, now) else {
                    break;
                };
                tried.insert(idx);
                batch_indices.push(idx);
            }
            if batch_indices.is_empty() {
                break;
            }
            attempts += batch_indices.len();
            let results = futures::future::join_all(batch_indices.iter().map(|&idx| {
                let request = request.clone();
                async move { (idx, self.query_node_raw(idx, &request).await) }
            }))
            .await;
            for (idx, (result, generation)) in results {
                let (raw, elapsed) = match result {
                    Ok((raw, elapsed)) => (raw, elapsed),
                    Err(err) => {
                        self.finish_transient_failure(idx, &err, generation);
                        last_error = Some(err);
                        continue;
                    }
                };
                match decode_lite_response(
                    &raw,
                    TL_LITESERVER_RUN_METHOD_RESULT,
                    decode_run_method_result,
                ) {
                    Ok(LiteResponse::Ok(resp)) => {
                        if resp.id != *block {
                            let err = CoreError::Protocol(
                                "runSmcMethod response block id mismatch".to_string(),
                            );
                            self.invalidate_masterchain_info_cache_if_matches(block);
                            if block_is_trusted {
                                self.record_byzantine_failure(idx, &err.to_string());
                            }
                            last_error = Some(err);
                            continue;
                        }
                        if resp.shardblk.workchain != i32::from(account.workchain)
                            || resp.shardblk.seqno < 0
                            || resp.shardblk.shard == 0
                            || resp.shardblk.root_hash == [0u8; 32]
                            || resp.shardblk.file_hash == [0u8; 32]
                        {
                            let err = CoreError::Protocol(
                                "runSmcMethod response shardblk is invalid".to_string(),
                            );
                            if block_is_trusted {
                                self.record_byzantine_failure(idx, &err.to_string());
                            }
                            self.invalidate_masterchain_info_cache_if_matches(block);
                            last_error = Some(err);
                            continue;
                        }
                        let (exit_code, stack) = if resp.exit_code == 0 {
                            let Some(result_boc) = resp.result else {
                                let err = CoreError::Protocol(
                                    "runSmcMethod exit_code=0 missing result stack".to_string(),
                                );
                                self.record_byzantine_failure(idx, &err.to_string());
                                self.invalidate_masterchain_info_cache_if_matches(block);
                                last_error = Some(err);
                                continue;
                            };
                            match decode_vm_stack(&result_boc) {
                                Ok(stack) => (0i64, stack),
                                Err(err) => {
                                    self.record_byzantine_failure(
                                        idx,
                                        &format!("runSmcMethod invalid result stack: {err}"),
                                    );
                                    self.invalidate_masterchain_info_cache_if_matches(block);
                                    last_error = Some(err);
                                    continue;
                                }
                            }
                        } else {
                            let stack = match resp.result {
                                Some(result_boc) if !result_boc.is_empty() => {
                                    match decode_vm_stack(&result_boc) {
                                        Ok(stack) => stack,
                                        Err(err) => {
                                            self.record_byzantine_failure(
                                                idx,
                                                &format!(
                                                    "runSmcMethod invalid non-zero exit result stack: {err}"
                                                ),
                                            );
                                            self.invalidate_masterchain_info_cache_if_matches(
                                                block,
                                            );
                                            last_error = Some(err);
                                            continue;
                                        }
                                    }
                                }
                                _ => Vec::new(),
                            };
                            (i64::from(resp.exit_code), stack)
                        };
                        let pubkey = match self.lock_state().nodes.get(idx).map(|n| n.endpoint.pubkey)
                        {
                            Some(pubkey) => pubkey,
                            None => continue,
                        };
                        votes.entry(pubkey).or_insert(SmcVote {
                            idx,
                            pubkey,
                            result: GetMethodResult {
                                exit_code,
                                stack,
                                gas_used: None,
                            },
                            elapsed,
                            generation,
                        });
                    }
                    Ok(LiteResponse::ServerError(server_err)) => {
                        if is_block_unavailable_error(&server_err) {
                            // Block-unavailable errors are transient propagation lag,
                            // even when the block is quorum-trusted: never Byzantine-ban
                            // an honest liteserver that simply has not applied it yet.
                            if block_is_trusted {
                                self.record_transient_failure(idx, false, generation);
                            }
                            last_error = Some(server_error_to_core(server_err));
                            continue;
                        }
                        self.invalidate_masterchain_info_cache_if_matches(block);
                        self.record_transient_failure(idx, false, generation);
                        last_error = Some(server_error_to_core(server_err));
                    }
                    Err(err) => {
                        self.finish_transient_failure(idx, &err, generation);
                        last_error = Some(err);
                    }
                }
            }

            let mut groups: Vec<(GetMethodResult, Vec<[u8; 32]>)> = Vec::new();
            for vote in votes.values() {
                if let Some((_, members)) =
                    groups.iter_mut().find(|(key, _)| *key == vote.result)
                {
                    if !members.contains(&vote.pubkey) {
                        members.push(vote.pubkey);
                    }
                } else {
                    groups.push((vote.result.clone(), vec![vote.pubkey]));
                }
            }
            if let Some((winner, _)) = groups
                .iter()
                .find(|(_, members)| members.len() >= required_quorum)
            {
                let winner = winner.clone();
                let mut agreeing: Vec<(usize, Duration, u64)> = Vec::new();
                let mut conflicting: Vec<usize> = Vec::new();
                for vote in votes.values() {
                    if vote.result == winner {
                        agreeing.push((vote.idx, vote.elapsed, vote.generation));
                    } else {
                        conflicting.push(vote.idx);
                    }
                }
                for (idx, elapsed, generation) in agreeing {
                    self.record_success(idx, elapsed, generation);
                }
                for idx in conflicting {
                    self.record_byzantine_failure(
                        idx,
                        "runSmcMethod conflicting result at same block",
                    );
                }
                return Ok(winner);
            }
        }
        let message = format!(
            "runSmcMethod failed to reach quorum {required_quorum} (distinct responses={})",
            votes.len()
        );
        if let Some(err) = last_error {
            Err(CoreError::Protocol(format!("{message}: {err}")))
        } else {
            Err(CoreError::Protocol(message))
        }
    }
}

impl Drop for LiteClientPool {
    fn drop(&mut self) {
        self.close_all();
    }
}

#[async_trait]
impl LiteClientTrait for LiteClientPool {
    async fn get_time(&self) -> CoreResult<u32> {
        self.get_time_impl().await
    }

    async fn get_masterchain_info(&self) -> CoreResult<MasterchainInfo> {
        self.get_masterchain_info_impl().await
    }

    async fn get_account_state(
        &self,
        block: &BlockIdExt,
        account: &TonAddress,
    ) -> CoreResult<VerifiedAccountState> {
        self.get_account_state_impl(block, account).await
    }

    async fn get_transactions(
        &self,
        account: &TonAddress,
        count: u32,
        lt: u64,
        hash: [u8; 32],
    ) -> CoreResult<LiteTxResult> {
        self.get_transactions_impl(account, count, lt, hash).await
    }

    async fn send_message(&self, body_boc: &[u8]) -> CoreResult<i32> {
        self.send_message_impl(body_boc).await
    }

    async fn run_smc_method(
        &self,
        block: &BlockIdExt,
        account: &TonAddress,
        method_id: i64,
        params_boc: &[u8],
    ) -> CoreResult<GetMethodResult> {
        self.run_smc_method_impl(block, account, method_id, params_boc)
            .await
    }
}

fn no_healthy_node_error() -> CoreError {
    CoreError::Io("no healthy liteserver endpoint available".to_string())
}

fn server_error_to_core(err: LiteServerError) -> CoreError {
    let message = tl::sanitize_error_message(&err.message, tl::MAX_LITE_ERROR_MESSAGE_CHARS);
    CoreError::Protocol(format!("liteServer error {}: {}", err.code, message))
}

fn is_block_unavailable_error(err: &LiteServerError) -> bool {
    if matches!(err.code, 651 | 652) {
        return true;
    }
    let message = tl::sanitize_error_message(&err.message, tl::MAX_LITE_ERROR_MESSAGE_CHARS)
        .to_ascii_lowercase();
    const NEEDLES: [&str; 4] = [
        "cannot find block",
        "not in db",
        "block is not applied",
        "unknown block",
    ];
    NEEDLES.iter().any(|needle| message.contains(needle))
}

fn is_transient_send_error(err: &LiteServerError) -> bool {
    let message = tl::sanitize_error_message(&err.message, tl::MAX_LITE_ERROR_MESSAGE_CHARS)
        .to_ascii_lowercase();
    const NEEDLES: [&str; 4] = ["timeout", "overload", "busy", "temporarily"];
    NEEDLES.iter().any(|needle| message.contains(needle))
}

fn is_history_pruned_error(err: &LiteServerError) -> bool {
    if err.code == 0 {
        return false;
    }
    let message = tl::sanitize_error_message(&err.message, tl::MAX_LITE_ERROR_MESSAGE_CHARS)
        .to_ascii_lowercase();
    if matches!(err.code, 651 | 652) {
        return true;
    }
    if err.code == -400 {
        const CODE400_NEEDLES: [&str; 6] =
            ["state", "not in db", "too old", "gc", "pruned", "ltdb"];
        return CODE400_NEEDLES
            .iter()
            .any(|needle| message.contains(needle));
    }
    const NEEDLES: [&str; 6] = [
        "cannot load state",
        "cannot find state",
        "not in db",
        "too old",
        "state already gc",
        "ltdb",
    ];
    NEEDLES.iter().any(|needle| message.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aes::Aes256;
    use cipher::generic_array::GenericArray;
    use cipher::{KeyIvInit, StreamCipher};
    use ctr::Ctr128BE;
    use curve25519_dalek::edwards::EdwardsPoint;
    use sha2::{Digest, Sha256, Sha512};
    use subtle::ConstantTimeEq;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use zeroize::Zeroizing;

    use crate::ton::boc_proof::ProofCell;
    use crate::ton::cell::{Cell, CellBuilder};
    use crate::ton::tl::{
        self, AccountStateRaw, TlReader, TlWriter, TransactionListRaw, ZeroStateIdExt,
    };

    const VALID_KEY_B64: &str = "n4VDnSCUuSpjnCyUk9e3QOOd6o0ItSWYbTnW3Wnn8wk=";
    const MOCK_NOW: i32 = 1_700_000_123;

    fn valid_pubkey_bytes() -> [u8; 32] {
        let bytes = STANDARD.decode(VALID_KEY_B64).unwrap();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    fn ip_to_signed_i32(ip: Ipv4Addr) -> i32 {
        u32::from(ip) as i32
    }

    fn liteserver_json(ip: Value, port: u64, key_b64: &str, id_type: &str) -> String {
        format!(
            r#"{{"ip":{},"port":{},"id":{{"@type":{},"key":{}}}}}"#,
            ip,
            port,
            serde_json::to_string(id_type).unwrap(),
            serde_json::to_string(key_b64).unwrap()
        )
    }

    fn config_json(entries: &[String]) -> Vec<u8> {
        format!(r#"{{"liteservers":[{}]}}"#, entries.join(",")).into_bytes()
    }

    fn single_endpoint_config_bytes(ip: Ipv4Addr, port: u64) -> Vec<u8> {
        config_json(&[liteserver_json(
            Value::from(ip_to_signed_i32(ip)),
            port,
            VALID_KEY_B64,
            "pub.ed25519",
        )])
    }

    fn loopback_config_bytes() -> Vec<u8> {
        single_endpoint_config_bytes(Ipv4Addr::LOCALHOST, 19949)
    }

    // ------------------------------------------------------------------
    // Global config / pool config tests
    // ------------------------------------------------------------------

    #[test]
    fn default_mainnet_returns_18_unique_verified_endpoints() {
        let config = GlobalConfig::default_mainnet();
        assert_eq!(config.liteservers.len(), 18);
        let expected: [(&str, u16, &str); 18] = [
            ("5.9.10.47", 19949, "n4VDnSCUuSpjnCyUk9e3QOOd6o0ItSWYbTnW3Wnn8wk="),
            ("5.9.10.15", 48014, "3XO67K/qi+gu3T9v8G2hx1yNmWZhccL3O7SoosFo8G0="),
            ("135.181.177.59", 53312, "aF91CuUHuuOv9rm2W5+O/4h38M3sRm40DtSdRxQhmtQ="),
            ("135.181.140.212", 13206, "K0t3+IWLOXHYMvMcrGZDPs+pn58a17LFbnXoQkKc2xw="),
            ("135.181.140.221", 46995, "wQE0MVhXNWUXpWiW5Bk8cAirIh5NNG3cZM1/fSVKIts="),
            ("65.21.141.233", 30131, "wrQaeIFispPfHndEBc0s0fx7GSp8UFFvebnytQQfc6A="),
            ("65.21.141.198", 47160, "vOe1Xqt/1AQ2Z56Pr+1Rnw+f0NmAA7rNCZFIHeChB7o="),
            ("65.21.141.231", 17728, "BYSVpL7aPk0kU5CtlsIae/8mf2B/NrBi7DKmepcjX6Q="),
            ("65.21.141.197", 13570, "iVQH71cymoNgnrhOT35tl/Y7k86X5iVuu5Vf68KmifQ="),
            ("164.68.101.206", 52995, "QnGFe9kihW+TKacEvvxFWqVXeRxCB6ChjjhNTrL7+/k="),
            ("164.68.99.144", 20334, "gyLh12v4hBRtyBygvvbbO2HqEtgl+ojpeRJKt4gkMq0="),
            ("188.68.216.239", 19925, "ucho5bEkufbKN1JR1BGHpkObq602whJn3Q3UwhtgSo4="),
            ("51.195.189.59", 19434, "J5CwYXuCZWVPgiFPW+NY2roBwDWpRRtANHSTYTRSVtI="),
            ("51.195.189.140", 23067, "vX8d0i31zB0prVuZK8fBkt37WnEpuEHrb7PElk4FJ1o="),
            ("135.181.132.198", 53560, "NlYhh/xf4uQpE+7EzgorPHqIaqildznrpajJTRRH2HU="),
            ("135.181.132.253", 46529, "jLO6yoooqUQqg4/1QXflpv2qGCoXmzZCR+bOsYJ2hxw="),
            ("54.39.158.156", 51565, "TDg+ILLlRugRB4Kpg3wXjPcoc+d+Eeb7kuVe16CS9z8="),
            ("185.86.79.9", 4701, "G6cNAr6wXBBByWDzddEWP5xMFsAcp6y13fXA8Q7EJlM="),
        ];
        let mut unique = HashSet::new();
        for (index, (ip, port, key_b64)) in expected.iter().enumerate() {
            let endpoint = &config.liteservers[index];
            assert_eq!(endpoint.ip, ip.parse::<Ipv4Addr>().unwrap(), "ip index {index}");
            assert_eq!(endpoint.port, *port, "port index {index}");
            let decoded = STANDARD.decode(key_b64).unwrap();
            assert_eq!(endpoint.pubkey.as_slice(), decoded.as_slice(), "key index {index}");
            validate_ed25519_pubkey(&endpoint.pubkey).unwrap();
            assert!(unique.insert(endpoint.clone()), "duplicate endpoint index {index}");
        }

        // Official pinned mainnet zero state is parsed and validated.
        let expected_root = STANDARD
            .decode("F6OpKZKqvqeFp6CQmFomXNMfMj2EnaUSOXN+Mh+wVWk=")
            .unwrap();
        let expected_file = STANDARD
            .decode("XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24=")
            .unwrap();
        let mut root = [0u8; 32];
        let mut file = [0u8; 32];
        root.copy_from_slice(&expected_root);
        file.copy_from_slice(&expected_file);
        assert_eq!(
            config.zero_state,
            Some(ZeroStateIdExt {
                workchain: -1,
                root_hash: root,
                file_hash: file,
            })
        );

        // The embedded JSON stores signed i32 values for IPv4 addresses >= 128.x.x.x.
        let value: Value =
            serde_json::from_str(DEFAULT_MAINNET_GLOBAL_CONFIG_JSON).unwrap();
        let listed = value["liteservers"].as_array().unwrap();
        assert_eq!(listed.len(), 18);
        for (entry, (ip, _, _)) in listed.iter().zip(expected.iter()) {
            let expected_ip = ip_to_signed_i32(ip.parse::<Ipv4Addr>().unwrap());
            assert_eq!(entry["ip"].as_i64().unwrap(), i64::from(expected_ip));
        }
    }

    #[test]
    fn zero_state_config_is_strictly_validated() {
        let good_zero = r#""validator":{"zero_state":{"workchain":-1,"shard":-9223372036854775808,"seqno":0,"root_hash":"F6OpKZKqvqeFp6CQmFomXNMfMj2EnaUSOXN+Mh+wVWk=","file_hash":"XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24="}}"#;
        let entry = liteserver_json(
            Value::from(84478511),
            19949,
            VALID_KEY_B64,
            "pub.ed25519",
        );
        let good = format!(r#"{{"liteservers":[{entry}],{good_zero}}}"#).into_bytes();
        let parsed = GlobalConfig::from_json_bytes(&good, false).unwrap();
        assert!(parsed.zero_state.is_some());

        let bad_cases: [&str; 6] = [
            r#""validator":{"zero_state":{"workchain":0,"shard":-9223372036854775808,"seqno":0,"root_hash":"F6OpKZKqvqeFp6CQmFomXNMfMj2EnaUSOXN+Mh+wVWk=","file_hash":"XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24="}}"#,
            r#""validator":{"zero_state":{"workchain":-1,"shard":0,"seqno":0,"root_hash":"F6OpKZKqvqeFp6CQmFomXNMfMj2EnaUSOXN+Mh+wVWk=","file_hash":"XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24="}}"#,
            r#""validator":{"zero_state":{"workchain":-1,"shard":-9223372036854775808,"seqno":1,"root_hash":"F6OpKZKqvqeFp6CQmFomXNMfMj2EnaUSOXN+Mh+wVWk=","file_hash":"XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24="}}"#,
            r#""validator":{"zero_state":{"workchain":-1,"shard":-9223372036854775808,"seqno":0,"root_hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","file_hash":"XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24="}}"#,
            r#""validator":{"zero_state":{"workchain":-1,"shard":-9223372036854775808,"seqno":0,"root_hash":"not-base64!!!","file_hash":"XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24="}}"#,
            r#""validator":{"zero_state":{"workchain":-1,"shard":-9223372036854775808,"seqno":0,"root_hash":"F6OpKZKqvqeFp6CQmFomXNMfMj2EnaUSOXN+Mh+wVWk="}}"#,
        ];
        for bad_zero in bad_cases {
            let bad = format!(r#"{{"liteservers":[{entry}],{bad_zero}}}"#).into_bytes();
            assert!(
                matches!(
                    GlobalConfig::from_json_bytes(&bad, false),
                    Err(CoreError::Config(_))
                ),
                "expected config rejection for {bad_zero}"
            );
        }

        // from_endpoints always leaves zero_state unset.
        let endpoint = LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port: 19949,
            pubkey: valid_pubkey_bytes(),
        };
        assert_eq!(
            GlobalConfig::from_endpoints(vec![endpoint.clone()]).zero_state,
            None
        );

        // Same-pubkey alias on a different port is deduplicated.
        let alias_json = config_json(&[
            liteserver_json(
                Value::from(ip_to_signed_i32(Ipv4Addr::LOCALHOST)),
                19949,
                VALID_KEY_B64,
                "pub.ed25519",
            ),
            liteserver_json(
                Value::from(ip_to_signed_i32(Ipv4Addr::LOCALHOST)),
                29949,
                VALID_KEY_B64,
                "pub.ed25519",
            ),
        ]);
        let parsed = GlobalConfig::from_json_bytes(&alias_json, true).unwrap();
        assert_eq!(parsed.liteservers.len(), 1);
        let endpoint_alias = LiteServerEndpoint {
            port: 29949,
            ..endpoint
        };
        let from_ep = GlobalConfig::from_endpoints(vec![endpoint, endpoint_alias]);
        assert_eq!(from_ep.liteservers.len(), 1);
        let single_cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let second_endpoint = LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port: 29949,
            pubkey: valid_pubkey_bytes(),
        };
        let raw_cfg = GlobalConfig {
            liteservers: vec![
                LiteServerEndpoint {
                    port: 19949,
                    ..second_endpoint
                },
                second_endpoint,
            ],
            zero_state: None,
        };
        let pool = LiteClientPool::new(raw_cfg, single_cfg).unwrap();
        assert_eq!(pool.lock_state().nodes.len(), 1);
    }

    #[test]
    fn ssrf_filter_rejects_all_non_global_ipv4_ranges_and_port_zero() {
        let rejected = [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.0",
            "127.0.0.1",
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
        for ip in rejected {
            let ip: Ipv4Addr = ip.parse().unwrap();
            let bytes = single_endpoint_config_bytes(ip, 19949);
            let err = GlobalConfig::from_json_bytes(&bytes, false).unwrap_err();
            assert!(
                matches!(err, CoreError::Config(_)),
                "{ip} should be rejected as non-global, got {err:?}"
            );
        }

        let allowed = [
            "5.9.10.47",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "198.20.0.1",
            "223.255.255.254",
        ];
        for ip in allowed {
            let ip: Ipv4Addr = ip.parse().unwrap();
            let bytes = single_endpoint_config_bytes(ip, 19949);
            let parsed = GlobalConfig::from_json_bytes(&bytes, false).unwrap();
            assert_eq!(parsed.liteservers.len(), 1);
            assert_eq!(parsed.liteservers[0].ip, ip);
        }

        // Loopback is rejected by default but allowed when explicitly opted in.
        let loopback = loopback_config_bytes();
        assert!(GlobalConfig::from_json_bytes(&loopback, false).is_err());
        let parsed = GlobalConfig::from_json_bytes(&loopback, true).unwrap();
        assert_eq!(parsed.liteservers[0].ip, Ipv4Addr::LOCALHOST);

        // Port 0 is always rejected (even with private IPs allowed).
        let port_zero = single_endpoint_config_bytes(Ipv4Addr::new(5, 9, 10, 47), 0);
        assert!(GlobalConfig::from_json_bytes(&port_zero, false).is_err());
        assert!(GlobalConfig::from_json_bytes(&port_zero, true).is_err());

        // Signed i32 and unsigned u32 JSON integer forms both decode to the same IPv4.
        let dotted: Ipv4Addr = "135.181.177.59".parse().unwrap();
        let signed = config_json(&[liteserver_json(
            Value::from(ip_to_signed_i32(dotted)),
            53312,
            VALID_KEY_B64,
            "pub.ed25519",
        )]);
        let unsigned = config_json(&[liteserver_json(
            Value::from(u64::from(u32::from(dotted))),
            53312,
            VALID_KEY_B64,
            "pub.ed25519",
        )]);
        assert_eq!(
            GlobalConfig::from_json_bytes(&signed, false).unwrap(),
            GlobalConfig::from_json_bytes(&unsigned, false).unwrap()
        );
        assert_eq!(
            GlobalConfig::from_json_bytes(&signed, false).unwrap().liteservers[0].ip,
            dotted
        );
        // Out-of-range integer IP values are rejected.
        for bad_ip in [
            Value::from(i64::from(i32::MIN) - 1),
            Value::from(u64::from(u32::MAX) + 1),
            Value::from("5.9.10.47"),
        ] {
            let bytes = config_json(&[liteserver_json(
                bad_ip,
                53312,
                VALID_KEY_B64,
                "pub.ed25519",
            )]);
            assert!(GlobalConfig::from_json_bytes(&bytes, true).is_err());
        }
    }

    #[test]
    fn from_json_bytes_rejects_malformed_and_oversized_configs() {
        // Bad id.@type.
        let bad_type = config_json(&[liteserver_json(
            Value::from(84478511),
            19949,
            VALID_KEY_B64,
            "pub.aes",
        )]);
        assert!(GlobalConfig::from_json_bytes(&bad_type, false).is_err());

        // Invalid base64.
        let bad_b64 = config_json(&[liteserver_json(
            Value::from(84478511),
            19949,
            "not-base64!!!",
            "pub.ed25519",
        )]);
        assert!(GlobalConfig::from_json_bytes(&bad_b64, false).is_err());

        // Wrong key length.
        let short_key = STANDARD.encode(&valid_pubkey_bytes()[..31]);
        let wrong_len = config_json(&[liteserver_json(
            Value::from(84478511),
            19949,
            &short_key,
            "pub.ed25519",
        )]);
        assert!(GlobalConfig::from_json_bytes(&wrong_len, false).is_err());

        // Small-order Ed25519 key (identity point).
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let identity_b64 = STANDARD.encode(identity);
        let small_order = config_json(&[liteserver_json(
            Value::from(84478511),
            19949,
            &identity_b64,
            "pub.ed25519",
        )]);
        assert!(GlobalConfig::from_json_bytes(&small_order, false).is_err());

        // Duplicate endpoints are deduplicated.
        let entry = liteserver_json(
            Value::from(84478511),
            19949,
            VALID_KEY_B64,
            "pub.ed25519",
        );
        let duplicates = config_json(&[entry.clone(), entry.clone()]);
        let parsed = GlobalConfig::from_json_bytes(&duplicates, false).unwrap();
        assert_eq!(parsed.liteservers.len(), 1);

        // More than MAX_LITESERVERS entries are rejected.
        let mut too_many = Vec::new();
        for i in 0..(MAX_LITESERVERS + 1) {
            too_many.push(liteserver_json(
                Value::from(84478511),
                20000 + i as u64,
                VALID_KEY_B64,
                "pub.ed25519",
            ));
        }
        let too_many_bytes = config_json(&too_many);
        assert!(GlobalConfig::from_json_bytes(&too_many_bytes, false).is_err());

        // Oversized input is rejected before parsing.
        let oversized = vec![b' '; MAX_GLOBAL_CONFIG_BYTES + 1];
        assert!(GlobalConfig::from_json_bytes(&oversized, false).is_err());

        // Zero valid endpoints / malformed top-level schema.
        assert!(GlobalConfig::from_json_bytes(br#"{"liteservers":[]}"#, false).is_err());
        assert!(GlobalConfig::from_json_bytes(br#"{}"#, false).is_err());
        assert!(GlobalConfig::from_json_bytes(br#"[]"#, false).is_err());
        assert!(GlobalConfig::from_json_bytes(b"not json", false).is_err());

        // from_endpoints deduplicates and preserves order.
        let endpoint = LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port: 19949,
            pubkey: valid_pubkey_bytes(),
        };
        let cfg = GlobalConfig::from_endpoints(vec![endpoint.clone(), endpoint.clone()]);
        assert_eq!(cfg.liteservers, vec![endpoint]);
    }

    #[test]
    fn from_file_bounded_rejects_symlink_oversized_and_non_regular() {
        let dir = tempfile::tempdir().unwrap();
        let valid_path = dir.path().join("global.json");
        fs::write(&valid_path, loopback_config_bytes()).unwrap();
        let parsed = GlobalConfig::from_file_bounded(&valid_path, true).unwrap();
        assert_eq!(parsed.liteservers.len(), 1);
        assert_eq!(parsed.liteservers[0].ip, Ipv4Addr::LOCALHOST);
        assert!(GlobalConfig::from_file_bounded(&valid_path, false).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_path = dir.path().join("global-link.json");
            symlink(&valid_path, &link_path).unwrap();
            let err = GlobalConfig::from_file_bounded(&link_path, true).unwrap_err();
            assert!(
                matches!(err, CoreError::Io(_)),
                "symlink should be rejected, got {err:?}"
            );
        }

        let oversized_path = dir.path().join("oversized.json");
        fs::write(&oversized_path, vec![b' '; MAX_GLOBAL_CONFIG_BYTES + 1]).unwrap();
        assert!(GlobalConfig::from_file_bounded(&oversized_path, true).is_err());

        let subdir = dir.path().join("subdir");
        fs::create_dir(&subdir).unwrap();
        assert!(GlobalConfig::from_file_bounded(&subdir, true).is_err());

        assert!(GlobalConfig::from_file_bounded(&dir.path().join("missing.json"), true).is_err());

        #[cfg(unix)]
        {
            let fifo_path = dir.path().join("global-fifo.json");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                .expect("mkfifo command should run");
            assert!(status.success(), "mkfifo failed");
            let (tx, rx) = std::sync::mpsc::channel();
            let fifo_for_thread = fifo_path.clone();
            std::thread::spawn(move || {
                let result = GlobalConfig::from_file_bounded(&fifo_for_thread, true);
                let _ = tx.send(result.is_err());
            });
            let completed = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("FIFO open must not block");
            assert!(completed, "FIFO path must be rejected as non-regular");
        }
    }

    #[test]
    fn pool_config_validation_ranges() {
        let default_cfg = LiteClientPoolConfig::default();
        assert_eq!(default_cfg.max_active_connections, 6);
        assert_eq!(default_cfg.connect_timeout_ms, 5_000);
        assert_eq!(default_cfg.handshake_timeout_ms, 5_000);
        assert_eq!(default_cfg.query_timeout_ms, 10_000);
        assert_eq!(default_cfg.max_failover_attempts, 5);
        assert_eq!(default_cfg.mc_info_cache_ttl_ms, 2_000);
        assert_eq!(default_cfg.mc_info_quorum, 2);
        assert!(default_cfg.validate().is_ok());

        let mut bad = default_cfg.clone();
        bad.mc_info_quorum = 0;
        assert!(bad.validate().is_err());
        bad.mc_info_quorum = 6;
        assert!(bad.validate().is_err());

        let mut bad = default_cfg.clone();
        bad.max_active_connections = 0;
        assert!(bad.validate().is_err());
        bad.max_active_connections = 21;
        assert!(bad.validate().is_err());

        let mut bad = default_cfg.clone();
        bad.connect_timeout_ms = 99;
        assert!(bad.validate().is_err());
        bad.connect_timeout_ms = 60_001;
        assert!(bad.validate().is_err());

        let mut bad = default_cfg.clone();
        bad.handshake_timeout_ms = 99;
        assert!(bad.validate().is_err());
        bad.handshake_timeout_ms = 60_001;
        assert!(bad.validate().is_err());

        let mut bad = default_cfg.clone();
        bad.query_timeout_ms = 99;
        assert!(bad.validate().is_err());
        bad.query_timeout_ms = 60_001;
        assert!(bad.validate().is_err());

        let mut bad = default_cfg.clone();
        bad.max_failover_attempts = 0;
        assert!(bad.validate().is_err());
        bad.max_failover_attempts = 65;
        assert!(bad.validate().is_err());

        let mut bad = default_cfg.clone();
        bad.mc_info_cache_ttl_ms = 60_001;
        assert!(bad.validate().is_err());
        bad.mc_info_cache_ttl_ms = 0;
        assert!(bad.validate().is_ok());

        // New pool rejects invalid pool config and empty/invalid endpoint lists.
        let endpoint = LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port: 19949,
            pubkey: valid_pubkey_bytes(),
        };
        let cfg = GlobalConfig::from_endpoints(vec![endpoint.clone()]);
        let bad_pool_cfg = LiteClientPoolConfig {
            max_active_connections: 0,
            ..Default::default()
        };
        assert!(LiteClientPool::new(cfg.clone(), bad_pool_cfg).is_err());
        // Default mc_info_quorum = 2 requires at least 2 distinct pubkeys.
        assert!(LiteClientPool::new(cfg.clone(), LiteClientPoolConfig::default()).is_err());
        let single_cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        assert!(LiteClientPool::new(cfg.clone(), single_cfg).is_ok());
        assert!(LiteClientPool::new(
            GlobalConfig {
                liteservers: Vec::new(),
                zero_state: None,
            },
            LiteClientPoolConfig::default()
        )
        .is_err());
        let bad_endpoint = LiteServerEndpoint {
            port: 0,
            ..endpoint
        };
        assert!(LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![bad_endpoint]),
            LiteClientPoolConfig::default()
        )
        .is_err());
    }

    #[test]
    fn history_pruned_error_classification_table() {
        let cases_true = [
            (651, "anything"),
            (652, ""),
            (-400, "cannot load state"),
            (-400, "state pruned"),
            (-400, "too old"),
            (-400, "gc done"),
            (-400, "ltdb expired"),
            (-13, "Cannot Load State"),
            (-13, "account NOT IN DB"),
            (-13, "block is too old"),
            (-13, "cannot find state"),
            (-13, "state already GC"),
            (-13, "LTDB timeout"),
        ];
        for (code, message) in cases_true {
            assert!(
                is_history_pruned_error(&LiteServerError {
                    code,
                    message: message.to_string(),
                }),
                "expected pruned classification for code={code} message={message:?}"
            );
        }
        let cases_false = [
            (-400, "query failed"),
            (-400, "out of range"),
            (-13, "unsupported query"),
            (-13, "internal error"),
            (-13, "lt out of range"),
            (-13, "cannot find block: 123"),
            (-13, "There are No Transactions"),
            (0, "empty tx list"),
            (0, "not in db"),
            (500, "boom"),
            (-100, ""),
        ];
        for (code, message) in cases_false {
            assert!(
                !is_history_pruned_error(&LiteServerError {
                    code,
                    message: message.to_string(),
                }),
                "expected non-pruned classification for code={code} message={message:?}"
            );
        }
    }

    // ------------------------------------------------------------------
    // Mock ADNL liteserver
    // ------------------------------------------------------------------

    #[derive(Clone)]
    struct MockBase {
        mc_info: MasterchainInfo,
        account_state: Option<AccountStateRaw>,
    }

    #[derive(Clone)]
    enum MockBehavior {
        Honest,
        TamperedAccountProof,
        AccountStateError { code: i32, message: String },
        PrunedError { code: i32, message: String },
        EmptyTxList,
        TxList(TransactionListRaw),
        SendMsgStatus(i32),
        SendMsgError { code: i32, message: String },
        RunMethod(Box<tl::RunMethodResultRaw>),
        RunMethodError { code: i32, message: String },
        Stall,
    }

    #[derive(Default)]
    struct MockStats {
        connections: AtomicUsize,
        time_requests: AtomicUsize,
        mc_info_requests: AtomicUsize,
        account_state_requests: AtomicUsize,
        tx_requests: AtomicUsize,
        send_msg_requests: AtomicUsize,
        run_smc_requests: AtomicUsize,
    }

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
        let expected_short = crate::ton::adnl::server_short_id(&server_pub);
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
        let mut hs_cipher =
            mock_ctr_from_slices(&hs_key[..], &hs_iv[..]);
        hs_cipher.apply_keystream(&mut params[..]);

        let computed_digest = Sha256::digest(&params[..]);
        if !bool::from(computed_digest[..].ct_eq(&digest[..])) {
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

    fn handle_mock_lite_request(
        data: &[u8],
        behavior: &MockBehavior,
        base: &MockBase,
        stats: &MockStats,
    ) -> CoreResult<Vec<u8>> {
        let mut r = TlReader::new(data);
        let ctor = r.read_u32()?;
        let mut w = TlWriter::new();
        match ctor {
            tl::TL_LITESERVER_GET_TIME => {
                r.ensure_consumed()?;
                stats.time_requests.fetch_add(1, Ordering::SeqCst);
                w.write_u32(tl::TL_LITESERVER_CURRENT_TIME);
                w.write_i32(MOCK_NOW);
            }
            tl::TL_LITESERVER_GET_MASTERCHAIN_INFO => {
                r.ensure_consumed()?;
                stats.mc_info_requests.fetch_add(1, Ordering::SeqCst);
                w.write_u32(tl::TL_LITESERVER_MASTERCHAIN_INFO);
                write_block_id(&mut w, &base.mc_info.last);
                w.write_int256(base.mc_info.state_root_hash);
                write_zero_state(&mut w, &base.mc_info.init);
            }
            tl::TL_LITESERVER_GET_ACCOUNT_STATE => {
                let _block_id = read_block_id(&mut r)?;
                let _account = read_account_id(&mut r)?;
                r.ensure_consumed()?;
                stats
                    .account_state_requests
                    .fetch_add(1, Ordering::SeqCst);
                match behavior {
                    MockBehavior::Honest => {
                        let raw = base.account_state.as_ref().ok_or_else(|| {
                            CoreError::Protocol("mock: missing honest account state".into())
                        })?;
                        w.write_u32(tl::TL_LITESERVER_ACCOUNT_STATE);
                        write_block_id(&mut w, &raw.id);
                        write_block_id(&mut w, &raw.shardblk);
                        w.write_bytes(&raw.shard_proof)?;
                        w.write_bytes(&raw.proof)?;
                        w.write_bytes(&raw.state)?;
                    }
                    MockBehavior::TamperedAccountProof => {
                        let mut raw = base.account_state.clone().ok_or_else(|| {
                            CoreError::Protocol("mock: missing account state to tamper".into())
                        })?;
                        raw.proof = vec![0xde, 0xad, 0xbe, 0xef];
                        w.write_u32(tl::TL_LITESERVER_ACCOUNT_STATE);
                        write_block_id(&mut w, &raw.id);
                        write_block_id(&mut w, &raw.shardblk);
                        w.write_bytes(&raw.shard_proof)?;
                        w.write_bytes(&raw.proof)?;
                        w.write_bytes(&raw.state)?;
                    }
                    MockBehavior::AccountStateError { code, message } => {
                        w.write_u32(tl::TL_LITESERVER_ERROR);
                        w.write_i32(*code);
                        w.write_string(message)?;
                    }
                    _ => {
                        w.write_u32(tl::TL_LITESERVER_ERROR);
                        w.write_i32(-13);
                        w.write_string("mock: account state unavailable")?;
                    }
                }
            }
            tl::TL_LITESERVER_GET_TRANSACTIONS => {
                let _count = r.read_u32()?;
                let _account = read_account_id(&mut r)?;
                let _lt = r.read_i64()?;
                let _hash = r.read_int256()?;
                r.ensure_consumed()?;
                stats.tx_requests.fetch_add(1, Ordering::SeqCst);
                match behavior {
                    MockBehavior::EmptyTxList => {
                        w.write_u32(tl::TL_LITESERVER_TRANSACTION_LIST);
                        w.write_u32(0);
                        w.write_bytes(&[])?;
                    }
                    MockBehavior::TxList(list) => {
                        w.write_u32(tl::TL_LITESERVER_TRANSACTION_LIST);
                        w.write_u32(list.ids.len() as u32);
                        for id in &list.ids {
                            write_block_id(&mut w, id);
                        }
                        w.write_bytes(&list.transactions)?;
                    }
                    MockBehavior::PrunedError { code, message } => {
                        w.write_u32(tl::TL_LITESERVER_ERROR);
                        w.write_i32(*code);
                        w.write_string(message)?;
                    }
                    _ => {
                        w.write_u32(tl::TL_LITESERVER_ERROR);
                        w.write_i32(-13);
                        w.write_string("mock: transactions unavailable")?;
                    }
                }
            }
            tl::TL_LITESERVER_SEND_MESSAGE => {
                let _body = r.read_bytes()?;
                r.ensure_consumed()?;
                stats.send_msg_requests.fetch_add(1, Ordering::SeqCst);
                match behavior {
                    MockBehavior::SendMsgStatus(status) => {
                        w.write_u32(tl::TL_LITESERVER_SEND_MSG_STATUS);
                        w.write_i32(*status);
                    }
                    MockBehavior::SendMsgError { code, message } => {
                        w.write_u32(tl::TL_LITESERVER_ERROR);
                        w.write_i32(*code);
                        w.write_string(message)?;
                    }
                    _ => {
                        w.write_u32(tl::TL_LITESERVER_SEND_MSG_STATUS);
                        w.write_i32(1);
                    }
                }
            }
            tl::TL_LITESERVER_RUN_SMC_METHOD => {
                let _mode = r.read_u32()?;
                let _id = read_block_id(&mut r)?;
                let _account = read_account_id(&mut r)?;
                let _method_id = r.read_i64()?;
                let _params = r.read_bytes()?;
                r.ensure_consumed()?;
                stats.run_smc_requests.fetch_add(1, Ordering::SeqCst);
                match behavior {
                    MockBehavior::RunMethod(res) => {
                        w.write_u32(tl::TL_LITESERVER_RUN_METHOD_RESULT);
                        w.write_u32(res.mode);
                        write_block_id(&mut w, &res.id);
                        write_block_id(&mut w, &res.shardblk);
                        if (res.mode & (1 << 0)) != 0 {
                            w.write_bytes(res.shard_proof.as_deref().unwrap_or(&[]))?;
                            w.write_bytes(res.proof.as_deref().unwrap_or(&[]))?;
                        }
                        if (res.mode & (1 << 1)) != 0 {
                            w.write_bytes(res.state_proof.as_deref().unwrap_or(&[]))?;
                        }
                        if (res.mode & (1 << 3)) != 0 {
                            w.write_bytes(res.init_c7.as_deref().unwrap_or(&[]))?;
                        }
                        if (res.mode & (1 << 4)) != 0 {
                            w.write_bytes(res.lib_extras.as_deref().unwrap_or(&[]))?;
                        }
                        w.write_i32(res.exit_code);
                        if (res.mode & (1 << 2)) != 0 {
                            w.write_bytes(res.result.as_deref().unwrap_or(&[]))?;
                        }
                    }
                    MockBehavior::RunMethodError { code, message } => {
                        w.write_u32(tl::TL_LITESERVER_ERROR);
                        w.write_i32(*code);
                        w.write_string(message)?;
                    }
                    _ => {
                        w.write_u32(tl::TL_LITESERVER_ERROR);
                        w.write_i32(-13);
                        w.write_string("mock: runSmcMethod unavailable")?;
                    }
                }
            }
            _ => {
                w.write_u32(tl::TL_LITESERVER_ERROR);
                w.write_i32(-13);
                w.write_string("mock: unsupported request")?;
            }
        }
        Ok(w.into_bytes())
    }

    async fn mock_connection(
        stream: TcpStream,
        seed: &[u8; 32],
        behavior: &MockBehavior,
        base: &MockBase,
        stats: &MockStats,
    ) -> CoreResult<()> {
        stream.set_nodelay(true)?;
        let (mut rx_cipher, mut tx_cipher) = mock_handshake(&stream, seed).await?;
        loop {
            let mut len_raw = [0u8; 4];
            read_exact_stream(&stream, &mut len_raw).await?;
            rx_cipher.apply_keystream(&mut len_raw);
            let len = u32::from_le_bytes(len_raw) as usize;
            if !(64..=4 * 1024 * 1024).contains(&len) {
                return Err(CoreError::Protocol(format!(
                    "mock: invalid frame length {len}"
                )));
            }
            let mut body = vec![0u8; len];
            read_exact_stream(&stream, &mut body).await?;
            rx_cipher.apply_keystream(&mut body);
            let digest = Sha256::digest(&body[..len - 32]);
            if !bool::from(digest[..].ct_eq(&body[len - 32..])) {
                return Err(CoreError::Protocol("mock: frame checksum mismatch".into()));
            }
            let payload = &body[32..len - 32];
            if payload.is_empty() {
                continue;
            }
            let mut reader = TlReader::new(payload);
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
                    let response = handle_mock_lite_request(&data, behavior, base, stats)?;
                    if matches!(behavior, MockBehavior::Stall) {
                        continue;
                    }
                    let mut w = TlWriter::new();
                    w.write_u32(tl::TL_ADNL_MESSAGE_ANSWER);
                    w.write_int256(query_id);
                    w.write_bytes(&response)?;
                    let mut frame = build_mock_frame(&w.into_bytes());
                    tx_cipher.apply_keystream(&mut frame);
                    write_all_stream(&stream, &frame).await?;
                }
                tl::TL_TCP_PING => {
                    let random_id = reader.read_i64()?;
                    reader.ensure_consumed()?;
                    let mut w = TlWriter::new();
                    w.write_u32(tl::TL_TCP_PONG);
                    w.write_i64(random_id);
                    let mut frame = build_mock_frame(&w.into_bytes());
                    tx_cipher.apply_keystream(&mut frame);
                    write_all_stream(&stream, &frame).await?;
                }
                other => {
                    return Err(CoreError::Protocol(format!(
                        "mock: unexpected ADNL constructor 0x{other:08x}"
                    )))
                }
            }
        }
    }

    async fn spawn_lite_mock(
        seed: [u8; 32],
        behavior: MockBehavior,
        base: MockBase,
    ) -> (LiteServerEndpoint, Arc<MockStats>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port,
            pubkey: mock_server_public_key(&seed),
        };
        let stats = Arc::new(MockStats::default());
        let base = Arc::new(base);
        let accept_stats = Arc::clone(&stats);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accept_stats.connections.fetch_add(1, Ordering::SeqCst);
                let behavior = behavior.clone();
                let base = Arc::clone(&base);
                let stats = Arc::clone(&accept_stats);
                tokio::spawn(async move {
                    let _ = mock_connection(stream, &seed, &behavior, &base, &stats).await;
                });
            }
        });
        (endpoint, stats, task)
    }

    async fn spawn_drop_server(seed: [u8; 32]) -> (LiteServerEndpoint, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port,
            pubkey: mock_server_public_key(&seed),
        };
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        (endpoint, task)
    }

    // ------------------------------------------------------------------
    // Synthetic valid masterchain AccountState proof (absent account)
    // ------------------------------------------------------------------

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
            if self.bit_len.is_multiple_of(8) {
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
        let crc = crate::ton::cell::crc32c(&out);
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

        // Empty ShardAccounts (present = 0) with an empty DepthBalanceInfo.
        let mut accounts_tb = Tb::new();
        accounts_tb.store_bit(false);
        accounts_tb.store_uint(0, 5); // split_depth
        accounts_tb.store_uint(0, 4); // empty grams
        accounts_tb.store_bit(false); // no extra currencies
        let accounts_idx = g.add_ordinary_bits(accounts_tb, &[]);

        // Minimal McStateExtra with no shard hashes.
        let mut extra_tb = Tb::new();
        extra_tb.store_uint(0xcc26, 16);
        extra_tb.store_bit(false);
        let extra_idx = g.add_ordinary_bits(extra_tb, &[]);

        // ShardStateUnsplit for masterchain.
        let out_msg = g.add_ordinary_bits(Tb::new(), &[]);
        let extra_ref = g.add_ordinary_bits(Tb::new(), &[]);
        let mut state_tb = Tb::new();
        state_tb.store_uint(0x9023_afe2, 32);
        state_tb.store_uint(0, 32); // global_id
        state_tb.store_uint(0, 2); // ShardIdent tag
        state_tb.store_uint(0, 6); // shard_pfx_bits
        state_tb.store_uint(u128::from((-1i32) as u32), 32);
        state_tb.store_uint(0, 64); // canonical shard_prefix (shard_id = i64::MIN)
        state_tb.store_uint(1000, 32); // seq_no matches mc_block.seqno
        state_tb.store_uint(100, 32); // vert_seq_no
        state_tb.store_uint(1_700_000_000, 32); // gen_utime
        state_tb.store_uint(0, 64); // gen_lt
        state_tb.store_uint(0, 32); // min_ref_mc_seqno
        state_tb.store_bit(false); // before_split
        state_tb.store_bit(true); // custom present
        let state_idx =
            g.add_ordinary_bits(state_tb, &[out_msg, accounts_idx, extra_ref, extra_idx]);

        let old_state_idx = g.add_ordinary_bits(Tb::new(), &[]);
        let update_idx = g.add_merkle_update(old_state_idx, state_idx);

        // Minimal Block cell wrapping the MerkleUpdate.
        let d1 = g.add_ordinary_bits(Tb::new(), &[]);
        let d2 = g.add_ordinary_bits(Tb::new(), &[]);
        let d3 = g.add_ordinary_bits(Tb::new(), &[]);
        let mut block_tb = Tb::new();
        block_tb.store_uint(0x11ef_55aa, 32);
        block_tb.store_uint(0, 32); // global_id matches ShardStateUnsplit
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

    // ------------------------------------------------------------------
    // Transaction BOC builders
    // ------------------------------------------------------------------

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
        let size_bytes = std::cmp::max(bits_for(cells_num).div_ceil(8), 1);
        let mut total_cell_size = 0usize;
        for node in &nodes {
            total_cell_size += 2 + node.data.len() + node.refs.len() * size_bytes;
        }
        let offset_bytes = std::cmp::max(bits_for(total_cell_size).div_ceil(8), 1);

        let mut out = Vec::new();
        out.extend_from_slice(&0xb5ee9c72u32.to_be_bytes());
        out.push(size_bytes as u8 & 0x07);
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
        d.store_uint_u64(0, 3).unwrap(); // gas_used VarUInteger 7 len 0
        d.store_uint_u64(0, 3).unwrap(); // gas_limit VarUInteger 7 len 0
        d.store_bit(false).unwrap(); // gas_credit None
        d.store_int_i64(0, 8).unwrap(); // mode
        d.store_int_i64(0, 32).unwrap(); // exit_code
        d.store_bit(false).unwrap(); // exit_arg None
        d.store_uint_u64(1, 32).unwrap(); // vm_steps
        d.store_bytes(&[0u8; 32]).unwrap(); // vm_init_state_hash
        d.store_bytes(&[0u8; 32]).unwrap(); // vm_final_state_hash
        d.build().unwrap()
    }

    fn build_action_cell() -> Cell {
        let mut a = CellBuilder::new();
        a.store_bit(true).unwrap(); // success
        a.store_bit(true).unwrap(); // valid
        a.store_bit(false).unwrap(); // no_funds
        a.store_bit(false).unwrap(); // status_change $0
        a.store_bit(true).unwrap(); // total_fwd_fees Some
        a.store_coins(3).unwrap();
        a.store_bit(true).unwrap(); // total_action_fees Some
        a.store_coins(2).unwrap();
        a.store_int_i64(0, 32).unwrap(); // result_code
        a.store_bit(false).unwrap(); // result_arg None
        a.store_uint_u64(2, 16).unwrap(); // total_actions
        a.store_uint_u64(1, 16).unwrap(); // spec_actions
        a.store_uint_u64(0, 16).unwrap(); // skipped_actions
        a.store_uint_u64(2, 16).unwrap(); // msgs_created
        a.store_bytes(&[0u8; 32]).unwrap(); // action_list_hash
        a.store_uint_u64(0, 3).unwrap(); // tot_msg_size cells len 0
        a.store_uint_u64(0, 3).unwrap(); // tot_msg_size bits len 0
        a.build().unwrap()
    }

    fn build_state_update_cell() -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint_u64(0x72, 8).unwrap(); // HASH_UPDATE#72
        b.store_bytes(&[0x5Au8; 64]).unwrap();
        b.build().unwrap()
    }

    fn build_success_descr_cell() -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint_u64(0, 4).unwrap(); // trans_ord$0000
        b.store_bit(true).unwrap(); // credit_first
        b.store_bit(true).unwrap(); // storage Some
        b.store_coins(5).unwrap();
        b.store_bit(false).unwrap(); // storage_fees_due None
        b.store_bit(false).unwrap(); // status_change $0
        b.store_bit(true).unwrap(); // credit Some
        b.store_bit(false).unwrap(); // due_fees None
        b.store_coins(9).unwrap();
        b.store_bit(false).unwrap(); // extra currencies false
        b.store_bit(true).unwrap(); // compute vm
        b.store_bit(true).unwrap(); // success
        b.store_bit(false).unwrap(); // msg_state_used
        b.store_bit(true).unwrap(); // account_activated
        b.store_coins(10).unwrap(); // gas_fees
        b.store_ref(build_compute_detail_cell()).unwrap();
        b.store_bit(true).unwrap(); // action Some
        b.store_ref(build_action_cell()).unwrap();
        b.store_bit(false).unwrap(); // aborted
        b.store_bit(false).unwrap(); // bounce None
        b.store_bit(false).unwrap(); // destroyed
        b.build().unwrap()
    }

    fn build_tx_cell(account: &[u8; 32], lt: u64, prev_hash: &[u8; 32], prev_lt: u64) -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint_u64(0b0111, 4).unwrap();
        b.store_bytes(account).unwrap();
        b.store_uint_u64(lt, 64).unwrap();
        b.store_bytes(prev_hash).unwrap();
        b.store_uint_u64(prev_lt, 64).unwrap();
        b.store_uint_u64(1_000_000 + lt, 32).unwrap(); // utime
        b.store_uint_u64(0, 15).unwrap(); // outmsg_cnt
        b.store_uint_u64(2, 2).unwrap(); // orig_status active
        b.store_uint_u64(2, 2).unwrap(); // end_status active
        let mut r1 = CellBuilder::new();
        r1.store_bit(false).unwrap(); // in_msg none
        r1.store_bit(false).unwrap(); // out_msgs empty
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

    /// Returns `(valid_list, broken_chain_list, start_lt, start_hash)`.
    /// Both lists share the same newest transaction so the same request is
    /// accepted by both, but the broken list's older transaction does not chain.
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

    // ------------------------------------------------------------------
    // Pool behavior tests
    // ------------------------------------------------------------------

    fn force_node_best(pool: &LiteClientPool, pubkey: [u8; 32]) {
        let mut state = pool.lock_state();
        for node in &mut state.nodes {
            node.weight = 700;
            node.ewma_latency_us = Some(10_000);
            node.cooldown_until = None;
            node.strikes = 0;
        }
        if let Some(node) = state
            .nodes
            .iter_mut()
            .find(|n| n.endpoint.pubkey == pubkey)
        {
            node.weight = 1_000;
            node.ewma_latency_us = Some(1);
        }
    }

    #[tokio::test]
    async fn failover_from_failing_nodes_to_healthy_node() {
        let (mc_info, _raw, _account) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let (honest_ep, honest_stats, honest_task) =
            spawn_lite_mock([0x21; 32], MockBehavior::Honest, base.clone()).await;

        // get_time fails over from a dropping node to the honest node.
        let (drop_ep_time, drop_task_time) = spawn_drop_server([0x22; 32]).await;
        let pool_time = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![drop_ep_time, honest_ep.clone()]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        assert_eq!(pool_time.get_time().await.unwrap(), MOCK_NOW as u32);
        let health = pool_time.health_snapshot();
        assert_eq!(health.total_nodes, 2);
        assert_eq!(health.connected_nodes, 1);
        assert_eq!(health.healthy_nodes, 1);
        assert_eq!(health.cooldown_nodes, 1);
        assert_eq!(honest_stats.time_requests.load(Ordering::SeqCst), 1);
        pool_time.close_all();
        drop_task_time.abort();

        // get_masterchain_info fails over from another dropping node and needs
        // quorum 2 among healthy nodes.
        let (honest2_ep, honest2_stats, honest2_task) =
            spawn_lite_mock([0x24; 32], MockBehavior::Honest, base).await;
        let (drop_ep_mc, drop_task_mc) = spawn_drop_server([0x23; 32]).await;
        let pool_mc = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![drop_ep_mc, honest_ep, honest2_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let info = pool_mc.get_masterchain_info().await.unwrap();
        assert_eq!(info, mc_info);
        let health = pool_mc.health_snapshot();
        assert_eq!(health.total_nodes, 3);
        assert_eq!(health.connected_nodes, 2);
        assert_eq!(health.healthy_nodes, 2);
        assert_eq!(health.cooldown_nodes, 1);
        assert_eq!(honest_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest2_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        pool_mc.close_all();
        drop_task_mc.abort();
        honest_task.abort();
        honest2_task.abort();
    }

    #[tokio::test]
    async fn byzantine_account_proof_and_tx_chain_failover() {
        let (mc_info, raw_account, account) = build_mc_absent_account_scenario();
        let account_base = MockBase {
            mc_info: mc_info.clone(),
            account_state: Some(raw_account),
        };
        let (byz_ep, byz_stats, byz_task) = spawn_lite_mock(
            [0x31; 32],
            MockBehavior::TamperedAccountProof,
            account_base.clone(),
        )
        .await;
        let byz_pubkey = byz_ep.pubkey;
        let (honest_ep, honest_stats, honest_task) =
            spawn_lite_mock([0x32; 32], MockBehavior::Honest, account_base.clone()).await;
        let (honest2_ep, honest2_stats, honest2_task) =
            spawn_lite_mock([0x33; 32], MockBehavior::Honest, account_base).await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![byz_ep, honest_ep, honest2_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();

        // Masterchain info quorum 2: all three nodes are probed and agree.
        let info = pool.get_masterchain_info().await.unwrap();
        assert_eq!(info, mc_info);
        assert_eq!(byz_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest2_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert!(pool.is_quorum_verified_mc_block(&info.last));

        // Force the Byzantine node to be selected first for get_account_state.
        force_node_best(&pool, byz_pubkey);
        let state = pool.get_account_state(&info.last, &account).await.unwrap();
        assert_eq!(state, VerifiedAccountState::Absent);
        assert_eq!(byz_stats.account_state_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest_stats.account_state_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest2_stats.account_state_requests.load(Ordering::SeqCst), 0);
        let health = pool.health_snapshot();
        assert_eq!(health.total_nodes, 3);
        assert_eq!(health.healthy_nodes, 2);
        assert_eq!(health.cooldown_nodes, 1);
        assert_eq!(health.connected_nodes, 2);

        // Cache invalidation on proof mismatch forces a fresh masterchain info
        // query against the remaining two healthy nodes.
        let info2 = pool.get_masterchain_info().await.unwrap();
        assert_eq!(info2, mc_info);
        assert_eq!(byz_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest_stats.mc_info_requests.load(Ordering::SeqCst), 2);
        assert_eq!(honest2_stats.mc_info_requests.load(Ordering::SeqCst), 2);
        pool.close_all();
        byz_task.abort();
        honest_task.abort();
        honest2_task.abort();

        // Broken transaction chain hash from the first node fails over to honest.
        let account_hash = [0x77u8; 32];
        let tx_account = TonAddress::new(0, account_hash);
        let (valid_list, broken_list, start_lt, start_hash) =
            build_tx_list_variants(account_hash);
        let old_hash = valid_list.ids[1].root_hash;
        let tx_base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let (broken_ep, broken_stats, broken_task) = spawn_lite_mock(
            [0x41; 32],
            MockBehavior::TxList(broken_list),
            tx_base.clone(),
        )
        .await;
        let (honest_tx_ep, honest_tx_stats, honest_tx_task) = spawn_lite_mock(
            [0x42; 32],
            MockBehavior::TxList(valid_list.clone()),
            tx_base.clone(),
        )
        .await;
        let (honest_tx2_ep, honest_tx2_stats, honest_tx2_task) =
            spawn_lite_mock([0x43; 32], MockBehavior::TxList(valid_list), tx_base).await;
        let tx_pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![broken_ep, honest_tx_ep, honest_tx2_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let result = tx_pool
            .get_transactions(&tx_account, 2, start_lt, start_hash)
            .await
            .unwrap();
        match result {
            LiteTxResult::Transactions(txs) => {
                assert_eq!(txs.len(), 2);
                assert_eq!(txs[0].hash, start_hash);
                assert_eq!(txs[0].lt, start_lt);
                assert_eq!(txs[1].hash, old_hash);
                assert_eq!(txs[1].lt, 4_000);
            }
            other => panic!("expected verified transactions, got {other:?}"),
        }
        assert_eq!(broken_stats.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest_tx_stats.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest_tx2_stats.tx_requests.load(Ordering::SeqCst), 0);
        let tx_health = tx_pool.health_snapshot();
        assert_eq!(tx_health.total_nodes, 3);
        assert_eq!(tx_health.healthy_nodes, 2);
        assert_eq!(tx_health.cooldown_nodes, 1);
        assert_eq!(tx_health.connected_nodes, 1);
        tx_pool.close_all();
        broken_task.abort();
        honest_tx_task.abort();
        honest_tx2_task.abort();
    }

    #[tokio::test]
    async fn history_pruned_handling_tries_nodes_without_ban() {
        let (mc_info, _raw, _account) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let account = TonAddress::new(0, [0x11; 32]);

        // Three distinct pruned classifications: code 651, message match, empty tx list.
        let (ep0, st0, task0) = spawn_lite_mock(
            [0x51; 32],
            MockBehavior::PrunedError {
                code: 651,
                message: "state pruned".to_string(),
            },
            base.clone(),
        )
        .await;
        let (ep1, st1, task1) = spawn_lite_mock(
            [0x52; 32],
            MockBehavior::PrunedError {
                code: -13,
                message: "Cannot Load State".to_string(),
            },
            base.clone(),
        )
        .await;
        let (ep2, st2, task2) =
            spawn_lite_mock([0x53; 32], MockBehavior::EmptyTxList, base.clone()).await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1, ep2]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let result = pool
            .get_transactions(&account, 1, 7, [0x22; 32])
            .await
            .unwrap();
        assert_eq!(result, LiteTxResult::HistoryPruned);
        assert_eq!(st0.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st1.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st2.tx_requests.load(Ordering::SeqCst), 1);
        let health = pool.health_snapshot();
        assert_eq!(health.total_nodes, 3);
        assert_eq!(health.healthy_nodes, 3);
        assert_eq!(health.cooldown_nodes, 0);
        assert_eq!(health.connected_nodes, 3);
        pool.close_all();
        task0.abort();
        task1.abort();
        task2.abort();

        // At most 3 distinct nodes are tried for pruned history.
        let mut endpoints = Vec::new();
        let mut stats = Vec::new();
        let mut tasks = Vec::new();
        for i in 0..4u8 {
            let (ep, st, task) = spawn_lite_mock(
                [0x60 + i; 32],
                MockBehavior::EmptyTxList,
                base.clone(),
            )
            .await;
            endpoints.push(ep);
            stats.push(st);
            tasks.push(task);
        }
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(endpoints),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let result = pool
            .get_transactions(&account, 1, 7, [0x22; 32])
            .await
            .unwrap();
        assert_eq!(result, LiteTxResult::HistoryPruned);
        assert_eq!(stats[0].tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(stats[1].tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(stats[2].tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(stats[3].tx_requests.load(Ordering::SeqCst), 0);
        assert_eq!(pool.health_snapshot().healthy_nodes, 4);
        pool.close_all();
        for task in tasks {
            task.abort();
        }

        // A second node retaining the history succeeds after the first reports pruned.
        let account_hash = [0x78u8; 32];
        let tx_account = TonAddress::new(0, account_hash);
        let (valid_list, _broken_list, start_lt, start_hash) =
            build_tx_list_variants(account_hash);
        let (pruned_ep, pruned_stats, pruned_task) = spawn_lite_mock(
            [0x71; 32],
            MockBehavior::PrunedError {
                code: 652,
                message: "not in db".to_string(),
            },
            base.clone(),
        )
        .await;
        let (history_ep, history_stats, history_task) =
            spawn_lite_mock([0x72; 32], MockBehavior::TxList(valid_list), base).await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![pruned_ep, history_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let result = pool
            .get_transactions(&tx_account, 2, start_lt, start_hash)
            .await
            .unwrap();
        match result {
            LiteTxResult::Transactions(txs) => {
                assert_eq!(txs.len(), 2);
                assert_eq!(txs[0].hash, start_hash);
            }
            other => panic!("expected history from second node, got {other:?}"),
        }
        assert_eq!(pruned_stats.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(history_stats.tx_requests.load(Ordering::SeqCst), 1);
        let health = pool.health_snapshot();
        assert_eq!(health.healthy_nodes, 2);
        assert_eq!(health.cooldown_nodes, 0);
        pool.close_all();
        pruned_task.abort();
        history_task.abort();
    }

    #[tokio::test]
    async fn max_active_connections_eviction_cap() {
        let (mc_info, _raw, _account) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info,
            account_state: None,
        };
        let (ep0, st0, task0) =
            spawn_lite_mock([0x81; 32], MockBehavior::Honest, base.clone()).await;
        let (ep1, st1, task1) =
            spawn_lite_mock([0x82; 32], MockBehavior::Honest, base.clone()).await;
        let (ep2, st2, task2) =
            spawn_lite_mock([0x83; 32], MockBehavior::Honest, base).await;
        let cfg = LiteClientPoolConfig {
            max_active_connections: 2,
            ..Default::default()
        };
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1, ep2]),
            cfg,
        )
        .unwrap();

        // Node 0 succeeds once -> weight 735 (higher than nodes 1 and 2 at 700).
        assert_eq!(pool.get_time().await.unwrap(), MOCK_NOW as u32);
        let conn0 = pool.ensure_connection(0).await.unwrap();
        let conn1 = pool.ensure_connection(1).await.unwrap();
        assert_eq!(pool.health_snapshot().connected_nodes, 2);

        // Dialing node 2 at the cap evicts the lowest-weight connected node (node 1).
        let conn2 = pool.ensure_connection(2).await.unwrap();
        assert!(conn1.is_closed(), "node 1 connection should be evicted");
        assert!(!conn0.is_closed(), "node 0 connection should remain open");
        assert!(!conn2.is_closed(), "node 2 connection should be open");
        let health = pool.health_snapshot();
        assert_eq!(health.total_nodes, 3);
        assert_eq!(health.connected_nodes, 2);
        assert_eq!(health.healthy_nodes, 3);
        assert_eq!(health.cooldown_nodes, 0);
        let conn0_again = pool.ensure_connection(0).await.unwrap();
        assert!(Arc::ptr_eq(&conn0, &conn0_again));
        assert_eq!(st0.connections.load(Ordering::SeqCst), 1);
        assert_eq!(st1.connections.load(Ordering::SeqCst), 1);
        assert_eq!(st2.connections.load(Ordering::SeqCst), 1);
        pool.close_all();
        task0.abort();
        task1.abort();
        task2.abort();
    }

    #[tokio::test]
    async fn close_all_health_snapshot_and_drop() {
        let (mc_info, _raw, _account) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let (ep0, st0, task0) =
            spawn_lite_mock([0x91; 32], MockBehavior::Honest, base.clone()).await;
        let (ep1, st1, task1) =
            spawn_lite_mock([0x92; 32], MockBehavior::Honest, base).await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();

        let health = pool.health_snapshot();
        assert_eq!(health.total_nodes, 2);
        assert_eq!(health.connected_nodes, 0);
        assert_eq!(health.healthy_nodes, 2);
        assert_eq!(health.cooldown_nodes, 0);

        let conn0 = pool.ensure_connection(0).await.unwrap();
        let conn1 = pool.ensure_connection(1).await.unwrap();
        let health = pool.health_snapshot();
        assert_eq!(health.connected_nodes, 2);
        assert_eq!(health.healthy_nodes, 2);
        assert_eq!(st0.connections.load(Ordering::SeqCst), 1);
        assert_eq!(st1.connections.load(Ordering::SeqCst), 1);

        pool.close_all();
        assert!(conn0.is_closed());
        assert!(conn1.is_closed());
        let health = pool.health_snapshot();
        assert_eq!(health.total_nodes, 2);
        assert_eq!(health.connected_nodes, 0);
        assert_eq!(health.healthy_nodes, 2);
        assert_eq!(health.cooldown_nodes, 0);
        pool.close_all(); // idempotent

        // Pool remains usable after close_all and reconnects cleanly.
        assert_eq!(pool.get_time().await.unwrap(), MOCK_NOW as u32);
        assert_eq!(pool.health_snapshot().connected_nodes, 1);

        // Drop closes active connections and aborts reader tasks.
        let conn = pool.ensure_connection(0).await.unwrap();
        assert!(!conn.is_closed());
        drop(pool);
        assert!(conn.is_closed(), "Drop must close active connections");
        task0.abort();
        task1.abort();
    }

    #[tokio::test]
    async fn mc_info_cache_hit_ttl_and_invalidations() {
        let (mc_info, raw_account, account) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: Some(raw_account),
        };
        let (ep, stats, task) =
            spawn_lite_mock([0xA1; 32], MockBehavior::Honest, base.clone()).await;
        let cfg = LiteClientPoolConfig {
            mc_info_cache_ttl_ms: 5_000,
            mc_info_quorum: 1,
            ..Default::default()
        };
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep.clone()]),
            cfg,
        )
        .unwrap();

        let info1 = pool.get_masterchain_info().await.unwrap();
        let info2 = pool.get_masterchain_info().await.unwrap();
        assert_eq!(info1, mc_info);
        assert_eq!(info2, mc_info);
        assert_eq!(stats.mc_info_requests.load(Ordering::SeqCst), 1);

        // close_all clears the cache.
        pool.close_all();
        let info3 = pool.get_masterchain_info().await.unwrap();
        assert_eq!(info3, mc_info);
        assert_eq!(stats.mc_info_requests.load(Ordering::SeqCst), 2);
        pool.close_all();

        // TTL expiry forces a refresh.
        let ttl_cfg = LiteClientPoolConfig {
            mc_info_cache_ttl_ms: 50,
            mc_info_quorum: 1,
            ..Default::default()
        };
        let ttl_pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep.clone()]),
            ttl_cfg,
        )
        .unwrap();
        let _ = ttl_pool.get_masterchain_info().await.unwrap();
        assert_eq!(stats.mc_info_requests.load(Ordering::SeqCst), 3);
        let _ = ttl_pool.get_masterchain_info().await.unwrap();
        assert_eq!(stats.mc_info_requests.load(Ordering::SeqCst), 3);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = ttl_pool.get_masterchain_info().await.unwrap();
        assert_eq!(stats.mc_info_requests.load(Ordering::SeqCst), 4);
        ttl_pool.close_all();
        task.abort();

        // Proof mismatch invalidates the cache as well.
        let (byz_ep, byz_stats, byz_task) = spawn_lite_mock(
            [0xA2; 32],
            MockBehavior::TamperedAccountProof,
            base.clone(),
        )
        .await;
        let byz_pubkey = byz_ep.pubkey;
        let (honest_ep, honest_stats, honest_task) =
            spawn_lite_mock([0xA3; 32], MockBehavior::Honest, base.clone()).await;
        let (honest2_ep, honest2_stats, honest2_task) =
            spawn_lite_mock([0xA4; 32], MockBehavior::Honest, base).await;
        let byz_cfg = LiteClientPoolConfig {
            mc_info_cache_ttl_ms: 5_000,
            ..Default::default()
        };
        let byz_pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![byz_ep, honest_ep, honest2_ep]),
            byz_cfg,
        )
        .unwrap();
        let info = byz_pool.get_masterchain_info().await.unwrap();
        assert_eq!(byz_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest2_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        force_node_best(&byz_pool, byz_pubkey);
        let _ = byz_pool.get_account_state(&info.last, &account).await.unwrap();
        assert_eq!(byz_pool.health_snapshot().cooldown_nodes, 1);
        // Cache is empty after proof mismatch, so the next call hits the honest nodes.
        let _ = byz_pool.get_masterchain_info().await.unwrap();
        assert_eq!(honest_stats.mc_info_requests.load(Ordering::SeqCst), 2);
        assert_eq!(honest2_stats.mc_info_requests.load(Ordering::SeqCst), 2);
        assert_eq!(byz_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        byz_pool.close_all();
        byz_task.abort();
        honest_task.abort();
        honest2_task.abort();
    }

    #[tokio::test]
    async fn get_transactions_rejects_invalid_arguments() {
        let (mc_info, _raw, _account) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info,
            account_state: None,
        };
        let (ep, stats, task) =
            spawn_lite_mock([0xB1; 32], MockBehavior::Honest, base).await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep]),
            cfg,
        )
        .unwrap();
        let account = TonAddress::new(0, [0x44; 32]);
        for (count, lt) in [(0u32, 100u64), (17u32, 100u64), (1u32, 0u64)] {
            let err = pool
                .get_transactions(&account, count, lt, [0x55; 32])
                .await
                .unwrap_err();
            assert!(
                matches!(err, CoreError::InvalidInput(_)),
                "count={count} lt={lt} should be rejected as invalid input, got {err:?}"
            );
        }
        assert_eq!(stats.tx_requests.load(Ordering::SeqCst), 0);
        assert_eq!(stats.connections.load(Ordering::SeqCst), 0);
        // Unsupported workchain is rejected locally for get_account_state.
        let (mc_info2, _raw2, _acct2) = build_mc_absent_account_scenario();
        let bad_account = TonAddress::new(1, [0x44; 32]);
        let err = pool
            .get_account_state(&mc_info2.last, &bad_account)
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
        assert_eq!(stats.account_state_requests.load(Ordering::SeqCst), 0);
        task.abort();
    }

    // ------------------------------------------------------------------
    // PoC regression tests: MasterchainInfo trust, byzantine protection,
    // history pruned quorum, connection budget/leasing, file safety.
    // ------------------------------------------------------------------

    #[test]
    fn masterchain_info_validation_unit_checks() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        validate_masterchain_info(&mc_info, None).unwrap();
        validate_masterchain_info(&mc_info, Some(&mc_info.init)).unwrap();
        let mut wrong_pin = mc_info.init.clone();
        wrong_pin.root_hash[0] ^= 0xFF;
        assert!(validate_masterchain_info(&mc_info, Some(&wrong_pin)).is_err());

        let mut bad = mc_info.clone();
        bad.last.workchain = 0;
        assert!(validate_masterchain_info(&bad, None).is_err());

        let mut bad = mc_info.clone();
        bad.last.shard = 0;
        assert!(validate_masterchain_info(&bad, None).is_err());

        let mut bad = mc_info.clone();
        bad.last.seqno = 0;
        assert!(validate_masterchain_info(&bad, None).is_err());

        let mut bad = mc_info.clone();
        bad.last.root_hash = [0u8; 32];
        assert!(validate_masterchain_info(&bad, None).is_err());

        let mut bad = mc_info.clone();
        bad.last.file_hash = [0u8; 32];
        assert!(validate_masterchain_info(&bad, None).is_err());

        let mut bad = mc_info.clone();
        bad.state_root_hash = [0u8; 32];
        assert!(validate_masterchain_info(&bad, None).is_err());

        let mut bad = mc_info.clone();
        bad.init.workchain = 0;
        assert!(validate_masterchain_info(&bad, None).is_err());

        let mut bad = mc_info.clone();
        bad.init.file_hash = [0u8; 32];
        assert!(validate_masterchain_info(&bad, None).is_err());
    }

    #[tokio::test]
    async fn byzantine_masterchain_info_cannot_forge_or_poison_cache() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();

        // Single-node pool (quorum 1) with a forged masterchain info fails and
        // leaves the cache/trusted set empty.
        let mut forged = mc_info.clone();
        forged.last.workchain = 0;
        let forged_base = MockBase {
            mc_info: forged.clone(),
            account_state: None,
        };
        let (forged_ep, forged_stats, forged_task) =
            spawn_lite_mock([0xC1; 32], MockBehavior::Honest, forged_base.clone()).await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![forged_ep]),
            cfg,
        )
        .unwrap();
        assert!(pool.get_masterchain_info().await.is_err());
        assert!(pool.cached_masterchain_info(Instant::now()).is_none());
        assert!(pool.lock_state().trusted_mc_blocks.is_empty());
        assert_eq!(forged_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        forged_task.abort();

        // Multi-node quorum: a forged node is rejected and penalized; honest
        // nodes reach quorum and the cache only stores the honest info.
        let (honest1_ep, honest1_stats, honest1_task) =
            spawn_lite_mock([0xC2; 32], MockBehavior::Honest, MockBase {
                mc_info: mc_info.clone(),
                account_state: None,
            })
            .await;
        let (honest2_ep, honest2_stats, honest2_task) =
            spawn_lite_mock([0xC3; 32], MockBehavior::Honest, MockBase {
                mc_info: mc_info.clone(),
                account_state: None,
            })
            .await;
        let (forged_ep2, forged_stats2, forged_task2) =
            spawn_lite_mock([0xC4; 32], MockBehavior::Honest, forged_base).await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![forged_ep2, honest1_ep, honest2_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let info = pool.get_masterchain_info().await.unwrap();
        assert_eq!(info, mc_info);
        assert_eq!(pool.cached_masterchain_info(Instant::now()), Some(mc_info.clone()));
        assert!(pool.is_quorum_verified_mc_block(&info.last));
        assert_eq!(forged_stats2.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest1_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest2_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        let health = pool.health_snapshot();
        assert_eq!(health.healthy_nodes, 2);
        assert_eq!(health.cooldown_nodes, 1);
        // Cached hit does not re-query the Byzantine node.
        let info_again = pool.get_masterchain_info().await.unwrap();
        assert_eq!(info_again, mc_info);
        assert_eq!(forged_stats2.mc_info_requests.load(Ordering::SeqCst), 1);
        pool.close_all();
        forged_task2.abort();
        honest1_task.abort();
        honest2_task.abort();
    }

    #[tokio::test]
    async fn equivocating_masterchain_info_node_is_penalized() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let mut equiv_info = mc_info.clone();
        equiv_info.last.root_hash[0] ^= 0xFF;
        let (ep0, st0, task0) = spawn_lite_mock(
            [0xC5; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: equiv_info,
                account_state: None,
            },
        )
        .await;
        let (ep1, st1, task1) = spawn_lite_mock(
            [0xC6; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: mc_info.clone(),
                account_state: None,
            },
        )
        .await;
        let (ep2, st2, task2) = spawn_lite_mock(
            [0xC7; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: mc_info.clone(),
                account_state: None,
            },
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1, ep2]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let info = pool.get_masterchain_info().await.unwrap();
        assert_eq!(info, mc_info);
        assert_eq!(st0.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st1.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st2.mc_info_requests.load(Ordering::SeqCst), 1);
        let health = pool.health_snapshot();
        assert_eq!(health.total_nodes, 3);
        assert_eq!(health.healthy_nodes, 2);
        assert_eq!(health.cooldown_nodes, 1);
        pool.close_all();
        task0.abort();
        task1.abort();
        task2.abort();
    }

    #[tokio::test]
    async fn masterchain_info_state_root_hash_mismatch_is_rejected_and_penalized() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let mut forged = mc_info.clone();
        forged.state_root_hash = [0xAA; 32];
        let (forged_ep, forged_stats, forged_task) = spawn_lite_mock(
            [0xF1; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: forged,
                account_state: None,
            },
        )
        .await;
        let (honest1_ep, honest1_stats, honest1_task) = spawn_lite_mock(
            [0xF2; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: mc_info.clone(),
                account_state: None,
            },
        )
        .await;
        let (honest2_ep, honest2_stats, honest2_task) = spawn_lite_mock(
            [0xF3; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: mc_info.clone(),
                account_state: None,
            },
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![forged_ep, honest1_ep, honest2_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let info = pool.get_masterchain_info().await.unwrap();
        assert_eq!(info, mc_info);
        assert_eq!(info.state_root_hash, mc_info.state_root_hash);
        assert_eq!(
            pool.cached_masterchain_info(Instant::now()),
            Some(mc_info.clone())
        );
        assert_eq!(forged_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest1_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest2_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        let health = pool.health_snapshot();
        assert_eq!(health.total_nodes, 3);
        assert_eq!(health.healthy_nodes, 2);
        assert_eq!(health.cooldown_nodes, 1);
        pool.close_all();
        forged_task.abort();
        honest1_task.abort();
        honest2_task.abort();
    }

    #[tokio::test]
    async fn masterchain_info_forged_state_root_hash_without_quorum_fails_closed() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let mut forged = mc_info.clone();
        forged.state_root_hash = [0xAA; 32];
        let (forged_ep, forged_stats, forged_task) = spawn_lite_mock(
            [0xF4; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: forged,
                account_state: None,
            },
        )
        .await;
        let (honest_ep, honest_stats, honest_task) = spawn_lite_mock(
            [0xF5; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: mc_info.clone(),
                account_state: None,
            },
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![forged_ep, honest_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let err = pool.get_masterchain_info().await.unwrap_err();
        assert!(err.to_string().contains("quorum"), "got {err}");
        assert!(pool.cached_masterchain_info(Instant::now()).is_none());
        assert!(pool.lock_state().trusted_mc_blocks.is_empty());
        assert_eq!(forged_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        pool.close_all();
        forged_task.abort();
        honest_task.abort();
    }

    #[tokio::test]
    async fn stale_masterchain_info_below_verified_floor_is_rejected_and_penalized() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let mut tip_info = mc_info;
        tip_info.last.seqno = 2000;
        let (honest_ep, honest_stats, honest_task) = spawn_lite_mock(
            [0xF6; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: tip_info.clone(),
                account_state: None,
            },
        )
        .await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            mc_info_cache_ttl_ms: 0,
            ..Default::default()
        };
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![honest_ep]),
            cfg,
        )
        .unwrap();
        let info = pool.get_masterchain_info().await.unwrap();
        assert_eq!(info.last.seqno, 2000);
        assert_eq!(pool.lock_state().last_verified_mc_seqno, 2000);
        assert_eq!(honest_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        pool.close_all();

        let mut stale_info = tip_info;
        stale_info.last.seqno = 1000;
        let (stale_ep, stale_stats, stale_task) = spawn_lite_mock(
            [0xF7; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: stale_info,
                account_state: None,
            },
        )
        .await;
        {
            let mut state = pool.lock_state();
            state.nodes[0].endpoint = stale_ep;
        }
        let err = pool.get_masterchain_info().await.unwrap_err();
        assert!(err.to_string().contains("rollback"), "got {err}");
        assert_eq!(stale_stats.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.lock_state().last_verified_mc_seqno, 2000);
        let health = pool.health_snapshot();
        assert_eq!(health.cooldown_nodes, 1);
        assert_eq!(health.healthy_nodes, 0);
        pool.close_all();
        honest_task.abort();
        stale_task.abort();
    }

    #[test]
    fn duplicate_public_ip_with_distinct_pubkeys_is_deduplicated() {
        let entries = [
            liteserver_json(
                Value::from(84478511),
                19949,
                VALID_KEY_B64,
                "pub.ed25519",
            ),
            liteserver_json(
                Value::from(84478511),
                29949,
                "3XO67K/qi+gu3T9v8G2hx1yNmWZhccL3O7SoosFo8G0=",
                "pub.ed25519",
            ),
        ];
        let bytes = config_json(&entries);
        let parsed = GlobalConfig::from_json_bytes(&bytes, false).unwrap();
        assert_eq!(parsed.liteservers.len(), 1);
        assert_eq!(parsed.liteservers[0].ip, Ipv4Addr::new(5, 9, 10, 47));
        assert_eq!(parsed.liteservers[0].port, 19949);
        let expected = STANDARD.decode(VALID_KEY_B64).unwrap();
        assert_eq!(parsed.liteservers[0].pubkey.as_slice(), expected.as_slice());
    }

    #[tokio::test]
    async fn pinned_zero_state_is_enforced() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let (ep, _st, task) = spawn_lite_mock(
            [0xC8; 32],
            MockBehavior::Honest,
            MockBase {
                mc_info: mc_info.clone(),
                account_state: None,
            },
        )
        .await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let wrong_pin = ZeroStateIdExt {
            workchain: -1,
            root_hash: [0xAA; 32],
            file_hash: [0xBB; 32],
        };
        let wrong_cfg = GlobalConfig {
            liteservers: vec![ep.clone()],
            zero_state: Some(wrong_pin),
        };
        let wrong_pool = LiteClientPool::new(wrong_cfg, cfg.clone()).unwrap();
        assert!(wrong_pool.get_masterchain_info().await.is_err());
        assert_eq!(wrong_pool.health_snapshot().cooldown_nodes, 1);
        wrong_pool.close_all();

        let good_cfg = GlobalConfig {
            liteservers: vec![ep],
            zero_state: Some(mc_info.init.clone()),
        };
        let good_pool = LiteClientPool::new(good_cfg, cfg).unwrap();
        assert_eq!(good_pool.get_masterchain_info().await.unwrap(), mc_info);
        good_pool.close_all();
        task.abort();
    }

    #[tokio::test]
    async fn untrusted_block_errors_do_not_ban_honest_nodes() {
        let (mc_info, raw_account, account) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: Some(raw_account.clone()),
        };

        // Block-unavailable errors on an untrusted block fail over across all
        // candidates without penalizing any honest node.
        let (ep0, st0, task0) = spawn_lite_mock(
            [0xC9; 32],
            MockBehavior::AccountStateError {
                code: 651,
                message: "cannot find block".to_string(),
            },
            base.clone(),
        )
        .await;
        let (ep1, st1, task1) = spawn_lite_mock(
            [0xCA; 32],
            MockBehavior::AccountStateError {
                code: 652,
                message: "not in db".to_string(),
            },
            base.clone(),
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        assert!(pool
            .get_account_state(&mc_info.last, &account)
            .await
            .is_err());
        assert_eq!(st0.account_state_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st1.account_state_requests.load(Ordering::SeqCst), 1);
        let health = pool.health_snapshot();
        assert_eq!(health.cooldown_nodes, 0);
        assert_eq!(health.healthy_nodes, 2);
        pool.close_all();
        task0.abort();
        task1.abort();

        // Mismatched raw_state.id on an untrusted block returns an error without
        // applying a Byzantine ban to the honest node.
        let mut mismatched_raw = raw_account;
        mismatched_raw.id.seqno += 1;
        let mismatch_base = MockBase {
            mc_info: mc_info.clone(),
            account_state: Some(mismatched_raw),
        };
        let (ep, st, task) =
            spawn_lite_mock([0xCB; 32], MockBehavior::Honest, mismatch_base).await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let pool = LiteClientPool::new(GlobalConfig::from_endpoints(vec![ep]), cfg).unwrap();
        assert!(pool
            .get_account_state(&mc_info.last, &account)
            .await
            .is_err());
        assert_eq!(st.account_state_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 0);
        pool.close_all();
        task.abort();
    }

    #[tokio::test]
    async fn history_pruned_quorum_and_classifier_hardening() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let account = TonAddress::new(0, [0x11; 32]);

        // Quorum remains 3 even when two of three nodes are in cooldown; only
        // two pruned responses must NOT produce HistoryPruned.
        let (ep0, st0, task0) =
            spawn_lite_mock([0xD1; 32], MockBehavior::EmptyTxList, base.clone()).await;
        let (ep1, st1, task1) =
            spawn_lite_mock([0xD2; 32], MockBehavior::EmptyTxList, base.clone()).await;
        let (ep2, st2, task2) =
            spawn_lite_mock([0xD3; 32], MockBehavior::EmptyTxList, base.clone()).await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1, ep2]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        {
            let mut state = pool.lock_state();
            state.nodes[2].cooldown_until =
                Some(Instant::now() + Duration::from_secs(60));
        }
        let result = pool.get_transactions(&account, 1, 7, [0x22; 32]).await;
        assert!(
            result.is_err(),
            "HistoryPruned must not be returned below quorum: {result:?}"
        );
        assert_eq!(st0.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st1.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st2.tx_requests.load(Ordering::SeqCst), 0);
        pool.close_all();
        task0.abort();
        task1.abort();
        task2.abort();

        // Two pruned responses plus a non-pruned error must not produce HistoryPruned.
        let (ep0, _st0, task0) =
            spawn_lite_mock([0xD4; 32], MockBehavior::EmptyTxList, base.clone()).await;
        let (ep1, _st1, task1) =
            spawn_lite_mock([0xD5; 32], MockBehavior::EmptyTxList, base.clone()).await;
        let (ep2, st2, task2) = spawn_lite_mock(
            [0xD6; 32],
            MockBehavior::PrunedError {
                code: -13,
                message: "unsupported query".to_string(),
            },
            base.clone(),
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1, ep2]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let result = pool.get_transactions(&account, 1, 7, [0x22; 32]).await;
        assert!(result.is_err());
        assert_eq!(st2.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        task0.abort();
        task1.abort();
        task2.abort();

        // Mismatched ids/transactions emptiness triggers Byzantine failure and failover.
        let account_hash = [0x79u8; 32];
        let tx_account = TonAddress::new(0, account_hash);
        let (valid_list, _broken_list, start_lt, start_hash) =
            build_tx_list_variants(account_hash);
        let empty_ids_mismatch = TransactionListRaw {
            ids: Vec::new(),
            transactions: valid_list.transactions.clone(),
        };
        let (bad_ep, bad_st, bad_task) = spawn_lite_mock(
            [0xD7; 32],
            MockBehavior::TxList(empty_ids_mismatch),
            base.clone(),
        )
        .await;
        let (good_ep, good_st, good_task) = spawn_lite_mock(
            [0xD8; 32],
            MockBehavior::TxList(valid_list.clone()),
            base.clone(),
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![bad_ep, good_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let result = pool
            .get_transactions(&tx_account, 2, start_lt, start_hash)
            .await
            .unwrap();
        assert!(matches!(result, LiteTxResult::Transactions(txs) if txs.len() == 2));
        assert_eq!(bad_st.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(good_st.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        bad_task.abort();
        good_task.abort();

        // ids.len() != verified txs.len() triggers Byzantine failure and failover.
        let mut length_mismatch = valid_list.clone();
        length_mismatch.ids.truncate(1);
        let (bad_len_ep, bad_len_st, bad_len_task) = spawn_lite_mock(
            [0xD9; 32],
            MockBehavior::TxList(length_mismatch),
            base.clone(),
        )
        .await;
        let (good_len_ep, good_len_st, good_len_task) = spawn_lite_mock(
            [0xDA; 32],
            MockBehavior::TxList(valid_list),
            base.clone(),
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![bad_len_ep, good_len_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let result = pool
            .get_transactions(&tx_account, 2, start_lt, start_hash)
            .await
            .unwrap();
        assert!(matches!(result, LiteTxResult::Transactions(txs) if txs.len() == 2));
        assert_eq!(bad_len_st.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(good_len_st.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        bad_len_task.abort();
        good_len_task.abort();

        // Code 0 / vague messages are NOT classified as HistoryPruned.
        let (zero_ep, zero_st, zero_task) = spawn_lite_mock(
            [0xDB; 32],
            MockBehavior::PrunedError {
                code: 0,
                message: "empty tx list".to_string(),
            },
            base,
        )
        .await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let pool =
            LiteClientPool::new(GlobalConfig::from_endpoints(vec![zero_ep]), cfg).unwrap();
        let result = pool.get_transactions(&account, 1, 7, [0x22; 32]).await;
        assert!(result.is_err(), "code 0 must not classify as pruned");
        assert_eq!(zero_st.tx_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        zero_task.abort();
    }

    #[tokio::test]
    async fn cancelled_connection_attempt_does_not_leak_dialing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(10)).await;
                drop(stream);
            }
        });
        let endpoint = LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port,
            pubkey: mock_server_public_key(&[0xE1; 32]),
        };
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            connect_timeout_ms: 5_000,
            handshake_timeout_ms: 5_000,
            ..Default::default()
        };
        let pool = Arc::new(
            LiteClientPool::new(GlobalConfig::from_endpoints(vec![endpoint]), cfg).unwrap(),
        );
        let pool_task = Arc::clone(&pool);
        let handle = tokio::spawn(async move {
            let _ = pool_task.ensure_connection_leased(0).await;
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if pool.lock_state().dialing == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "dialing counter was not incremented"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        handle.abort();
        let _ = handle.await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if pool.lock_state().dialing == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "cancelled dial leaked state.dialing"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        server_task.abort();
    }

    #[tokio::test]
    async fn active_in_flight_connection_is_not_evicted_by_other_dial() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info,
            account_state: None,
        };
        let (ep0, _st0, task0) =
            spawn_lite_mock([0xE2; 32], MockBehavior::Honest, base.clone()).await;
        let (ep1, _st1, task1) =
            spawn_lite_mock([0xE3; 32], MockBehavior::Honest, base).await;
        let cfg = LiteClientPoolConfig {
            max_active_connections: 1,
            ..Default::default()
        };
        let pool = Arc::new(
            LiteClientPool::new(
                GlobalConfig::from_endpoints(vec![ep0, ep1]),
                cfg,
            )
            .unwrap(),
        );
        let lease0 = pool.ensure_connection_leased(0).await.unwrap();
        let conn0 = Arc::clone(&lease0.conn);
        assert!(!conn0.is_closed());
        let pool_task = Arc::clone(&pool);
        let dial_task = tokio::spawn(async move {
            let result = pool_task.ensure_connection_leased(1).await;
            result.is_ok()
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!dial_task.is_finished(), "dial should wait for in-use slot");
        assert!(!conn0.is_closed(), "in-flight connection must not be evicted");
        drop(lease0);
        let ok = tokio::time::timeout(Duration::from_secs(2), dial_task)
            .await
            .expect("dial did not complete after lease release")
            .unwrap();
        assert!(ok);
        assert!(conn0.is_closed(), "idle connection should be evicted after new dial");
        pool.close_all();
        task0.abort();
        task1.abort();
    }

    #[tokio::test]
    async fn timeout_error_closes_stalled_connection() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info,
            account_state: None,
        };
        let (ep, _st, task) =
            spawn_lite_mock([0xE4; 32], MockBehavior::Stall, base).await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            query_timeout_ms: 100,
            ..Default::default()
        };
        let pool =
            LiteClientPool::new(GlobalConfig::from_endpoints(vec![ep]), cfg).unwrap();
        let conn = pool.ensure_connection(0).await.unwrap();
        assert!(!conn.is_closed());
        let err = pool.get_time().await.unwrap_err();
        assert!(matches!(err, CoreError::Timeout(_)), "got {err:?}");
        assert!(conn.is_closed(), "stalled connection must be closed on Timeout");
        let health = pool.health_snapshot();
        assert_eq!(health.connected_nodes, 0);
        assert_eq!(health.cooldown_nodes, 1);
        pool.close_all();
        task.abort();
    }

    #[test]
    fn server_error_to_core_sanitizes_control_chars_and_ansi() {
        let err = LiteServerError {
            code: -13,
            message: "boom\n\x1b[31mred\x1b[0m\0\tend".to_string(),
        };
        let message = server_error_to_core(err).to_string();
        assert!(
            !message.chars().any(|c| c.is_control()),
            "sanitized error contains control chars: {message:?}"
        );
        assert!(message.contains("liteServer error -13:"));
        assert!(message.contains("boom  [31mred [0m  end"));
        assert!(!message.contains('\n'));
        assert!(!message.contains('\x1b'));
    }

    #[test]
    fn ton_network_and_default_testnet_config() {
        assert_eq!(TonNetwork::parse("mainnet").unwrap(), TonNetwork::Mainnet);
        assert_eq!(TonNetwork::parse("  TESTNET ").unwrap(), TonNetwork::Testnet);
        assert!(matches!(TonNetwork::parse("devnet"), Err(CoreError::Config(_))));
        assert_eq!(TonNetwork::Mainnet.network_id(), -239);
        assert_eq!(TonNetwork::Testnet.network_id(), -3);
        assert_eq!(TonNetwork::from_network_id(-239), Some(TonNetwork::Mainnet));
        assert_eq!(TonNetwork::from_network_id(-3), Some(TonNetwork::Testnet));
        assert_eq!(TonNetwork::from_network_id(0), None);
        assert_eq!(TonNetwork::Mainnet.to_string(), "mainnet");
        assert_eq!(TonNetwork::Testnet.to_string(), "testnet");

        let testnet = GlobalConfig::default_testnet().unwrap();
        assert_eq!(testnet.liteservers.len(), 8);
        let mut unique = HashSet::new();
        for (i, ep) in testnet.liteservers.iter().enumerate() {
            assert!(is_global_ipv4(ep.ip), "testnet ip[{i}] not global");
            assert!(ep.port > 0, "testnet port[{i}] invalid");
            validate_ed25519_pubkey(&ep.pubkey).unwrap();
            assert!(unique.insert(ep.clone()), "duplicate testnet endpoint {i}");
        }
        let expected_root = STANDARD
            .decode("gj+B8wb/AmlPk1z1AhVI484rhrUpgSr2oSFIh56VoSg=")
            .unwrap();
        let expected_file = STANDARD
            .decode("Z+IKwYS54DmmJmesw/nAD5DzWadnOCMzee+kdgSYDOg=")
            .unwrap();
        let mut root = [0u8; 32];
        let mut file = [0u8; 32];
        root.copy_from_slice(&expected_root);
        file.copy_from_slice(&expected_file);
        assert_eq!(
            testnet.zero_state,
            Some(ZeroStateIdExt {
                workchain: -1,
                root_hash: root,
                file_hash: file,
            })
        );
        assert_eq!(
            GlobalConfig::default_for_network(TonNetwork::Testnet).unwrap(),
            testnet
        );
        assert_eq!(
            GlobalConfig::default_for_network(TonNetwork::Mainnet)
                .unwrap()
                .liteservers
                .len(),
            18
        );
    }

    #[tokio::test]
    async fn send_message_validates_fails_over_and_does_not_ban_on_server_error() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info,
            account_state: None,
        };
        let valid_boc = CellBuilder::new()
            .store_uint_u64(0x1234_5678, 32)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();

        // Status 0 fails over to honest status 1 node.
        let (ep0, st0, task0) =
            spawn_lite_mock([0xB1; 32], MockBehavior::SendMsgStatus(0), base.clone()).await;
        let (ep1, st1, task1) =
            spawn_lite_mock([0xB2; 32], MockBehavior::SendMsgStatus(1), base.clone()).await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        assert_eq!(pool.send_message(&valid_boc).await.unwrap(), 1);
        assert_eq!(st0.send_msg_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st1.send_msg_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);

        // Invalid BOCs rejected locally before dialing.
        assert!(matches!(
            pool.send_message(&[]).await,
            Err(CoreError::InvalidInput(_))
        ));
        assert!(matches!(
            pool.send_message(&[0xde, 0xad, 0xbe, 0xef]).await,
            Err(CoreError::Protocol(_))
        ));
        let oversized = vec![0u8; MAX_LITE_MESSAGE_BOC_BYTES + 1];
        assert!(matches!(
            pool.send_message(&oversized).await,
            Err(CoreError::InvalidInput(_))
        ));
        assert_eq!(st0.send_msg_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st1.send_msg_requests.load(Ordering::SeqCst), 1);
        pool.close_all();
        task0.abort();
        task1.abort();

        // liteServer.error message rejection must NOT ban honest node.
        let (ep_err, st_err, task_err) = spawn_lite_mock(
            [0xB3; 32],
            MockBehavior::SendMsgError {
                code: -400,
                message: "cannot apply external message".to_string(),
            },
            base,
        )
        .await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let err_pool = LiteClientPool::new(GlobalConfig::from_endpoints(vec![ep_err]), cfg).unwrap();
        let err = err_pool.send_message(&valid_boc).await.unwrap_err();
        assert!(err.to_string().contains("cannot apply external message"));
        assert_eq!(st_err.send_msg_requests.load(Ordering::SeqCst), 1);
        assert_eq!(err_pool.health_snapshot().cooldown_nodes, 0);
        assert_eq!(err_pool.health_snapshot().healthy_nodes, 1);
        err_pool.close_all();
        task_err.abort();
    }

    #[tokio::test]
    async fn run_smc_method_decodes_stack_enforces_trust_and_bans_byzantine_nodes() {
        use crate::ton::stack::{encode_vm_stack, StackValue};

        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let account = TonAddress::new(0, [0x33; 32]);
        let shardblk = BlockIdExt {
            workchain: 0,
            shard: i64::MIN,
            seqno: 123,
            root_hash: [0x11; 32],
            file_hash: [0x22; 32],
        };
        let stack = vec![StackValue::int_i64(42), StackValue::int_i64(-1)];
        let result_boc = encode_vm_stack(&stack).unwrap();
        let params_boc = encode_vm_stack(&[]).unwrap();

        let good_result = tl::RunMethodResultRaw {
            mode: 4,
            id: mc_info.last.clone(),
            shardblk: shardblk.clone(),
            shard_proof: None,
            proof: None,
            state_proof: None,
            init_c7: None,
            lib_extras: None,
            exit_code: 0,
            result: Some(result_boc),
        };
        let (good_ep, good_st, good_task) = spawn_lite_mock(
            [0xA1; 32],
            MockBehavior::RunMethod(Box::new(good_result.clone())),
            base.clone(),
        )
        .await;
        let (missing_res_ep, missing_res_st, missing_res_task) = spawn_lite_mock(
            [0xA2; 32],
            MockBehavior::RunMethod(Box::new(tl::RunMethodResultRaw {
                result: None,
                ..good_result.clone()
            })),
            base.clone(),
        )
        .await;
        let single_vote_cfg = LiteClientPoolConfig {
            smc_method_quorum: Some(1),
            ..Default::default()
        };
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![missing_res_ep, good_ep]),
            single_vote_cfg.clone(),
        )
        .unwrap();
        // Mark block trusted so Byzantine failures are applied on bad responses.
        pool.lock_state()
            .trusted_mc_blocks
            .push_back(mc_info.last.clone());
        let res = pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stack, stack);
        assert_eq!(missing_res_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(good_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        missing_res_task.abort();
        good_task.abort();

        // Corrupt result stack on exit_code=0 -> Byzantine ban + failover.
        let (corrupt_ep, corrupt_st, corrupt_task) = spawn_lite_mock(
            [0xA3; 32],
            MockBehavior::RunMethod(Box::new(tl::RunMethodResultRaw {
                result: Some(vec![0xde, 0xad, 0xbe, 0xef]),
                ..good_result.clone()
            })),
            base.clone(),
        )
        .await;
        let (good_ep2, good_st2, good_task2) = spawn_lite_mock(
            [0xA4; 32],
            MockBehavior::RunMethod(Box::new(good_result.clone())),
            base.clone(),
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![corrupt_ep, good_ep2]),
            single_vote_cfg,
        )
        .unwrap();
        pool.lock_state()
            .trusted_mc_blocks
            .push_back(mc_info.last.clone());
        let res = pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(corrupt_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(good_st2.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        corrupt_task.abort();
        good_task2.abort();

        // Forged resp.id on trusted block -> Byzantine ban.
        let mut forged_id = mc_info.last.clone();
        forged_id.seqno += 1;
        let (forged_ep, _forged_st, forged_task) = spawn_lite_mock(
            [0xA5; 32],
            MockBehavior::RunMethod(Box::new(tl::RunMethodResultRaw {
                id: forged_id,
                ..good_result.clone()
            })),
            base.clone(),
        )
        .await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let pool = LiteClientPool::new(GlobalConfig::from_endpoints(vec![forged_ep]), cfg.clone())
            .unwrap();
        pool.lock_state()
            .trusted_mc_blocks
            .push_back(mc_info.last.clone());
        assert!(pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .is_err());
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        forged_task.abort();

        // Negative shardblk.seqno -> Byzantine ban.
        let (bad_shard_ep, _bad_shard_st, bad_shard_task) = spawn_lite_mock(
            [0xA6; 32],
            MockBehavior::RunMethod(Box::new(tl::RunMethodResultRaw {
                shardblk: BlockIdExt {
                    seqno: -1,
                    ..shardblk.clone()
                },
                ..good_result.clone()
            })),
            base.clone(),
        )
        .await;
        let pool =
            LiteClientPool::new(GlobalConfig::from_endpoints(vec![bad_shard_ep]), cfg.clone())
                .unwrap();
        // Only an untrusted-block response must not ban the node.
        assert!(pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .is_err());
        assert_eq!(pool.health_snapshot().cooldown_nodes, 0);
        pool.close_all();
        bad_shard_task.abort();

        // Negative shardblk.seqno on a trusted block -> Byzantine ban.
        let (bad_shard_ep2, _bad_shard_st2, bad_shard_task2) = spawn_lite_mock(
            [0xA9; 32],
            MockBehavior::RunMethod(Box::new(tl::RunMethodResultRaw {
                shardblk: BlockIdExt {
                    seqno: -1,
                    ..shardblk.clone()
                },
                ..good_result.clone()
            })),
            base.clone(),
        )
        .await;
        let pool =
            LiteClientPool::new(GlobalConfig::from_endpoints(vec![bad_shard_ep2]), cfg.clone())
                .unwrap();
        pool.lock_state()
            .trusted_mc_blocks
            .push_back(mc_info.last.clone());
        assert!(pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .is_err());
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        bad_shard_task2.abort();

        // Non-zero exit code returned without banning honest node.
        let (nz_ep, _nz_st, nz_task) = spawn_lite_mock(
            [0xA7; 32],
            MockBehavior::RunMethod(Box::new(tl::RunMethodResultRaw {
                mode: 0,
                exit_code: 11,
                result: None,
                ..good_result
            })),
            base.clone(),
        )
        .await;
        let pool =
            LiteClientPool::new(GlobalConfig::from_endpoints(vec![nz_ep]), cfg.clone()).unwrap();
        let nz = pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .unwrap();
        assert_eq!(nz.exit_code, 11);
        assert!(nz.stack.is_empty());
        assert_eq!(pool.health_snapshot().cooldown_nodes, 0);
        pool.close_all();
        nz_task.abort();

        // Block unavailable on untrusted block returns Err without banning honest node.
        let (unavail_ep, unavail_st, unavail_task) = spawn_lite_mock(
            [0xA8; 32],
            MockBehavior::RunMethodError {
                code: 651,
                message: "cannot find block".to_string(),
            },
            base,
        )
        .await;
        let pool =
            LiteClientPool::new(GlobalConfig::from_endpoints(vec![unavail_ep]), cfg).unwrap();
        assert!(pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .is_err());
        assert_eq!(unavail_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 0);
        pool.close_all();
        unavail_task.abort();
    }

    // ------------------------------------------------------------------
    // Wave 6A PoC regression tests: quorum consensus, untrusted-block
    // failover, masterchain-info singleflight, zero-state pinning and
    // send_message transient failover.
    // ------------------------------------------------------------------

    fn smc_test_shardblk() -> BlockIdExt {
        BlockIdExt {
            workchain: 0,
            shard: i64::MIN,
            seqno: 123,
            root_hash: [0x11; 32],
            file_hash: [0x22; 32],
        }
    }

    fn smc_run_method_result(
        id: BlockIdExt,
        shardblk: BlockIdExt,
        exit_code: i32,
        stack_boc: Option<Vec<u8>>,
    ) -> tl::RunMethodResultRaw {
        tl::RunMethodResultRaw {
            mode: 4,
            id,
            shardblk,
            shard_proof: None,
            proof: None,
            state_proof: None,
            init_c7: None,
            lib_extras: None,
            exit_code,
            result: stack_boc,
        }
    }

    #[tokio::test]
    async fn smc_method_consensus_beats_single_forged_node_and_bans_it() {
        use crate::ton::stack::{encode_vm_stack, StackValue};

        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let account = TonAddress::new(0, [0x34; 32]);
        let shardblk = smc_test_shardblk();
        let honest_boc = encode_vm_stack(&[StackValue::int(42)]).unwrap();
        let forged_boc = encode_vm_stack(&[StackValue::int(999)]).unwrap();

        let (forged_ep, forged_st, forged_task) = spawn_lite_mock(
            [0xF8; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                mc_info.last.clone(),
                shardblk.clone(),
                0,
                Some(forged_boc),
            ))),
            base.clone(),
        )
        .await;
        let (honest1_ep, honest1_st, honest1_task) = spawn_lite_mock(
            [0xF9; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                mc_info.last.clone(),
                shardblk.clone(),
                0,
                Some(honest_boc.clone()),
            ))),
            base.clone(),
        )
        .await;
        let (honest2_ep, honest2_st, honest2_task) = spawn_lite_mock(
            [0xFA; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                mc_info.last.clone(),
                shardblk.clone(),
                0,
                Some(honest_boc),
            ))),
            base,
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![forged_ep, honest1_ep, honest2_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        pool.lock_state()
            .trusted_mc_blocks
            .push_back(mc_info.last.clone());

        let params_boc = encode_vm_stack(&[]).unwrap();
        let res = pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stack, vec![StackValue::int(42)]);
        assert_eq!(forged_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest1_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(honest2_st.run_smc_requests.load(Ordering::SeqCst), 1);
        let health = pool.health_snapshot();
        assert_eq!(health.cooldown_nodes, 1);
        assert_eq!(health.healthy_nodes, 2);
        pool.close_all();
        forged_task.abort();
        honest1_task.abort();
        honest2_task.abort();
    }

    #[tokio::test]
    async fn smc_method_two_node_equivocation_fails_closed() {
        use crate::ton::stack::{encode_vm_stack, StackValue};

        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let account = TonAddress::new(0, [0x35; 32]);
        let shardblk = smc_test_shardblk();
        let stack_a = encode_vm_stack(&[StackValue::int(1)]).unwrap();
        let stack_b = encode_vm_stack(&[StackValue::int(2)]).unwrap();
        let (ep0, st0, task0) = spawn_lite_mock(
            [0xFB; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                mc_info.last.clone(),
                shardblk.clone(),
                0,
                Some(stack_a),
            ))),
            base.clone(),
        )
        .await;
        let (ep1, st1, task1) = spawn_lite_mock(
            [0xFC; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                mc_info.last.clone(),
                shardblk,
                0,
                Some(stack_b),
            ))),
            base,
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let params_boc = encode_vm_stack(&[]).unwrap();
        let err = pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("failed to reach quorum")),
            "expected quorum protocol error, got {err:?}"
        );
        assert_eq!(st0.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st1.run_smc_requests.load(Ordering::SeqCst), 1);
        pool.close_all();
        task0.abort();
        task1.abort();
    }

    #[tokio::test]
    async fn smc_method_rejects_malformed_non_zero_exit_stack_and_bans_node() {
        use crate::ton::stack::{encode_vm_stack, StackValue};

        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let account = TonAddress::new(0, [0x36; 32]);
        let shardblk = smc_test_shardblk();
        let good_boc = encode_vm_stack(&[StackValue::int(7)]).unwrap();
        let (bad_ep, bad_st, bad_task) = spawn_lite_mock(
            [0xFD; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                mc_info.last.clone(),
                shardblk.clone(),
                11,
                Some(vec![0xde, 0xad, 0xbe, 0xef]),
            ))),
            base.clone(),
        )
        .await;
        let (good_ep, good_st, good_task) = spawn_lite_mock(
            [0xFE; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                mc_info.last.clone(),
                shardblk,
                11,
                Some(good_boc),
            ))),
            base,
        )
        .await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![bad_ep, good_ep]),
            cfg,
        )
        .unwrap();
        let params_boc = encode_vm_stack(&[]).unwrap();
        let res = pool
            .run_smc_method(&mc_info.last, &account, 85_143, &params_boc)
            .await
            .unwrap();
        assert_eq!(res.exit_code, 11);
        assert_eq!(res.stack, vec![StackValue::int(7)]);
        assert_eq!(bad_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(good_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 1);
        pool.close_all();
        bad_task.abort();
        good_task.abort();
    }

    #[tokio::test]
    async fn untrusted_block_mismatch_and_unavailable_fail_over_without_banning() {
        use crate::ton::stack::{encode_vm_stack, StackValue};

        let (mc_info, raw_account, account) = build_mc_absent_account_scenario();
        let byte_account = TonAddress::new(0, [0x37; 32]);
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: Some(raw_account),
        };
        let shardblk = smc_test_shardblk();
        let result_boc = encode_vm_stack(&[StackValue::int(5)]).unwrap();
        let params_boc = encode_vm_stack(&[]).unwrap();
        let mut forged_id = mc_info.last.clone();
        forged_id.seqno += 1;

        // runSmcMethod: mismatched response id on an untrusted block fails over.
        let (mismatch_ep, mismatch_st, mismatch_task) = spawn_lite_mock(
            [0xE5; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                forged_id,
                shardblk.clone(),
                0,
                Some(result_boc.clone()),
            ))),
            base.clone(),
        )
        .await;
        let (good_ep, good_st, good_task) = spawn_lite_mock(
            [0xE6; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                mc_info.last.clone(),
                shardblk.clone(),
                0,
                Some(result_boc.clone()),
            ))),
            base.clone(),
        )
        .await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![mismatch_ep, good_ep]),
            cfg.clone(),
        )
        .unwrap();
        let res = pool
            .run_smc_method(&mc_info.last, &byte_account, 85_143, &params_boc)
            .await
            .unwrap();
        assert_eq!(res.stack, vec![StackValue::int(5)]);
        assert_eq!(mismatch_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(good_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 0);
        pool.close_all();
        mismatch_task.abort();
        good_task.abort();

        // runSmcMethod: block-unavailable error on an untrusted block fails over.
        let (unavail_ep, unavail_st, unavail_task) = spawn_lite_mock(
            [0xE7; 32],
            MockBehavior::RunMethodError {
                code: 651,
                message: "cannot find block".to_string(),
            },
            base.clone(),
        )
        .await;
        let (good2_ep, good2_st, good2_task) = spawn_lite_mock(
            [0xE8; 32],
            MockBehavior::RunMethod(Box::new(smc_run_method_result(
                mc_info.last.clone(),
                shardblk,
                0,
                Some(result_boc),
            ))),
            base.clone(),
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![unavail_ep, good2_ep]),
            cfg,
        )
        .unwrap();
        let res = pool
            .run_smc_method(&mc_info.last, &byte_account, 85_143, &params_boc)
            .await
            .unwrap();
        assert_eq!(res.stack, vec![StackValue::int(5)]);
        assert_eq!(unavail_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(good2_st.run_smc_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 0);
        pool.close_all();
        unavail_task.abort();
        good2_task.abort();

        // get_account_state: unavailable error on an untrusted block fails over
        // to the healthy node without banning either honest node.
        let (err_ep, err_st, err_task) = spawn_lite_mock(
            [0xE9; 32],
            MockBehavior::AccountStateError {
                code: 651,
                message: "cannot find block".to_string(),
            },
            base.clone(),
        )
        .await;
        let (state_ep, state_st, state_task) =
            spawn_lite_mock([0xEA; 32], MockBehavior::Honest, base).await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![err_ep, state_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        let state = pool
            .get_account_state(&mc_info.last, &account)
            .await
            .unwrap();
        assert_eq!(state, VerifiedAccountState::Absent);
        assert_eq!(err_st.account_state_requests.load(Ordering::SeqCst), 1);
        assert_eq!(state_st.account_state_requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.health_snapshot().cooldown_nodes, 0);
        pool.close_all();
        err_task.abort();
        state_task.abort();
    }

    #[tokio::test]
    async fn trusted_block_unavailable_errors_fail_over_without_byzantine_ban() {
        use crate::ton::stack::{encode_vm_stack, StackValue};

        let (mc_info, raw_account, account) = build_mc_absent_account_scenario();
        let byte_account = TonAddress::new(0, [0x4A; 32]);
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: Some(raw_account),
        };
        let shardblk = smc_test_shardblk();
        let result_boc = encode_vm_stack(&[StackValue::int(7)]).unwrap();
        let params_boc = encode_vm_stack(&[]).unwrap();

        for (case_idx, code, message) in [
            (0u8, 651, "cannot find block"),
            (1u8, 652, "block is not applied"),
        ] {
            let seed_a = [0x41 + case_idx * 4; 32];
            let seed_b = [0x42 + case_idx * 4; 32];
            let seed_c = [0x43 + case_idx * 4; 32];
            let seed_d = [0x44 + case_idx * 4; 32];

            // get_account_state: quorum-trusted block, peer 0 reports a
            // block-unavailable liteServer.error while peer 1 succeeds. Peer 0
            // must get only a short transient quarantine (15s, weight -180),
            // never the 900s Byzantine ban (weight -500) that also closes its
            // TCP connection. The cached masterchain info must stay valid.
            let (err_ep, err_st, err_task) = spawn_lite_mock(
                seed_a,
                MockBehavior::AccountStateError {
                    code,
                    message: message.to_string(),
                },
                base.clone(),
            )
            .await;
            let (state_ep, state_st, state_task) =
                spawn_lite_mock(seed_b, MockBehavior::Honest, base.clone()).await;
            let pool = LiteClientPool::new(
                GlobalConfig::from_endpoints(vec![err_ep, state_ep]),
                LiteClientPoolConfig::default(),
            )
            .unwrap();
            {
                let mut pool_state = pool.lock_state();
                pool_state
                    .trusted_mc_blocks
                    .push_back(mc_info.last.clone());
                pool_state.mc_info_cache = Some(McInfoCacheEntry {
                    info: mc_info.clone(),
                    fetched_at: Instant::now(),
                });
            }
            let state = pool
                .get_account_state(&mc_info.last, &account)
                .await
                .unwrap();
            assert_eq!(state, VerifiedAccountState::Absent);
            assert_eq!(err_st.account_state_requests.load(Ordering::SeqCst), 1);
            assert_eq!(state_st.account_state_requests.load(Ordering::SeqCst), 1);
            assert!(
                pool.cached_masterchain_info(Instant::now()).is_some(),
                "transient block-unavailable error must not invalidate the masterchain cache"
            );
            let health = pool.health_snapshot();
            assert_eq!(health.total_nodes, 2);
            assert_eq!(health.healthy_nodes, 1);
            assert_eq!(health.connected_nodes, 2);
            assert_eq!(health.cooldown_nodes, 1);
            {
                let pool_state = pool.lock_state();
                let failed = &pool_state.nodes[0];
                assert_eq!(
                    failed.weight, 520,
                    "expected transient weight penalty, not Byzantine penalty"
                );
                let cooldown_until = failed.cooldown_until.unwrap();
                assert!(
                    cooldown_until <= Instant::now() + Duration::from_secs(30),
                    "expected short transient cooldown, not a 900s Byzantine ban"
                );
                assert!(
                    failed.conn.as_ref().is_some_and(|conn| !conn.is_closed()),
                    "transient block-unavailable error must not close the TCP connection"
                );
            }
            pool.close_all();
            err_task.abort();
            state_task.abort();

            // run_smc_method: same trusted-block 651/652 scenario with quorum 1.
            let (smc_err_ep, smc_err_st, smc_err_task) = spawn_lite_mock(
                seed_c,
                MockBehavior::RunMethodError {
                    code,
                    message: message.to_string(),
                },
                base.clone(),
            )
            .await;
            let (smc_good_ep, smc_good_st, smc_good_task) = spawn_lite_mock(
                seed_d,
                MockBehavior::RunMethod(Box::new(smc_run_method_result(
                    mc_info.last.clone(),
                    shardblk.clone(),
                    0,
                    Some(result_boc.clone()),
                ))),
                base.clone(),
            )
            .await;
            let cfg = LiteClientPoolConfig {
                mc_info_quorum: 1,
                ..Default::default()
            };
            let pool = LiteClientPool::new(
                GlobalConfig::from_endpoints(vec![smc_err_ep, smc_good_ep]),
                cfg,
            )
            .unwrap();
            {
                let mut pool_state = pool.lock_state();
                pool_state
                    .trusted_mc_blocks
                    .push_back(mc_info.last.clone());
                pool_state.mc_info_cache = Some(McInfoCacheEntry {
                    info: mc_info.clone(),
                    fetched_at: Instant::now(),
                });
            }
            let res = pool
                .run_smc_method(&mc_info.last, &byte_account, 85_143, &params_boc)
                .await
                .unwrap();
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.stack, vec![StackValue::int(7)]);
            assert_eq!(smc_err_st.run_smc_requests.load(Ordering::SeqCst), 1);
            assert_eq!(smc_good_st.run_smc_requests.load(Ordering::SeqCst), 1);
            assert!(
                pool.cached_masterchain_info(Instant::now()).is_some(),
                "transient block-unavailable error must not invalidate the masterchain cache"
            );
            let health = pool.health_snapshot();
            assert_eq!(health.total_nodes, 2);
            assert_eq!(health.healthy_nodes, 1);
            assert_eq!(health.connected_nodes, 2);
            assert_eq!(health.cooldown_nodes, 1);
            {
                let pool_state = pool.lock_state();
                let failed = &pool_state.nodes[0];
                assert_eq!(
                    failed.weight, 520,
                    "expected transient weight penalty, not Byzantine penalty"
                );
                let cooldown_until = failed.cooldown_until.unwrap();
                assert!(
                    cooldown_until <= Instant::now() + Duration::from_secs(30),
                    "expected short transient cooldown, not a 900s Byzantine ban"
                );
                assert!(
                    failed.conn.as_ref().is_some_and(|conn| !conn.is_closed()),
                    "transient block-unavailable error must not close the TCP connection"
                );
            }
            pool.close_all();
            smc_err_task.abort();
            smc_good_task.abort();
        }
    }

    #[tokio::test]
    async fn concurrent_cold_cache_masterchain_info_singleflight_coalesces() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info: mc_info.clone(),
            account_state: None,
        };
        let (ep0, st0, task0) =
            spawn_lite_mock([0xEB; 32], MockBehavior::Honest, base.clone()).await;
        let (ep1, st1, task1) =
            spawn_lite_mock([0xEC; 32], MockBehavior::Honest, base).await;
        let cfg = LiteClientPoolConfig {
            mc_info_quorum: 2,
            mc_info_cache_ttl_ms: 5_000,
            ..Default::default()
        };
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0, ep1]),
            cfg,
        )
        .unwrap();
        let futures: Vec<_> = (0..8).map(|_| pool.get_masterchain_info()).collect();
        let results = futures::future::join_all(futures).await;
        for result in results {
            assert_eq!(result.unwrap(), mc_info);
        }
        assert_eq!(st0.mc_info_requests.load(Ordering::SeqCst), 1);
        assert_eq!(st1.mc_info_requests.load(Ordering::SeqCst), 1);
        pool.close_all();
        task0.abort();
        task1.abort();
    }

    #[test]
    fn global_config_validate_for_network_fails_closed() {
        let mainnet = GlobalConfig::default_for_network(TonNetwork::Mainnet).unwrap();
        let testnet = GlobalConfig::default_for_network(TonNetwork::Testnet).unwrap();
        mainnet.validate_for_network(TonNetwork::Mainnet).unwrap();
        testnet.validate_for_network(TonNetwork::Testnet).unwrap();
        assert!(matches!(
            mainnet.validate_for_network(TonNetwork::Testnet),
            Err(CoreError::Config(_))
        ));
        assert!(matches!(
            testnet.validate_for_network(TonNetwork::Mainnet),
            Err(CoreError::Config(_))
        ));

        let missing = GlobalConfig::from_endpoints(mainnet.liteservers.clone());
        assert_eq!(missing.zero_state, None);
        assert!(matches!(
            missing.validate_for_network(TonNetwork::Mainnet),
            Err(CoreError::Config(_))
        ));

        let mut wrong = mainnet;
        wrong
            .zero_state
            .as_mut()
            .expect("mainnet zero_state")
            .root_hash[0] ^= 0xFF;
        assert!(matches!(
            wrong.validate_for_network(TonNetwork::Mainnet),
            Err(CoreError::Config(_))
        ));
    }

    #[test]
    fn smc_method_quorum_config_validation_and_pubkey_requirement() {
        let mut cfg = LiteClientPoolConfig::default();
        assert_eq!(cfg.smc_method_quorum, None);
        cfg.smc_method_quorum = Some(0);
        assert!(cfg.validate().is_err());
        cfg.smc_method_quorum = Some(6);
        assert!(cfg.validate().is_err());
        cfg.smc_method_quorum = Some(2);
        assert!(cfg.validate().is_ok());

        let ep0 = LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port: 19949,
            pubkey: valid_pubkey_bytes(),
        };
        let ep1 = LiteServerEndpoint {
            port: 19950,
            pubkey: mock_server_public_key(&[0xED; 32]),
            ..ep0.clone()
        };
        let mut three_cfg = cfg.clone();
        three_cfg.smc_method_quorum = Some(3);
        assert!(LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0.clone(), ep1]),
            three_cfg
        )
        .is_err());
        cfg.mc_info_quorum = 1;
        cfg.smc_method_quorum = Some(2);
        assert!(LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0.clone()]),
            cfg.clone()
        )
        .is_err());
        cfg.smc_method_quorum = Some(1);
        assert!(LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![ep0]),
            cfg
        )
        .is_ok());
    }

    #[tokio::test]
    async fn send_message_transient_status_and_server_error_fail_over_without_ban() {
        let (mc_info, _raw, _acct) = build_mc_absent_account_scenario();
        let base = MockBase {
            mc_info,
            account_state: None,
        };
        let valid_boc = CellBuilder::new()
            .store_uint_u64(0x1234_5678, 32)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();

        // Non-accepted status (0) records a transient failure and fails over.
        let (status_ep, status_st, status_task) = spawn_lite_mock(
            [0xEE; 32],
            MockBehavior::SendMsgStatus(0),
            base.clone(),
        )
        .await;
        let (good_ep, good_st, good_task) = spawn_lite_mock(
            [0xEF; 32],
            MockBehavior::SendMsgStatus(1),
            base.clone(),
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![status_ep, good_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        assert_eq!(pool.send_message(&valid_boc).await.unwrap(), 1);
        assert_eq!(status_st.send_msg_requests.load(Ordering::SeqCst), 1);
        assert_eq!(good_st.send_msg_requests.load(Ordering::SeqCst), 1);
        let health = pool.health_snapshot();
        assert_eq!(health.cooldown_nodes, 1);
        assert_eq!(health.healthy_nodes, 1);
        // Transient penalty is -180 (weight 520), not a Byzantine ban (weight 200).
        assert_eq!(pool.lock_state().nodes[0].weight, 520);
        pool.close_all();
        status_task.abort();
        good_task.abort();

        // Transient ServerError fails over without Byzantine-banning honest nodes.
        let (err_ep, err_st, err_task) = spawn_lite_mock(
            [0xF0; 32],
            MockBehavior::SendMsgError {
                code: -13,
                message: "backend temporarily overloaded".to_string(),
            },
            base.clone(),
        )
        .await;
        let (good2_ep, good2_st, good2_task) = spawn_lite_mock(
            [0xF1; 32],
            MockBehavior::SendMsgStatus(1),
            base,
        )
        .await;
        let pool = LiteClientPool::new(
            GlobalConfig::from_endpoints(vec![err_ep, good2_ep]),
            LiteClientPoolConfig::default(),
        )
        .unwrap();
        assert_eq!(pool.send_message(&valid_boc).await.unwrap(), 1);
        assert_eq!(err_st.send_msg_requests.load(Ordering::SeqCst), 1);
        assert_eq!(good2_st.send_msg_requests.load(Ordering::SeqCst), 1);
        let health = pool.health_snapshot();
        assert_eq!(health.cooldown_nodes, 1);
        assert_eq!(health.healthy_nodes, 1);
        assert_eq!(pool.lock_state().nodes[0].weight, 520);
        pool.close_all();
        err_task.abort();
        good2_task.abort();
    }


    #[test]
    fn na1_byzantine_quarantine_is_monotonic_and_ignores_stale_in_flight_completions() {
        let endpoint = LiteServerEndpoint {
            ip: Ipv4Addr::LOCALHOST,
            port: 19949,
            pubkey: valid_pubkey_bytes(),
        };
        let cfg = GlobalConfig::from_endpoints(vec![endpoint]);
        let pcfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            ..Default::default()
        };
        let pool = LiteClientPool::new(cfg, pcfg).unwrap();
        let pre_ban_generation = pool.lock_state().nodes[0].quarantine_generation;
        pool.record_byzantine_failure(0, "unit-test byzantine behavior");
        let (banned_until, post_ban_generation) = {
            let state = pool.lock_state();
            (
                state.nodes[0].cooldown_until.expect("byzantine cooldown"),
                state.nodes[0].quarantine_generation,
            )
        };
        assert!(post_ban_generation > pre_ban_generation);
        assert!(
            banned_until >= Instant::now() + Duration::from_secs(800),
            "Byzantine quarantine must be ~900s"
        );

        // Pre-ban in-flight query completion calling record_success cannot clear.
        pool.record_success(0, Duration::from_millis(1), pre_ban_generation);
        let after_success = pool.lock_state().nodes[0].cooldown_until.unwrap();
        assert!(after_success >= banned_until);

        // Pre-ban in-flight transient failure cannot shorten the quarantine.
        pool.record_transient_failure(0, false, pre_ban_generation);
        let after_stale_failure = pool.lock_state().nodes[0].cooldown_until.unwrap();
        assert!(after_stale_failure >= banned_until);

        // Even a current-generation transient failure uses max(existing, new)
        // and cannot shorten the 900s Byzantine ban to a short transient one.
        pool.record_transient_failure(0, false, post_ban_generation);
        let after_current_failure = pool.lock_state().nodes[0].cooldown_until.unwrap();
        assert!(after_current_failure >= banned_until);

        // A success arriving while an active quarantine exists cannot clear it.
        let current_generation = pool.lock_state().nodes[0].quarantine_generation;
        pool.record_success(0, Duration::from_millis(1), current_generation);
        let after_current_success = pool.lock_state().nodes[0].cooldown_until.unwrap();
        assert!(after_current_success >= banned_until);
        assert!(pool.lock_state().nodes[0].is_in_cooldown(Instant::now()));
        pool.close_all();
    }

}
