//! Deterministic OHLCV aggregation with exact multi-timeframe rollups,
//! carry-forward `prev_close` emission, compact long-horizon `1h`/`1d`
//! retention, idempotent `(lt, tx_hash)` deduplication, persisted sync cursors,
//! and bounded 64 MiB atomic JSON checkpoints.

use std::collections::btree_map::{Entry as BTreeEntry, OccupiedEntry, VacantEntry};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use aegis_core::{CoreError, CoreResult};

use crate::decoder::DecodedSwap;
use crate::pools::OhlcvPoolConfig;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Default bounded 1m candle retention (7 days of 1-minute buckets).
pub const DEFAULT_MAX_CANDLES: usize = 10_080;
/// Default bounded 1h long-horizon retention (30 days of 1-hour buckets).
pub const DEFAULT_MAX_HOURLY_CANDLES: usize = 720;
/// Default bounded 1d long-horizon retention (1 year of 1-day buckets).
pub const DEFAULT_MAX_DAILY_CANDLES: usize = 365;
/// Hard bound accepted for checkpoint/configuration 1m retention.
pub const MAX_RETENTION_CANDLES: usize = 200_000;
/// Hard bound accepted for checkpoint/configuration 1h retention.
pub const MAX_RETENTION_HOURLY_CANDLES: usize = 20_000;
/// Hard bound accepted for checkpoint/configuration 1d retention.
pub const MAX_RETENTION_DAILY_CANDLES: usize = 5_000;
/// Hard bound for checkpoint JSON input/output (64 MiB).
pub const MAX_CHECKPOINT_JSON_BYTES: u64 = 64 * 1024 * 1024;
/// Bound on per-market swap dedup entries retained in memory/checkpoints.
/// Swaps still needed by retained 1m/1h/1d tiers are kept up to this cap;
/// when exceeded, the oldest `(utime, lt, tx_hash)` entries are evicted so
/// high-volume pools cannot grow the 64 MiB checkpoint without bound.
pub const MAX_SEEN_SWAPS: usize = 50_000;
/// Checkpoint format version.
pub const CHECKPOINT_VERSION: u32 = 1;

fn default_max_hourly_candles() -> usize {
    DEFAULT_MAX_HOURLY_CANDLES
}

fn default_max_daily_candles() -> usize {
    DEFAULT_MAX_DAILY_CANDLES
}

fn normalize_backfill_hash(hash: &str) -> CoreResult<String> {
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::invalid(format!(
            "backfill_before_hash must be exactly 64 ASCII hex characters, got {} chars",
            hash.len()
        )));
    }
    Ok(hash.to_ascii_lowercase())
}

#[cfg(unix)]
fn same_file_and_not_symlink(path: &Path, file: &fs::File) -> CoreResult<()> {
    use std::os::unix::fs::MetadataExt;
    let path_meta = fs::symlink_metadata(path).map_err(|e| {
        CoreError::Io(format!("failed to stat checkpoint {}: {e}", path.display()))
    })?;
    if path_meta.file_type().is_symlink() {
        return Err(CoreError::Io(format!(
            "refusing symlink checkpoint path {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CoreError::Io(format!(
            "checkpoint path is not a regular file: {}",
            path.display()
        )));
    }
    let file_meta = file.metadata().map_err(|e| {
        CoreError::Io(format!("failed to stat checkpoint {}: {e}", path.display()))
    })?;
    if path_meta.dev() != file_meta.dev() || path_meta.ino() != file_meta.ino() {
        return Err(CoreError::Io(format!(
            "checkpoint path changed while opening (symlink/TOCTOU refused): {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn same_file_and_not_symlink(path: &Path, file: &fs::File) -> CoreResult<()> {
    let path_meta = fs::symlink_metadata(path).map_err(|e| {
        CoreError::Io(format!("failed to stat checkpoint {}: {e}", path.display()))
    })?;
    if path_meta.file_type().is_symlink() {
        return Err(CoreError::Io(format!(
            "refusing symlink checkpoint path {}",
            path.display()
        )));
    }
    if !path_meta.file_type().is_file() {
        return Err(CoreError::Io(format!(
            "checkpoint path is not a regular file: {}",
            path.display()
        )));
    }
    if !file
        .metadata()
        .map_err(|e| CoreError::Io(format!("failed to stat checkpoint {}: {e}", path.display())))?
        .is_file()
    {
        return Err(CoreError::Io(format!(
            "checkpoint handle is not a regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

fn unique_tmp_path(path: &Path) -> PathBuf {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("checkpoint");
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

/// Writes JSON atomically with a 64 MiB cap: serialize compactly, write to
/// `.{name}.{pid}.{nanos}.{counter}.tmp` in the same directory with mode
/// `0600` on Unix, `fsync`, atomically `rename` over `path`, and best-effort
/// `fsync` the parent directory. On error the existing target is preserved and
/// the temp file is removed.
pub fn write_checkpoint_atomic<T: Serialize>(path: &Path, value: &T) -> CoreResult<()> {
    let mut json = serde_json::to_string(value)
        .map_err(|e| CoreError::Json(format!("failed to serialize checkpoint: {e}")))?;
    json.push('\n');
    let bytes = json.as_bytes();
    if bytes.len() as u64 > MAX_CHECKPOINT_JSON_BYTES {
        return Err(CoreError::Json(format!(
            "checkpoint {} exceeds max size {} bytes (serialized {} bytes)",
            path.display(),
            MAX_CHECKPOINT_JSON_BYTES,
            bytes.len()
        )));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            CoreError::Io(format!(
                "failed to create checkpoint dir {}: {e}",
                parent.display()
            ))
        })?;
    }
    let tmp_path = unique_tmp_path(path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| -> CoreResult<()> {
        let mut file = opts.open(&tmp_path).map_err(|e| {
            CoreError::Io(format!(
                "failed to create temp checkpoint {}: {e}",
                tmp_path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    CoreError::Io(format!(
                        "failed to chmod temp checkpoint {}: {e}",
                        tmp_path.display()
                    ))
                })?;
        }
        file.write_all(bytes).map_err(|e| {
            CoreError::Io(format!(
                "failed to write temp checkpoint {}: {e}",
                tmp_path.display()
            ))
        })?;
        file.sync_all().map_err(|e| {
            CoreError::Io(format!(
                "failed to fsync temp checkpoint {}: {e}",
                tmp_path.display()
            ))
        })?;
        #[cfg(unix)]
        let tmp_meta = file.metadata().map_err(|e| {
            CoreError::Io(format!(
                "failed to stat temp checkpoint {}: {e}",
                tmp_path.display()
            ))
        })?;
        drop(file);
        match fs::symlink_metadata(path) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(CoreError::Io(format!(
                        "refusing symlink checkpoint path {}",
                        path.display()
                    )));
                }
                if !md.file_type().is_file() {
                    return Err(CoreError::Io(format!(
                        "checkpoint path is not a regular file: {}",
                        path.display()
                    )));
                }
                let existing = fs::File::open(path).map_err(|e| {
                    CoreError::Io(format!(
                        "failed to open existing checkpoint {}: {e}",
                        path.display()
                    ))
                })?;
                same_file_and_not_symlink(path, &existing)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CoreError::Io(format!(
                    "failed to stat checkpoint {}: {e}",
                    path.display()
                )));
            }
        }
        fs::rename(&tmp_path, path).map_err(|e| {
            CoreError::Io(format!(
                "failed to rename checkpoint {} -> {}: {e}",
                tmp_path.display(),
                path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let final_meta = fs::symlink_metadata(path).map_err(|e| {
                CoreError::Io(format!(
                    "failed to stat checkpoint after rename {}: {e}",
                    path.display()
                ))
            })?;
            if final_meta.file_type().is_symlink() || !final_meta.file_type().is_file() {
                return Err(CoreError::Io(format!(
                    "checkpoint path became a symlink/non-file after rename: {}",
                    path.display()
                )));
            }
            if final_meta.dev() != tmp_meta.dev() || final_meta.ino() != tmp_meta.ino() {
                return Err(CoreError::Io(format!(
                    "checkpoint path changed during rename (TOCTOU refused): {}",
                    path.display()
                )));
            }
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(dir_handle) = fs::File::open(parent) {
                let _ = dir_handle.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

/// Reads and deserializes a JSON checkpoint bounded to
/// [`MAX_CHECKPOINT_JSON_BYTES`] (64 MiB), refusing symlinks and non-regular
/// files.
pub fn read_checkpoint_bounded<T: DeserializeOwned>(path: &Path) -> CoreResult<T> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(CoreError::Io(format!(
                    "refusing symlink checkpoint path {}",
                    path.display()
                )));
            }
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed to open checkpoint {}: {err}",
                    path.display()
                )));
            }
        };
        let meta = file.metadata().map_err(|e| {
            CoreError::Io(format!(
                "failed to stat checkpoint {}: {e}",
                path.display()
            ))
        })?;
        if !meta.file_type().is_file() {
            return Err(CoreError::Io(format!(
                "checkpoint path is not a regular file: {}",
                path.display()
            )));
        }
        same_file_and_not_symlink(path, &file)?;
        file
    };
    #[cfg(not(unix))]
    let file = {
        let file = OpenOptions::new().read(true).open(path).map_err(|e| {
            CoreError::Io(format!(
                "failed to open checkpoint {}: {e}",
                path.display()
            ))
        })?;
        let is_file = file
            .metadata()
            .map_err(|e| {
                CoreError::Io(format!(
                    "failed to stat checkpoint {}: {e}",
                    path.display()
                ))
            })?
            .file_type()
            .is_file();
        if !is_file {
            return Err(CoreError::Io(format!(
                "checkpoint path is not a regular file: {}",
                path.display()
            )));
        }
        same_file_and_not_symlink(path, &file)?;
        file
    };
    let meta = file.metadata().map_err(|e| {
        CoreError::Io(format!("failed to stat checkpoint {}: {e}", path.display()))
    })?;
    if meta.len() > MAX_CHECKPOINT_JSON_BYTES {
        return Err(CoreError::Json(format!(
            "checkpoint {} exceeds max size {} bytes",
            path.display(),
            MAX_CHECKPOINT_JSON_BYTES
        )));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_CHECKPOINT_JSON_BYTES + 1);
    limited.read_to_end(&mut bytes).map_err(|e| {
        CoreError::Io(format!("failed to read checkpoint {}: {e}", path.display()))
    })?;
    if bytes.len() as u64 > MAX_CHECKPOINT_JSON_BYTES {
        return Err(CoreError::Json(format!(
            "checkpoint {} exceeds max size {} bytes",
            path.display(),
            MAX_CHECKPOINT_JSON_BYTES
        )));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| CoreError::Json(format!("malformed checkpoint {}: {e}", path.display())))
}

/// Supported aggregation timeframes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Timeframe {
    M1,
    M5,
    M15,
    M30,
    H1,
    H4,
    D1,
}

impl Timeframe {
    pub const ALL: [Timeframe; 7] = [
        Timeframe::M1,
        Timeframe::M5,
        Timeframe::M15,
        Timeframe::M30,
        Timeframe::H1,
        Timeframe::H4,
        Timeframe::D1,
    ];

    pub fn seconds(self) -> u64 {
        match self {
            Timeframe::M1 => 60,
            Timeframe::M5 => 300,
            Timeframe::M15 => 900,
            Timeframe::M30 => 1_800,
            Timeframe::H1 => 3_600,
            Timeframe::H4 => 14_400,
            Timeframe::D1 => 86_400,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Timeframe::M1 => "1m",
            Timeframe::M5 => "5m",
            Timeframe::M15 => "15m",
            Timeframe::M30 => "30m",
            Timeframe::H1 => "1h",
            Timeframe::H4 => "4h",
            Timeframe::D1 => "1d",
        }
    }

    /// Floor a unix timestamp (seconds) to this timeframe's bucket start.
    pub fn bucket_start(self, timestamp: u64) -> u64 {
        let step = self.seconds();
        (timestamp / step) * step
    }
}

impl FromStr for Timeframe {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "1m" => Ok(Timeframe::M1),
            "5m" => Ok(Timeframe::M5),
            "15m" => Ok(Timeframe::M15),
            "30m" => Ok(Timeframe::M30),
            "1h" => Ok(Timeframe::H1),
            "4h" => Ok(Timeframe::H4),
            "1d" => Ok(Timeframe::D1),
            other => Err(CoreError::invalid(format!(
                "unsupported timeframe {other:?} (expected 1m|5m|15m|30m|1h|4h|1d)"
            ))),
        }
    }
}

impl std::fmt::Display for Timeframe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// OHLCV candle. `open_time` is the bucket start in unix seconds (UTC).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Candle {
    pub open_time: u64,
    pub open: f64,
    pub high: f64,
    pub low: f64,
    pub close: f64,
    /// Quote-token volume in human units (sum of quote_units / 10^quote_dec).
    pub volume_quote: f64,
    /// Base-token volume in human units.
    #[serde(default)]
    pub volume_base: f64,
    #[serde(default)]
    pub trade_count: u64,
    #[serde(default)]
    pub buy_count: u64,
    #[serde(default)]
    pub sell_count: u64,
}

/// Result of ingesting one decoded swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestOutcome {
    Inserted,
    Duplicate,
}

type SharedTxHash = Arc<str>;

#[derive(Clone, Debug, PartialEq)]
struct OrderKey {
    utime: u64,
    lt: u64,
    tx_hash: SharedTxHash,
}

impl OrderKey {
    fn new(swap: &DecodedSwap, tx_hash: &SharedTxHash) -> Self {
        Self {
            utime: swap.utime,
            lt: swap.lt,
            tx_hash: Arc::clone(tx_hash),
        }
    }

    fn cmp_swap(&self, swap: &DecodedSwap) -> std::cmp::Ordering {
        (self.utime, self.lt, self.tx_hash.as_ref()).cmp(&(
            swap.utime,
            swap.lt,
            swap.tx_hash.as_str(),
        ))
    }
}

#[derive(Clone, Debug)]
struct BucketState {
    open_time: u64,
    open: f64,
    high: f64,
    low: f64,
    close: f64,
    quote_units_sum: u128,
    base_units_sum: u128,
    trade_count: u64,
    buy_count: u64,
    sell_count: u64,
    open_key: OrderKey,
    close_key: OrderKey,
    /// `true` for externally seeded historical horizon buckets. Live on-chain
    /// swaps replace seeded buckets wholesale instead of merging with them.
    seeded: bool,
}

struct BucketUpdate {
    quote_units_sum: u128,
    base_units_sum: u128,
    trade_count: u64,
    buy_count: u64,
    sell_count: u64,
    high: f64,
    low: f64,
    open: Option<(f64, OrderKey)>,
    close: Option<(f64, OrderKey)>,
}

impl BucketState {
    fn new(swap: &DecodedSwap, open_time: u64, tx_hash: &SharedTxHash) -> Self {
        let key = OrderKey::new(swap, tx_hash);
        Self {
            open_time,
            open: swap.price,
            high: swap.price,
            low: swap.price,
            close: swap.price,
            quote_units_sum: swap.quote_units,
            base_units_sum: swap.base_units,
            trade_count: 1,
            buy_count: u64::from(swap.is_buy),
            sell_count: u64::from(!swap.is_buy),
            open_key: key.clone(),
            close_key: key,
            seeded: false,
        }
    }

    /// Validate all checked arithmetic into locals before mutating anything so
    /// an overflow leaves the bucket completely untouched.
    fn prepare_apply(
        &self,
        swap: &DecodedSwap,
        tx_hash: &SharedTxHash,
    ) -> CoreResult<BucketUpdate> {
        let quote_units_sum = self
            .quote_units_sum
            .checked_add(swap.quote_units)
            .ok_or_else(|| CoreError::overflow("quote units sum overflow"))?;
        let base_units_sum = self
            .base_units_sum
            .checked_add(swap.base_units)
            .ok_or_else(|| CoreError::overflow("base units sum overflow"))?;
        let trade_count = self
            .trade_count
            .checked_add(1)
            .ok_or_else(|| CoreError::overflow("trade count overflow"))?;
        let (buy_count, sell_count) = if swap.is_buy {
            (
                self.buy_count
                    .checked_add(1)
                    .ok_or_else(|| CoreError::overflow("buy count overflow"))?,
                self.sell_count,
            )
        } else {
            (
                self.buy_count,
                self.sell_count
                    .checked_add(1)
                    .ok_or_else(|| CoreError::overflow("sell count overflow"))?,
            )
        };
        let high = self.high.max(swap.price);
        let low = self.low.min(swap.price);
        let open = if self.open_key.cmp_swap(swap) == std::cmp::Ordering::Greater {
            Some((swap.price, OrderKey::new(swap, tx_hash)))
        } else {
            None
        };
        let close = if self.close_key.cmp_swap(swap) == std::cmp::Ordering::Less {
            Some((swap.price, OrderKey::new(swap, tx_hash)))
        } else {
            None
        };
        Ok(BucketUpdate {
            quote_units_sum,
            base_units_sum,
            trade_count,
            buy_count,
            sell_count,
            high,
            low,
            open,
            close,
        })
    }

    fn apply_update(&mut self, update: BucketUpdate) {
        self.quote_units_sum = update.quote_units_sum;
        self.base_units_sum = update.base_units_sum;
        self.trade_count = update.trade_count;
        self.buy_count = update.buy_count;
        self.sell_count = update.sell_count;
        self.high = update.high;
        self.low = update.low;
        if let Some((open, open_key)) = update.open {
            self.open = open;
            self.open_key = open_key;
        }
        if let Some((close, close_key)) = update.close {
            self.close = close;
            self.close_key = close_key;
        }
    }

    #[cfg(test)]
    fn apply(&mut self, swap: &DecodedSwap) -> CoreResult<()> {
        let tx_hash: SharedTxHash = Arc::from(swap.tx_hash.as_str());
        let update = self.prepare_apply(swap, &tx_hash)?;
        self.apply_update(update);
        Ok(())
    }

    fn merge_bucket(&mut self, other: &BucketState) -> CoreResult<()> {
        let quote_units_sum = self
            .quote_units_sum
            .checked_add(other.quote_units_sum)
            .ok_or_else(|| CoreError::overflow("quote units sum overflow"))?;
        let base_units_sum = self
            .base_units_sum
            .checked_add(other.base_units_sum)
            .ok_or_else(|| CoreError::overflow("base units sum overflow"))?;
        let trade_count = self
            .trade_count
            .checked_add(other.trade_count)
            .ok_or_else(|| CoreError::overflow("trade count overflow"))?;
        let buy_count = self
            .buy_count
            .checked_add(other.buy_count)
            .ok_or_else(|| CoreError::overflow("buy count overflow"))?;
        let sell_count = self
            .sell_count
            .checked_add(other.sell_count)
            .ok_or_else(|| CoreError::overflow("sell count overflow"))?;
        let high = self.high.max(other.high);
        let low = self.low.min(other.low);
        let open_update = if (
            other.open_key.utime,
            other.open_key.lt,
            other.open_key.tx_hash.as_ref(),
        ) < (
            self.open_key.utime,
            self.open_key.lt,
            self.open_key.tx_hash.as_ref(),
        ) {
            Some((other.open, other.open_key.clone()))
        } else {
            None
        };
        let close_update = if (
            other.close_key.utime,
            other.close_key.lt,
            other.close_key.tx_hash.as_ref(),
        ) > (
            self.close_key.utime,
            self.close_key.lt,
            self.close_key.tx_hash.as_ref(),
        ) {
            Some((other.close, other.close_key.clone()))
        } else {
            None
        };
        self.quote_units_sum = quote_units_sum;
        self.base_units_sum = base_units_sum;
        self.trade_count = trade_count;
        self.buy_count = buy_count;
        self.sell_count = sell_count;
        self.high = high;
        self.low = low;
        if let Some((open, open_key)) = open_update {
            self.open = open;
            self.open_key = open_key;
        }
        if let Some((close, close_key)) = close_update {
            self.close = close;
            self.close_key = close_key;
        }
        Ok(())
    }

    fn to_saved(&self) -> SavedBucket {
        SavedBucket {
            open_time: self.open_time,
            open: self.open,
            high: self.high,
            low: self.low,
            close: self.close,
            quote_units_sum: self.quote_units_sum,
            base_units_sum: self.base_units_sum,
            trade_count: self.trade_count,
            buy_count: self.buy_count,
            sell_count: self.sell_count,
            open_utime: self.open_key.utime,
            open_lt: self.open_key.lt,
            open_tx_hash: self.open_key.tx_hash.to_string(),
            close_utime: self.close_key.utime,
            close_lt: self.close_key.lt,
            close_tx_hash: self.close_key.tx_hash.to_string(),
            seeded: self.seeded,
        }
    }
}

#[derive(Clone, Debug)]
struct RollupState {
    open_time: u64,
    open: f64,
    high: f64,
    low: f64,
    close: f64,
    quote_units_sum: u128,
    base_units_sum: u128,
    trade_count: u64,
    buy_count: u64,
    sell_count: u64,
}

impl RollupState {
    fn from_bucket(bucket: &BucketState, open_time: u64) -> Self {
        Self {
            open_time,
            open: bucket.open,
            high: bucket.high,
            low: bucket.low,
            close: bucket.close,
            quote_units_sum: bucket.quote_units_sum,
            base_units_sum: bucket.base_units_sum,
            trade_count: bucket.trade_count,
            buy_count: bucket.buy_count,
            sell_count: bucket.sell_count,
        }
    }

    fn merge_bucket(&mut self, bucket: &BucketState) -> CoreResult<()> {
        self.high = self.high.max(bucket.high);
        self.low = self.low.min(bucket.low);
        // Buckets are visited in ascending open_time order, so the last
        // candle merged in the bucket determines the rollup close.
        self.close = bucket.close;
        self.quote_units_sum = self
            .quote_units_sum
            .checked_add(bucket.quote_units_sum)
            .ok_or_else(|| CoreError::overflow("rollup quote units overflow"))?;
        self.base_units_sum = self
            .base_units_sum
            .checked_add(bucket.base_units_sum)
            .ok_or_else(|| CoreError::overflow("rollup base units overflow"))?;
        self.trade_count = self
            .trade_count
            .checked_add(bucket.trade_count)
            .ok_or_else(|| CoreError::overflow("rollup trade count overflow"))?;
        self.buy_count = self
            .buy_count
            .checked_add(bucket.buy_count)
            .ok_or_else(|| CoreError::overflow("rollup buy count overflow"))?;
        self.sell_count = self
            .sell_count
            .checked_add(bucket.sell_count)
            .ok_or_else(|| CoreError::overflow("rollup sell count overflow"))?;
        Ok(())
    }

    fn merge_rollup(&mut self, other: &RollupState) -> CoreResult<()> {
        self.high = self.high.max(other.high);
        self.low = self.low.min(other.low);
        // Rollups are visited in ascending open_time order, so the last
        // bucket merged determines the rollup close.
        self.close = other.close;
        self.quote_units_sum = self
            .quote_units_sum
            .checked_add(other.quote_units_sum)
            .ok_or_else(|| CoreError::overflow("rollup quote units overflow"))?;
        self.base_units_sum = self
            .base_units_sum
            .checked_add(other.base_units_sum)
            .ok_or_else(|| CoreError::overflow("rollup base units overflow"))?;
        self.trade_count = self
            .trade_count
            .checked_add(other.trade_count)
            .ok_or_else(|| CoreError::overflow("rollup trade count overflow"))?;
        self.buy_count = self
            .buy_count
            .checked_add(other.buy_count)
            .ok_or_else(|| CoreError::overflow("rollup buy count overflow"))?;
        self.sell_count = self
            .sell_count
            .checked_add(other.sell_count)
            .ok_or_else(|| CoreError::overflow("rollup sell count overflow"))?;
        Ok(())
    }

    fn into_candle(self, market: &OhlcvPoolConfig) -> Candle {
        Candle {
            open_time: self.open_time,
            open: self.open,
            high: self.high,
            low: self.low,
            close: self.close,
            volume_quote: market.quote_units_to_f64(self.quote_units_sum),
            volume_base: market.base_units_to_f64(self.base_units_sum),
            trade_count: self.trade_count,
            buy_count: self.buy_count,
            sell_count: self.sell_count,
        }
    }
}

/// Apply carry-forward `prev_close` across a sparse, ascending candle series:
/// the first candle keeps its own first-trade `open`, and every subsequent
/// non-empty candle sets `open = prev_close`, `high = high.max(open)`, and
/// `low = low.min(open)`. Zero-trade intervals are never synthesized.
fn apply_carry_forward(candles: &mut [Candle]) {
    let mut prev_close: Option<f64> = None;
    for candle in candles.iter_mut() {
        if let Some(prev) = prev_close {
            candle.open = prev;
            candle.high = candle.high.max(prev);
            candle.low = candle.low.min(prev);
        }
        prev_close = Some(candle.close);
    }
}

fn rollup_buckets(
    buckets: &BTreeMap<u64, BucketState>,
    timeframe: Timeframe,
) -> Vec<RollupState> {
    let mut out: Vec<RollupState> = Vec::new();
    for bucket in buckets.values() {
        let group_start = timeframe.bucket_start(bucket.open_time);
        if let Some(acc) = out.last_mut() {
            if acc.open_time == group_start {
                if acc.merge_bucket(bucket).is_err() {
                    acc.high = acc.high.max(bucket.high);
                    acc.low = acc.low.min(bucket.low);
                    acc.close = bucket.close;
                }
                continue;
            }
        }
        out.push(RollupState::from_bucket(bucket, group_start));
    }
    out
}

fn estimate_rollup_capacity(bucket_count: usize, timeframe: Timeframe) -> usize {
    let minutes = (timeframe.seconds() / Timeframe::M1.seconds()).max(1) as usize;
    bucket_count.div_ceil(minutes)
}

fn rollup_bucket_iter_to_candles<'a>(
    buckets: impl Iterator<Item = &'a BucketState>,
    timeframe: Timeframe,
    market: &OhlcvPoolConfig,
    capacity: usize,
) -> Vec<Candle> {
    let mut out: Vec<Candle> = Vec::with_capacity(capacity);
    let mut current: Option<RollupState> = None;
    for bucket in buckets {
        let group_start = timeframe.bucket_start(bucket.open_time);
        if let Some(acc) = current.as_mut() {
            if acc.open_time == group_start {
                if acc.merge_bucket(bucket).is_err() {
                    acc.high = acc.high.max(bucket.high);
                    acc.low = acc.low.min(bucket.low);
                    acc.close = bucket.close;
                }
                continue;
            }
        }
        if let Some(done) = current.take() {
            out.push(done.into_candle(market));
        }
        current = Some(RollupState::from_bucket(bucket, group_start));
    }
    if let Some(done) = current {
        out.push(done.into_candle(market));
    }
    out
}

fn rollup_states_to_candles(
    states: &[RollupState],
    timeframe: Timeframe,
    market: &OhlcvPoolConfig,
    capacity: usize,
) -> Vec<Candle> {
    let mut out: Vec<Candle> = Vec::with_capacity(capacity);
    let mut current: Option<RollupState> = None;
    for state in states {
        let group_start = timeframe.bucket_start(state.open_time);
        if let Some(acc) = current.as_mut() {
            if acc.open_time == group_start {
                if acc.merge_rollup(state).is_err() {
                    acc.high = acc.high.max(state.high);
                    acc.low = acc.low.min(state.low);
                    acc.close = state.close;
                }
                continue;
            }
        }
        if let Some(done) = current.take() {
            out.push(done.into_candle(market));
        }
        let mut next = state.clone();
        next.open_time = group_start;
        current = Some(next);
    }
    if let Some(done) = current {
        out.push(done.into_candle(market));
    }
    out
}

enum TierSlot<'a> {
    Skip,
    Vacant(VacantEntry<'a, u64, BucketState>),
    Replace(OccupiedEntry<'a, u64, BucketState>),
    Update(OccupiedEntry<'a, u64, BucketState>, BucketUpdate),
}

fn occupied_swap_slot<'a>(
    occupied: OccupiedEntry<'a, u64, BucketState>,
    swap: &DecodedSwap,
    tx_hash: &SharedTxHash,
    replace_seeded: bool,
) -> CoreResult<TierSlot<'a>> {
    if replace_seeded && occupied.get().seeded {
        Ok(TierSlot::Replace(occupied))
    } else {
        let update = occupied.get().prepare_apply(swap, tx_hash)?;
        Ok(TierSlot::Update(occupied, update))
    }
}

/// Validate one tier and hold its BTreeMap entry so commit reuses the same
/// lookup. All overflow checks run before any tier is mutated, preserving
/// atomic multi-tier ingestion.
fn locate_swap_slot<'a>(
    map: &'a mut BTreeMap<u64, BucketState>,
    max_len: usize,
    oldest: Option<u64>,
    open_time: u64,
    swap: &DecodedSwap,
    tx_hash: &SharedTxHash,
    replace_seeded: bool,
) -> CoreResult<TierSlot<'a>> {
    if map.len() >= max_len && oldest.is_some_and(|oldest| open_time < oldest) {
        return Ok(TierSlot::Skip);
    }
    match map.entry(open_time) {
        BTreeEntry::Occupied(occupied) => {
            occupied_swap_slot(occupied, swap, tx_hash, replace_seeded)
        }
        BTreeEntry::Vacant(vacant) => Ok(TierSlot::Vacant(vacant)),
    }
}

/// Returns `(touched, inserted_new_key)`; `touched` preserves the original
/// dedup-recording semantics for updates, replacements and inserts.
fn commit_swap_slot(
    slot: TierSlot<'_>,
    open_time: u64,
    swap: &DecodedSwap,
    tx_hash: &SharedTxHash,
) -> (bool, bool) {
    match slot {
        TierSlot::Skip => (false, false),
        TierSlot::Vacant(vacant) => {
            vacant.insert(BucketState::new(swap, open_time, tx_hash));
            (true, true)
        }
        TierSlot::Replace(mut occupied) => {
            *occupied.get_mut() = BucketState::new(swap, open_time, tx_hash);
            (true, false)
        }
        TierSlot::Update(mut occupied, update) => {
            occupied.get_mut().apply_update(update);
            (true, false)
        }
    }
}

fn human_volume_to_units(value: f64, scale: u128) -> u128 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    let units = (value * scale as f64).round();
    if !units.is_finite() || units <= 0.0 {
        return 0;
    }
    if units >= u128::MAX as f64 {
        u128::MAX
    } else {
        units as u128
    }
}

fn parse_saved_buckets(
    raw: Vec<SavedBucket>,
    step_seconds: u64,
    label: &str,
) -> CoreResult<BTreeMap<u64, BucketState>> {
    let mut map = BTreeMap::new();
    for b in raw {
        if b.open_time == 0 || b.open_time % step_seconds != 0 {
            return Err(CoreError::invalid(format!(
                "checkpoint {label} bucket open_time invalid"
            )));
        }
        if !b.open.is_finite()
            || !b.high.is_finite()
            || !b.low.is_finite()
            || !b.close.is_finite()
            || b.open <= 0.0
            || b.high <= 0.0
            || b.low <= 0.0
            || b.close <= 0.0
        {
            return Err(CoreError::invalid(format!(
                "checkpoint {label} bucket has invalid OHLC"
            )));
        }
        if b.low > b.open || b.low > b.close || b.high < b.open || b.high < b.close {
            return Err(CoreError::invalid(format!(
                "checkpoint {label} bucket OHLC inconsistent"
            )));
        }
        if b.buy_count.checked_add(b.sell_count) != Some(b.trade_count) {
            return Err(CoreError::invalid(format!(
                "checkpoint {label} bucket counts inconsistent"
            )));
        }
        if b.open_tx_hash.trim().is_empty() || b.close_tx_hash.trim().is_empty() {
            return Err(CoreError::invalid(format!(
                "checkpoint {label} bucket missing order hashes"
            )));
        }
        if (b.open_utime / step_seconds) * step_seconds != b.open_time
            || (b.close_utime / step_seconds) * step_seconds != b.open_time
        {
            return Err(CoreError::invalid(format!(
                "checkpoint {label} bucket order utime outside bucket"
            )));
        }
        if (b.open_utime, b.open_lt, b.open_tx_hash.as_str())
            > (b.close_utime, b.close_lt, b.close_tx_hash.as_str())
        {
            return Err(CoreError::invalid(format!(
                "checkpoint {label} bucket open order after close order"
            )));
        }
        let state = BucketState {
            open_time: b.open_time,
            open: b.open,
            high: b.high,
            low: b.low,
            close: b.close,
            quote_units_sum: b.quote_units_sum,
            base_units_sum: b.base_units_sum,
            trade_count: b.trade_count,
            buy_count: b.buy_count,
            sell_count: b.sell_count,
            open_key: OrderKey {
                utime: b.open_utime,
                lt: b.open_lt,
                tx_hash: Arc::from(b.open_tx_hash),
            },
            close_key: OrderKey {
                utime: b.close_utime,
                lt: b.close_lt,
                tx_hash: Arc::from(b.close_tx_hash),
            },
            seeded: b.seeded,
        };
        if map.insert(b.open_time, state).is_some() {
            return Err(CoreError::invalid(format!(
                "checkpoint has duplicate {label} bucket"
            )));
        }
    }
    Ok(map)
}

fn rebuild_horizon_from_m1(
    buckets: &BTreeMap<u64, BucketState>,
    timeframe: Timeframe,
) -> BTreeMap<u64, BucketState> {
    let mut horizon: BTreeMap<u64, BucketState> = BTreeMap::new();
    for bucket in buckets.values() {
        let group_start = timeframe.bucket_start(bucket.open_time);
        if let Some(existing) = horizon.get_mut(&group_start) {
            let _ = existing.merge_bucket(bucket);
        } else {
            let mut next = bucket.clone();
            next.open_time = group_start;
            horizon.insert(group_start, next);
        }
    }
    horizon
}

/// Owned serializable snapshot of an aggregator's checkpoint state, taken
/// while holding the markets read lock and written later off-lock.
pub struct OhlcvCheckpointSnapshot {
    checkpoint: CheckpointFile,
}

impl OhlcvCheckpointSnapshot {
    /// Atomically persist this snapshot using the same on-disk JSON schema
    /// and bounded atomic writer as [`OhlcvAggregator::save_checkpoint`].
    pub fn write_to_path(&self, path: &Path) -> CoreResult<()> {
        write_checkpoint_atomic(path, &self.checkpoint)
    }
}

/// Per-market OHLCV aggregator.
#[derive(Clone, Debug)]
pub struct OhlcvAggregator {
    market: OhlcvPoolConfig,
    max_candles: usize,
    max_hourly_candles: usize,
    max_daily_candles: usize,
    buckets: BTreeMap<u64, BucketState>,
    /// Cached minimum 1m bucket key (kept in sync with `buckets`).
    oldest_bucket: Option<u64>,
    /// Compact rolled-up long-horizon `1h` retention tier (default 30 days).
    hourly_horizon: BTreeMap<u64, BucketState>,
    /// Cached minimum 1h horizon bucket key.
    oldest_hourly_bucket: Option<u64>,
    /// Compact rolled-up long-horizon `1d` retention tier (default 1 year).
    daily_horizon: BTreeMap<u64, BucketState>,
    /// Cached minimum 1d horizon bucket key.
    oldest_daily_bucket: Option<u64>,
    /// `(lt, tx_hash) -> utime` for idempotent ingestion of overlapping sync
    /// windows. Retained while the swap can still affect any retained tier
    /// (`1m`, `1h` or `1d`) up to [`MAX_SEEN_SWAPS`] entries so re-fetch/
    /// backfill of recent swaps never double-counts long-horizon volume/trade
    /// counts after `1m` eviction, while serialized checkpoints stay bounded.
    seen: HashMap<(u64, SharedTxHash), u64>,
    /// `(utime, lt, tx_hash)` ordered view of `seen` for deterministic
    /// oldest-first eviction at [`MAX_SEEN_SWAPS`].
    seen_order: BTreeSet<(u64, u64, SharedTxHash)>,
    /// Persisted incremental sync cursor (highest observed transaction lt).
    last_seen_lt: Option<u64>,
    /// Persisted historical backfill cursor (`before_lt` for next older page).
    backfill_before_lt: Option<u64>,
    /// Persisted ADNL `(lt, hash)` backfill cursor hash (lowercase 64-hex);
    /// `None` for legacy HTTP-only cursors.
    backfill_before_hash: Option<String>,
    /// Legacy HTTP `before_lt` bound still being skipped while migrating to an
    /// ADNL `(lt, hash)` backfill cursor.
    backfill_legacy_skip_lt: Option<u64>,
    /// Whether historical backfill has reached the beginning of pool history.
    backfill_complete: bool,
}

impl OhlcvAggregator {
    /// Create an aggregator with [`DEFAULT_MAX_CANDLES`] (7d `1m`),
    /// [`DEFAULT_MAX_HOURLY_CANDLES`] (30d `1h`), and
    /// [`DEFAULT_MAX_DAILY_CANDLES`] (1y `1d`) retention.
    pub fn new(market: OhlcvPoolConfig) -> Self {
        Self::with_retention(
            market,
            DEFAULT_MAX_CANDLES,
            DEFAULT_MAX_HOURLY_CANDLES,
            DEFAULT_MAX_DAILY_CANDLES,
        )
    }

    /// Create an aggregator with a bounded 1m candle retention window and
    /// default long-horizon `1h`/`1d` retention windows. Values below 1 are
    /// clamped to 1 and values above [`MAX_RETENTION_CANDLES`] are clamped to
    /// that hard bound.
    pub fn with_max_candles(market: OhlcvPoolConfig, max_candles: usize) -> Self {
        Self::with_retention(
            market,
            max_candles,
            DEFAULT_MAX_HOURLY_CANDLES,
            DEFAULT_MAX_DAILY_CANDLES,
        )
    }

    /// Create an aggregator with explicit bounded retention windows for the
    /// `1m` ring, `1h` long-horizon tier, and `1d` long-horizon tier.
    pub fn with_retention(
        market: OhlcvPoolConfig,
        max_candles: usize,
        max_hourly_candles: usize,
        max_daily_candles: usize,
    ) -> Self {
        Self {
            market,
            max_candles: max_candles.clamp(1, MAX_RETENTION_CANDLES),
            max_hourly_candles: max_hourly_candles.clamp(1, MAX_RETENTION_HOURLY_CANDLES),
            max_daily_candles: max_daily_candles.clamp(1, MAX_RETENTION_DAILY_CANDLES),
            buckets: BTreeMap::new(),
            oldest_bucket: None,
            hourly_horizon: BTreeMap::new(),
            oldest_hourly_bucket: None,
            daily_horizon: BTreeMap::new(),
            oldest_daily_bucket: None,
            seen: HashMap::new(),
            seen_order: BTreeSet::new(),
            last_seen_lt: None,
            backfill_before_lt: None,
            backfill_before_hash: None,
            backfill_legacy_skip_lt: None,
            backfill_complete: false,
        }
    }

    pub fn market(&self) -> &OhlcvPoolConfig {
        &self.market
    }

    pub fn max_candles(&self) -> usize {
        self.max_candles
    }

    pub fn max_hourly_candles(&self) -> usize {
        self.max_hourly_candles
    }

    pub fn max_daily_candles(&self) -> usize {
        self.max_daily_candles
    }

    pub fn candle_count(&self) -> usize {
        self.buckets.len()
    }

    pub fn hourly_horizon_count(&self) -> usize {
        self.hourly_horizon.len()
    }

    pub fn daily_horizon_count(&self) -> usize {
        self.daily_horizon.len()
    }

    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }

    pub fn earliest_open_time(&self) -> Option<u64> {
        self.oldest_bucket
    }

    pub fn latest_open_time(&self) -> Option<u64> {
        self.buckets.keys().next_back().copied()
    }

    pub fn last_seen_lt(&self) -> Option<u64> {
        self.last_seen_lt
    }

    pub fn set_last_seen_lt(&mut self, lt: Option<u64>) {
        self.last_seen_lt = lt;
    }

    /// Advance `last_seen_lt` monotonically (never moves backwards).
    pub fn advance_last_seen_lt(&mut self, lt: u64) {
        if lt > 0 {
            self.last_seen_lt = Some(self.last_seen_lt.map_or(lt, |cur| cur.max(lt)));
        }
    }

    pub fn backfill_before_lt(&self) -> Option<u64> {
        self.backfill_before_lt
    }

    pub fn set_backfill_before_lt(&mut self, lt: Option<u64>) {
        self.backfill_before_lt = lt;
        self.backfill_before_hash = None;
        self.backfill_legacy_skip_lt = None;
    }

    pub fn backfill_before_hash(&self) -> Option<&str> {
        self.backfill_before_hash.as_deref()
    }

    pub fn backfill_legacy_skip_lt(&self) -> Option<u64> {
        self.backfill_legacy_skip_lt
    }

    /// Set or clear the persisted legacy HTTP `before_lt` skip bound while
    /// migrating to an ADNL `(lt, hash)` cursor. Values must be in
    /// `1..=i64::MAX` and require an existing non-zero `backfill_before_lt`
    /// plus `backfill_before_hash`.
    pub fn set_backfill_legacy_skip_lt(&mut self, lt: Option<u64>) -> CoreResult<()> {
        if let Some(value) = lt {
            if value == 0 || value > i64::MAX as u64 {
                return Err(CoreError::invalid(format!(
                    "backfill_legacy_skip_lt must be in 1..={}, got {value}",
                    i64::MAX
                )));
            }
            if !self.backfill_before_lt.is_some_and(|lt| lt != 0)
                || self.backfill_before_hash.is_none()
            {
                return Err(CoreError::invalid(
                    "backfill_legacy_skip_lt requires a non-zero backfill_before_lt and backfill_before_hash",
                ));
            }
        }
        self.backfill_legacy_skip_lt = lt;
        Ok(())
    }

    /// Atomically replace the ADNL/legacy backfill cursor triple. All
    /// invariants are validated before any field is mutated so malformed
    /// hashes/cursors leave existing cursor state untouched.
    pub fn set_backfill_cursor(
        &mut self,
        lt: Option<u64>,
        hash: Option<String>,
        legacy_skip_lt: Option<u64>,
    ) -> CoreResult<()> {
        if let Some(value) = lt.filter(|value| *value > i64::MAX as u64) {
            return Err(CoreError::invalid(format!(
                "backfill_before_lt must be <= {}, got {value}",
                i64::MAX
            )));
        }
        let normalized_hash = match hash {
            Some(raw) => {
                if !lt.is_some_and(|value| value != 0) {
                    return Err(CoreError::invalid(
                        "backfill_before_hash requires a non-zero backfill_before_lt",
                    ));
                }
                Some(normalize_backfill_hash(&raw)?)
            }
            None => None,
        };
        if let Some(skip) = legacy_skip_lt {
            if skip == 0 || skip > i64::MAX as u64 {
                return Err(CoreError::invalid(format!(
                    "backfill_legacy_skip_lt must be in 1..={}, got {skip}",
                    i64::MAX
                )));
            }
            if !lt.is_some_and(|value| value != 0) {
                return Err(CoreError::invalid(
                    "backfill_legacy_skip_lt requires a non-zero backfill_before_lt",
                ));
            }
            if normalized_hash.is_none() {
                return Err(CoreError::invalid(
                    "backfill_legacy_skip_lt requires backfill_before_hash",
                ));
            }
        }
        self.backfill_before_lt = lt;
        self.backfill_before_hash = normalized_hash;
        self.backfill_legacy_skip_lt = legacy_skip_lt;
        Ok(())
    }

    /// Set or clear the ADNL `(lt, hash)` backfill cursor hash. A `Some` hash
    /// must be exactly 64 ASCII hex characters, is normalized to lowercase, and
    /// requires a non-zero `backfill_before_lt`; malformed or inconsistent
    /// updates are rejected without mutating state. Clearing the hash also
    /// clears `backfill_legacy_skip_lt`.
    pub fn set_backfill_before_hash(&mut self, hash: Option<String>) -> CoreResult<()> {
        match hash {
            Some(raw) => {
                if !self.backfill_before_lt.is_some_and(|value| value != 0) {
                    return Err(CoreError::invalid(
                        "backfill_before_hash requires a non-zero backfill_before_lt",
                    ));
                }
                let normalized = normalize_backfill_hash(&raw)?;
                self.backfill_before_hash = Some(normalized);
            }
            None => {
                self.backfill_before_hash = None;
                self.backfill_legacy_skip_lt = None;
            }
        }
        Ok(())
    }

    pub fn backfill_complete(&self) -> bool {
        self.backfill_complete
    }

    pub fn set_backfill_complete(&mut self, complete: bool) {
        self.backfill_complete = complete;
    }

    /// Idempotently ingest one validated swap.
    ///
    /// Duplicate `(lt, tx_hash)` swaps within the retained `1m` window return
    /// [`IngestOutcome::Duplicate`] without touching candle volume.
    /// Out-of-order swaps update `open` and `close` using strict
    /// `(utime, lt, tx_hash)` ordering, so ingesting paginated pages backwards
    /// produces bit-identical candles.
    pub fn ingest_swap(&mut self, swap: &DecodedSwap) -> CoreResult<IngestOutcome> {
        if swap.market_id != self.market.market_id {
            return Err(CoreError::invalid(format!(
                "swap market {} does not match aggregator market {}",
                swap.market_id, self.market.market_id
            )));
        }
        if swap.utime == 0 || swap.lt == 0 {
            return Err(CoreError::invalid("swap utime/lt must be non-zero"));
        }
        if swap.tx_hash.trim().is_empty() {
            return Err(CoreError::invalid("swap tx_hash must be non-empty"));
        }
        if swap.base_units == 0 || swap.quote_units == 0 {
            return Err(CoreError::invalid("swap amounts must be non-zero"));
        }
        if !swap.price.is_finite()
            || swap.price <= 0.0
            || !swap.volume_quote.is_finite()
            || swap.volume_quote <= 0.0
        {
            return Err(CoreError::invalid(
                "swap price and volume_quote must be finite and positive",
            ));
        }
        let tx_hash: SharedTxHash = Arc::from(swap.tx_hash.as_str());
        let seen_key = (swap.lt, Arc::clone(&tx_hash));
        if self.seen.contains_key(&seen_key) {
            return Ok(IngestOutcome::Duplicate);
        }
        let m1_open = Timeframe::M1.bucket_start(swap.utime);
        let h1_open = Timeframe::H1.bucket_start(swap.utime);
        let d1_open = Timeframe::D1.bucket_start(swap.utime);

        // A12: validate every tier before mutating any of them or recording
        // `seen`; overflow must leave zero partial mutation.
        let max_candles = self.max_candles;
        let max_hourly_candles = self.max_hourly_candles;
        let max_daily_candles = self.max_daily_candles;
        let oldest_bucket = self.oldest_bucket;
        let oldest_hourly_bucket = self.oldest_hourly_bucket;
        let oldest_daily_bucket = self.oldest_daily_bucket;
        let buckets = &mut self.buckets;
        let hourly = &mut self.hourly_horizon;
        let daily = &mut self.daily_horizon;
        let m1_slot = locate_swap_slot(
            buckets,
            max_candles,
            oldest_bucket,
            m1_open,
            swap,
            &tx_hash,
            false,
        )?;
        let h1_slot = locate_swap_slot(
            hourly,
            max_hourly_candles,
            oldest_hourly_bucket,
            h1_open,
            swap,
            &tx_hash,
            true,
        )?;
        let d1_slot = locate_swap_slot(
            daily,
            max_daily_candles,
            oldest_daily_bucket,
            d1_open,
            swap,
            &tx_hash,
            true,
        )?;
        let (inserted_m1, new_m1) = commit_swap_slot(m1_slot, m1_open, swap, &tx_hash);
        let (inserted_h1, new_h1) = commit_swap_slot(h1_slot, h1_open, swap, &tx_hash);
        let (inserted_d1, new_d1) = commit_swap_slot(d1_slot, d1_open, swap, &tx_hash);
        if new_m1 {
            self.oldest_bucket = Some(self.oldest_bucket.map_or(m1_open, |o| o.min(m1_open)));
        }
        if new_h1 {
            self.oldest_hourly_bucket =
                Some(self.oldest_hourly_bucket.map_or(h1_open, |o| o.min(h1_open)));
        }
        if new_d1 {
            self.oldest_daily_bucket =
                Some(self.oldest_daily_bucket.map_or(d1_open, |o| o.min(d1_open)));
        }
        // L2: record every accepted horizon swap in dedup tracking, not only
        // swaps that inserted into the (possibly overflowing) 1m ring.
        if inserted_m1 || inserted_h1 || inserted_d1 {
            self.seen.insert(seen_key, swap.utime);
            self.seen_order
                .insert((swap.utime, swap.lt, Arc::clone(&tx_hash)));
        }
        self.enforce_retention(false);
        Ok(IngestOutcome::Inserted)
    }

    /// Seeds one externally sourced historical `1h` or `1d` candle into the
    /// compact long-horizon tier. Returns `true` only when a new bucket was
    /// inserted: an existing bucket at the same timestamp (including any live
    /// on-chain STON.fi bucket) is never overwritten. Later live swaps replace
    /// seeded buckets wholesale instead of merging with them.
    pub fn seed_historical_candle(&mut self, tf: Timeframe, candle: Candle) -> bool {
        if tf != Timeframe::H1 && tf != Timeframe::D1 {
            return false;
        }
        if candle.open_time == 0
            || !candle.open.is_finite()
            || !candle.high.is_finite()
            || !candle.low.is_finite()
            || !candle.close.is_finite()
            || !candle.volume_quote.is_finite()
            || !candle.volume_base.is_finite()
            || candle.open <= 0.0
            || candle.high <= 0.0
            || candle.low <= 0.0
            || candle.close <= 0.0
            || candle.volume_quote < 0.0
            || candle.volume_base < 0.0
            || candle.low > candle.open
            || candle.low > candle.close
            || candle.high < candle.open
            || candle.high < candle.close
            || candle.high < candle.low
        {
            return false;
        }
        let bucket_start = tf.bucket_start(candle.open_time);
        if bucket_start == 0 {
            return false;
        }
        let quote_units_sum = human_volume_to_units(candle.volume_quote, self.market.quote_scale());
        let base_units_sum = human_volume_to_units(candle.volume_base, self.market.base_scale());
        let trade_count = candle.trade_count;
        let buy_count = candle.buy_count.min(trade_count);
        let sell_count = trade_count.saturating_sub(buy_count);
        let order_key = OrderKey {
            utime: bucket_start,
            lt: 0,
            tx_hash: Arc::from("historical-seed"),
        };
        let state = BucketState {
            open_time: bucket_start,
            open: candle.open,
            high: candle.high,
            low: candle.low,
            close: candle.close,
            quote_units_sum,
            base_units_sum,
            trade_count,
            buy_count,
            sell_count,
            open_key: order_key.clone(),
            close_key: order_key,
            seeded: true,
        };
        let inserted = match tf {
            Timeframe::H1 => {
                let max_len = self.max_hourly_candles;
                let map = &mut self.hourly_horizon;
                if map.contains_key(&bucket_start)
                    || (map.len() >= max_len
                        && map
                            .keys()
                            .next()
                            .copied()
                            .is_some_and(|oldest| bucket_start < oldest))
                {
                    false
                } else {
                    map.insert(bucket_start, state);
                    true
                }
            }
            Timeframe::D1 => {
                let max_len = self.max_daily_candles;
                let map = &mut self.daily_horizon;
                if map.contains_key(&bucket_start)
                    || (map.len() >= max_len
                        && map
                            .keys()
                            .next()
                            .copied()
                            .is_some_and(|oldest| bucket_start < oldest))
                {
                    false
                } else {
                    map.insert(bucket_start, state);
                    true
                }
            }
            _ => false,
        };
        if inserted {
            match tf {
                Timeframe::H1 => {
                    self.oldest_hourly_bucket = Some(
                        self.oldest_hourly_bucket
                            .map_or(bucket_start, |oldest| oldest.min(bucket_start)),
                    );
                }
                Timeframe::D1 => {
                    self.oldest_daily_bucket = Some(
                        self.oldest_daily_bucket
                            .map_or(bucket_start, |oldest| oldest.min(bucket_start)),
                    );
                }
                _ => {}
            }
            self.enforce_retention(false);
        }
        inserted
    }

    fn enforce_retention(&mut self, force_prune_seen: bool) {
        let mut popped = false;
        let mut popped_m1 = false;
        let mut popped_h1 = false;
        let mut popped_d1 = false;
        while self.buckets.len() > self.max_candles {
            self.buckets.pop_first();
            popped = true;
            popped_m1 = true;
        }
        if popped_m1 {
            self.oldest_bucket = self.buckets.keys().next().copied();
        }
        while self.hourly_horizon.len() > self.max_hourly_candles {
            self.hourly_horizon.pop_first();
            popped = true;
            popped_h1 = true;
        }
        if popped_h1 {
            self.oldest_hourly_bucket = self.hourly_horizon.keys().next().copied();
        }
        while self.daily_horizon.len() > self.max_daily_candles {
            self.daily_horizon.pop_first();
            popped = true;
            popped_d1 = true;
        }
        if popped_d1 {
            self.oldest_daily_bucket = self.daily_horizon.keys().next().copied();
        }
        if popped || force_prune_seen {
            self.prune_seen_for_retention();
        }
        // Hard per-market cap so a full year of high-volume swaps cannot grow
        // memory/checkpoint state without bound. Evict oldest first while
        // keeping recent swaps (and backfill dedup) intact.
        while self.seen.len() > MAX_SEEN_SWAPS {
            let Some((_, lt, tx_hash)) = self.seen_order.pop_first() else {
                break;
            };
            self.seen.remove(&(lt, tx_hash));
        }
        debug_assert_eq!(self.seen.len(), self.seen_order.len());
    }

    fn prune_seen_for_retention(&mut self) {
        // Keep dedup entries while their swap can still influence any retained
        // tier; prune only once its bucket has aged out of 1m, 1h and 1d.
        let oldest_retained = [
            self.oldest_bucket,
            self.oldest_hourly_bucket,
            self.oldest_daily_bucket,
        ]
        .into_iter()
        .flatten()
        .min();
        if let Some(oldest) = oldest_retained {
            while self
                .seen_order
                .first()
                .is_some_and(|(utime, _, _)| *utime < oldest)
            {
                let Some((_, lt, tx_hash)) = self.seen_order.pop_first() else {
                    break;
                };
                self.seen.remove(&(lt, tx_hash));
            }
        } else {
            self.seen.clear();
            self.seen_order.clear();
        }
    }

    fn visit_merged_horizon(&self, timeframe: Timeframe, mut emit: impl FnMut(RollupState)) {
        let horizon = match timeframe {
            Timeframe::H1 => &self.hourly_horizon,
            Timeframe::D1 => &self.daily_horizon,
            _ => {
                for state in rollup_buckets(&self.buckets, timeframe) {
                    emit(state);
                }
                return;
            }
        };
        let m1_rollups = rollup_buckets(&self.buckets, timeframe);
        let earliest_1m = self.oldest_bucket.unwrap_or(0);
        let mut horizon_iter = horizon.iter().peekable();
        let mut m1_iter = m1_rollups.into_iter().peekable();
        loop {
            let horizon_time = horizon_iter.peek().map(|entry| *entry.0);
            let m1_time = m1_iter.peek().map(|state| state.open_time);
            match (horizon_time, m1_time) {
                (None, None) => break,
                (Some(ht), Some(mt)) if ht < mt => {
                    if let Some((&open_time, bucket)) = horizon_iter.next() {
                        emit(RollupState::from_bucket(bucket, open_time));
                    }
                }
                (Some(ht), Some(mt)) if mt < ht => {
                    if let Some(state) = m1_iter.next() {
                        emit(state);
                    }
                }
                (Some(group_start), Some(_)) => {
                    // Current 1m rollups win for overlapping timestamps covered
                    // by the retained 1m ring. For a bucket that straddles
                    // `earliest_1m` (early minutes already aged out of 1m),
                    // keep the complete long-horizon rollup so evicted minutes
                    // are never lost.
                    let horizon_state = horizon_iter
                        .next()
                        .map(|(&open_time, bucket)| RollupState::from_bucket(bucket, open_time));
                    let m1_state = m1_iter.next();
                    let chosen = if group_start >= earliest_1m {
                        m1_state.or(horizon_state)
                    } else {
                        horizon_state.or(m1_state)
                    };
                    if let Some(state) = chosen {
                        emit(state);
                    }
                }
                (Some(_), None) => {
                    if let Some((&open_time, bucket)) = horizon_iter.next() {
                        emit(RollupState::from_bucket(bucket, open_time));
                    }
                }
                (None, Some(_)) => {
                    if let Some(state) = m1_iter.next() {
                        emit(state);
                    }
                }
            }
        }
    }

    fn merged_horizon(&self, timeframe: Timeframe) -> Vec<RollupState> {
        let mut out = Vec::new();
        self.visit_merged_horizon(timeframe, |state| out.push(state));
        out
    }

    fn merged_horizon_to_candles(&self, timeframe: Timeframe) -> Vec<Candle> {
        let mut out = Vec::new();
        self.visit_merged_horizon(timeframe, |state| {
            out.push(state.into_candle(&self.market));
        });
        out
    }

    /// Exact sparse rollup into `timeframe`, sorted by `open_time` ascending,
    /// with carry-forward `prev_close` applied. For `1h`, `4h`, and `1d`, the
    /// compact long-horizon tier is merged with current `1m` rollups so
    /// queries spanning beyond the 7d `1m` window remain complete.
    pub fn candles(&self, timeframe: Timeframe) -> Vec<Candle> {
        self.candles_since(timeframe, 0)
    }

    /// Exact sparse rollup into `timeframe` filtered to `open_time >= since`,
    /// preserving carry-forward `prev_close` from earlier non-empty buckets.
    pub fn candles_since(&self, timeframe: Timeframe, since: u64) -> Vec<Candle> {
        let mut out = match timeframe {
            Timeframe::M1 | Timeframe::M5 | Timeframe::M15 | Timeframe::M30 => {
                rollup_bucket_iter_to_candles(
                    self.buckets.values(),
                    timeframe,
                    &self.market,
                    estimate_rollup_capacity(self.buckets.len(), timeframe),
                )
            }
            Timeframe::H1 | Timeframe::D1 => self.merged_horizon_to_candles(timeframe),
            Timeframe::H4 => {
                let effective_h1 = self.merged_horizon(Timeframe::H1);
                rollup_states_to_candles(
                    &effective_h1,
                    Timeframe::H4,
                    &self.market,
                    estimate_rollup_capacity(effective_h1.len(), Timeframe::H4),
                )
            }
        };
        apply_carry_forward(&mut out);
        if since > 0 {
            out.retain(|c| c.open_time >= since);
        }
        out
    }

    /// Exact last `limit` candles for `timeframe` with carry-forward
    /// `prev_close` preserved from the candle immediately before the tail.
    pub fn candles_tail(&self, timeframe: Timeframe, limit: usize) -> Vec<Candle> {
        if limit == 0 {
            return Vec::new();
        }
        let mut out = match timeframe {
            Timeframe::M1 => {
                let mut recent: Vec<&BucketState> = self
                    .buckets
                    .values()
                    .rev()
                    .take(limit.saturating_add(1))
                    .collect();
                recent.reverse();
                let capacity = recent.len();
                rollup_bucket_iter_to_candles(
                    recent.into_iter(),
                    Timeframe::M1,
                    &self.market,
                    capacity,
                )
            }
            Timeframe::M5 | Timeframe::M15 | Timeframe::M30 => {
                let max_groups = limit.saturating_add(1);
                let mut selected: Vec<&BucketState> = Vec::new();
                let mut groups = 0usize;
                let mut current_group: Option<u64> = None;
                for bucket in self.buckets.values().rev() {
                    let group = timeframe.bucket_start(bucket.open_time);
                    if current_group != Some(group) {
                        if groups >= max_groups {
                            break;
                        }
                        groups += 1;
                        current_group = Some(group);
                    }
                    selected.push(bucket);
                }
                selected.reverse();
                let capacity = selected.len();
                rollup_bucket_iter_to_candles(
                    selected.into_iter(),
                    timeframe,
                    &self.market,
                    capacity,
                )
            }
            Timeframe::H1 | Timeframe::D1 => self.merged_horizon_to_candles(timeframe),
            Timeframe::H4 => {
                let effective_h1 = self.merged_horizon(Timeframe::H1);
                rollup_states_to_candles(
                    &effective_h1,
                    Timeframe::H4,
                    &self.market,
                    estimate_rollup_capacity(effective_h1.len(), Timeframe::H4),
                )
            }
        };
        apply_carry_forward(&mut out);
        if out.len() > limit {
            let excess = out.len() - limit;
            out.drain(..excess);
        }
        out
    }

    /// Fetch one rolled-up candle by timeframe and bucket open_time.
    pub fn candle(&self, timeframe: Timeframe, open_time: u64) -> Option<Candle> {
        let bucket_start = timeframe.bucket_start(open_time);
        self.candles(timeframe)
            .into_iter()
            .find(|c| c.open_time == bucket_start)
    }

    /// Return the `1m` bucket series as sparse candles (ascending) with
    /// carry-forward `prev_close` applied.
    pub fn base_candles(&self) -> Vec<Candle> {
        self.candles(Timeframe::M1)
    }

    fn to_checkpoint(&self) -> CheckpointFile {
        let buckets = self.buckets.values().map(BucketState::to_saved).collect();
        let hourly_buckets = self
            .hourly_horizon
            .values()
            .map(BucketState::to_saved)
            .collect();
        let daily_buckets = self
            .daily_horizon
            .values()
            .map(BucketState::to_saved)
            .collect();
        let mut seen_pairs: Vec<(u64, String, u64)> = self
            .seen
            .iter()
            .map(|((lt, hash), utime)| (*lt, hash.to_string(), *utime))
            .collect();
        seen_pairs.sort_by(|a, b| (a.0, a.1.as_str()).cmp(&(b.0, b.1.as_str())));
        let seen = seen_pairs
            .into_iter()
            .map(|(lt, tx_hash, utime)| SavedSeen { lt, tx_hash, utime })
            .collect();
        CheckpointFile {
            version: CHECKPOINT_VERSION,
            market_id: self.market.market_id,
            base_decimals: self.market.base_decimals,
            quote_decimals: self.market.quote_decimals,
            max_candles: self.max_candles,
            max_hourly_candles: self.max_hourly_candles,
            max_daily_candles: self.max_daily_candles,
            buckets,
            hourly_buckets,
            daily_buckets,
            seen,
            last_seen_lt: self.last_seen_lt,
            backfill_before_lt: self.backfill_before_lt,
            backfill_before_hash: self.backfill_before_hash.clone(),
            backfill_legacy_skip_lt: self.backfill_legacy_skip_lt,
            backfill_complete: self.backfill_complete,
        }
    }

    /// Clone the serializable checkpoint state without performing disk I/O,
    /// so callers can drop their lock before persisting on a blocking thread.
    pub fn checkpoint_snapshot(&self) -> OhlcvCheckpointSnapshot {
        OhlcvCheckpointSnapshot {
            checkpoint: self.to_checkpoint(),
        }
    }

    /// Atomically save the full aggregator state as JSON using the crate-local
    /// 64 MiB writer ([`write_checkpoint_atomic`]).
    pub fn save_checkpoint(&self, path: &Path) -> CoreResult<()> {
        self.checkpoint_snapshot().write_to_path(path)
    }

    /// Load a checkpoint saved for the same market/decimals using the
    /// crate-local 64 MiB bounded reader ([`read_checkpoint_bounded`]).
    pub fn load_checkpoint(path: &Path, market: OhlcvPoolConfig) -> CoreResult<Self> {
        let saved: CheckpointFile = read_checkpoint_bounded(path)?;
        Self::from_checkpoint(saved, market)
    }

    fn from_checkpoint(saved: CheckpointFile, market: OhlcvPoolConfig) -> CoreResult<Self> {
        if saved.version != CHECKPOINT_VERSION {
            return Err(CoreError::invalid(format!(
                "unsupported checkpoint version {}",
                saved.version
            )));
        }
        if saved.market_id != market.market_id
            || saved.base_decimals != market.base_decimals
            || saved.quote_decimals != market.quote_decimals
        {
            return Err(CoreError::invalid(format!(
                "checkpoint market/decimals ({}/{}/{}) do not match market ({}/{}/{})",
                saved.market_id,
                saved.base_decimals,
                saved.quote_decimals,
                market.market_id,
                market.base_decimals,
                market.quote_decimals
            )));
        }
        if saved.max_candles == 0 || saved.max_candles > MAX_RETENTION_CANDLES {
            return Err(CoreError::invalid(format!(
                "checkpoint max_candles {} out of range",
                saved.max_candles
            )));
        }
        if saved.max_hourly_candles == 0 || saved.max_hourly_candles > MAX_RETENTION_HOURLY_CANDLES
        {
            return Err(CoreError::invalid(format!(
                "checkpoint max_hourly_candles {} out of range",
                saved.max_hourly_candles
            )));
        }
        if saved.max_daily_candles == 0 || saved.max_daily_candles > MAX_RETENTION_DAILY_CANDLES {
            return Err(CoreError::invalid(format!(
                "checkpoint max_daily_candles {} out of range",
                saved.max_daily_candles
            )));
        }
        if saved.buckets.len() > saved.max_candles {
            return Err(CoreError::invalid(
                "checkpoint has more buckets than max_candles",
            ));
        }
        if saved.hourly_buckets.len() > saved.max_hourly_candles {
            return Err(CoreError::invalid(
                "checkpoint has more hourly_buckets than max_hourly_candles",
            ));
        }
        if saved.daily_buckets.len() > saved.max_daily_candles {
            return Err(CoreError::invalid(
                "checkpoint has more daily_buckets than max_daily_candles",
            ));
        }
        let buckets = parse_saved_buckets(saved.buckets, Timeframe::M1.seconds(), "1m")?;
        let mut hourly_horizon =
            parse_saved_buckets(saved.hourly_buckets, Timeframe::H1.seconds(), "1h")?;
        let mut daily_horizon =
            parse_saved_buckets(saved.daily_buckets, Timeframe::D1.seconds(), "1d")?;
        // Backwards compatibility with legacy checkpoints without horizon tiers.
        if hourly_horizon.is_empty() && !buckets.is_empty() {
            hourly_horizon = rebuild_horizon_from_m1(&buckets, Timeframe::H1);
        }
        if daily_horizon.is_empty() && !buckets.is_empty() {
            daily_horizon = rebuild_horizon_from_m1(&buckets, Timeframe::D1);
        }
        let mut seen = HashMap::new();
        let mut seen_order = BTreeSet::new();
        for s in saved.seen {
            if s.tx_hash.trim().is_empty() || s.lt == 0 {
                return Err(CoreError::invalid("checkpoint seen entry invalid"));
            }
            let tx_hash: SharedTxHash = Arc::from(s.tx_hash.as_str());
            if seen.contains_key(&(s.lt, Arc::clone(&tx_hash))) {
                return Err(CoreError::invalid("checkpoint has duplicate seen entry"));
            }
            seen_order.insert((s.utime, s.lt, Arc::clone(&tx_hash)));
            seen.insert((s.lt, tx_hash), s.utime);
        }
        if saved.last_seen_lt == Some(0)
            || saved.last_seen_lt.is_some_and(|lt| lt > i64::MAX as u64)
        {
            return Err(CoreError::invalid(
                "checkpoint last_seen_lt must be in 1..=i64::MAX",
            ));
        }
        if saved
            .backfill_before_lt
            .is_some_and(|lt| lt > i64::MAX as u64)
        {
            return Err(CoreError::invalid(
                "checkpoint backfill_before_lt must be <= i64::MAX",
            ));
        }
        if saved.backfill_before_hash.is_some() && saved.backfill_before_lt.is_none() {
            return Err(CoreError::invalid(
                "checkpoint backfill_before_hash requires backfill_before_lt",
            ));
        }
        if saved.backfill_before_hash.is_some() && saved.backfill_before_lt == Some(0) {
            return Err(CoreError::invalid(
                "checkpoint backfill_before_hash cannot be paired with backfill_before_lt 0",
            ));
        }
        if saved.backfill_legacy_skip_lt == Some(0)
            || saved
                .backfill_legacy_skip_lt
                .is_some_and(|lt| lt > i64::MAX as u64)
        {
            return Err(CoreError::invalid(
                "checkpoint backfill_legacy_skip_lt must be in 1..=i64::MAX",
            ));
        }
        if saved.backfill_legacy_skip_lt.is_some() && saved.backfill_before_lt.is_none() {
            return Err(CoreError::invalid(
                "checkpoint backfill_legacy_skip_lt requires backfill_before_lt",
            ));
        }
        if saved.backfill_legacy_skip_lt.is_some() && saved.backfill_before_lt == Some(0) {
            return Err(CoreError::invalid(
                "checkpoint backfill_legacy_skip_lt cannot be paired with backfill_before_lt 0",
            ));
        }
        if saved.backfill_legacy_skip_lt.is_some() && saved.backfill_before_hash.is_none() {
            return Err(CoreError::invalid(
                "checkpoint backfill_legacy_skip_lt requires backfill_before_hash",
            ));
        }
        let backfill_before_hash = saved
            .backfill_before_hash
            .map(|hash| {
                normalize_backfill_hash(&hash).map_err(|_| {
                    CoreError::invalid(
                        "checkpoint backfill_before_hash must be exactly 64 ASCII hex characters",
                    )
                })
            })
            .transpose()?;
        let oldest_bucket = buckets.keys().next().copied();
        let oldest_hourly_bucket = hourly_horizon.keys().next().copied();
        let oldest_daily_bucket = daily_horizon.keys().next().copied();
        let mut agg = Self {
            market,
            max_candles: saved.max_candles,
            max_hourly_candles: saved.max_hourly_candles,
            max_daily_candles: saved.max_daily_candles,
            buckets,
            oldest_bucket,
            hourly_horizon,
            oldest_hourly_bucket,
            daily_horizon,
            oldest_daily_bucket,
            seen,
            seen_order,
            last_seen_lt: saved.last_seen_lt,
            backfill_before_lt: saved.backfill_before_lt,
            backfill_before_hash,
            backfill_legacy_skip_lt: saved.backfill_legacy_skip_lt,
            backfill_complete: saved.backfill_complete,
        };
        agg.enforce_retention(true);
        Ok(agg)
    }
}

#[derive(Serialize, Deserialize)]
struct CheckpointFile {
    version: u32,
    market_id: u8,
    base_decimals: u8,
    quote_decimals: u8,
    max_candles: usize,
    #[serde(default = "default_max_hourly_candles")]
    max_hourly_candles: usize,
    #[serde(default = "default_max_daily_candles")]
    max_daily_candles: usize,
    buckets: Vec<SavedBucket>,
    #[serde(default)]
    hourly_buckets: Vec<SavedBucket>,
    #[serde(default)]
    daily_buckets: Vec<SavedBucket>,
    seen: Vec<SavedSeen>,
    #[serde(default)]
    last_seen_lt: Option<u64>,
    #[serde(default)]
    backfill_before_lt: Option<u64>,
    #[serde(default)]
    backfill_before_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backfill_legacy_skip_lt: Option<u64>,
    #[serde(default)]
    backfill_complete: bool,
}

#[derive(Serialize, Deserialize)]
struct SavedBucket {
    open_time: u64,
    open: f64,
    high: f64,
    low: f64,
    close: f64,
    #[serde(with = "aegis_core::checkpoint::u128_serde")]
    quote_units_sum: u128,
    #[serde(with = "aegis_core::checkpoint::u128_serde")]
    base_units_sum: u128,
    trade_count: u64,
    buy_count: u64,
    sell_count: u64,
    open_utime: u64,
    open_lt: u64,
    open_tx_hash: String,
    close_utime: u64,
    close_lt: u64,
    close_tx_hash: String,
    #[serde(default)]
    seeded: bool,
}

#[derive(Serialize, Deserialize)]
struct SavedSeen {
    lt: u64,
    tx_hash: String,
    utime: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pools::pool_by_market_id;
    use tempfile::tempdir;

    fn market0() -> OhlcvPoolConfig {
        pool_by_market_id(0).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn swap(
        market: &OhlcvPoolConfig,
        utime: u64,
        lt: u64,
        tx_hash: &str,
        price: f64,
        base_units: u128,
        quote_units: u128,
        is_buy: bool,
    ) -> DecodedSwap {
        DecodedSwap {
            market_id: market.market_id,
            lt,
            tx_hash: tx_hash.to_string(),
            utime,
            base_units,
            quote_units,
            price,
            volume_quote: market.quote_units_to_f64(quote_units),
            is_buy,
        }
    }

    #[test]
    fn out_of_order_ingestion_is_deterministic_for_every_timeframe() {
        let market = market0();
        // Three swaps in minute 1798214400; ingestion order differs.
        let a = swap(
            &market,
            1_798_214_400,
            100,
            "aa",
            0.70,
            1_000_000_000,
            700_000,
            false,
        );
        let b = swap(
            &market,
            1_798_214_420,
            120,
            "bb",
            0.75,
            2_000_000_000,
            1_500_000,
            true,
        );
        let c = swap(
            &market,
            1_798_214_459,
            90,
            "cc",
            0.72,
            1_500_000_000,
            1_080_000,
            false,
        );
        // Note c has higher utime than b but lower lt; (utime, lt) orders b
        // before c because utime is the primary key.
        let d = swap(
            &market,
            1_798_214_460,
            200,
            "dd",
            0.74,
            1_000_000_000,
            740_000,
            true,
        );

        let mut forward = OhlcvAggregator::with_max_candles(market.clone(), 100);
        for s in [&a, &d, &b, &c] {
            assert_eq!(forward.ingest_swap(s).unwrap(), IngestOutcome::Inserted);
        }
        let mut backward = OhlcvAggregator::with_max_candles(market.clone(), 100);
        for s in [&c, &b, &d, &a] {
            assert_eq!(backward.ingest_swap(s).unwrap(), IngestOutcome::Inserted);
        }
        for tf in Timeframe::ALL {
            assert_eq!(forward.candles(tf), backward.candles(tf), "tf {tf}");
        }
        let m1 = forward.candles(Timeframe::M1);
        assert_eq!(m1.len(), 2);
        let first = &m1[0];
        assert_eq!(first.open_time, 1_798_214_400);
        assert_eq!(first.open, 0.70); // earliest (utime, lt) = a
        assert_eq!(first.high, 0.75); // b
        assert_eq!(first.low, 0.70); // a
        assert_eq!(first.close, 0.72); // latest (utime, lt) = c despite lower lt than b
        assert!((first.volume_quote - 3.28).abs() < 1e-12); // 0.7+1.5+1.08
        assert!((first.volume_base - 4.5).abs() < 1e-12);
        assert_eq!(first.trade_count, 3);
        assert_eq!(first.buy_count, 1);
        assert_eq!(first.sell_count, 2);
        let second = &m1[1];
        assert_eq!(second.open_time, 1_798_214_460);
        // Carry-forward: open equals previous non-empty candle's close (0.72),
        // low expands down to include open.
        assert_eq!(second.open, 0.72);
        assert_eq!(second.high, 0.74);
        assert_eq!(second.low, 0.72);
        assert_eq!(second.close, 0.74);
    }

    #[test]
    fn duplicate_lt_tx_hash_never_double_counts_volume() {
        let market = market0();
        let mut agg = OhlcvAggregator::new(market.clone());
        let s = swap(
            &market,
            1_798_214_400,
            7,
            "deadbeef",
            0.73,
            1_000_000_000,
            730_000,
            true,
        );
        assert_eq!(agg.ingest_swap(&s).unwrap(), IngestOutcome::Inserted);
        assert_eq!(agg.ingest_swap(&s).unwrap(), IngestOutcome::Duplicate);
        // Same lt, different hash is a distinct swap by the specified key.
        let mut s2 = s.clone();
        s2.tx_hash = "cafebabe".to_string();
        assert_eq!(agg.ingest_swap(&s2).unwrap(), IngestOutcome::Inserted);
        let c = agg.candle(Timeframe::M1, 1_798_214_400).unwrap();
        assert!((c.volume_quote - 1.46).abs() < 1e-12);
        assert_eq!(c.trade_count, 2);
        assert_eq!(agg.seen_count(), 2);
    }

    #[test]
    fn multi_timeframe_rollups_are_exact_and_aligned() {
        let market = market0();
        let mut agg = OhlcvAggregator::new(market.clone());
        // Minute 0, 1, 2, 5 in hour bucket, then minute 60 in next hour.
        let base_min = 1_798_214_400; // divisible by 60, not 300? 1798214400/300=5994048 exact; use offset 60s to test 5m boundary
        let start = base_min + 60; // 1798214460: 5m bucket starts 1798214400? 1798214460/300 = 5994048.2 -> bucket 1798214400
        let rows = [
            (start, 1u64, "s0", 1.0, 1_000_000_000, 1_000_000, false),
            (start + 60, 2, "s1", 3.0, 1_000_000_000, 3_000_000, true),
            (start + 120, 3, "s2", 2.0, 1_000_000_000, 2_000_000, true),
            (start + 240, 4, "s3", 5.0, 1_000_000_000, 5_000_000, false),
            (start + 3600, 5, "s4", 4.0, 1_000_000_000, 4_000_000, true),
        ];
        for (utime, lt, hash, price, base_u, quote_u, buy) in rows {
            let s = swap(&market, utime, lt, hash, price, base_u, quote_u, buy);
            assert_eq!(agg.ingest_swap(&s).unwrap(), IngestOutcome::Inserted);
        }
        let m1 = agg.candles(Timeframe::M1);
        assert_eq!(m1.len(), 5);
        let m5 = agg.candles(Timeframe::M5);
        // First 5m bucket: start=1798214400 contains minutes start+0,+60,+120,+240 (all < 1798214700? start=1798214460; +240=1798214700 is exactly next 5m bucket!)
        // Recompute exact buckets dynamically to avoid hand-arithmetic mistakes.
        let b1 = Timeframe::M5.bucket_start(start);
        let b2 = Timeframe::M5.bucket_start(start + 240);
        let b3 = Timeframe::M5.bucket_start(start + 3600);
        assert_ne!(b1, b2);
        assert_ne!(b2, b3);
        assert_eq!(m5.len(), 3);
        let first = &m5[0];
        assert_eq!(first.open_time, b1);
        assert_eq!(first.open, 1.0);
        assert_eq!(first.high, 3.0);
        assert_eq!(first.low, 1.0);
        assert_eq!(first.close, 2.0);
        assert_eq!(first.trade_count, 3);
        assert_eq!(first.buy_count, 2);
        assert_eq!(first.sell_count, 1);
        assert!((first.volume_quote - 6.0).abs() < 1e-9);
        assert!((first.volume_base - 3.0).abs() < 1e-9);
        let second = &m5[1];
        assert_eq!(second.open_time, b2);
        // Carry-forward from first.close (2.0) expands low down to 2.0.
        assert_eq!(second.open, 2.0);
        assert_eq!(second.high, 5.0);
        assert_eq!(second.low, 2.0);
        assert_eq!(second.close, 5.0);
        assert!((second.volume_quote - 5.0).abs() < 1e-9);
        let third = &m5[2];
        assert_eq!(third.open_time, b3);
        // Carry-forward from second.close (5.0) expands high up to 5.0.
        assert_eq!(third.open, 5.0);
        assert_eq!(third.high, 5.0);
        assert_eq!(third.low, 4.0);
        assert_eq!(third.close, 4.0);
        assert!((third.volume_quote - 4.0).abs() < 1e-9);

        let m15 = agg.candles(Timeframe::M15);
        let m30 = agg.candles(Timeframe::M30);
        let h1 = agg.candles(Timeframe::H1);
        let h4 = agg.candles(Timeframe::H4);
        let d1 = agg.candles(Timeframe::D1);
        assert_eq!(m15[0].open, 1.0);
        assert_eq!(m30[0].high, 5.0);
        let hour_bucket = Timeframe::H1.bucket_start(start);
        let hour2_bucket = Timeframe::H1.bucket_start(start + 3600);
        assert_ne!(hour_bucket, hour2_bucket);
        assert_eq!(h1.len(), 2);
        assert!((h1[0].volume_quote - 11.0).abs() < 1e-9);
        assert_eq!(h1[0].trade_count, 4);
        assert_eq!(h1[1].volume_quote, 4.0);
        assert_eq!(h4.len(), 1);
        assert_eq!(d1.len(), 1);
        assert_eq!(d1[0].volume_quote, 15.0);
        assert_eq!(d1[0].high, 5.0);
        assert_eq!(d1[0].low, 1.0);
        // Rollup close is last candle close overall.
        assert_eq!(d1[0].close, 4.0);
        // Unaligned lookup resolves to bucket start.
        assert_eq!(agg.candle(Timeframe::M5, start + 13).unwrap().open_time, b1);
        assert!(agg.candle(Timeframe::M5, b1 - 300).is_none());
    }

    #[test]
    fn retention_is_bounded_and_prunes_seen_dedupe_set() {
        let market = market0();
        let mut agg = OhlcvAggregator::with_max_candles(market.clone(), 2);
        for i in 0..4u64 {
            let s = swap(
                &market,
                1_798_214_400 + i * 60,
                i + 1,
                &format!("h{i}"),
                0.7 + i as f64 * 0.01,
                1_000_000_000,
                700_000,
                true,
            );
            assert_eq!(agg.ingest_swap(&s).unwrap(), IngestOutcome::Inserted);
            assert!(agg.candle_count() <= 2);
        }
        assert_eq!(agg.candle_count(), 2);
        assert_eq!(agg.earliest_open_time(), Some(1_798_214_400 + 120));
        assert_eq!(agg.latest_open_time(), Some(1_798_214_400 + 180));
        // Dedup retains every swap still represented in any horizon tier
        // (all 4 are in the same retained 1h/1d bucket).
        assert_eq!(agg.seen_count(), 4);
        let old = swap(
            &market,
            1_798_214_400,
            1,
            "h0",
            0.7,
            1_000_000_000,
            700_000,
            true,
        );
        assert_eq!(agg.ingest_swap(&old).unwrap(), IngestOutcome::Duplicate);
        // 1m ring is unchanged and the swap was not re-applied to horizons.
        assert_eq!(agg.earliest_open_time(), Some(1_798_214_400 + 120));
        assert_eq!(agg.latest_open_time(), Some(1_798_214_400 + 180));
    }

    #[test]
    fn old_swap_evicted_from_m1_is_deduped_in_hourly_daily_horizons() {
        let market = market0();
        let mut agg = OhlcvAggregator::with_retention(market.clone(), 2, 720, 365);
        let base = 1_798_214_400u64; // aligned day/hour/minute
        let swaps: Vec<DecodedSwap> = (0..3u64)
            .map(|i| {
                swap(
                    &market,
                    base + i * 60,
                    i + 1,
                    &format!("m{i}"),
                    0.70 + i as f64 * 0.02,
                    1_000_000_000,
                    700_000,
                    true,
                )
            })
            .collect();
        for s in &swaps {
            assert_eq!(agg.ingest_swap(s).unwrap(), IngestOutcome::Inserted);
        }
        // First swap aged out of the 2-candle 1m ring but remains in 1h/1d.
        assert_eq!(agg.candle_count(), 2);
        let h1_before = agg.candle(Timeframe::H1, base).unwrap();
        let d1_before = agg.candle(Timeframe::D1, base).unwrap();
        assert_eq!(h1_before.trade_count, 3);
        assert_eq!(d1_before.trade_count, 3);
        assert!((h1_before.volume_quote - 2.1).abs() < 1e-9);
        assert!((d1_before.volume_quote - 2.1).abs() < 1e-9);
        // Re-fetching the old swap must be a duplicate and must NOT touch
        // hourly/daily volume or trade counts.
        assert_eq!(agg.ingest_swap(&swaps[0]).unwrap(), IngestOutcome::Duplicate);
        let h1_after = agg.candle(Timeframe::H1, base).unwrap();
        let d1_after = agg.candle(Timeframe::D1, base).unwrap();
        assert_eq!(h1_after.trade_count, 3);
        assert_eq!(d1_after.trade_count, 3);
        assert!((h1_after.volume_quote - 2.1).abs() < 1e-9);
        assert!((d1_after.volume_quote - 2.1).abs() < 1e-9);
    }

    #[test]
    fn checkpoint_round_trip_preserves_candles_and_idempotency() {
        let market = market0();
        let dir = tempdir().unwrap();
        let path = dir.path().join("ohlcv-market0.json");
        let mut agg = OhlcvAggregator::with_max_candles(market.clone(), 50);
        for i in 0..6u64 {
            let s = swap(
                &market,
                1_798_214_400 + i * 60,
                i + 10,
                &format!("tx{i}"),
                0.70 + (i % 3) as f64 * 0.02,
                1_000_000_000 + i as u128 * 1_000_000,
                700_000 + i as u128 * 10_000,
                i % 2 == 0,
            );
            assert_eq!(agg.ingest_swap(&s).unwrap(), IngestOutcome::Inserted);
        }
        // Duplicate before save to ensure dedupe set is persisted.
        let dup = swap(
            &market,
            1_798_214_400,
            10,
            "tx0",
            0.70,
            1_000_000_000,
            700_000,
            true,
        );
        agg.save_checkpoint(&path).unwrap();
        assert!(path.exists());
        let files: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(files, vec!["ohlcv-market0.json".to_string()]);

        let mut loaded = OhlcvAggregator::load_checkpoint(&path, market.clone()).unwrap();
        assert_eq!(loaded.max_candles(), 50);
        for tf in Timeframe::ALL {
            assert_eq!(loaded.candles(tf), agg.candles(tf), "tf {tf}");
        }
        assert_eq!(loaded.seen_count(), agg.seen_count());
        assert_eq!(loaded.ingest_swap(&dup).unwrap(), IngestOutcome::Duplicate);
        let next = swap(
            &market,
            1_798_214_400 + 6 * 60,
            16,
            "tx6",
            0.80,
            1_000_000_000,
            800_000,
            true,
        );
        assert_eq!(loaded.ingest_swap(&next).unwrap(), IngestOutcome::Inserted);
        let original_next = swap(
            &market,
            1_798_214_400 + 6 * 60,
            16,
            "tx6",
            0.80,
            1_000_000_000,
            800_000,
            true,
        );
        assert_eq!(
            agg.ingest_swap(&original_next).unwrap(),
            IngestOutcome::Inserted
        );
        for tf in Timeframe::ALL {
            assert_eq!(loaded.candles(tf), agg.candles(tf), "tf {tf}");
        }
    }

    #[test]
    fn checkpoint_rejects_corrupt_or_mismatched_files() {
        let market = market0();
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        fs::write(&path, b"{not json").unwrap();
        assert!(OhlcvAggregator::load_checkpoint(&path, market.clone()).is_err());
        let missing = dir.path().join("missing.json");
        assert!(OhlcvAggregator::load_checkpoint(&missing, market.clone()).is_err());
        // Wrong market config is rejected even if JSON is valid.
        let good_path = dir.path().join("good.json");
        let agg = OhlcvAggregator::new(market.clone());
        agg.save_checkpoint(&good_path).unwrap();
        let other = pool_by_market_id(1).unwrap();
        assert!(OhlcvAggregator::load_checkpoint(&good_path, other).is_err());
        // Empty aggregator round-trips cleanly.
        let loaded = OhlcvAggregator::load_checkpoint(&good_path, market).unwrap();
        assert_eq!(loaded.candle_count(), 0);
        assert_eq!(loaded.candles(Timeframe::D1), vec![]);
    }

    #[test]
    fn checkpoint_round_tripped_volume_is_exact_integer_sum() {
        let market = market0();
        let dir = tempdir().unwrap();
        let path = dir.path().join("vol.json");
        let mut agg = OhlcvAggregator::with_max_candles(market.clone(), 10);
        // Large quote amounts exercising u128 string serialization.
        let big_quote = 12_345_678_901_234_567_890_123_456u128;
        let s = swap(
            &market,
            1_798_214_400,
            99,
            "big",
            0.75,
            10_000_000_000_000_000_000,
            big_quote,
            false,
        );
        agg.ingest_swap(&s).unwrap();
        agg.save_checkpoint(&path).unwrap();
        let loaded = OhlcvAggregator::load_checkpoint(&path, market.clone()).unwrap();
        let c = loaded.candles(Timeframe::M1).pop().unwrap();
        assert_eq!(c.volume_quote, s.volume_quote);
        assert_eq!(c.volume_base, market.base_units_to_f64(s.base_units));
    }

    #[test]
    fn timeframe_parsing_and_alignment() {
        for tf in Timeframe::ALL {
            assert_eq!(tf.as_str().parse::<Timeframe>().unwrap(), tf);
        }
        assert!("2m".parse::<Timeframe>().is_err());
        assert_eq!(Timeframe::M5.bucket_start(1_798_214_499), 1_798_214_400);
        assert_eq!(
            Timeframe::D1.bucket_start(1_798_214_499),
            1_798_214_400 - (1_798_214_400 % 86_400)
        );
    }

    #[test]
    fn carry_forward_prev_close_expands_high_low_across_sparse_gaps() {
        let market = market0();
        let mut agg = OhlcvAggregator::new(market.clone());
        let base = Timeframe::D1.bucket_start(1_798_214_400);
        // First trade sets the first candle's own open (10.0) and closes at 12.0.
        let s1 = swap(&market, base + 60, 1, "a", 10.0, 1_000_000_000, 10_000_000, true);
        let s2 = swap(&market, base + 65, 2, "b", 12.0, 1_000_000_000, 12_000_000, true);
        // Huge sparse gap (5h17m) then trade strictly BELOW prev_close (high must expand up to 12.0).
        let s3 = swap(
            &market,
            base + 5 * 3600 + 17 * 60,
            3,
            "c",
            8.0,
            1_000_000_000,
            8_000_000,
            false,
        );
        // Another sparse gap (2 days) then trade strictly ABOVE prev_close (low must expand down to 8.0).
        let s4 = swap(
            &market,
            base + 2 * 86_400 + 120,
            4,
            "d",
            15.0,
            1_000_000_000,
            15_000_000,
            true,
        );
        for s in [&s1, &s2, &s3, &s4] {
            assert_eq!(agg.ingest_swap(s).unwrap(), IngestOutcome::Inserted);
        }

        // Sparse: exact count of non-empty buckets, zero flat synthetic candles.
        let m1 = agg.candles(Timeframe::M1);
        assert_eq!(m1.len(), 3);
        assert_eq!(m1[0].open, 10.0);
        assert_eq!(m1[0].high, 12.0);
        assert_eq!(m1[0].low, 10.0);
        assert_eq!(m1[0].close, 12.0);

        assert_eq!(m1[1].open, 12.0);
        assert_eq!(m1[1].high, 12.0); // expanded up from 8.0
        assert_eq!(m1[1].low, 8.0);
        assert_eq!(m1[1].close, 8.0);

        assert_eq!(m1[2].open, 8.0);
        assert_eq!(m1[2].high, 15.0);
        assert_eq!(m1[2].low, 8.0); // expanded down from 15.0
        assert_eq!(m1[2].close, 15.0);

        // base_candles() matches candles(Timeframe::M1).
        assert_eq!(agg.base_candles(), m1);

        // candles_since preserves prev_close from earlier non-empty candle.
        let since_m1 = agg.candles_since(Timeframe::M1, m1[1].open_time);
        assert_eq!(since_m1, m1[1..]);

        // Higher timeframes also apply carry-forward sparsely.
        for tf in [
            Timeframe::M5,
            Timeframe::M15,
            Timeframe::M30,
            Timeframe::H1,
            Timeframe::H4,
        ] {
            let series = agg.candles(tf);
            assert_eq!(series.len(), 3, "sparse count for {tf}");
            assert_eq!(series[0].open, 10.0, "first open for {tf}");
            assert_eq!(series[1].open, 12.0, "gap1 open for {tf}");
            assert_eq!(series[1].high, 12.0, "gap1 high for {tf}");
            assert_eq!(series[1].low, 8.0, "gap1 low for {tf}");
            assert_eq!(series[2].open, 8.0, "gap2 open for {tf}");
            assert_eq!(series[2].low, 8.0, "gap2 low for {tf}");
            assert_eq!(series[2].high, 15.0, "gap2 high for {tf}");
        }
        let d1 = agg.candles(Timeframe::D1);
        assert_eq!(d1.len(), 2);
        assert_eq!(d1[0].open, 10.0);
        assert_eq!(d1[0].close, 8.0);
        assert_eq!(d1[1].open, 8.0);
        assert_eq!(d1[1].low, 8.0);
        assert_eq!(d1[1].high, 15.0);
        assert_eq!(d1[1].close, 15.0);
    }

    #[test]
    fn atomic_checkpoint_supports_above_4mib_and_rejects_above_64mib() {
        #[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
        struct Blob {
            payload: String,
        }

        let dir = tempdir().unwrap();
        let path = dir.path().join("big-checkpoint.json");
        // 5 MiB payload exceeds aegis-core's 4 MiB cap but succeeds under 64 MiB.
        let five_mib = Blob {
            payload: "a".repeat(5 * 1024 * 1024),
        };
        write_checkpoint_atomic(&path, &five_mib).unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert!(meta.len() > 4 * 1024 * 1024);
        assert!(meta.len() <= MAX_CHECKPOINT_JSON_BYTES);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
        let loaded: Blob = read_checkpoint_bounded(&path).unwrap();
        assert_eq!(loaded, five_mib);
        // No leftover temp files.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        // Writing >64 MiB is rejected before creating a temp file, preserving existing file.
        let over_cap = Blob {
            payload: "b".repeat(MAX_CHECKPOINT_JSON_BYTES as usize + 1),
        };
        let err = write_checkpoint_atomic(&path, &over_cap).unwrap_err();
        assert!(err.to_string().contains("exceeds max size"), "{err}");
        let still_valid: Blob = read_checkpoint_bounded(&path).unwrap();
        assert_eq!(still_valid.payload.len(), 5 * 1024 * 1024);

        // Reading >64 MiB is rejected.
        let huge_path = dir.path().join("huge.json");
        let huge_file = fs::File::create(&huge_path).unwrap();
        huge_file.set_len(MAX_CHECKPOINT_JSON_BYTES + 1).unwrap();
        drop(huge_file);
        let err = read_checkpoint_bounded::<Blob>(&huge_path).unwrap_err();
        assert!(err.to_string().contains("exceeds max size"), "{err}");

        // Symlinks are refused on both write and read.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.path().join("link.json");
            symlink(&path, &link).unwrap();
            assert!(read_checkpoint_bounded::<Blob>(&link)
                .unwrap_err()
                .to_string()
                .contains("symlink"));
            assert!(write_checkpoint_atomic(&link, &Blob { payload: "x".into() })
                .unwrap_err()
                .to_string()
                .contains("symlink"));
        }
    }

    #[test]
    fn checkpoint_persists_sync_cursors_and_loads_legacy_json() {
        let market = market0();
        let dir = tempdir().unwrap();
        let path = dir.path().join("cursors.json");
        let mut agg = OhlcvAggregator::with_max_candles(market.clone(), 20);
        assert_eq!(agg.last_seen_lt(), None);
        assert_eq!(agg.backfill_before_lt(), None);
        assert!(!agg.backfill_complete());

        agg.advance_last_seen_lt(500);
        agg.advance_last_seen_lt(400); // monotonic: never decreases
        assert_eq!(agg.last_seen_lt(), Some(500));
        agg.set_backfill_before_lt(Some(123));
        agg.set_backfill_complete(true);
        let s = swap(
            &market,
            1_798_214_400,
            500,
            "c0",
            1.25,
            1_000_000_000,
            1_250_000,
            true,
        );
        agg.ingest_swap(&s).unwrap();
        agg.save_checkpoint(&path).unwrap();

        let loaded = OhlcvAggregator::load_checkpoint(&path, market.clone()).unwrap();
        assert_eq!(loaded.last_seen_lt(), Some(500));
        assert_eq!(loaded.backfill_before_lt(), Some(123));
        assert_eq!(loaded.backfill_before_hash(), None);
        assert!(loaded.backfill_complete());
        assert_eq!(loaded.hourly_horizon_count(), 1);
        assert_eq!(loaded.daily_horizon_count(), 1);

        // Legacy checkpoint JSON without cursors or horizon tiers still loads cleanly
        // and rebuilds horizon maps from retained 1m buckets.
        let legacy_path = dir.path().join("legacy.json");
        let legacy_json = serde_json::json!({
            "version": CHECKPOINT_VERSION,
            "market_id": market.market_id,
            "base_decimals": market.base_decimals,
            "quote_decimals": market.quote_decimals,
            "max_candles": 100,
            "buckets": [{
                "open_time": 1_798_214_400u64,
                "open": 1.25,
                "high": 1.25,
                "low": 1.25,
                "close": 1.25,
                "quote_units_sum": "1250000",
                "base_units_sum": "1000000000",
                "trade_count": 1,
                "buy_count": 1,
                "sell_count": 0,
                "open_utime": 1_798_214_400u64,
                "open_lt": 500u64,
                "open_tx_hash": "legacy0",
                "close_utime": 1_798_214_400u64,
                "close_lt": 500u64,
                "close_tx_hash": "legacy0"
            }],
            "seen": [{"lt": 500u64, "tx_hash": "legacy0", "utime": 1_798_214_400u64}]
        });
        fs::write(&legacy_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();
        let legacy = OhlcvAggregator::load_checkpoint(&legacy_path, market).unwrap();
        assert_eq!(legacy.last_seen_lt(), None);
        assert_eq!(legacy.backfill_before_lt(), None);
        assert_eq!(legacy.backfill_before_hash(), None);
        assert!(!legacy.backfill_complete());
        assert_eq!(legacy.max_hourly_candles(), DEFAULT_MAX_HOURLY_CANDLES);
        assert_eq!(legacy.max_daily_candles(), DEFAULT_MAX_DAILY_CANDLES);
        assert_eq!(legacy.hourly_horizon_count(), 1);
        assert_eq!(legacy.daily_horizon_count(), 1);
        assert_eq!(legacy.candles(Timeframe::H1).len(), 1);
        assert_eq!(legacy.candles(Timeframe::D1).len(), 1);
    }

    #[test]
    fn backfill_hash_roundtrips_and_malformed_hashes_are_rejected() {
        let market = market0();
        let dir = tempdir().unwrap();
        let hash = "0123456789abcdef".repeat(4);
        assert_eq!(hash.len(), 64);

        let mut agg = OhlcvAggregator::with_max_candles(market.clone(), 10);
        assert_eq!(agg.backfill_before_hash(), None);
        agg.set_backfill_before_lt(Some(42));
        // Valid uppercase 64-hex is normalized to lowercase.
        agg.set_backfill_before_hash(Some(hash.to_ascii_uppercase()))
            .unwrap();
        assert_eq!(agg.backfill_before_hash(), Some(hash.as_str()));

        let path = dir.path().join("adnl-hash.json");
        agg.save_checkpoint(&path).unwrap();
        let raw: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            raw["backfill_before_hash"],
            serde_json::Value::String(hash.clone())
        );
        let loaded = OhlcvAggregator::load_checkpoint(&path, market.clone()).unwrap();
        assert_eq!(loaded.backfill_before_lt(), Some(42));
        assert_eq!(loaded.backfill_before_hash(), Some(hash.as_str()));

        // Setter rejects malformed hashes without mutating existing state.
        let bad_hashes = vec![
            String::new(),
            "abcd".to_string(),
            "z".repeat(64),
            format!("{hash} "),
            hash[..63].to_string(),
            format!("{hash}0"),
        ];
        for bad in &bad_hashes {
            assert!(
                agg.set_backfill_before_hash(Some(bad.clone())).is_err(),
                "{bad:?}"
            );
            assert_eq!(agg.backfill_before_hash(), Some(hash.as_str()));
        }
        agg.set_backfill_before_hash(None).unwrap();
        assert_eq!(agg.backfill_before_hash(), None);

        // v1 checkpoint JSON without `backfill_before_hash` loads seamlessly.
        let legacy_path = dir.path().join("legacy-v1.json");
        let legacy_json = serde_json::json!({
            "version": CHECKPOINT_VERSION,
            "market_id": market.market_id,
            "base_decimals": market.base_decimals,
            "quote_decimals": market.quote_decimals,
            "max_candles": 10,
            "buckets": [],
            "seen": [],
            "backfill_before_lt": 777u64
        });
        fs::write(&legacy_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();
        let legacy = OhlcvAggregator::load_checkpoint(&legacy_path, market.clone()).unwrap();
        assert_eq!(legacy.backfill_before_lt(), Some(777));
        assert_eq!(legacy.backfill_before_hash(), None);

        // Malformed `backfill_before_hash` in a checkpoint fails closed on load.
        let bad_values = [
            serde_json::json!("abcd"),
            serde_json::json!("z".repeat(64)),
            serde_json::json!(format!("{hash}0")),
        ];
        for bad in bad_values {
            let bad_path = dir.path().join("bad-hash.json");
            let mut bad_json = legacy_json.clone();
            bad_json["backfill_before_hash"] = bad;
            fs::write(&bad_path, serde_json::to_vec(&bad_json).unwrap()).unwrap();
            let err = OhlcvAggregator::load_checkpoint(&bad_path, market.clone()).unwrap_err();
            assert!(err.to_string().contains("backfill_before_hash"), "{err}");
        }
    }

    #[test]
    fn long_horizon_retention_survives_m1_eviction_and_serves_30d_and_1y() {
        let market = market0();
        let dir = tempdir().unwrap();
        let path = dir.path().join("horizon.json");
        // Small 1m ring (only 2 minutes retained), default 30d (720) 1h & 1y (365) 1d tiers.
        let mut agg = OhlcvAggregator::with_max_candles(market.clone(), 2);
        let day0 = Timeframe::D1.bucket_start(1_798_214_400);

        // Ingest 30 consecutive days (one swap/day) + 30 hourly swaps in day 29.
        let mut lt = 1u64;
        for d in 0..365u64 {
            let price = 1.0 + d as f64 * 0.01;
            let s = swap(
                &market,
                day0 + d * 86_400 + 60,
                lt,
                &format!("d{d}"),
                price,
                1_000_000_000,
                (price * 1_000_000.0) as u128,
                d % 2 == 0,
            );
            lt += 1;
            assert_eq!(agg.ingest_swap(&s).unwrap(), IngestOutcome::Inserted);
        }
        // Add an extra swap in the latest hour, plus 2 more minutes to evict earlier
        // minutes of that same hour so we test straddling-bucket completeness.
        let last_day = day0 + 364 * 86_400;
        let extra = swap(
            &market,
            last_day + 120,
            lt,
            "straddle1",
            9.0,
            1_000_000_000,
            9_000_000,
            true,
        );
        lt += 1;
        let extra2 = swap(
            &market,
            last_day + 180,
            lt,
            "straddle2",
            8.0,
            1_000_000_000,
            8_000_000,
            false,
        );
        agg.ingest_swap(&extra).unwrap();
        agg.ingest_swap(&extra2).unwrap();

        // Only 2 latest 1m buckets remain in the 1m ring.
        assert_eq!(agg.candle_count(), 2);
        assert_eq!(agg.candles(Timeframe::M1).len(), 2);
        assert_eq!(agg.earliest_open_time(), Some(last_day + 120));

        // 1d horizon serves the full 365-day year!
        let d1 = agg.candles(Timeframe::D1);
        assert_eq!(d1.len(), 365);
        assert_eq!(d1[0].open_time, day0);
        assert_eq!(d1[0].open, 1.0);
        assert_eq!(d1[364].open_time, last_day);
        // Straddling last day keeps ALL 3 trades (1m evicted day+60, horizon kept it).
        assert_eq!(d1[364].trade_count, 3);
        assert_eq!(d1[364].high, 9.0);
        assert_eq!(d1[364].close, 8.0);
        // Carry-forward holds from day 363 close (4.63) -> day 364 open.
        assert!((d1[364].open - d1[363].close).abs() < 1e-12);

        // 1h horizon preserves evicted hours and straddling latest hour completely.
        let h1 = agg.candles(Timeframe::H1);
        assert_eq!(h1.len(), 365);
        let last_h1 = h1.last().unwrap();
        assert_eq!(last_h1.open_time, last_day);
        assert_eq!(last_h1.trade_count, 3);
        assert_eq!(last_h1.high, 9.0);
        assert_eq!(last_h1.close, 8.0);

        // 4h rollup merges horizon 1h buckets seamlessly.
        let h4 = agg.candles(Timeframe::H4);
        assert_eq!(h4.len(), 365);
        assert_eq!(h4.last().unwrap().trade_count, 3);

        // Checkpoint round-trip preserves horizon tiers within JSON f64 rounding.
        agg.save_checkpoint(&path).unwrap();
        let loaded = OhlcvAggregator::load_checkpoint(&path, market).unwrap();
        let assert_candles_close = |actual: &[Candle], expected: &[Candle], label: &str| {
            assert_eq!(actual.len(), expected.len(), "len mismatch for {label}");
            for (i, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
                assert_eq!(a.open_time, e.open_time, "{label}[{i}] open_time");
                assert!((a.open - e.open).abs() < 1e-12, "{label}[{i}] open");
                assert!((a.high - e.high).abs() < 1e-12, "{label}[{i}] high");
                assert!((a.low - e.low).abs() < 1e-12, "{label}[{i}] low");
                assert!((a.close - e.close).abs() < 1e-12, "{label}[{i}] close");
                assert!((a.volume_quote - e.volume_quote).abs() < 1e-12, "{label}[{i}] vol_q");
                assert!((a.volume_base - e.volume_base).abs() < 1e-12, "{label}[{i}] vol_b");
                assert_eq!(a.trade_count, e.trade_count, "{label}[{i}] trades");
                assert_eq!(a.buy_count, e.buy_count, "{label}[{i}] buys");
                assert_eq!(a.sell_count, e.sell_count, "{label}[{i}] sells");
            }
        };
        assert_candles_close(&loaded.candles(Timeframe::D1), &d1, "1d");
        assert_candles_close(&loaded.candles(Timeframe::H1), &h1, "1h");
        assert_candles_close(&loaded.candles(Timeframe::H4), &h4, "4h");
        assert_candles_close(&loaded.candles(Timeframe::M1), &agg.candles(Timeframe::M1), "1m");

        // 30d window query returns 30 daily candles with carry-forward preserved.
        let thirty_days_since = last_day - 29 * 86_400;
        let d30 = loaded.candles_since(Timeframe::D1, thirty_days_since);
        assert_eq!(d30.len(), 30);
        assert_eq!(d30[0].open_time, thirty_days_since);
        assert!((d30[0].open - d1[365 - 30].open).abs() < 1e-12);
    }

    #[test]
    fn hourly_horizon_caps_at_720_candles_by_default() {
        let market = market0();
        let mut agg = OhlcvAggregator::with_max_candles(market.clone(), 4);
        let start = Timeframe::H1.bucket_start(1_798_214_400);
        for h in 0..750u64 {
            let s = swap(
                &market,
                start + h * 3600 + 60,
                h + 1,
                &format!("h{h}"),
                1.0 + (h % 5) as f64 * 0.1,
                1_000_000_000,
                1_000_000,
                true,
            );
            agg.ingest_swap(&s).unwrap();
        }
        assert_eq!(agg.candle_count(), 4);
        assert_eq!(agg.hourly_horizon_count(), DEFAULT_MAX_HOURLY_CANDLES);
        let h1 = agg.candles(Timeframe::H1);
        assert_eq!(h1.len(), DEFAULT_MAX_HOURLY_CANDLES);
        assert_eq!(h1[0].open_time, start + 30 * 3600);
        assert_eq!(h1.last().unwrap().open_time, start + 749 * 3600);
    }

    #[test]
    fn seeded_historical_candles_never_overwrite_live_and_survive_checkpoint() {
        let market = market0();
        let dir = tempdir().unwrap();
        let path = dir.path().join("seeded.json");
        let mut agg = OhlcvAggregator::new(market.clone());
        let day0 = Timeframe::D1.bucket_start(1_798_214_400);
        let live_day = day0 + 200 * 86_400;
        let live_swap = swap(
            &market,
            live_day + 60,
            42,
            "live-d200",
            9.99,
            1_000_000_000,
            1_000_000,
            true,
        );
        assert_eq!(agg.ingest_swap(&live_swap).unwrap(), IngestOutcome::Inserted);

        let mk_candle = |tf: Timeframe, ts: u64, price: f64, volume: f64, trades: u64| Candle {
            open_time: tf.bucket_start(ts),
            open: price,
            high: price * 1.02,
            low: price * 0.98,
            close: price * 1.01,
            volume_quote: volume,
            volume_base: volume / price,
            trade_count: trades,
            buy_count: trades / 2,
            sell_count: trades - trades / 2,
        };

        let mut inserted = 0u64;
        for d in 0..365u64 {
            let ts = day0 + d * 86_400;
            let price = 1.0 + (d % 50) as f64 * 0.01;
            let candle = mk_candle(Timeframe::D1, ts, price, 10.0, 4);
            if agg.seed_historical_candle(Timeframe::D1, candle) {
                inserted += 1;
            }
        }
        // 364 new daily buckets seeded; the live day was skipped.
        assert_eq!(inserted, 364);
        assert_eq!(agg.daily_horizon_count(), 365);
        // Re-seeding the live bucket fails and leaves L1 untouched.
        assert!(!agg.seed_historical_candle(
            Timeframe::D1,
            mk_candle(Timeframe::D1, live_day, 123.0, 999.0, 1),
        ));
        let live_candle = agg.candle(Timeframe::D1, live_day).unwrap();
        assert!((live_candle.close - 9.99).abs() < 1e-12);
        assert_eq!(live_candle.trade_count, 1);
        assert!((live_candle.volume_quote - 1.0).abs() < 1e-12);

        // Seeded price-only candle (zero volume/count) also persists cleanly.
        let hour = Timeframe::H1.bucket_start(day0);
        assert!(agg.seed_historical_candle(
            Timeframe::H1,
            mk_candle(Timeframe::H1, hour + 17, 2.5, 0.0, 0),
        ));
        // One live hourly bucket (day 200) + the newly seeded price-only hour.
        assert_eq!(agg.hourly_horizon_count(), 2);
        // Unsupported timeframe for seeding is rejected.
        assert!(!agg.seed_historical_candle(
            Timeframe::M5,
            mk_candle(Timeframe::M5, hour, 2.5, 1.0, 1),
        ));

        // 3M and 1Y chart windows are fully served from the daily horizon.
        let d1 = agg.candles(Timeframe::D1);
        assert_eq!(d1.len(), 365);
        let since_3m = day0 + 364 * 86_400 - 89 * 86_400;
        assert_eq!(agg.candles_since(Timeframe::D1, since_3m).len(), 90);
        assert_eq!(agg.candles_since(Timeframe::D1, day0).len(), 365);

        agg.save_checkpoint(&path).unwrap();
        let loaded = OhlcvAggregator::load_checkpoint(&path, market.clone()).unwrap();
        assert_eq!(loaded.daily_horizon_count(), 365);
        assert_eq!(loaded.hourly_horizon_count(), 2);
        let loaded_d1 = loaded.candles(Timeframe::D1);
        assert_eq!(loaded_d1.len(), 365);
        assert_eq!(loaded_d1[0].open_time, d1[0].open_time);
        assert_eq!(loaded_d1[364].open_time, d1[364].open_time);
        assert!((loaded_d1[364].close - d1[364].close).abs() < 1e-12);
        let loaded_h1 = loaded.candles(Timeframe::H1);
        assert_eq!(loaded_h1.len(), 2);
        assert_eq!(loaded_h1[0].open_time, hour);
        assert!((loaded_h1[0].close - 2.525).abs() < 1e-12);
        // Loaded seeded bucket still refuses overwrite by a later seed.
        assert!(!loaded
            .clone()
            .seed_historical_candle(Timeframe::H1, mk_candle(Timeframe::H1, hour, 50.0, 1.0, 1)));

        // A live swap arriving after seeding replaces the seeded bucket
        // wholesale instead of merging with external historical prices.
        let mut live_later = loaded;
        let late_swap = swap(
            &market,
            hour + 120,
            99,
            "live-hour",
            7.77,
            1_000_000_000,
            7_770_000,
            false,
        );
        assert_eq!(
            live_later.ingest_swap(&late_swap).unwrap(),
            IngestOutcome::Inserted
        );
        let h = live_later.candle(Timeframe::H1, hour).unwrap();
        assert!((h.close - 7.77).abs() < 1e-12);
        assert_eq!(h.trade_count, 1);
        assert!((h.volume_quote - 7.77).abs() < 1e-12);
    }

    #[test]
    fn seen_dedup_is_bounded_by_max_seen_swaps_in_memory_and_checkpoint() {
        let market = market0();
        let dir = tempdir().unwrap();
        let path = dir.path().join("bounded-seen.json");
        let mut agg = OhlcvAggregator::with_retention(market.clone(), 4, 720, 365);
        let base = Timeframe::D1.bucket_start(1_798_214_400);
        let total = MAX_SEEN_SWAPS + 25;
        for i in 0..total {
            let s = swap(
                &market,
                base + i as u64,
                i as u64 + 1,
                &format!("s{i}"),
                1.0 + (i % 5) as f64 * 0.01,
                1_000_000_000,
                1_000_000,
                i % 2 == 0,
            );
            assert_eq!(agg.ingest_swap(&s).unwrap(), IngestOutcome::Inserted);
        }
        assert_eq!(agg.seen_count(), MAX_SEEN_SWAPS);
        assert!(!agg.seen.contains_key(&(1, Arc::from("s0"))));
        assert!(!agg.seen.contains_key(&(25, Arc::from("s24"))));
        assert!(agg.seen.contains_key(&(26, Arc::from("s25"))));
        let newest_lt = total as u64;
        let newest_hash = format!("s{}", total - 1);
        assert!(agg.seen.contains_key(&(newest_lt, Arc::from(newest_hash.as_str()))));

        // Recent swaps remain deduped after cap eviction.
        let newest = swap(
            &market,
            base + (total as u64 - 1),
            newest_lt,
            &newest_hash,
            1.0,
            1_000_000_000,
            1_000_000,
            true,
        );
        assert_eq!(agg.ingest_swap(&newest).unwrap(), IngestOutcome::Duplicate);

        agg.save_checkpoint(&path).unwrap();
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(raw["seen"].as_array().unwrap().len(), MAX_SEEN_SWAPS);
        let mut loaded = OhlcvAggregator::load_checkpoint(&path, market.clone()).unwrap();
        assert_eq!(loaded.seen_count(), MAX_SEEN_SWAPS);
        assert!(!loaded.seen.contains_key(&(1, Arc::from("s0"))));
        assert!(loaded.seen.contains_key(&(newest_lt, Arc::from(newest_hash.as_str()))));
        assert_eq!(loaded.ingest_swap(&newest).unwrap(), IngestOutcome::Duplicate);
        // Oldest entries were evicted from dedup tracking (re-ingest inserts),
        // keeping checkpoint/memory bounded on high-volume pools.
        let evicted = swap(
            &market,
            base,
            1,
            "s0",
            1.0,
            1_000_000_000,
            1_000_000,
            true,
        );
        assert_eq!(loaded.ingest_swap(&evicted).unwrap(), IngestOutcome::Inserted);
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_read_rejects_fifo_without_hanging() {
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("checkpoint.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        let started = std::time::Instant::now();
        let err = read_checkpoint_bounded::<serde_json::Value>(&fifo).unwrap_err();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "FIFO checkpoint read blocked for {:?}",
            started.elapsed()
        );
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[test]
    fn checkpoint_rejects_invalid_cursor_cross_fields() {
        let market = market0();
        let dir = tempdir().unwrap();
        let hash = "ab".repeat(32);
        let base = serde_json::json!({
            "version": CHECKPOINT_VERSION,
            "market_id": market.market_id,
            "base_decimals": market.base_decimals,
            "quote_decimals": market.quote_decimals,
            "max_candles": 10,
            "buckets": [],
            "seen": [],
        });
        let cases: Vec<(serde_json::Value, &str)> = vec![
            (
                serde_json::json!({"backfill_before_hash": hash.as_str(), "backfill_before_lt": null}),
                "backfill_before_hash",
            ),
            (
                serde_json::json!({"backfill_before_hash": hash.as_str(), "backfill_before_lt": 0}),
                "backfill_before_hash",
            ),
            (serde_json::json!({"last_seen_lt": u64::MAX}), "last_seen_lt"),
            (serde_json::json!({"last_seen_lt": 0}), "last_seen_lt"),
            (
                serde_json::json!({"backfill_legacy_skip_lt": 0, "backfill_before_lt": 5}),
                "backfill_legacy_skip_lt",
            ),
            (
                serde_json::json!({"backfill_legacy_skip_lt": u64::MAX, "backfill_before_lt": 5}),
                "backfill_legacy_skip_lt",
            ),
            (
                serde_json::json!({"backfill_legacy_skip_lt": 5}),
                "backfill_legacy_skip_lt",
            ),
            (
                serde_json::json!({"backfill_legacy_skip_lt": 5, "backfill_before_lt": 0}),
                "backfill_legacy_skip_lt",
            ),
            (
                serde_json::json!({"backfill_before_lt": u64::MAX}),
                "backfill_before_lt",
            ),
        ];
        for (idx, (extra, needle)) in cases.into_iter().enumerate() {
            let mut doc = base.clone();
            let (Some(doc_obj), Some(extra_obj)) = (doc.as_object_mut(), extra.as_object()) else {
                panic!("test JSON objects must be objects");
            };
            for (key, value) in extra_obj {
                doc_obj.insert(key.clone(), value.clone());
            }
            let path = dir.path().join(format!("invalid-cursor-{idx}.json"));
            fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
            let err = OhlcvAggregator::load_checkpoint(&path, market.clone()).unwrap_err();
            assert!(err.to_string().contains(needle), "{needle}: {err}");
        }
    }

    #[test]
    fn legacy_skip_lt_roundtrips_and_rejects_invalid_values() {
        let market = market0();
        let dir = tempdir().unwrap();
        let hash = "0123456789abcdef".repeat(4);
        let mut agg = OhlcvAggregator::with_max_candles(market.clone(), 10);
        agg.set_backfill_cursor(Some(500), Some(hash.clone()), Some(350))
            .unwrap();
        let path = dir.path().join("legacy-skip.json");
        agg.save_checkpoint(&path).unwrap();
        let raw: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(raw["backfill_legacy_skip_lt"], serde_json::json!(350));
        let loaded = OhlcvAggregator::load_checkpoint(&path, market.clone()).unwrap();
        assert_eq!(loaded.backfill_before_lt(), Some(500));
        assert_eq!(loaded.backfill_before_hash(), Some(hash.as_str()));
        assert_eq!(loaded.backfill_legacy_skip_lt(), Some(350));

        let mut plain = OhlcvAggregator::new(market.clone());
        assert!(plain.set_backfill_legacy_skip_lt(Some(150)).is_err());
        assert_eq!(plain.backfill_legacy_skip_lt(), None);
        plain.set_backfill_before_lt(Some(200));
        // Legacy skip now requires both a non-zero before_lt and a hash.
        assert!(plain.set_backfill_legacy_skip_lt(Some(150)).is_err());
        assert!(plain.set_backfill_legacy_skip_lt(Some(0)).is_err());
        assert!(plain.set_backfill_legacy_skip_lt(Some(u64::MAX)).is_err());
        assert!(plain
            .set_backfill_legacy_skip_lt(Some(i64::MAX as u64 + 1))
            .is_err());
        assert_eq!(plain.backfill_legacy_skip_lt(), None);
        plain.set_backfill_before_hash(Some(hash.clone())).unwrap();
        plain.set_backfill_legacy_skip_lt(Some(150)).unwrap();
        assert_eq!(plain.backfill_legacy_skip_lt(), Some(150));

        // Atomic cursor setter validates everything before mutating state.
        assert!(plain
            .set_backfill_cursor(Some(100), Some(hash.clone()), Some(0))
            .is_err());
        assert!(plain
            .set_backfill_cursor(Some(100), None, Some(u64::MAX))
            .is_err());
        assert!(plain
            .set_backfill_cursor(Some(100), None, Some(150))
            .is_err());
        assert!(plain
            .set_backfill_cursor(Some(100), Some("not-a-hash".to_string()), None)
            .is_err());
        assert!(plain.set_backfill_cursor(None, Some(hash.clone()), None).is_err());
        assert!(plain.set_backfill_cursor(Some(0), Some(hash.clone()), None).is_err());
        assert_eq!(plain.backfill_before_lt(), Some(200));
        assert_eq!(plain.backfill_before_hash(), Some(hash.as_str()));
        assert_eq!(plain.backfill_legacy_skip_lt(), Some(150));

        plain
            .set_backfill_cursor(Some(200), Some(hash.clone()), Some(150))
            .unwrap();
        // set_backfill_before_lt(None) clears both hash and legacy skip.
        plain.set_backfill_before_lt(None);
        assert_eq!(plain.backfill_before_lt(), None);
        assert_eq!(plain.backfill_before_hash(), None);
        assert_eq!(plain.backfill_legacy_skip_lt(), None);

        // Invalid hash keeps the previous cursor triple and completion intact.
        let mut atomic = OhlcvAggregator::with_max_candles(market, 10);
        atomic
            .set_backfill_cursor(Some(500), Some(hash.clone()), Some(350))
            .unwrap();
        atomic.set_backfill_complete(true);
        assert!(atomic
            .set_backfill_cursor(Some(100), Some("bad".to_string()), None)
            .is_err());
        assert_eq!(atomic.backfill_before_lt(), Some(500));
        assert_eq!(atomic.backfill_before_hash(), Some(hash.as_str()));
        assert_eq!(atomic.backfill_legacy_skip_lt(), Some(350));
        assert!(atomic.backfill_complete());
        // Uppercase hash is normalized lowercase.
        atomic
            .set_backfill_cursor(Some(100), Some(hash.to_ascii_uppercase()), None)
            .unwrap();
        assert_eq!(atomic.backfill_before_lt(), Some(100));
        assert_eq!(atomic.backfill_before_hash(), Some(hash.as_str()));
        assert_eq!(atomic.backfill_legacy_skip_lt(), None);
    }

    #[test]
    fn cursor_cross_field_invariants_and_clearing_are_enforced() {
        let market = market0();
        let hash = "0123456789abcdef".repeat(4);

        // Checkpoints with a legacy skip bound but no paired ADNL hash are rejected.
        let dir = tempdir().unwrap();
        let checkpoint = serde_json::json!({
            "version": CHECKPOINT_VERSION,
            "market_id": market.market_id,
            "base_decimals": market.base_decimals,
            "quote_decimals": market.quote_decimals,
            "max_candles": 10,
            "buckets": [],
            "seen": [],
            "backfill_before_lt": 500u64,
            "backfill_legacy_skip_lt": 350u64
        });
        let missing_hash_path = dir.path().join("missing-hash.json");
        fs::write(
            &missing_hash_path,
            serde_json::to_vec(&checkpoint).unwrap(),
        )
        .unwrap();
        let err = OhlcvAggregator::load_checkpoint(&missing_hash_path, market.clone())
            .unwrap_err();
        assert!(err.to_string().contains("backfill_legacy_skip_lt"), "{err}");
        assert!(err.to_string().contains("backfill_before_hash"), "{err}");

        // Atomic cursor setter rejects legacy skip without hash.
        let mut agg = OhlcvAggregator::new(market.clone());
        assert!(agg.set_backfill_cursor(Some(5), None, Some(3)).is_err());
        assert_eq!(agg.backfill_before_lt(), None);
        assert_eq!(agg.backfill_before_hash(), None);
        assert_eq!(agg.backfill_legacy_skip_lt(), None);

        // Setting a hash requires a non-zero paired before_lt.
        assert!(agg.set_backfill_before_hash(Some(hash.clone())).is_err());
        assert_eq!(agg.backfill_before_hash(), None);
        agg.set_backfill_before_lt(Some(0));
        assert!(agg.set_backfill_before_hash(Some(hash.clone())).is_err());
        assert_eq!(agg.backfill_before_hash(), None);

        // set_backfill_before_lt(Some(0)) and Some(new_lt) clear both paired
        // fields instead of leaving stale hash/legacy-skip state.
        agg.set_backfill_cursor(Some(500), Some(hash.clone()), Some(350))
            .unwrap();
        agg.set_backfill_before_lt(Some(0));
        assert_eq!(agg.backfill_before_lt(), Some(0));
        assert_eq!(agg.backfill_before_hash(), None);
        assert_eq!(agg.backfill_legacy_skip_lt(), None);

        agg.set_backfill_cursor(Some(500), Some(hash.clone()), Some(350))
            .unwrap();
        agg.set_backfill_before_lt(Some(400));
        assert_eq!(agg.backfill_before_lt(), Some(400));
        assert_eq!(agg.backfill_before_hash(), None);
        assert_eq!(agg.backfill_legacy_skip_lt(), None);

        // Clearing the hash also clears the legacy skip bound.
        agg.set_backfill_cursor(Some(500), Some(hash.clone()), Some(350))
            .unwrap();
        agg.set_backfill_before_hash(None).unwrap();
        assert_eq!(agg.backfill_before_lt(), Some(500));
        assert_eq!(agg.backfill_before_hash(), None);
        assert_eq!(agg.backfill_legacy_skip_lt(), None);

        // set_backfill_legacy_skip_lt requires both non-zero lt and hash.
        agg.set_backfill_before_lt(Some(500));
        assert!(agg.set_backfill_legacy_skip_lt(Some(350)).is_err());
        assert_eq!(agg.backfill_legacy_skip_lt(), None);
        assert!(agg.set_backfill_before_hash(Some(hash.clone())).is_ok());
        agg.set_backfill_legacy_skip_lt(Some(350)).unwrap();
        assert_eq!(agg.backfill_legacy_skip_lt(), Some(350));

        // Valid paired checkpoint still loads and roundtrips.
        let mut saved = checkpoint;
        saved["backfill_before_hash"] = serde_json::json!(hash);
        let valid_path = dir.path().join("valid-legacy-skip.json");
        fs::write(&valid_path, serde_json::to_vec(&saved).unwrap()).unwrap();
        let loaded = OhlcvAggregator::load_checkpoint(&valid_path, market).unwrap();
        assert_eq!(loaded.backfill_before_lt(), Some(500));
        assert_eq!(loaded.backfill_before_hash(), Some(hash.as_str()));
        assert_eq!(loaded.backfill_legacy_skip_lt(), Some(350));
    }

    #[test]
    fn overflow_is_atomic_across_bucket_fields_and_three_tiers() {
        let market = market0();
        let bucket_snapshot = |b: &BucketState| {
            (
                b.quote_units_sum,
                b.base_units_sum,
                b.trade_count,
                b.buy_count,
                b.sell_count,
                b.high.to_bits(),
                b.low.to_bits(),
                b.open.to_bits(),
                b.close.to_bits(),
                b.open_key.tx_hash.clone(),
                b.close_key.tx_hash.clone(),
            )
        };
        let base_time = 1_798_214_400u64; // aligned to minute/hour/day boundaries
        let s0 = swap(
            &market,
            base_time,
            1,
            "aa",
            1.0,
            10,
            20,
            true,
        );
        let hash0: SharedTxHash = Arc::from(s0.tx_hash.as_str());
        let mut bucket = BucketState::new(
            &s0,
            Timeframe::M1.bucket_start(base_time),
            &hash0,
        );
        bucket.base_units_sum = u128::MAX;
        let before = bucket_snapshot(&bucket);
        let s_bad = swap(&market, base_time + 1, 2, "bb", 2.0, 1, 1, false);
        // Quoting addition succeeds but base addition overflows; no field may
        // be partially mutated.
        assert!(bucket.apply(&s_bad).is_err());
        assert_eq!(bucket_snapshot(&bucket), before);

        let mut agg = OhlcvAggregator::with_max_candles(market.clone(), 100);
        assert_eq!(agg.ingest_swap(&s0).unwrap(), IngestOutcome::Inserted);
        let h1_open = Timeframe::H1.bucket_start(base_time);
        let d1_open = Timeframe::D1.bucket_start(base_time);
        let h1_before = bucket_snapshot(&agg.hourly_horizon[&h1_open]);
        agg.daily_horizon
            .get_mut(&d1_open)
            .unwrap()
            .base_units_sum = u128::MAX;

        // This swap would insert a new 1m bucket and update the 1h bucket
        // before overflowing the 1d bucket; all three tiers plus dedup state
        // must remain untouched.
        let s1 = swap(
            &market,
            base_time + 60,
            2,
            "cc",
            1.1,
            10,
            20,
            false,
        );
        assert!(agg.ingest_swap(&s1).is_err());
        assert_eq!(agg.buckets.len(), 1);
        assert!(!agg
            .buckets
            .contains_key(&Timeframe::M1.bucket_start(s1.utime)));
        assert_eq!(
            bucket_snapshot(&agg.hourly_horizon[&h1_open]),
            h1_before
        );
        assert_eq!(agg.daily_horizon[&d1_open].base_units_sum, u128::MAX);
        assert_eq!(agg.seen_count(), 1);
        assert_eq!(agg.seen_order.len(), 1);
        assert!(!agg
            .seen
            .contains_key(&(s1.lt, Arc::from(s1.tx_hash.as_str()))));
    }

    #[test]
    fn checkpoint_roundtrip_is_bit_exact_for_live_ratio_f64_prices() {
        let prices = [
            1.2042426748748827_f64,
            0.39910603069256284_f64,
            0.39405058104223667_f64,
        ];
        let dir = tempdir().unwrap();
        let path = dir.path().join("float-roundtrip.json");
        write_checkpoint_atomic(&path, &prices.to_vec()).unwrap();
        let loaded: Vec<f64> = read_checkpoint_bounded(&path).unwrap();
        assert_eq!(loaded.len(), prices.len());
        for (&got, &expected) in loaded.iter().zip(prices.iter()) {
            assert_eq!(
                got.to_bits(),
                expected.to_bits(),
                "f64 roundtrip drifted: got={got:?} expected={expected:?}"
            );
        }
    }
}
