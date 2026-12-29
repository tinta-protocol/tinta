//! Crash-safe JSON checkpoint persistence (`tmp + sync_all + rename`),
//! preserving `u128`/BigInt values as decimal strings.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::de::{self, Visitor};
use serde::{Deserializer, Serialize, Serializer};

use crate::error::{CoreError, CoreResult};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Default maximum accepted checkpoint JSON size (4 MiB) for small daemons.
/// Large stores (e.g. indexer state) can raise this with
/// [`CheckpointStore::with_max_bytes`].
pub const MAX_CHECKPOINT_BYTES: usize = 4 * 1024 * 1024;

/// Serializes `u128` as a decimal string and accepts decimal strings, `0x`
/// hex strings, or JSON integers (matching `cli-rs` / `services` BigInt JSON).
pub mod u128_serde {
    use super::*;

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
        impl<'de> Visitor<'de> for U128Visitor {
            type Value = u128;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-negative decimal string, 0x-hex string, or integer for u128")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<u128, E> {
                let s = v.trim();
                if let Some(hexpart) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u128::from_str_radix(hexpart, 16).map_err(E::custom)
                } else {
                    s.parse::<u128>().map_err(E::custom)
                }
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<u128, E> {
                Ok(v as u128)
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<u128, E> {
                if v < 0 {
                    Err(E::custom("negative value for u128"))
                } else {
                    Ok(v as u128)
                }
            }
            fn visit_u128<E: de::Error>(self, v: u128) -> Result<u128, E> {
                Ok(v)
            }
        }
        deserializer.deserialize_any(U128Visitor)
    }
}

#[cfg(unix)]
fn same_file_and_not_symlink(path: &Path, file: &fs::File) -> CoreResult<()> {
    use std::os::unix::fs::MetadataExt;
    let path_meta = fs::symlink_metadata(path).map_err(|e| {
        CoreError::Io(format!(
            "failed to stat checkpoint {}: {e}",
            path.display()
        ))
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
    let file_meta = file.metadata()?;
    if path_meta.dev() != file_meta.dev() || path_meta.ino() != file_meta.ino() {
        return Err(CoreError::Io(format!(
            "checkpoint path changed while opening (symlink/TOCTOU refused): {}",
            path.display()
        )));
    }
    if path_meta.nlink() > 1 || file_meta.nlink() > 1 {
        return Err(CoreError::Io(format!(
            "refusing hardlink checkpoint path {} (nlink={}); hardlink aliases can bypass locking",
            path.display(),
            file_meta.nlink().max(path_meta.nlink())
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn same_file_and_not_symlink(path: &Path, file: &fs::File) -> CoreResult<()> {
    let path_meta = fs::symlink_metadata(path).map_err(|e| {
        CoreError::Io(format!(
            "failed to stat checkpoint {}: {e}",
            path.display()
        ))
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
    if !file.metadata()?.is_file() {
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

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn validate_existing_target(path: &Path) -> CoreResult<Option<fs::File>> {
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if md.nlink() > 1 {
                    return Err(CoreError::Io(format!(
                        "refusing hardlink checkpoint path {} (nlink={})",
                        path.display(),
                        md.nlink()
                    )));
                }
            }
            #[cfg(unix)]
            let existing = {
                use std::os::unix::fs::OpenOptionsExt;
                match OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path)
                {
                    Ok(file) => file,
                    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                        return Err(CoreError::Io(format!(
                            "refusing symlink checkpoint path {}",
                            path.display()
                        )));
                    }
                    Err(e) => {
                        return Err(CoreError::Io(format!(
                            "failed to open existing checkpoint {}: {e}",
                            path.display()
                        )));
                    }
                }
            };
            #[cfg(not(unix))]
            let existing = fs::File::open(path).map_err(|e| {
                CoreError::Io(format!(
                    "failed to open existing checkpoint {}: {e}",
                    path.display()
                ))
            })?;
            let file_meta = existing.metadata().map_err(|e| {
                CoreError::Io(format!(
                    "failed to stat existing checkpoint {}: {e}",
                    path.display()
                ))
            })?;
            if !file_meta.file_type().is_file() {
                return Err(CoreError::Io(format!(
                    "checkpoint path is not a regular file: {}",
                    path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if file_meta.nlink() > 1 {
                    return Err(CoreError::Io(format!(
                        "refusing hardlink checkpoint path {} (nlink={})",
                        path.display(),
                        file_meta.nlink()
                    )));
                }
            }
            same_file_and_not_symlink(path, &existing)?;
            Ok(Some(existing))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CoreError::Io(format!(
            "failed to stat checkpoint {}: {e}",
            path.display()
        ))),
    }
}

fn write_backup_bytes(backup_path: &Path, bytes: &[u8], max_bytes: usize) -> CoreResult<()> {
    if bytes.len() > max_bytes {
        return Err(CoreError::Json(format!(
            "Checkpoint backup at {} exceeds max size {} bytes",
            backup_path.display(),
            max_bytes
        )));
    }
    // Fail closed on symlink/non-regular existing backup targets.
    if let Some(_existing) = validate_existing_target(backup_path)? {}
    let tmp_path = unique_tmp_path(backup_path);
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
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        let tmp_meta = file.metadata()?;
        drop(file);
        // Re-check backup target immediately before rename.
        if let Some(_existing) = validate_existing_target(backup_path)? {}
        fs::rename(&tmp_path, backup_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let final_meta = fs::symlink_metadata(backup_path).map_err(|e| {
                CoreError::Io(format!(
                    "failed to stat checkpoint backup after rename {}: {e}",
                    backup_path.display()
                ))
            })?;
            if final_meta.file_type().is_symlink() || !final_meta.file_type().is_file() {
                return Err(CoreError::Io(format!(
                    "checkpoint backup path became a symlink/non-file after rename: {}",
                    backup_path.display()
                )));
            }
            if final_meta.dev() != tmp_meta.dev() || final_meta.ino() != tmp_meta.ino() {
                return Err(CoreError::Io(format!(
                    "checkpoint backup path changed during rename (TOCTOU refused): {}",
                    backup_path.display()
                )));
            }
            if final_meta.nlink() > 1 {
                return Err(CoreError::Io(format!(
                    "refusing hardlink checkpoint backup path {} after rename (nlink={})",
                    backup_path.display(),
                    final_meta.nlink()
                )));
            }
        }
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn read_previous_good_for_backup(
    path: &Path,
    existing: &mut fs::File,
    max_bytes: usize,
    validate: Option<fn(&[u8]) -> bool>,
) -> CoreResult<Option<Vec<u8>>> {
    let meta = existing.metadata()?;
    if meta.len() > max_bytes as u64 {
        crate::daemon::log_warn(
            "checkpoint",
            &format!(
                "checkpoint_backup_skip path={} reason=primary_exceeds_cap len={} cap={}",
                path.display(),
                meta.len(),
                max_bytes
            ),
        );
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    existing
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| CoreError::Io(e.to_string()))?;
    if bytes.len() > max_bytes {
        return Ok(None);
    }
    let valid = match validate {
        Some(validate) => validate(&bytes),
        None => serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_ok(),
    };
    if !valid {
        // Never rotate a corrupt/schema-invalid primary over a good backup.
        crate::daemon::log_warn(
            "checkpoint",
            &format!(
                "checkpoint_backup_skip path={} reason=primary_corrupt_or_invalid_json",
                path.display()
            ),
        );
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn validate_checkpoint_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> bool {
    serde_json::from_slice::<T>(bytes).is_ok()
}

fn write_json_atomic_capped<T: Serialize>(
    path: &Path,
    value: &T,
    max_bytes: usize,
    rotate_backup: bool,
    validate_prev: Option<fn(&[u8]) -> bool>,
) -> CoreResult<()> {
    // R-H4: compact JSON is ~3x smaller than pretty-printed JSON.
    let mut json = serde_json::to_string(value)?;
    json.push('\n');
    let bytes = json.as_bytes();
    if bytes.len() > max_bytes {
        return Err(CoreError::Json(format!(
            "Checkpoint JSON at {} exceeds max size {} bytes (serialized {} bytes)",
            path.display(),
            max_bytes,
            bytes.len()
        )));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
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
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        let tmp_meta = file.metadata()?;
        drop(file);
        // Reject a symlink/non-regular target and verify the existing target
        // handle matches the path via post-open fstat dev/ino compare.
        let mut existing = validate_existing_target(path)?;
        let bak_path = backup_path_for(path);
        let mut backup_written = false;
        if rotate_backup {
            // Fail closed on a symlinked/non-regular backup target even when
            // no previous primary is available yet.
            let _ = validate_existing_target(&bak_path)?;
            if let Some(existing_file) = existing.as_mut() {
                if let Some(prev_bytes) = read_previous_good_for_backup(
                    path,
                    existing_file,
                    max_bytes,
                    validate_prev,
                )? {
                    write_backup_bytes(&bak_path, &prev_bytes, max_bytes)?;
                    backup_written = true;
                }
            }
        }
        fs::rename(&tmp_path, path)?;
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
        if rotate_backup && !backup_written {
            // First save (or a corrupt primary with no good backup): ensure a
            // valid `.bak` exists so single-save corruption is recoverable,
            // while never overwriting an existing valid previous-good backup.
            let backup_valid = match read_json_file_capped::<serde::de::IgnoredAny>(
                &bak_path,
                max_bytes,
            ) {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(CoreError::Json(_)) => false,
                Err(other) => return Err(other),
            };
            if !backup_valid {
                write_backup_bytes(&bak_path, bytes, max_bytes)?;
            }
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let dir_handle = fs::File::open(parent).map_err(|e| {
                CoreError::Io(format!(
                    "failed to open checkpoint parent directory {} for fsync: {e}",
                    parent.display()
                ))
            })?;
            dir_handle.sync_all().map_err(|e| {
                CoreError::Io(format!(
                    "failed to fsync checkpoint parent directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

/// Writes JSON atomically: serialize first, write to a unique temp file in the
/// same directory, fsync, rename over target, then fsync parent (errors
/// propagated). On any error the previous checkpoint is preserved and the temp
/// file removed. Default cap is the 4 MiB [`MAX_CHECKPOINT_BYTES`] bound.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> CoreResult<()> {
    write_json_atomic_capped(path, value, MAX_CHECKPOINT_BYTES, false, None)
}

fn read_json_file_capped<T: serde::de::DeserializeOwned>(
    path: &Path,
    max_bytes: usize,
) -> CoreResult<Option<T>> {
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
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(CoreError::Io(err.to_string())),
        };
        let meta = file.metadata().map_err(|err| {
            CoreError::Io(format!(
                "failed to stat checkpoint {}: {err}",
                path.display()
            ))
        })?;
        if !meta.file_type().is_file() {
            return Err(CoreError::Io(format!(
                "checkpoint path is not a regular file: {}",
                path.display()
            )));
        }
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return Err(CoreError::Io(format!(
                    "refusing hardlink checkpoint path {} (nlink={})",
                    path.display(),
                    meta.nlink()
                )));
            }
        }
        same_file_and_not_symlink(path, &file)?;
        file
    };
    #[cfg(not(unix))]
    let file = match fs::File::open(path) {
        Ok(file) => {
            let meta = file.metadata().map_err(|err| {
                CoreError::Io(format!(
                    "failed to stat checkpoint {}: {err}",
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
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CoreError::Io(err.to_string())),
    };
    if file.metadata()?.len() > max_bytes as u64 {
        return Err(CoreError::Json(format!(
            "Checkpoint JSON at {} exceeds max size {} bytes",
            path.display(),
            max_bytes
        )));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(max_bytes as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| CoreError::Io(e.to_string()))?;
    if bytes.len() > max_bytes {
        return Err(CoreError::Json(format!(
            "Checkpoint JSON at {} exceeds max size {} bytes",
            path.display(),
            max_bytes
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        CoreError::Json(format!(
            "Checkpoint JSON at {} is not valid UTF-8",
            path.display()
        ))
    })?;
    let parsed = serde_json::from_str::<T>(&text).map_err(|e| {
        CoreError::Json(format!(
            "Malformed checkpoint JSON at {}: {e}",
            path.display()
        ))
    })?;
    Ok(Some(parsed))
}

/// Reads and parses JSON; missing file returns `Ok(None)`, malformed JSON is
/// an error. Uses the default 4 MiB [`MAX_CHECKPOINT_BYTES`] cap.
pub fn read_json_file<T: serde::de::DeserializeOwned>(path: &Path) -> CoreResult<Option<T>> {
    read_json_file_capped(path, MAX_CHECKPOINT_BYTES)
}

fn load_json_with_backup<T: serde::de::DeserializeOwned>(
    path: &Path,
    max_bytes: usize,
) -> CoreResult<Option<T>> {
    match read_json_file_capped::<T>(path, max_bytes) {
        Ok(Some(value)) => Ok(Some(value)),
        Ok(None) => {
            let bak = backup_path_for(path);
            match read_json_file_capped::<T>(&bak, max_bytes) {
                Ok(Some(recovered)) => {
                    crate::daemon::log_warn(
                        "checkpoint",
                        &format!(
                            "checkpoint_primary_missing_recovered path={} backup={}",
                            path.display(),
                            bak.display()
                        ),
                    );
                    Ok(Some(recovered))
                }
                Ok(None) => Ok(None),
                Err(other) => Err(other),
            }
        }
        Err(primary_err @ CoreError::Json(_)) => {
            let bak = backup_path_for(path);
            crate::daemon::log_warn(
                "checkpoint",
                &format!(
                    "checkpoint_primary_corrupt path={} error=\"{}\" action=recover backup={}",
                    path.display(),
                    primary_err,
                    bak.display()
                ),
            );
            match read_json_file_capped::<T>(&bak, max_bytes) {
                Ok(Some(recovered)) => {
                    crate::daemon::log_warn(
                        "checkpoint",
                        &format!(
                            "checkpoint_recovered path={} backup={}",
                            path.display(),
                            bak.display()
                        ),
                    );
                    Ok(Some(recovered))
                }
                Ok(None) => Err(primary_err),
                Err(CoreError::Json(bak_msg)) => {
                    crate::daemon::log_error(
                        "checkpoint",
                        &format!(
                            "checkpoint_backup_corrupt path={} error=\"{}\" backup={} backup_error=\"{}\"",
                            path.display(),
                            primary_err,
                            bak.display(),
                            bak_msg
                        ),
                    );
                    let primary_msg = match &primary_err {
                        CoreError::Json(m) => m.clone(),
                        _ => primary_err.to_string(),
                    };
                    Err(CoreError::Json(format!(
                        "{primary_msg}; backup {} also corrupt: {bak_msg}",
                        bak.display()
                    )))
                }
                Err(other) => {
                    // Symlink/permission errors on the backup fail closed.
                    crate::daemon::log_error(
                        "checkpoint",
                        &format!(
                            "checkpoint_backup_refused path={} error=\"{}\" backup={} backup_error=\"{}\"",
                            path.display(),
                            primary_err,
                            bak.display(),
                            other
                        ),
                    );
                    Err(other)
                }
            }
        }
        Err(other) => Err(other),
    }
}

#[derive(Clone, Debug)]
pub struct CheckpointStore<T> {
    path: PathBuf,
    max_bytes: usize,
    _marker: std::marker::PhantomData<T>,
}

impl<T: Serialize + serde::de::DeserializeOwned> CheckpointStore<T> {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: MAX_CHECKPOINT_BYTES,
            _marker: std::marker::PhantomData,
        }
    }

    /// Overrides the per-store checkpoint JSON byte cap (default
    /// [`MAX_CHECKPOINT_BYTES`], 4 MiB). Large daemons such as the indexer use
    /// 32 MiB while small daemons keep the 4 MiB default.
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes.max(1);
        self
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> CoreResult<Option<T>> {
        load_json_with_backup::<T>(&self.path, self.max_bytes)
    }

    pub fn save(&self, value: &T) -> CoreResult<()> {
        write_json_atomic_capped(
            &self.path,
            value,
            self.max_bytes,
            true,
            Some(validate_checkpoint_json::<T>),
        )
    }

    pub fn load_or_default(&self, factory: impl FnOnce() -> T) -> CoreResult<T> {
        Ok(self.load()?.unwrap_or_else(factory))
    }
}

/// Helper struct for checkpoint fields that may be absent or null.
pub fn default_zero_u128() -> u128 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::ser::Error as SerError;
    use serde::{Deserialize, Serialize};
    use tempfile::tempdir;

    #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct TestCheckpoint {
        version: u32,
        #[serde(with = "u128_serde")]
        total: u128,
        #[serde(with = "u128_serde")]
        max: u128,
        #[serde(with = "u128_serde")]
        zero: u128,
        label: String,
    }

    #[test]
    fn checkpoint_roundtrip_preserves_u128_as_decimal_strings() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let store = CheckpointStore::<TestCheckpoint>::new(&path);
        assert!(store.load().unwrap().is_none());
        let cp = TestCheckpoint {
            version: 1,
            total: 123_456_789_012_345_678_901_234_567_890u128,
            max: u128::MAX,
            zero: 0,
            label: "ok".to_string(),
        };
        store.save(&cp).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        // R-H4: compact single-line JSON (no pretty-print indentation/spaces).
        assert_eq!(text.trim_end().lines().count(), 1);
        assert!(text.contains("\"total\":\"123456789012345678901234567890\""));
        assert!(text.contains(&format!("\"max\":\"{}\"", u128::MAX)));
        assert!(text.contains("\"zero\":\"0\""));
        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded, cp);
        // Deserializer accepts hex strings and numeric JSON integers too.
        let alt = r#"{"version":1,"total":"0x10","max":"340282366920938463463374607431768211455","zero":0,"label":"x"}"#;
        let parsed: TestCheckpoint = serde_json::from_str(alt).unwrap();
        assert_eq!(parsed.total, 16);
        assert_eq!(parsed.max, u128::MAX);
        // Mode 0600 on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn checkpoint_serialization_failure_preserves_previous_file() {
        struct Failing;
        impl Serialize for Failing {
            fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(S::Error::custom("intentional serialization failure"))
            }
        }
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let store = CheckpointStore::<TestCheckpoint>::new(&path);
        let cp = TestCheckpoint {
            version: 1,
            total: 7,
            max: 8,
            zero: 0,
            label: "old".to_string(),
        };
        store.save(&cp).unwrap();
        let before = fs::read(&path).unwrap();
        let err = write_json_atomic(&path, &Failing).unwrap_err();
        assert!(err.to_string().contains("intentional"));
        assert_eq!(fs::read(&path).unwrap(), before);
        // No temp files left behind.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        // Overwrite works and malformed JSON errors clearly.
        let cp2 = TestCheckpoint {
            label: "new".to_string(),
            ..cp
        };
        store.save(&cp2).unwrap();
        assert_eq!(store.load().unwrap().unwrap().label, "new");
        // Corrupting the primary recovers the previous-good .bak written by
        // the last save (cp with label "old").
        fs::write(&path, "{not json").unwrap();
        let recovered = store.load().unwrap().unwrap();
        assert_eq!(recovered.label, "old");
        // Corrupting the backup as well surfaces the malformed JSON error.
        fs::write(&backup_path_for(&path), "{also not json").unwrap();
        let err = store.load().unwrap_err();
        assert!(err.to_string().contains("Malformed checkpoint JSON"), "{err}");
    }

    #[test]
    fn corrupt_primary_recovers_from_bak_and_keeps_symlink_errors_fatal() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let store = CheckpointStore::<TestCheckpoint>::new(&path);
        let cp1 = TestCheckpoint {
            version: 1,
            total: 1,
            max: 2,
            zero: 0,
            label: "first".to_string(),
        };
        let cp2 = TestCheckpoint {
            label: "second".to_string(),
            ..cp1.clone()
        };
        store.save(&cp1).unwrap();
        // First save seeds .bak with the new good state for single-save recovery.
        assert!(backup_path_for(&path).exists());
        assert_eq!(
            read_json_file_capped::<TestCheckpoint>(&backup_path_for(&path), MAX_CHECKPOINT_BYTES)
                .unwrap()
                .unwrap(),
            cp1
        );
        store.save(&cp2).unwrap();
        assert_eq!(store.load().unwrap().unwrap().label, "second");
        assert_eq!(store.load().unwrap().unwrap().total, 1);
        // Primary corrupt -> recover previous-good backup.
        fs::write(&path, b"{\"version\":1,\"total\":\"broken").unwrap();
        let recovered = store.load().unwrap().unwrap();
        assert_eq!(recovered, cp1);
        // Backup path itself must not be a symlink (fail closed).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let bak = backup_path_for(&path);
            fs::remove_file(&bak).unwrap();
            let real = dir.path().join("real-bak.json");
            fs::write(&real, serde_json::to_string(&cp2).unwrap()).unwrap();
            symlink(&real, &bak).unwrap();
            let err = store.load().unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
        }
    }

    #[test]
    fn checkpoint_store_with_max_bytes_allows_large_indexer_state() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("large-state.json");
        let big = TestCheckpoint {
            version: 1,
            total: 7,
            max: 8,
            zero: 0,
            label: "x".repeat(MAX_CHECKPOINT_BYTES + 1024),
        };
        let default_store = CheckpointStore::<TestCheckpoint>::new(&path);
        assert_eq!(default_store.max_bytes(), MAX_CHECKPOINT_BYTES);
        let err = default_store.save(&big).unwrap_err();
        assert!(err.to_string().contains("exceeds max size"), "{err}");

        let cap = 32 * 1024 * 1024;
        let big_store = CheckpointStore::<TestCheckpoint>::new(&path).with_max_bytes(cap);
        assert_eq!(big_store.max_bytes(), cap);
        big_store.save(&big).unwrap();
        assert!(fs::metadata(&path).unwrap().len() > MAX_CHECKPOINT_BYTES as u64);
        assert_eq!(big_store.load().unwrap().unwrap(), big);
        // The default-capped store still refuses to read an oversized primary.
        let err = default_store.load().unwrap_err();
        assert!(err.to_string().contains("exceeds max size"), "{err}");
    }

    #[test]
    fn load_or_default_returns_factory_on_missing() {
        let dir = tempdir().unwrap();
        let store = CheckpointStore::<TestCheckpoint>::new(dir.path().join("missing.json"));
        let cp = store
            .load_or_default(|| TestCheckpoint {
                version: 1,
                total: 1,
                max: 2,
                zero: 0,
                label: "default".to_string(),
            })
            .unwrap();
        assert_eq!(cp.label, "default");
    }
    #[test]
    fn checkpoint_write_rejects_serialized_payload_above_cap() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("oversized.json");
        let store = CheckpointStore::<TestCheckpoint>::new(&path);
        let cp = TestCheckpoint {
            version: 1,
            total: 1,
            max: 1,
            zero: 0,
            label: "x".repeat(MAX_CHECKPOINT_BYTES + 1),
        };
        let err = store.save(&cp).unwrap_err();
        assert!(err.to_string().contains("exceeds max size"), "{err}");
        assert!(!path.exists());
        // No temp files left behind.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn checkpoint_rejects_oversized_and_symlink_files() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("big.json");
        fs::write(&path, vec![b' '; MAX_CHECKPOINT_BYTES + 1]).unwrap();
        let store = CheckpointStore::<TestCheckpoint>::new(&path);
        let err = store.load().unwrap_err();
        assert!(err.to_string().contains("exceeds max size"), "{err}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = dir.path().join("real.json");
            fs::write(&real, b"{}").unwrap();
            let link = dir.path().join("link.json");
            symlink(&real, &link).unwrap();
            let store = CheckpointStore::<TestCheckpoint>::new(&link);
            let err = store.load().unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
            let cp = TestCheckpoint {
                version: 1,
                total: 1,
                max: 1,
                zero: 0,
                label: "x".to_string(),
            };
            let err = store.save(&cp).unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_read_rejects_fifo_without_blocking() {
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("state.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should execute");
        assert!(status.success(), "mkfifo failed");
        let started = std::time::Instant::now();
        let (tx, rx) = std::sync::mpsc::channel();
        let fifo_path = fifo.clone();
        std::thread::spawn(move || {
            let store = CheckpointStore::<TestCheckpoint>::new(fifo_path);
            let _ = tx.send(store.load());
        });
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("FIFO open must not block");
        assert!(result.is_err(), "FIFO checkpoint path must be rejected");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "FIFO rejection must complete in < 1s"
        );
    }

    #[test]
    fn missing_primary_recovers_from_existing_bak() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let store = CheckpointStore::<TestCheckpoint>::new(&path);
        let cp = TestCheckpoint {
            version: 1,
            total: 42,
            max: 99,
            zero: 0,
            label: "from-backup".to_string(),
        };
        store.save(&cp).unwrap();
        let bak = backup_path_for(&path);
        assert!(bak.exists());
        // Simulate a crash/loss where only the `.bak` remains.
        fs::remove_file(&path).unwrap();
        let recovered = store
            .load()
            .unwrap()
            .expect("missing primary must recover existing .bak");
        assert_eq!(recovered, cp);
        // With neither primary nor backup, missing still means None.
        fs::remove_file(&bak).unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn parent_directory_sync_errors_propagate_after_rename() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let sub = dir.path().join("state-dir");
        fs::create_dir(&sub).unwrap();
        let path = sub.join("state.json");
        let store = CheckpointStore::<TestCheckpoint>::new(&path);
        let cp = TestCheckpoint {
            version: 1,
            total: 7,
            max: 8,
            zero: 0,
            label: "sync".to_string(),
        };
        // Write+execute (no read) still permits temp creation and rename, but
        // File::open(parent) for the post-rename directory fsync fails.
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o300)).unwrap();
        let open_fails = fs::File::open(&sub).is_err();
        let result = store.save(&cp);
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        if open_fails {
            let err = result.expect_err("parent directory fsync failure must propagate");
            assert!(err.to_string().contains("parent directory"), "{err}");
            assert!(path.exists(), "rename itself completed before fsync failure");
        }
    }

    #[test]
    fn schema_invalid_primary_never_overwrites_valid_backup() {
        for invalid_primary in ["{}", "null"] {
            let dir = tempdir().unwrap();
            let path = dir.path().join("state.json");
            let store = CheckpointStore::<TestCheckpoint>::new(&path);
            let cp1 = TestCheckpoint {
                version: 1,
                total: 1,
                max: 2,
                zero: 0,
                label: "good-bak".to_string(),
            };
            let cp2 = TestCheckpoint {
                label: "second".to_string(),
                ..cp1.clone()
            };
            let cp3 = TestCheckpoint {
                label: "third".to_string(),
                ..cp1.clone()
            };
            store.save(&cp1).unwrap();
            store.save(&cp2).unwrap();
            let bak = backup_path_for(&path);
            assert_eq!(
                read_json_file_capped::<TestCheckpoint>(&bak, MAX_CHECKPOINT_BYTES)
                    .unwrap()
                    .unwrap(),
                cp1
            );
            // Primary becomes valid JSON but schema-invalid for T.
            fs::write(&path, invalid_primary).unwrap();
            store.save(&cp3).unwrap();
            // Valid previous-good .bak must be preserved, not replaced by {} / null.
            assert_eq!(
                read_json_file_capped::<TestCheckpoint>(&bak, MAX_CHECKPOINT_BYTES)
                    .unwrap()
                    .unwrap(),
                cp1
            );
            fs::write(&path, "{corrupt").unwrap();
            let recovered = store.load().unwrap().unwrap();
            assert_eq!(recovered, cp1);
        }
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_rejects_hardlink_primary_and_backup_paths() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let alias = dir.path().join("alias.json");
        let store = CheckpointStore::<TestCheckpoint>::new(&path);
        let cp = TestCheckpoint {
            version: 1,
            total: 3,
            max: 4,
            zero: 0,
            label: "hl".to_string(),
        };
        store.save(&cp).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        let alias_store = CheckpointStore::<TestCheckpoint>::new(&alias);
        let err = alias_store.load().unwrap_err();
        assert!(err.to_string().contains("hardlink"), "{err}");
        let err = alias_store.save(&cp).unwrap_err();
        assert!(err.to_string().contains("hardlink"), "{err}");
        fs::remove_file(&alias).unwrap();

        // Backup hardlink must be refused before rotation.
        let bak = backup_path_for(&path);
        let bak_alias = dir.path().join("bak-alias.json");
        fs::hard_link(&bak, &bak_alias).unwrap();
        let cp2 = TestCheckpoint {
            label: "next".to_string(),
            ..cp
        };
        let err = store.save(&cp2).unwrap_err();
        assert!(err.to_string().contains("hardlink"), "{err}");
        // Also fail-closed when reading a corrupt primary whose .bak is hardlinked.
        fs::remove_file(&bak_alias).unwrap();
        fs::remove_file(&bak).unwrap();
        fs::write(&bak, b"{}").unwrap();
        fs::hard_link(&bak, &bak_alias).unwrap();
        fs::write(&path, "{broken").unwrap();
        let err = store.load().unwrap_err();
        assert!(err.to_string().contains("hardlink"), "{err}");
    }

}
