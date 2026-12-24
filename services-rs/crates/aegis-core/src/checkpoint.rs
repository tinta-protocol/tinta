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

/// Maximum accepted checkpoint JSON size (4 MiB) to bound untrusted file input.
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

/// Writes JSON atomically: serialize first, write to a unique temp file in the
/// same directory, fsync, rename over target, then best-effort fsync parent.
/// On any error the previous checkpoint is preserved and the temp file removed.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> CoreResult<()> {
    // R-H4: compact JSON is ~3x smaller than pretty-printed JSON, keeping
    // multi-thousand-account checkpoints comfortably under the 4 MiB read cap.
    let mut json = serde_json::to_string(value)?;
    json.push('\n');
    let bytes = json.as_bytes();
    if bytes.len() > MAX_CHECKPOINT_BYTES {
        return Err(CoreError::Json(format!(
            "Checkpoint JSON at {} exceeds max size {} bytes (serialized {} bytes)",
            path.display(),
            MAX_CHECKPOINT_BYTES,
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
    let result = (|| -> CoreResult<()> {
        let mut file = opts.open(&tmp_path)?;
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
                )))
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

/// Reads and parses JSON; missing file returns `Ok(None)`, malformed JSON is
/// an error.
pub fn read_json_file<T: serde::de::DeserializeOwned>(path: &Path) -> CoreResult<Option<T>> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CoreError::Io(e.to_string())),
    };
    // Post-open fstat dev/ino verification matches `keystore.rs` and closes
    // the check-then-open symlink TOCTOU window.
    same_file_and_not_symlink(path, &file)?;
    if file.metadata()?.len() > MAX_CHECKPOINT_BYTES as u64 {
        return Err(CoreError::Json(format!(
            "Checkpoint JSON at {} exceeds max size {} bytes",
            path.display(),
            MAX_CHECKPOINT_BYTES
        )));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_CHECKPOINT_BYTES as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| CoreError::Io(e.to_string()))?;
    if bytes.len() > MAX_CHECKPOINT_BYTES {
        return Err(CoreError::Json(format!(
            "Checkpoint JSON at {} exceeds max size {} bytes",
            path.display(),
            MAX_CHECKPOINT_BYTES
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

#[derive(Clone, Debug)]
pub struct CheckpointStore<T> {
    path: PathBuf,
    _marker: std::marker::PhantomData<T>,
}

impl<T: Serialize + serde::de::DeserializeOwned> CheckpointStore<T> {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            _marker: std::marker::PhantomData,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> CoreResult<Option<T>> {
        read_json_file(&self.path)
    }

    pub fn save(&self, value: &T) -> CoreResult<()> {
        write_json_atomic(&self.path, value)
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

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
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
        fs::write(&path, "{not json").unwrap();
        let err = store.load().unwrap_err();
        assert!(err.to_string().contains("Malformed checkpoint JSON"));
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

}
