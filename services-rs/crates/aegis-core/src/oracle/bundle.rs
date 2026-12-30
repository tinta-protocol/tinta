//! Oracle Merkle epoch bundle helpers shared by the liquidator and indexer.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::error::{CoreError, CoreResult};
use crate::liquidation::FeedSnapshot;
use crate::oracle::sources::parse_uint_string;
use crate::ton::payloads::pack_dual_oracle_proof_cell;
use crate::ton::cell::Cell;
use crate::{OracleMerkleTree, OraclePriceLeaf, OracleProof};

/// Strict JSON input cap for local feed bundle files (4 MiB).
pub const MAX_FEED_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

pub struct OracleBundle {
    tree: OracleMerkleTree,
    leaves: Vec<OraclePriceLeaf>,
}

impl std::fmt::Debug for OracleBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OracleBundle")
            .field("leaves", &self.leaves.len())
            .field("root", &hex::encode(self.root()))
            .finish()
    }
}

impl OracleBundle {
    pub fn from_leaves(leaves: &[OraclePriceLeaf]) -> CoreResult<Self> {
        if leaves.is_empty() || leaves.len() > 256 {
            return Err(CoreError::invalid(
                "oracle bundle must contain 1..=256 leaves",
            ));
        }
        let tree = OracleMerkleTree::new(leaves)?;
        Ok(Self {
            tree,
            leaves: leaves.to_vec(),
        })
    }

    pub fn from_feed_snapshots(feeds: &[FeedSnapshot]) -> CoreResult<Self> {
        if feeds.is_empty() {
            return Err(CoreError::invalid("oracle feed snapshot set is empty"));
        }
        if feeds.len() > 256 {
            return Err(CoreError::invalid(
                "oracle feed snapshot set exceeds max 256 feeds",
            ));
        }
        let leaves: Vec<OraclePriceLeaf> = feeds
            .iter()
            .map(|f| OraclePriceLeaf {
                feed_id: f.feed_id,
                price_wad: f.price_wad,
                sigma_wad: f.sigma0_wad,
                sample_ts: f.sample_ts,
            })
            .collect();
        Self::from_leaves(&leaves)
    }

    pub fn root(&self) -> [u8; 32] {
        self.tree.root()
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root())
    }

    pub fn leaves(&self) -> &[OraclePriceLeaf] {
        &self.leaves
    }

    pub fn proof_for_feed(&self, feed_id: u16) -> CoreResult<OracleProof> {
        self.tree
            .proof_for_feed(feed_id)
            .map_err(|e| CoreError::NotFound(format!("oracle feed {feed_id}: {e}")))
    }

    pub fn dual_proof_cell(&self, col_feed_id: u16, loan_feed_id: u16) -> CoreResult<Cell> {
        let col = self.proof_for_feed(col_feed_id)?;
        let loan = self.proof_for_feed(loan_feed_id)?;
        pack_dual_oracle_proof_cell(&col, &loan)
    }
}

fn json_u128(v: &Value, field: &str) -> CoreResult<u128> {
    parse_uint_string(v, field)
}

fn json_u16(v: &Value, field: &str) -> CoreResult<u16> {
    let n = json_u128(v, field)?;
    u16::try_from(n).map_err(|_| CoreError::invalid(format!("{field} out of u16 range")))
}

fn json_u32(v: &Value, field: &str) -> CoreResult<u32> {
    let n = json_u128(v, field)?;
    u32::try_from(n).map_err(|_| CoreError::invalid(format!("{field} out of u32 range")))
}

fn field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    names: &[&str],
) -> Option<&'a Value> {
    names.iter().find_map(|n| obj.get(*n))
}

fn parse_epoch_id_value(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn epoch_id_from_obj(obj: &serde_json::Map<String, Value>, names: &[&str]) -> Option<u64> {
    field(obj, names).and_then(parse_epoch_id_value)
}

fn first_array<'a>(
    obj: &'a serde_json::Map<String, Value>,
    names: &[&str],
) -> Option<&'a Vec<Value>> {
    names
        .iter()
        .find_map(|n| obj.get(*n).and_then(|v| v.as_array()))
}

fn bundle_path_hint() -> &'static str {
    " (hint: ORACLE_BUNDLE_PATH / ORACLE_CHECKPOINT_PATH must point to an existing oracle relayer checkpoint JSON, e.g. oracle-state.json written by aegis-oracle-relayer, or a standalone bundle emitted via ORACLE_BUNDLE_OUT_PATH)"
}

/// Hardened bounded UTF-8 reader for local JSON inputs: opens the path with
/// `O_NOFOLLOW | O_NONBLOCK` on Unix, validates the opened descriptor via
/// `fstat` (regular file, not a hardlink, size cap) and reads at most
/// `max_bytes + 1` bytes. Symlinks, FIFOs, directories and oversized inputs
/// fail closed.
pub fn read_bounded_regular_file_utf8(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> CoreResult<String> {
    let bytes = read_bounded_regular_file(path, max_bytes, label)?;
    String::from_utf8(bytes)
        .map_err(|_| CoreError::invalid(format!("{label} is not valid UTF-8")))
}

fn read_bounded_regular_file(path: &Path, max_bytes: usize, label: &str) -> CoreResult<Vec<u8>> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(CoreError::invalid(format!(
                    "refusing symlink {label} path {}",
                    path.display()
                )));
            }
            Err(e) => {
                let hint = if e.kind() == std::io::ErrorKind::NotFound {
                    bundle_path_hint()
                } else {
                    ""
                };
                return Err(CoreError::Io(format!(
                    "failed to open {label} {}: {e}{hint}",
                    path.display()
                )));
            }
        }
    };
    #[cfg(not(unix))]
    let file = {
        let path_meta = std::fs::symlink_metadata(path).map_err(|e| {
            let hint = if e.kind() == std::io::ErrorKind::NotFound {
                bundle_path_hint()
            } else {
                ""
            };
            CoreError::Io(format!(
                "failed to stat {label} {}: {e}{hint}",
                path.display()
            ))
        })?;
        if path_meta.file_type().is_symlink() {
            return Err(CoreError::invalid(format!(
                "refusing symlink {label} path {}",
                path.display()
            )));
        }
        if !path_meta.file_type().is_file() {
            return Err(CoreError::invalid(format!(
                "{label} path is not a regular file: {}",
                path.display()
            )));
        }
        std::fs::File::open(path).map_err(|e| {
            CoreError::Io(format!(
                "failed to open {label} {}: {e}",
                path.display()
            ))
        })?
    };
    let meta = file.metadata().map_err(|e| {
        CoreError::Io(format!(
            "failed to stat {label} {}: {e}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(CoreError::invalid(format!(
            "{label} path is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(CoreError::invalid(format!(
                "refusing hardlink {label} path {} (nlink={})",
                path.display(),
                meta.nlink()
            )));
        }
        let path_meta = std::fs::symlink_metadata(path).map_err(|e| {
            CoreError::Io(format!(
                "failed to stat {label} {}: {e}",
                path.display()
            ))
        })?;
        if path_meta.file_type().is_symlink() {
            return Err(CoreError::invalid(format!(
                "refusing symlink {label} path {}",
                path.display()
            )));
        }
        if path_meta.dev() != meta.dev() || path_meta.ino() != meta.ino() {
            return Err(CoreError::invalid(format!(
                "{label} path changed while opening (symlink/TOCTOU refused): {}",
                path.display()
            )));
        }
    }
    if meta.len() > max_bytes as u64 {
        return Err(CoreError::invalid(format!(
            "{label} exceeds max size {max_bytes} bytes"
        )));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(max_bytes as u64 + 1);
    limited.read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(CoreError::invalid(format!(
            "{label} exceeds max size {max_bytes} bytes"
        )));
    }
    Ok(bytes)
}

fn read_limited_regular_file(path: &Path, max_bytes: usize, label: &str) -> CoreResult<String> {
    read_bounded_regular_file_utf8(path, max_bytes, label)
}

/// Lists regular `.json` files in `dir` (sorted, capped at `max_entries`)
/// without following symlinks. On Unix the directory is opened with
/// `O_NOFOLLOW | O_NONBLOCK | O_DIRECTORY`, verified via fd metadata and
/// inode equality before and after listing; symlink/non-directory paths fail
/// closed. Returns `Ok(None)` when the directory does not exist.
pub fn list_json_regular_files_no_follow(
    dir: &Path,
    label: &str,
    max_entries: usize,
) -> CoreResult<Option<Vec<PathBuf>>> {
    #[cfg(unix)]
    let dir_file = {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_DIRECTORY)
            .open(dir)
        {
            Ok(file) => file,
            Err(e) => {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    return Err(CoreError::invalid(format!(
                        "refusing symlink {label} path {}",
                        dir.display()
                    )));
                }
                let path_is_symlink = std::fs::symlink_metadata(dir)
                    .map(|path_meta| path_meta.file_type().is_symlink())
                    .unwrap_or(false);
                if path_is_symlink {
                    return Err(CoreError::invalid(format!(
                        "refusing symlink {label} path {}",
                        dir.display()
                    )));
                }
                if e.kind() == std::io::ErrorKind::NotFound {
                    return Ok(None);
                }
                if e.raw_os_error() == Some(libc::ENOTDIR) {
                    return Err(CoreError::invalid(format!(
                        "{label} path is not a directory: {}",
                        dir.display()
                    )));
                }
                return Err(CoreError::Io(format!(
                    "failed to open {label} {}: {e}",
                    dir.display()
                )));
            }
        }
    };
    #[cfg(not(unix))]
    let dir_file = {
        let meta = match std::fs::symlink_metadata(dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(CoreError::Io(format!(
                    "failed to stat {label} {}: {e}",
                    dir.display()
                )))
            }
        };
        if meta.file_type().is_symlink() {
            return Err(CoreError::invalid(format!(
                "refusing symlink {label} path {}",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(CoreError::invalid(format!(
                "{label} path is not a directory: {}",
                dir.display()
            )));
        }
        std::fs::File::open(dir).map_err(|e| {
            CoreError::Io(format!("failed to open {label} {}: {e}", dir.display()))
        })?
    };
    let dir_meta = dir_file.metadata().map_err(|e| {
        CoreError::Io(format!(
            "failed to stat {label} {}: {e}",
            dir.display()
        ))
    })?;
    if !dir_meta.file_type().is_dir() {
        return Err(CoreError::invalid(format!(
            "{label} path is not a directory: {}",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let path_meta = std::fs::symlink_metadata(dir).map_err(|e| {
            CoreError::Io(format!(
                "failed to stat {label} {}: {e}",
                dir.display()
            ))
        })?;
        if path_meta.file_type().is_symlink() {
            return Err(CoreError::invalid(format!(
                "refusing symlink {label} path {}",
                dir.display()
            )));
        }
        if path_meta.dev() != dir_meta.dev() || path_meta.ino() != dir_meta.ino() {
            return Err(CoreError::invalid(format!(
                "{label} path changed while opening (symlink/TOCTOU refused): {}",
                dir.display()
            )));
        }
    }
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| {
        CoreError::Io(format!(
            "failed to read {label} {}: {e}",
            dir.display()
        ))
    })? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            match entry.file_type() {
                Ok(file_type) if file_type.is_file() => paths.push(path),
                _ => {}
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let after_meta = std::fs::symlink_metadata(dir).map_err(|e| {
            CoreError::Io(format!(
                "failed to stat {label} {}: {e}",
                dir.display()
            ))
        })?;
        if after_meta.file_type().is_symlink()
            || after_meta.dev() != dir_meta.dev()
            || after_meta.ino() != dir_meta.ino()
        {
            return Err(CoreError::invalid(format!(
                "{label} path changed while listing (symlink/TOCTOU refused): {}",
                dir.display()
            )));
        }
    }
    drop(dir_file);
    paths.sort();
    paths.truncate(max_entries);
    Ok(Some(paths))
}

/// Reads the optional epoch metadata + feed snapshots from a relayer checkpoint
/// (`lastUnsignedBundle` / `last_unsigned_bundle` with `leaves`, `feeds` or
/// `proofs`) or a standalone oracle proof bundle file.
pub fn load_feed_snapshots_with_epoch(
    path: &Path,
) -> CoreResult<(Option<u64>, Vec<FeedSnapshot>)> {
    let text = read_limited_regular_file(path, MAX_FEED_BUNDLE_BYTES, "feed snapshot file")?;
    let value: Value = serde_json::from_str(&text)?;
    let mut epoch_id: Option<u64> = None;
    let arr = if let Some(a) = value.as_array() {
        a.clone()
    } else if let Some(obj) = value.as_object() {
        // OracleCheckpointV1 camelCase and snake_case top-level metadata.
        epoch_id = epoch_id_from_obj(obj, &["epochId", "epoch_id", "lastEpochId", "last_epoch_id"]);
        let bundle = field(
            obj,
            &[
                "lastUnsignedBundle",
                "last_unsigned_bundle",
                "lastSignedBundle",
                "last_signed_bundle",
            ],
        )
        .and_then(Value::as_object);
        if let Some(bundle) = bundle {
            if let Some(epoch) = epoch_id_from_obj(bundle, &["epochId", "epoch_id"]) {
                epoch_id = Some(epoch);
            }
            first_array(bundle, &["leaves", "feeds", "proofs"])
                .ok_or_else(|| {
                    CoreError::invalid(
                        "relayer checkpoint last_unsigned_bundle is missing leaves array",
                    )
                })?
                .clone()
        } else if let Some(a) = first_array(obj, &["feeds", "leaves", "proofs"]) {
            a.clone()
        } else {
            return Err(CoreError::invalid(
                "feed snapshot file must contain a feeds array or relayer bundle leaves",
            ));
        }
    } else {
        return Err(CoreError::invalid(
            "feed snapshot file must be JSON array or object",
        ));
    };
    let feeds = parse_feed_snapshots_value(&arr)?;
    Ok((epoch_id, feeds))
}

/// Reads feed snapshots from a simple `{"feeds":[...]}` JSON array or from the
/// oracle relayer checkpoint (`last_unsigned_bundle.leaves` / `lastSignedBundle`).
pub fn load_feed_snapshots_from_file(path: &Path) -> CoreResult<Vec<FeedSnapshot>> {
    let (_, feeds) = load_feed_snapshots_with_epoch(path)?;
    Ok(feeds)
}

fn parse_feed_snapshots_value(arr: &[Value]) -> CoreResult<Vec<FeedSnapshot>> {
    if arr.len() > 4096 {
        return Err(CoreError::invalid(
            "feed snapshot file contains too many feeds",
        ));
    }
    let mut feeds = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| CoreError::invalid(format!("feeds[{i}] must be an object")))?;
        let feed_id = json_u16(
            field(obj, &["feed_id", "feedId"])
                .ok_or_else(|| CoreError::invalid(format!("feeds[{i}].feed_id missing")))?,
            "feed_id",
        )?;
        let price_wad = json_u128(
            field(
                obj,
                &[
                    "price_wad",
                    "priceWad",
                    "median_price_wad",
                    "medianPriceWad",
                ],
            )
            .ok_or_else(|| CoreError::invalid(format!("feeds[{i}].price_wad missing")))?,
            "price_wad",
        )?;
        let sigma0_wad = json_u128(
            field(obj, &["sigma0_wad", "sigma0Wad", "sigma_wad", "sigmaWad"])
                .ok_or_else(|| CoreError::invalid(format!("feeds[{i}].sigma_wad missing")))?,
            "sigma_wad",
        )?;
        let sample_ts = json_u32(
            field(obj, &["sample_ts", "sampleTs"])
                .ok_or_else(|| CoreError::invalid(format!("feeds[{i}].sample_ts missing")))?,
            "sample_ts",
        )?;
        feeds.push(FeedSnapshot {
            feed_id,
            price_wad,
            sigma0_wad,
            sample_ts,
        });
    }
    Ok(feeds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn loads_oracle_checkpoint_v1_and_proof_bundle_shapes() {
        let dir = tempdir().unwrap();

        // OracleCheckpointV1 camelCase: epoch id at lastEpochId and bundle
        // fields under lastUnsignedBundle with `feeds`.
        let checkpoint = dir.path().join("oracle-state.json");
        std::fs::write(
            &checkpoint,
            r#"{
                "version": 1,
                "cycleCount": 7,
                "lastEpochId": 42,
                "lastEpochTs": 1700000000,
                "lastRootHex": "aa",
                "lastPayloadHashHex": "bb",
                "feeds": [],
                "lastUnsignedBundle": {
                    "epochId": 42,
                    "epochTs": 1700000000,
                    "priceRootHex": "aa",
                    "feeds": [
                        {
                            "feedId": 1,
                            "symbol": "TON/USD",
                            "medianPriceWad": "2500000000000000000",
                            "sigma0Wad": "5000000000000000",
                            "sampleTs": 1700000001,
                            "usedSources": 3,
                            "rejectedSources": []
                        }
                    ]
                }
            }"#,
        )
        .unwrap();
        let (epoch, feeds) = load_feed_snapshots_with_epoch(&checkpoint).unwrap();
        assert_eq!(epoch, Some(42));
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].feed_id, 1);
        assert_eq!(feeds[0].price_wad, 2_500_000_000_000_000_000);
        assert_eq!(feeds[0].sigma0_wad, 5_000_000_000_000_000);
        assert_eq!(feeds[0].sample_ts, 1_700_000_001);

        // OracleCheckpointV1 snake_case with proofs inside the bundle and no
        // top-level epoch id: epochId comes from last_unsigned_bundle.
        let snake = dir.path().join("snake.json");
        std::fs::write(
            &snake,
            r#"{
                "version": 1,
                "last_unsigned_bundle": {
                    "epoch_id": 77,
                    "epoch_ts": 1700000000,
                    "price_root_hex": "cc",
                    "proofs": [
                        {
                            "feedId": 2,
                            "priceWad": "1000000000000000000",
                            "sigmaWad": "1000000000000000",
                            "sampleTs": 1700000002,
                            "leafHashHex": "dd",
                            "steps": []
                        }
                    ]
                }
            }"#,
        )
        .unwrap();
        let (epoch, feeds) = load_feed_snapshots_with_epoch(&snake).unwrap();
        assert_eq!(epoch, Some(77));
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].feed_id, 2);

        // Standalone proof bundle shape with epochId + proofs.
        let standalone = dir.path().join("standalone.json");
        std::fs::write(
            &standalone,
            r#"{
                "epochId": 9,
                "epochTs": 1700000000,
                "priceRootHex": "ee",
                "proofs": [
                    {
                        "feedId": 0,
                        "priceWad": "3000000000000000000",
                        "sigmaWad": "2000000000000000",
                        "sampleTs": 1700000003
                    }
                ]
            }"#,
        )
        .unwrap();
        let (epoch, feeds) = load_feed_snapshots_with_epoch(&standalone).unwrap();
        assert_eq!(epoch, Some(9));
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].price_wad, 3_000_000_000_000_000_000);
        assert_eq!(feeds, load_feed_snapshots_from_file(&standalone).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn hardened_bundle_reader_rejects_symlinks_and_symlinked_directories() {
        let dir = tempdir().unwrap();
        let real = dir.path().join("feeds.json");
        std::fs::write(
            &real,
            r#"{"feeds":[{"feedId":1,"priceWad":"123","sigmaWad":"4","sampleTs":5}]}"#,
        )
        .unwrap();
        assert_eq!(load_feed_snapshots_from_file(&real).unwrap().len(), 1);

        // O_NOFOLLOW + fd metadata rejects a symlink even though it points at
        // a valid regular file.
        let link = dir.path().join("feeds-link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = load_feed_snapshots_from_file(&link).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");

        // Directory listing helper rejects a symlinked directory and filters
        // symlinked entries rather than following them.
        let real_dir = dir.path().join("entries");
        std::fs::create_dir(&real_dir).unwrap();
        std::fs::write(real_dir.join("good.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(&real, real_dir.join("evil.json")).unwrap();
        let listed = list_json_regular_files_no_follow(&real_dir, "test dir", 16)
            .unwrap()
            .unwrap();
        assert_eq!(listed, vec![real_dir.join("good.json")]);
        let dir_link = dir.path().join("entries-link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
        let err = list_json_regular_files_no_follow(&dir_link, "test dir", 16).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(list_json_regular_files_no_follow(
            &dir.path().join("missing"),
            "test dir",
            16
        )
        .unwrap()
        .is_none());
    }
}
