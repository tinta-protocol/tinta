//! Oracle Merkle epoch bundle helpers shared by the liquidator and indexer.

use std::io::Read;
use std::path::Path;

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

fn read_limited_regular_file(path: &Path, max_bytes: usize, label: &str) -> CoreResult<String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        let hint = if e.kind() == std::io::ErrorKind::NotFound {
            " (hint: ORACLE_BUNDLE_PATH / ORACLE_CHECKPOINT_PATH must point to an existing oracle relayer checkpoint JSON, e.g. oracle-state.json written by aegis-oracle-relayer, or a standalone bundle emitted via ORACLE_BUNDLE_OUT_PATH)"
        } else {
            ""
        };
        CoreError::Io(format!("failed to stat {label} {}: {e}{hint}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(CoreError::invalid(format!(
            "refusing symlink {label} path {}",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(CoreError::invalid(format!(
            "{label} path is not a regular file: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(CoreError::invalid(format!(
            "{label} exceeds max size {max_bytes} bytes"
        )));
    }
    let file = std::fs::File::open(path)
        .map_err(|e| CoreError::Io(format!("failed to open {label}: {e}")))?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(CoreError::invalid(format!(
            "{label} exceeds max size {max_bytes} bytes"
        )));
    }
    String::from_utf8(bytes)
        .map_err(|_| CoreError::invalid(format!("{label} is not valid UTF-8")))
}

/// Reads the optional epoch metadata + feed snapshots from a relayer checkpoint
/// (`last_unsigned_bundle.leaves`) or standalone oracle bundle file.
pub fn load_feed_snapshots_with_epoch(
    path: &Path,
) -> CoreResult<(Option<u64>, Vec<FeedSnapshot>)> {
    let text = read_limited_regular_file(path, MAX_FEED_BUNDLE_BYTES, "feed snapshot file")?;
    let value: Value = serde_json::from_str(&text)?;
    let mut epoch_id: Option<u64> = None;
    let arr = if let Some(a) = value.as_array() {
        a.clone()
    } else if let Some(obj) = value.as_object() {
        if let Some(epoch) = obj
            .get("epochId")
            .or_else(|| obj.get("epoch_id"))
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        {
            epoch_id = Some(epoch);
        }
        if let Some(a) = obj.get("feeds").and_then(|v| v.as_array()) {
            a.clone()
        } else if let Some(a) = obj.get("leaves").and_then(|v| v.as_array()) {
            a.clone()
        } else if let Some(bundle) = obj
            .get("last_unsigned_bundle")
            .or_else(|| obj.get("lastUnsignedBundle"))
        {
            if let Some(epoch) = bundle
                .get("epochId")
                .or_else(|| bundle.get("epoch_id"))
                .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            {
                epoch_id = Some(epoch);
            }
            bundle
                .get("leaves")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    CoreError::invalid(
                        "relayer checkpoint last_unsigned_bundle is missing leaves array",
                    )
                })?
                .clone()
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
