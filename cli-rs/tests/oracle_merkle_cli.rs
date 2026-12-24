mod common;

use std::fs;

use common::*;
use serde_json::{json, Value};
use tempfile::tempdir;

const ORACLE_ROOT: &str = "cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51";
const EPOCH_PAYLOAD_HASH: &str =
    "6c32588ff0c9fd4af6cc7c364f39514b737d24c0aae5cbbcc07495be70851fd4";
const LEAF0_HASH: &str = "db817651191578069e6dc73800617a6a764957d002a55fa50290d48053da2e8d";
const LEAF1_HASH: &str = "18f9c03b6079e261e82a1e89b2c0c6e79abb946baf0eda76a27fc3b79cd8fa11";

fn golden_feeds() -> Value {
    json!([
        {
            "feed_id": 0,
            "price_wad": "5250000000000000000",
            "sigma_wad": "10000000000000000",
            "sample_ts": 1766259990u32
        },
        {
            "feed_id": 1,
            "price_wad": "1000000000000000000",
            "sigma_wad": "500000000000000",
            "sample_ts": 1766259991u32
        },
        {
            "feed_id": 2,
            "price_wad": "5565000000000000000",
            "sigma_wad": "15000000000000000",
            "sample_ts": 1766259992u32
        }
    ])
}

#[test]
fn oracle_merkle_build_and_inclusion_proof_roundtrip_golden() {
    let dir = tempdir().unwrap();
    let feeds_path = dir.path().join("feeds.json");
    write_file(
        &feeds_path,
        &serde_json::to_string_pretty(&golden_feeds()).unwrap(),
    );
    let tree_path = dir.path().join("tree.json");
    let out = run_cli(
        [
            "oracle-merkle",
            "build",
            "--input",
            feeds_path.to_str().unwrap(),
            "--epoch-id",
            "42",
            "--epoch-ts",
            "1766259995",
            "--out",
            tree_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&out, "oracle-merkle build");
    let stdout = stdout_string(&out);
    let tree: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(tree["format"], "aegis-pq-oracle-merkle");
    assert_eq!(tree["version"], 1);
    assert_eq!(tree["leaf_count"], 3);
    assert_eq!(tree["padded_leaf_count"], 4);
    assert_eq!(tree["root_hex"], ORACLE_ROOT);
    assert_eq!(tree["epoch_id"], 42);
    assert_eq!(tree["epoch_ts"], 1766259995u32);
    assert_eq!(tree["epoch_payload_hash_hex"], EPOCH_PAYLOAD_HASH);
    let proofs = tree["proofs"].as_array().unwrap();
    assert_eq!(proofs.len(), 3);
    assert_eq!(proofs[0]["feed_id"], 0);
    assert_eq!(proofs[0]["price_wad"], "5250000000000000000");
    assert_eq!(proofs[0]["sigma_wad"], "10000000000000000");
    assert_eq!(proofs[0]["leaf_hash_hex"], LEAF0_HASH);
    assert_eq!(proofs[1]["leaf_hash_hex"], LEAF1_HASH);
    for p in proofs {
        let steps = p["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 2, "3 leaves padded to 4 => depth 2");
        for s in steps {
            assert!(s["is_right"].is_boolean());
            assert_eq!(s["sibling_hex"].as_str().unwrap().len(), 64);
        }
    }
    // Feed 0 sibling at level 0 is feed 1 leaf hash (feed 0 is left)
    assert_eq!(proofs[0]["steps"][0]["is_right"], true);
    assert_eq!(proofs[0]["steps"][0]["sibling_hex"], LEAF1_HASH);
    assert_eq!(proofs[1]["steps"][0]["is_right"], false);
    assert_eq!(proofs[1]["steps"][0]["sibling_hex"], LEAF0_HASH);
    assert_eq!(fs::read_to_string(&tree_path).unwrap(), stdout);

    // Verify all proofs against tree output
    let ver = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            tree_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&ver, "oracle verify all");
    let ver_json: Value = serde_json::from_str(&stdout_string(&ver)).unwrap();
    assert_eq!(ver_json["valid"], true);
    assert_eq!(ver_json["root_hex"], ORACLE_ROOT);
    assert_eq!(
        ver_json["epoch_payload_hash_hex"],
        EPOCH_PAYLOAD_HASH
    );
    assert_eq!(
        ver_json["verified_feed_ids"],
        json!([0, 1, 2])
    );

    // Verify with input feeds (rebuilds tree and binds leaf values)
    let ver_input = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            tree_path.to_str().unwrap(),
            "--input",
            feeds_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&ver_input, "oracle verify with input");

    // Verify single feed
    let ver_one = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            tree_path.to_str().unwrap(),
            "--feed-id",
            "1",
        ],
        None,
    );
    assert_ok(&ver_one, "oracle verify feed 1");
    let one_json: Value = serde_json::from_str(&stdout_string(&ver_one)).unwrap();
    assert_eq!(one_json["verified_feed_ids"], json!([1]));

    // Non-existent feed id fails
    let ver_missing = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            tree_path.to_str().unwrap(),
            "--feed-id",
            "99",
        ],
        None,
    );
    assert_fail(&ver_missing, "verify missing feed");
    let missing_json: Value = serde_json::from_str(&stdout_string(&ver_missing)).unwrap();
    assert_eq!(missing_json["valid"], false);

    // Wrong root override fails
    let ver_wrong_root = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            tree_path.to_str().unwrap(),
            "--root",
            &hex_fill(0x99),
        ],
        None,
    );
    assert_fail(&ver_wrong_root, "verify wrong root");
}

#[test]
fn oracle_merkle_verify_rejects_tampering() {
    let dir = tempdir().unwrap();
    let feeds = golden_feeds();
    let feeds_path = dir.path().join("feeds.json");
    write_file(&feeds_path, &serde_json::to_string_pretty(&feeds).unwrap());
    let build = run_cli(
        [
            "oracle-merkle",
            "build",
            "--input",
            feeds_path.to_str().unwrap(),
            "--epoch-id",
            "42",
            "--epoch-ts",
            "1766259995",
        ],
        None,
    );
    assert_ok(&build, "build for tamper tests");
    let tree: Value = serde_json::from_str(&stdout_string(&build)).unwrap();

    // Tamper a proof sibling
    let mut bad_sib = tree.clone();
    let sib = bad_sib["proofs"][0]["steps"][1]["sibling_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let mut bytes = hex::decode(&sib).unwrap();
    bytes[0] ^= 0x01;
    bad_sib["proofs"][0]["steps"][1]["sibling_hex"] = json!(hex::encode(bytes));
    let p = dir.path().join("bad-sib.json");
    write_file(&p, &serde_json::to_string_pretty(&bad_sib).unwrap());
    let out = run_cli(
        ["oracle-merkle", "verify", "--proofs", p.to_str().unwrap()],
        None,
    );
    assert_fail(&out, "tampered sibling");
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
    assert!(j["reason"].as_str().unwrap().contains("inclusion proof failed"));

    // Tamper leaf price in proof -> leaf hash mismatch / proof fails
    let mut bad_leaf = tree.clone();
    bad_leaf["proofs"][1]["price_wad"] = json!("1000000000000000001");
    let p = dir.path().join("bad-leaf.json");
    write_file(&p, &serde_json::to_string_pretty(&bad_leaf).unwrap());
    let out = run_cli(
        ["oracle-merkle", "verify", "--proofs", p.to_str().unwrap()],
        None,
    );
    assert_fail(&out, "tampered leaf price");
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);

    // Tamper epoch payload hash
    let mut bad_payload = tree.clone();
    bad_payload["epoch_payload_hash_hex"] = json!(hex_fill(0xaa));
    let p = dir.path().join("bad-payload.json");
    write_file(&p, &serde_json::to_string_pretty(&bad_payload).unwrap());
    let out = run_cli(
        ["oracle-merkle", "verify", "--proofs", p.to_str().unwrap()],
        None,
    );
    assert_fail(&out, "tampered epoch payload hash");

    // Tampered input feed passed with --input -> root mismatch
    let mut bad_feeds = feeds.clone();
    bad_feeds[2]["price_wad"] = json!("5565000000000000001");
    let bad_feeds_path = dir.path().join("bad-feeds.json");
    write_file(
        &bad_feeds_path,
        &serde_json::to_string_pretty(&bad_feeds).unwrap(),
    );
    let tree_path = dir.path().join("tree.json");
    write_file(&tree_path, &serde_json::to_string_pretty(&tree).unwrap());
    let out = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            tree_path.to_str().unwrap(),
            "--input",
            bad_feeds_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "tampered input feeds");
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
}

#[test]
fn oracle_merkle_build_rejects_invalid_inputs_and_accepts_numeric_fields() {
    let dir = tempdir().unwrap();

    let dup = json!([
        {"feed_id": 1, "price_wad": "1", "sigma_wad": "2", "sample_ts": 3},
        {"feed_id": 1, "price_wad": "4", "sigma_wad": "5", "sample_ts": 6}
    ]);
    let p = dir.path().join("dup.json");
    write_file(&p, &serde_json::to_string(&dup).unwrap());
    let out = run_cli(
        ["oracle-merkle", "build", "--input", p.to_str().unwrap()],
        None,
    );
    assert_fail(&out, "duplicate feed id");

    let sentinel = json!([
        {"feed_id": 65535, "price_wad": "1", "sigma_wad": "2", "sample_ts": 3}
    ]);
    let p = dir.path().join("sentinel.json");
    write_file(&p, &serde_json::to_string(&sentinel).unwrap());
    let out = run_cli(
        ["oracle-merkle", "build", "--input", p.to_str().unwrap()],
        None,
    );
    assert_fail(&out, "reserved sentinel feed id");

    let p = dir.path().join("empty.json");
    write_file(&p, "[]");
    let out = run_cli(
        ["oracle-merkle", "build", "--input", p.to_str().unwrap()],
        None,
    );
    assert_fail(&out, "empty feed array");

    let p = dir.path().join("bad-json.json");
    write_file(&p, "{not json");
    let out = run_cli(
        ["oracle-merkle", "build", "--input", p.to_str().unwrap()],
        None,
    );
    assert_fail(&out, "malformed JSON");

    let p = dir.path().join("bad-u128.json");
    write_file(
        &p,
        r#"[{"feed_id":0,"price_wad":"not-a-number","sigma_wad":"1","sample_ts":1}]"#,
    );
    let out = run_cli(
        ["oracle-merkle", "build", "--input", p.to_str().unwrap()],
        None,
    );
    assert_fail(&out, "invalid u128 string");

    // Numeric fields and object wrapper with "feeds" accepted
    let numeric = json!({
        "feeds": [
            {"feed_id": 0, "price_wad": 1, "sigma_wad": 2, "sample_ts": 3},
            {"feed_id": 1, "price_wad": 4, "sigma_wad": 5, "sample_ts": 6}
        ]
    });
    let p = dir.path().join("numeric.json");
    write_file(&p, &serde_json::to_string(&numeric).unwrap());
    let out = run_cli(
        ["oracle-merkle", "build", "--input", p.to_str().unwrap()],
        None,
    );
    assert_ok(&out, "numeric feed input");
    let tree: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(tree["leaf_count"], 2);
    assert_eq!(tree["padded_leaf_count"], 2);
    assert_eq!(tree["proofs"][0]["price_wad"], "1");
    let tree_path = dir.path().join("numeric-tree.json");
    write_file(&tree_path, &serde_json::to_string_pretty(&tree).unwrap());
    let ver = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            tree_path.to_str().unwrap(),
            "--input",
            p.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&ver, "verify numeric feed input");
}
