mod common;

use std::fs;

use aegis_cli::{create_keystore_from_seeds, save_keystore, SignatureJson};
use common::*;
use serde_json::Value;
use tempfile::tempdir;

const PASS: &str = "golden-vector-passphrase";
const FULL_H12_ROOT: &str = "3419f4522d75c443de3d68d4bf4e4bb899901894760fd0eb9673f31d7108379c";
const GOLDEN_MSG_HASH: &str =
    "b45ffd9685c44f20c241ad3e795691d7898c54542fa5b4e4eb5d3843a78bd07d";
const GOLDEN_CHAIN_0: &str =
    "23bf3d292dc7996a0d1999d2afead5da1d1be4ed5d646db1af5f0f1997a412d7";
const GOLDEN_CHAIN_135: &str =
    "f6be6390c3652f3201a9378bb17714b4945927ccb595b3e7ae8226675647bdd6";

#[test]
fn sign_and_verify_golden_vector_matches_crypto_rs() {
    let dir = tempdir().unwrap();
    let ks_path = dir.path().join("golden-ks.json");
    let master = [0x11u8; 32];
    let pk_seed = [0x22u8; 32];
    let ks = create_keystore_from_seeds(&master, &pk_seed, 12, PASS.as_bytes()).unwrap();
    assert_eq!(
        ks.public.root_hex, FULL_H12_ROOT,
        "full H=12 root must match crypto-rs HILL_CLIMB_LEDGER golden root"
    );
    save_keystore(&ks_path, &ks).unwrap();

    let sig_path = dir.path().join("golden-sig.json");
    let contract = hex_fill(0x33);
    let payload = hex_fill(0x44);
    let out = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--leaf",
            "5",
            "--workchain",
            "0",
            "--contract-addr",
            &contract,
            "--network-id",
            "-239",
            "--valid-until",
            "1766260000",
            "--payload-hash",
            &payload,
            "--out",
            sig_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&out, "golden sign");
    let stdout = stdout_string(&out);
    let sig: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(sig["format"], "aegis-pq-signature");
    assert_eq!(sig["version"], 1);
    assert_eq!(sig["scheme"], "WOTS+C-256-Fast");
    assert_eq!(sig["root_hex"], FULL_H12_ROOT);
    assert_eq!(sig["pk_seed_hex"], hex_fill(0x22));
    assert_eq!(sig["height"], 12);
    assert_eq!(sig["leaf_idx"], 5);
    assert_eq!(sig["slot"], 0);
    assert_eq!(sig["slot_offset"], 5);
    assert_eq!(sig["valid_until"], 1766260000u64);
    assert_eq!(sig["counter"], 49191);
    assert_eq!(sig["msg_hash"], GOLDEN_MSG_HASH);
    let chains = sig["chains"].as_array().unwrap();
    assert_eq!(chains.len(), 136);
    assert_eq!(chains[0], GOLDEN_CHAIN_0);
    assert_eq!(chains[135], GOLDEN_CHAIN_135);
    for (i, c) in chains.iter().enumerate() {
        let s = c.as_str().unwrap();
        assert_eq!(s.len(), 64, "chain {i} must be 32-byte hex");
        assert!(s.chars().all(|ch| ch.is_ascii_hexdigit()));
    }
    let auth = sig["auth_path"].as_array().unwrap();
    assert_eq!(auth.len(), 12);
    for (i, a) in auth.iter().enumerate() {
        let s = a.as_str().unwrap();
        assert_eq!(s.len(), 64, "auth_path[{i}] must be 32-byte hex");
        assert!(s.chars().all(|ch| ch.is_ascii_hexdigit()));
    }
    // File output matches stdout
    assert_eq!(fs::read_to_string(&sig_path).unwrap(), stdout);

    // inspect shows leaf 5 consumed in slot 0
    let insp = run_cli(["inspect", "--keystore", ks_path.to_str().unwrap()], None);
    assert_ok(&insp, "inspect after golden sign");
    let insp_json: Value = serde_json::from_str(&stdout_string(&insp)).unwrap();
    assert_eq!(insp_json["slots"][0]["next_leaf"], 6);
    assert_eq!(insp_json["slots"][0]["remaining"], 1018);

    // Verify using keystore public metadata
    let ver = run_cli(
        [
            "verify",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--signature",
            sig_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&ver, "verify golden");
    let ver_json: Value = serde_json::from_str(&stdout_string(&ver)).unwrap();
    assert_eq!(ver_json["valid"], true);
    assert_eq!(ver_json["leaf_idx"], 5);
    assert_eq!(ver_json["counter"], 49191);
    assert_eq!(ver_json["msg_hash"], GOLDEN_MSG_HASH);
    assert_eq!(ver_json["root_hex"], FULL_H12_ROOT);
    assert_eq!(ver_json["height"], 12);

    // Verify with explicit public parameters (no keystore file, offline)
    let ver_explicit = run_cli(
        [
            "verify",
            "--signature",
            sig_path.to_str().unwrap(),
            "--root",
            FULL_H12_ROOT,
            "--pk-seed",
            &hex_fill(0x22),
            "--height",
            "12",
        ],
        None,
    );
    assert_ok(&ver_explicit, "verify explicit public params");

    // Verify recomputing msg_hash from message fields
    let ver_fields = run_cli(
        [
            "verify",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--signature",
            sig_path.to_str().unwrap(),
            "--workchain",
            "0",
            "--contract-addr",
            &contract,
            "--network-id",
            "-239",
            "--valid-until",
            "1766260000",
            "--payload-hash",
            &payload,
        ],
        None,
    );
    assert_ok(&ver_fields, "verify recomputed msg fields");

    // Tampered chain must fail verification (non-zero exit, valid=false)
    let mut tampered_json: SignatureJson = serde_json::from_str(&stdout).unwrap();
    let mut first = hex::decode(&tampered_json.chains[0]).unwrap();
    first[0] ^= 0x01;
    tampered_json.chains[0] = hex::encode(first);
    let tampered_path = dir.path().join("tampered-sig.json");
    write_file(
        &tampered_path,
        &serde_json::to_string_pretty(&tampered_json).unwrap(),
    );
    let bad = run_cli(
        [
            "verify",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--signature",
            tampered_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&bad, "tampered chain");
    let bad_json: Value = serde_json::from_str(&stdout_string(&bad)).unwrap();
    assert_eq!(bad_json["valid"], false);
    assert!(bad_json["reason"].as_str().unwrap().contains("failed"));

    // Wrong message fields recompute a different msg_hash -> fail
    let wrong_msg = run_cli(
        [
            "verify",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--signature",
            sig_path.to_str().unwrap(),
            "--workchain",
            "0",
            "--contract-addr",
            &contract,
            "--network-id",
            "-239",
            "--valid-until",
            "1766260001",
            "--payload-hash",
            &payload,
        ],
        None,
    );
    assert_fail(&wrong_msg, "wrong valid_until");
    let wrong_msg_json: Value = serde_json::from_str(&stdout_string(&wrong_msg)).unwrap();
    assert_eq!(wrong_msg_json["valid"], false);

    // Wrong root (explicit override) -> embedded root mismatch => invalid
    let wrong_root = run_cli(
        [
            "verify",
            "--signature",
            sig_path.to_str().unwrap(),
            "--root",
            &hex_fill(0x99),
            "--pk-seed",
            &hex_fill(0x22),
            "--height",
            "12",
        ],
        None,
    );
    assert_fail(&wrong_root, "wrong root");
    let wrong_root_json: Value = serde_json::from_str(&stdout_string(&wrong_root)).unwrap();
    assert_eq!(wrong_root_json["valid"], false);

    // Wrong pk_seed -> invalid
    let wrong_pk = run_cli(
        [
            "verify",
            "--signature",
            sig_path.to_str().unwrap(),
            "--root",
            FULL_H12_ROOT,
            "--pk-seed",
            &hex_fill(0x23),
            "--height",
            "12",
        ],
        None,
    );
    assert_fail(&wrong_pk, "wrong pk_seed");

    // Truncated chains (wrong count) -> invalid
    let mut truncated = tampered_json.clone();
    truncated.chains[0] = GOLDEN_CHAIN_0.to_string();
    truncated.chains.pop();
    let truncated_path = dir.path().join("truncated-sig.json");
    write_file(
        &truncated_path,
        &serde_json::to_string_pretty(&truncated).unwrap(),
    );
    let bad_len = run_cli(
        [
            "verify",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--signature",
            truncated_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&bad_len, "truncated chains");
}
