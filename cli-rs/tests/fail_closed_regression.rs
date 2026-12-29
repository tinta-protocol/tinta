mod common;

use std::fs;
use std::path::{Path, PathBuf};

use aegis_cli::cosign::{
    combine_pause_cosignatures, pack_address_list_cell_hash, BasechainAddress,
    OP_GOV_INSTANT_PAUSE,
};
use aegis_cli::{
    build_attestation, build_oracle_tree, create_keystore_from_seeds, decrypt_master_seed,
    load_attestation, load_feeds_file, load_keystore, load_keystore_public, load_oracle_tree_file,
    parse_feeds_json, parse_fixed_hex, parse_hash32, preflight_output_path, save_keystore,
    verify_oracle_tree, FeedInput, SignatureJson,
};
use common::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

const PASS: &str = "fail-closed-regression-pass";
const FUTURE: &str = "4102444800";

type ValueMutation = Box<dyn Fn(&mut Value)>;

fn run_cli_vec(args: &[String], passphrase: Option<&str>) -> std::process::Output {
    run_cli(args.iter().map(String::as_str), passphrase)
}

fn raw_addr(byte: u8) -> String {
    format!("0:{}", hex_fill(byte))
}

fn make_ks(dir: &Path, name: &str, height: u8) -> PathBuf {
    let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], height, PASS.as_bytes())
        .unwrap();
    let path = dir.join(name);
    save_keystore(&path, &ks).unwrap();
    path
}

fn next_leaf(ks_path: &Path, slot: usize) -> u32 {
    load_keystore_public(ks_path).unwrap().slots[slot].next_leaf
}

fn pause_preimage_and_hash(target_pool: &str, op_id: u64) -> (Vec<u8>, String) {
    let target_hash = hex::decode(target_pool.strip_prefix("0:").unwrap()).unwrap();
    let mut pre = Vec::with_capacity(53);
    pre.extend_from_slice(b"AEGISGOV");
    pre.extend_from_slice(&OP_GOV_INSTANT_PAUSE.to_be_bytes());
    pre.extend_from_slice(&op_id.to_be_bytes());
    pre.push(0u8);
    pre.extend_from_slice(&target_hash);
    assert_eq!(pre.len(), 53);
    (pre.clone(), hex::encode(Sha256::digest(&pre)))
}

fn incident_value(target: &str, op_id: u64, guardian: &str) -> Value {
    let (pre, hash) = pause_preimage_and_hash(target, op_id);
    json!({
        "format": "aegis-sentinel-incident",
        "version": 1,
        "targetPool": target,
        "op": "OP_GOV_INSTANT_PAUSE",
        "opcode": OP_GOV_INSTANT_PAUSE,
        "opcodeHex": "0xae500001",
        "opId": op_id,
        "guardianTimelock": guardian,
        "networkId": -239,
        "payloadHashHex": hash,
        "payloadPreimageHex": hex::encode(pre)
    })
}

fn write_json(path: &Path, value: &Value) {
    write_file(path, &serde_json::to_string_pretty(value).unwrap());
}

fn valid_signature_fixture() -> SignatureJson {
    SignatureJson {
        format: "aegis-pq-signature".to_string(),
        version: 1,
        scheme: "WOTS+C-256-Fast".to_string(),
        root_hex: Some(hex_fill(0x33)),
        pk_seed_hex: Some(hex_fill(0x44)),
        height: Some(3),
        slot: None,
        slot_offset: None,
        leaf_idx: 0,
        counter: 0,
        valid_until: FUTURE.parse::<u32>().unwrap(),
        msg_hash: hex_fill(0x55),
        chains: vec![hex_fill(0x66); 136],
        auth_path: vec![hex_fill(0x77); 3],
    }
}

#[test]
fn cli_flag_parser_and_dispatch_reject_malformed_invocations() {
    let dir = tempdir().unwrap();
    let out = dir.path().join("new.json");
    let out_str = out.to_str().unwrap();

    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec!["keygen".into(), "--out".into(), out_str.into(), "--bogus".into(), "1".into()],
            "unknown option",
        ),
        (
            vec!["keygen".into(), "--out".into()],
            "missing value for --out",
        ),
        (
            vec!["keygen".into(), "--=value".into()],
            "malformed option",
        ),
        (
            vec!["keygen".into(), "--".into()],
            "unexpected '--'",
        ),
        (
            vec!["keygen".into(), "extra".into()],
            "unexpected positional",
        ),
        (vec!["keygen".into()], "missing required --out"),
        (
            vec![
                "keygen".into(),
                "--out".into(),
                out_str.into(),
                "--height".into(),
                "1".into(),
            ],
            "height must be in 2..=16",
        ),
        (
            vec![
                "keygen".into(),
                "--out".into(),
                out_str.into(),
                "--height".into(),
                "17".into(),
            ],
            "height must be in 2..=16",
        ),
        (
            vec![
                "keygen".into(),
                "--out".into(),
                out_str.into(),
                "--height".into(),
                "abc".into(),
            ],
            "must be an unsigned 8-bit integer",
        ),
        (
            vec![
                "keygen".into(),
                "--out".into(),
                out_str.into(),
                "--passphrase-stdin".into(),
                "--passphrase-env".into(),
                "AEGIS_E3_UNUSED".into(),
            ],
            "choose only one",
        ),
        (
            vec![
                "keygen".into(),
                "--out".into(),
                out_str.into(),
                "--passphrase-env".into(),
                "AEGIS_E3_MISSING_VAR_9F31".into(),
            ],
            "environment variable",
        ),
        (vec!["unknown-subcommand".into()], "unknown subcommand"),
        (vec!["ceremony".into()], "requires a subcommand"),
        (vec!["ceremony".into(), "bake".into()], "unknown ceremony subcommand"),
        (vec!["oracle-merkle".into()], "requires a subcommand"),
        (
            vec!["oracle-merkle".into(), "burn".into()],
            "unknown oracle-merkle subcommand",
        ),
    ];

    for (args, needle) in cases {
        let out_res = run_cli_vec(&args, Some(PASS));
        assert_fail(&out_res, &args.join(" "));
        let err = stderr_string(&out_res);
        assert!(
            err.contains(needle),
            "args {:?}: expected {needle:?} in stderr: {err}",
            args
        );
        assert!(!out.exists(), "args {:?} created output", args);
        assert!(
            !dir.path().join("new.json.lock").exists(),
            "args {:?} created lock sidecar",
            args
        );
    }
}

#[test]
fn sign_and_verify_reject_malformed_hex_and_inconsistent_flags() {
    let dir = tempdir().unwrap();
    let ks = make_ks(dir.path(), "ks.json", 3);
    let ks_str = ks.to_str().unwrap();
    let before = fs::read(&ks).unwrap();
    let msg_hash = hex_fill(0x61);
    let contract = hex_fill(0x33);
    let payload = hex_fill(0x44);

    let bad_sign_cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--msg-hash".into(),
                msg_hash.clone(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "either --slot",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "4".into(),
                "--msg-hash".into(),
                msg_hash.clone(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "slot must be in 0..=3",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "not-a-number".into(),
                "--msg-hash".into(),
                msg_hash.clone(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "must be an unsigned 8-bit integer",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--leaf".into(),
                "abc".into(),
                "--msg-hash".into(),
                msg_hash.clone(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "must be an unsigned 32-bit integer",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "0".into(),
                "--msg-hash".into(),
                msg_hash.clone(),
                "--payload-hash".into(),
                payload.clone(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "cannot be combined",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "0".into(),
                "--msg-hash".into(),
                "zz".into(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "must be 64 hex characters",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "0".into(),
                "--msg-hash".into(),
                "00".into(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "must decode to exactly 32 bytes",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "0".into(),
                "--msg-hash".into(),
                msg_hash.clone(),
            ],
            "--msg-hash requires an explicit future --valid-until",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "0".into(),
                "--payload-hash".into(),
                payload.clone(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "missing required --contract-addr",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "0".into(),
                "--contract-addr".into(),
                contract.clone(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "missing required --payload-hash",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "0".into(),
                "--contract-addr".into(),
                contract.clone(),
                "--payload-hash".into(),
                "zz".into(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "--payload-hash must be 64 hex characters",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "0".into(),
                "--contract-addr".into(),
                contract.clone(),
                "--payload-hash".into(),
                payload.clone(),
                "--network-id".into(),
                "abc".into(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "must be a signed 32-bit integer",
        ),
        (
            vec![
                "sign".into(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "0".into(),
                "--contract-addr".into(),
                contract.clone(),
                "--payload-hash".into(),
                payload.clone(),
                "--workchain".into(),
                "999".into(),
                "--valid-until".into(),
                FUTURE.into(),
            ],
            "must be a signed 8-bit integer",
        ),
    ];

    for (args, needle) in bad_sign_cases {
        let out = run_cli_vec(&args, Some(PASS));
        assert_fail(&out, &args.join(" "));
        let err = stderr_string(&out);
        assert!(
            err.contains(needle),
            "args {:?}: expected {needle:?} in stderr: {err}",
            args
        );
        assert_eq!(next_leaf(&ks, 0), 0, "args {:?} burned leaf", args);
        assert_eq!(fs::read(&ks).unwrap(), before, "args {:?} changed ks", args);
    }

    let sig = valid_signature_fixture();
    let sig_path = dir.path().join("sig.json");
    write_json(&sig_path, &serde_json::to_value(&sig).unwrap());
    let sig_str = sig_path.to_str().unwrap();

    let bad_verify_cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec!["verify".into(), "--signature".into(), sig_str.into()],
            "public parameters required",
        ),
        (
            vec![
                "verify".into(),
                "--signature".into(),
                sig_str.into(),
                "--root".into(),
                "zz".into(),
                "--pk-seed".into(),
                hex_fill(0x44),
                "--height".into(),
                "3".into(),
            ],
            "--root must be 64 hex characters",
        ),
        (
            vec![
                "verify".into(),
                "--signature".into(),
                sig_str.into(),
                "--root".into(),
                hex_fill(0x33),
                "--pk-seed".into(),
                "00".into(),
                "--height".into(),
                "3".into(),
            ],
            "--pk-seed must decode to exactly 32 bytes",
        ),
        (
            vec![
                "verify".into(),
                "--signature".into(),
                sig_str.into(),
                "--root".into(),
                hex_fill(0x33),
                "--pk-seed".into(),
                hex_fill(0x44),
                "--height".into(),
                "1".into(),
            ],
            "height must be in 2..=16",
        ),
        (
            vec![
                "verify".into(),
                "--signature".into(),
                sig_str.into(),
                "--keystore".into(),
                ks_str.into(),
                "--root".into(),
                hex_fill(0x99),
            ],
            "--root does not match",
        ),
        (
            vec![
                "verify".into(),
                "--signature".into(),
                sig_str.into(),
                "--keystore".into(),
                ks_str.into(),
                "--pk-seed".into(),
                hex_fill(0x99),
            ],
            "--pk-seed does not match",
        ),
        (
            vec![
                "verify".into(),
                "--signature".into(),
                sig_str.into(),
                "--keystore".into(),
                ks_str.into(),
                "--height".into(),
                "4".into(),
            ],
            "--height does not match",
        ),
        (
            vec![
                "verify".into(),
                "--signature".into(),
                sig_str.into(),
                "--keystore".into(),
                ks_str.into(),
                "--msg-hash".into(),
                msg_hash.clone(),
                "--payload-hash".into(),
                payload.clone(),
            ],
            "cannot be combined",
        ),
        (
            vec![
                "verify".into(),
                "--signature".into(),
                sig_str.into(),
                "--keystore".into(),
                ks_str.into(),
                "--contract-addr".into(),
                contract.clone(),
            ],
            "missing required --payload-hash",
        ),
    ];

    for (args, needle) in bad_verify_cases {
        let out = run_cli_vec(&args, None);
        assert_fail(&out, &args.join(" "));
        let err = stderr_string(&out);
        assert!(
            err.contains(needle),
            "args {:?}: expected {needle:?} in stderr: {err}",
            args
        );
    }

    // Malformed signature embedded public fields / chains / auth_path fail closed.
    let fixture_root = hex_fill(0x33);
    let fixture_pk = hex_fill(0x44);
    let mut malformed_sig = serde_json::to_value(&sig).unwrap();
    malformed_sig["chains"][0] = json!("zz");
    let bad_chain = dir.path().join("bad-chain.json");
    write_json(&bad_chain, &malformed_sig);
    let out = run_cli(
        [
            "verify",
            "--root",
            &fixture_root,
            "--pk-seed",
            &fixture_pk,
            "--height",
            "3",
            "--signature",
            bad_chain.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "malformed chain");
    assert!(stderr_string(&out).contains("malformed signature chain 0"));

    let mut malformed_auth = serde_json::to_value(&sig).unwrap();
    malformed_auth["auth_path"][0] = json!("00");
    let bad_auth = dir.path().join("bad-auth.json");
    write_json(&bad_auth, &malformed_auth);
    let out = run_cli(
        [
            "verify",
            "--root",
            &fixture_root,
            "--pk-seed",
            &fixture_pk,
            "--height",
            "3",
            "--signature",
            bad_auth.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "malformed auth path");
    assert!(stderr_string(&out).contains("malformed signature auth_path[0]"));

    let mut bad_format = serde_json::to_value(&sig).unwrap();
    bad_format["format"] = json!("other");
    let bad_format_path = dir.path().join("bad-format.json");
    write_json(&bad_format_path, &bad_format);
    let out = run_cli(
        [
            "verify",
            "--root",
            &fixture_root,
            "--pk-seed",
            &fixture_pk,
            "--height",
            "3",
            "--signature",
            bad_format_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "bad signature format");
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
    assert!(j["reason"].as_str().unwrap_or("").contains("format"));

    let mut bad_version = serde_json::to_value(&sig).unwrap();
    bad_version["version"] = json!(2);
    let bad_version_path = dir.path().join("bad-version.json");
    write_json(&bad_version_path, &bad_version);
    let out = run_cli(
        [
            "verify",
            "--root",
            &fixture_root,
            "--pk-seed",
            &fixture_pk,
            "--height",
            "3",
            "--signature",
            bad_version_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "bad signature version");
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
    assert!(j["reason"].as_str().unwrap_or("").contains("version"));

    let mut bad_scheme = serde_json::to_value(&sig).unwrap();
    bad_scheme["scheme"] = json!("other");
    let bad_scheme_path = dir.path().join("bad-scheme.json");
    write_json(&bad_scheme_path, &bad_scheme);
    let out = run_cli(
        [
            "verify",
            "--root",
            &fixture_root,
            "--pk-seed",
            &fixture_pk,
            "--height",
            "3",
            "--signature",
            bad_scheme_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "bad signature scheme");
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
    assert!(j["reason"].as_str().unwrap_or("").contains("scheme"));

    let mut bad_height = serde_json::to_value(&sig).unwrap();
    bad_height["height"] = json!(4);
    let bad_height_path = dir.path().join("bad-height.json");
    write_json(&bad_height_path, &bad_height);
    let out = run_cli(
        [
            "verify",
            "--root",
            &fixture_root,
            "--pk-seed",
            &fixture_pk,
            "--height",
            "3",
            "--signature",
            bad_height_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "bad embedded height");
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
    assert!(j["reason"].as_str().unwrap_or("").contains("height"));

    let broken = dir.path().join("broken-sig.json");
    write_file(&broken, "{not json");
    let out = run_cli(
        [
            "verify",
            "--keystore",
            ks_str,
            "--signature",
            broken.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "broken signature JSON");
    assert!(stderr_string(&out).contains("not valid JSON"));

    let missing_field = dir.path().join("missing-field-sig.json");
    write_file(&missing_field, "{}");
    let out = run_cli(
        [
            "verify",
            "--keystore",
            ks_str,
            "--signature",
            missing_field.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "missing signature fields");
    assert!(stderr_string(&out).contains("leaf_idx"));

    let mut duplicate_sig = serde_json::to_string_pretty(&sig).unwrap();
    assert!(duplicate_sig.contains("\"leaf_idx\": 0"));
    duplicate_sig = duplicate_sig.replacen("\"leaf_idx\": 0", "\"leaf_idx\": 0, \"leaf_idx\": 1", 1);
    let dup_sig_path = dir.path().join("duplicate-key-sig.json");
    write_file(&dup_sig_path, &duplicate_sig);
    let out = run_cli(
        [
            "verify",
            "--keystore",
            ks_str,
            "--signature",
            dup_sig_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "duplicate signature key");
    assert!(stderr_string(&out).contains("duplicate"));

    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);
}

#[test]
fn hex_helpers_and_keystore_crypto_corruption_rejected() {
    let err = parse_hash32("zz", "--digest").unwrap_err().to_string();
    assert!(err.contains("must be 64 hex characters"), "{err}");
    let err = parse_hash32("00", "--digest").unwrap_err().to_string();
    assert!(err.contains("must decode to exactly 32 bytes"), "{err}");
    let err = parse_hash32(&"g".repeat(64), "--digest")
        .unwrap_err()
        .to_string();
    assert!(err.contains("must be 64 hex characters"), "{err}");

    let err = parse_fixed_hex::<16>("zz", "salt").unwrap_err().to_string();
    assert!(err.contains("must be valid hex"), "{err}");
    let err = parse_fixed_hex::<16>("00", "salt").unwrap_err().to_string();
    assert!(err.contains("must decode to exactly 16 bytes"), "{err}");

    let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], 2, PASS.as_bytes()).unwrap();
    assert!(decrypt_master_seed(&ks, PASS.as_bytes()).is_ok());

    let err = decrypt_master_seed(&ks, b"").unwrap_err().to_string();
    assert!(err.contains("must not be empty"), "{err}");

    let mut bad_salt = ks.clone();
    bad_salt.crypto.salt_hex = "zz".to_string();
    let err = decrypt_master_seed(&bad_salt, PASS.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("crypto.salt_hex"), "{err}");

    bad_salt.crypto.salt_hex = hex::encode([0u8; 15]);
    let err = decrypt_master_seed(&bad_salt, PASS.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("crypto.salt_hex"), "{err}");

    let mut bad_iv = ks.clone();
    bad_iv.crypto.iv_hex = "zz".to_string();
    let err = decrypt_master_seed(&bad_iv, PASS.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("crypto.iv_hex"), "{err}");

    bad_iv.crypto.iv_hex = hex::encode([0u8; 11]);
    let err = decrypt_master_seed(&bad_iv, PASS.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("crypto.iv_hex"), "{err}");

    let mut bad_ct = ks.clone();
    bad_ct.crypto.ciphertext_hex = "zz".to_string();
    let err = decrypt_master_seed(&bad_ct, PASS.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("not valid hex"), "{err}");

    bad_ct.crypto.ciphertext_hex = hex::encode([0u8; 47]);
    let err = decrypt_master_seed(&bad_ct, PASS.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("ciphertext must be 48 bytes"), "{err}");

    let mut bad_aad = ks.clone();
    bad_aad.crypto.aad_sha256_hex = "zz".to_string();
    let err = decrypt_master_seed(&bad_aad, PASS.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("AAD hash mismatch"), "{err}");
}

#[test]
fn truncated_and_corrupt_keystore_json_fail_closed() {
    let dir = tempdir().unwrap();
    let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], 2, PASS.as_bytes()).unwrap();
    let base = serde_json::to_value(&ks).unwrap();
    let path = dir.path().join("corrupt.json");
    let base_text = serde_json::to_string_pretty(&ks).unwrap();

    let truncated = dir.path().join("truncated.json");
    write_file(&truncated, &base_text[..base_text.len() / 2]);
    let err = load_keystore(&truncated).unwrap_err().to_string();
    assert!(err.contains("not valid JSON"), "{err}");

    let invalid_utf8 = dir.path().join("invalid-utf8.json");
    fs::write(&invalid_utf8, [0xffu8, 0xfe, 0x00, 0x7b]).unwrap();
    let err = load_keystore(&invalid_utf8).unwrap_err().to_string();
    assert!(err.contains("not valid UTF-8"), "{err}");

    let duplicate_key = dir.path().join("duplicate-key.json");
    let needle = "\"format\": \"aegis-pq-keystore\",";
    assert!(base_text.contains(needle));
    let dup_text = base_text.replacen(
        needle,
        "\"format\": \"aegis-pq-keystore\", \"format\": \"aegis-pq-keystore\",",
        1,
    );
    write_file(&duplicate_key, &dup_text);
    let err = load_keystore(&duplicate_key).unwrap_err().to_string();
    assert!(err.contains("duplicate JSON object key"), "{err}");

    let missing_crypto = dir.path().join("missing-crypto.json");
    let mut missing_value = base.clone();
    missing_value.as_object_mut().unwrap().remove("crypto");
    write_json(&missing_crypto, &missing_value);
    let err = load_keystore(&missing_crypto).unwrap_err().to_string();
    assert!(err.contains("crypto"), "{err}");

    let mutations: Vec<(&str, ValueMutation, &str)> = vec![
        (
            "format",
            Box::new(|v| v["format"] = json!("evil")),
            "unsupported keystore format",
        ),
        (
            "version",
            Box::new(|v| v["version"] = json!(2)),
            "unsupported keystore version",
        ),
        (
            "kdf",
            Box::new(|v| v["kdf"] = json!("scrypt")),
            "unsupported KDF",
        ),
        (
            "iterations",
            Box::new(|v| v["kdf_iterations"] = json!(1)),
            "unsupported KDF iteration count",
        ),
        (
            "cipher",
            Box::new(|v| v["cipher"] = json!("ChaCha20-Poly1305")),
            "unsupported cipher",
        ),
        (
            "scheme",
            Box::new(|v| v["public"]["scheme"] = json!("OtherScheme")),
            "unsupported scheme",
        ),
        (
            "height-low",
            Box::new(|v| v["public"]["height"] = json!(1)),
            "height must be in 2..=16",
        ),
        (
            "height-high",
            Box::new(|v| v["public"]["height"] = json!(17)),
            "height must be in 2..=16",
        ),
        (
            "root-hex",
            Box::new(|v| v["public"]["root_hex"] = json!("zz")),
            "root_hex must be 64 hex characters",
        ),
        (
            "root-len",
            Box::new(|v| v["public"]["root_hex"] = json!("00")),
            "root_hex must decode to exactly 32 bytes",
        ),
        (
            "pk-hex",
            Box::new(|v| v["public"]["pk_seed_hex"] = json!("zz")),
            "pk_seed_hex must be 64 hex characters",
        ),
        (
            "leaf-count",
            Box::new(|v| v["public"]["leaf_count"] = json!(1)),
            "leaf_count 1 does not match height 2",
        ),
        (
            "slot-capacity-meta",
            Box::new(|v| v["public"]["slot_capacity"] = json!(99)),
            "slot_capacity 99 does not match height 2",
        ),
        (
            "slots-len",
            Box::new(|v| v["public"]["slots"] = json!([])),
            "expected 4 slot records",
        ),
        (
            "slot-id",
            Box::new(|v| v["public"]["slots"][0]["slot"] = json!(1)),
            "unexpected slot id",
        ),
        (
            "slot-capacity",
            Box::new(|v| v["public"]["slots"][0]["capacity"] = json!(99)),
            "capacity 99 != expected 1",
        ),
        (
            "next-leaf",
            Box::new(|v| v["public"]["slots"][0]["next_leaf"] = json!(2)),
            "next_leaf 2 exceeds capacity 1",
        ),
        (
            "bitmap-prefix",
            Box::new(|v| v["public"]["slots"][0]["bitmap"] = json!("deadbeef")),
            "bitmap must be prefixed with 0x",
        ),
        (
            "bitmap-empty",
            Box::new(|v| v["public"]["slots"][0]["bitmap"] = json!("0x")),
            "bitmap must be up to 16 hex digits",
        ),
        (
            "bitmap-nonhex",
            Box::new(|v| v["public"]["slots"][0]["bitmap"] = json!("0xzz")),
            "bitmap must be up to 16 hex digits",
        ),
        (
            "fingerprint",
            Box::new(|v| v["public"]["fingerprint_sha256"] = json!(hex_fill(0xaa))),
            "fingerprint_sha256 does not match",
        ),
        (
            "aad-hash",
            Box::new(|v| v["crypto"]["aad_sha256_hex"] = json!(hex_fill(0xaa))),
            "AAD hash mismatch",
        ),
    ];

    for (name, mutate, needle) in mutations {
        let mut value = base.clone();
        mutate(&mut value);
        write_json(&path, &value);
        let err = match load_keystore(&path) {
            Ok(_) => panic!("mutation {name} was unexpectedly accepted"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains(needle),
            "mutation {name}: expected {needle:?} in {err}"
        );
        let err = match load_keystore_public(&path) {
            Ok(_) => panic!("public load mutation {name} accepted"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains(needle),
            "public load mutation {name}: expected {needle:?} in {err}"
        );
    }

    // CLI public commands fail cleanly on truncated/corrupt JSON without panics.
    for corrupted in [&truncated, &invalid_utf8, &duplicate_key, &path] {
        let inspect = run_cli(
            ["inspect", "--keystore", corrupted.to_str().unwrap()],
            None,
        );
        assert_fail(&inspect, "inspect corrupt keystore");
        assert!(!stderr_string(&inspect).contains("panicked"));
        assert!(stdout_string(&inspect).is_empty());

        let rotate = run_cli(
            ["rotate-check", "--keystore", corrupted.to_str().unwrap()],
            None,
        );
        assert_fail(&rotate, "rotate-check corrupt keystore");
        assert!(!stderr_string(&rotate).contains("panicked"));

        let init = run_cli(
            [
                "ceremony",
                "init-signer",
                "--keystore",
                corrupted.to_str().unwrap(),
                "--signer-id",
                "oracle-0",
                "--role",
                "oracle",
            ],
            None,
        );
        assert_fail(&init, "init-signer corrupt keystore");
        assert!(!stderr_string(&init).contains("panicked"));
    }

    // Signing against a corrupt keystore must not write an output signature.
    let out_sig = dir.path().join("should-not-exist.json");
    let sign = run_cli(
        [
            "sign",
            "--keystore",
            path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x61),
            "--valid-until",
            FUTURE,
            "--out",
            out_sig.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_fail(&sign, "sign corrupt keystore");
    assert!(!stderr_string(&sign).contains("panicked"));
    assert!(!out_sig.exists());
}

#[test]
fn ceremony_attestation_and_threshold_validation_fail_closed() {
    let dir = tempdir().unwrap();
    let att0 = build_attestation("oracle-0", "oracle", &[0x11u8; 32], &[0x22u8; 32], 3).unwrap();
    let att1 = build_attestation("oracle-1", "oracle", &[0x33u8; 32], &[0x44u8; 32], 3).unwrap();
    let a0 = dir.path().join("a0.json");
    let a1 = dir.path().join("a1.json");
    write_json(&a0, &serde_json::to_value(&att0).unwrap());
    write_json(&a1, &serde_json::to_value(&att1).unwrap());
    let pair = format!("{},{}", a0.display(), a1.display());

    let bad_cli_cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "ceremony".into(),
                "combine".into(),
                "--attestations".into(),
                pair.clone(),
                "--threshold".into(),
                "2".into(),
                "--k".into(),
                "3".into(),
            ],
            "threshold",
        ),
        (
            vec![
                "ceremony".into(),
                "combine".into(),
                "--attestations".into(),
                pair.clone(),
            ],
            "missing required --threshold",
        ),
        (
            vec![
                "ceremony".into(),
                "combine".into(),
                "--attestations".into(),
                pair.clone(),
                "--threshold".into(),
                "abc".into(),
            ],
            "must be an unsigned 32-bit integer",
        ),
        (
            vec![
                "ceremony".into(),
                "combine".into(),
                "--attestations".into(),
                pair.clone(),
                "--threshold".into(),
                "2".into(),
                "--role".into(),
                "admin".into(),
            ],
            "role must be",
        ),
        (
            vec![
                "ceremony".into(),
                "combine".into(),
                "--attestations".into(),
                format!("{},{}", a0.display(), a0.display()),
                "--threshold".into(),
                "2".into(),
            ],
            "duplicate",
        ),
    ];

    for (args, needle) in bad_cli_cases {
        let out = run_cli_vec(&args, None);
        assert_fail(&out, &args.join(" "));
        let err = stderr_string(&out);
        assert!(
            err.contains(needle),
            "args {:?}: expected {needle:?} in stderr: {err}",
            args
        );
    }

    // Alias --k works for a valid 2-of-2 ceremony.
    let ok = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            &pair,
            "--k",
            "2",
        ],
        None,
    );
    assert_ok(&ok, "ceremony combine --k alias");
    let manifest: Value = serde_json::from_str(&stdout_string(&ok)).unwrap();
    assert_eq!(manifest["threshold"], 2);

    let base = serde_json::to_value(&att0).unwrap();
    let bad_att_path = dir.path().join("bad-att.json");
    let att_mutations: Vec<(&str, ValueMutation, &str)> = vec![
        (
            "format",
            Box::new(|v| v["format"] = json!("evil")),
            "unsupported attestation format",
        ),
        (
            "version",
            Box::new(|v| v["version"] = json!(2)),
            "unsupported attestation version",
        ),
        (
            "height-low",
            Box::new(|v| v["height"] = json!(1)),
            "height must be in 2..=16",
        ),
        (
            "height-high",
            Box::new(|v| v["height"] = json!(17)),
            "height must be in 2..=16",
        ),
        (
            "signer-empty",
            Box::new(|v| v["signer_id"] = json!("")),
            "signer_id must not be empty",
        ),
        (
            "signer-long",
            Box::new(|v| v["signer_id"] = json!("a".repeat(129))),
            "signer_id must be <= 128 bytes",
        ),
        (
            "signer-chars",
            Box::new(|v| v["signer_id"] = json!("bad id!")),
            "may contain only ASCII alphanumerics",
        ),
        (
            "role",
            Box::new(|v| v["role"] = json!("admin")),
            "role must be",
        ),
        (
            "root-hex",
            Box::new(|v| v["root_hex"] = json!("zz")),
            "attestation.root_hex must be 64 hex characters",
        ),
        (
            "pk-len",
            Box::new(|v| v["pk_seed_hex"] = json!("00")),
            "attestation.pk_seed_hex must decode to exactly 32 bytes",
        ),
    ];

    for (name, mutate, needle) in att_mutations {
        let mut value = base.clone();
        mutate(&mut value);
        write_json(&bad_att_path, &value);
        let err = load_attestation(&bad_att_path).unwrap_err().to_string();
        assert!(
            err.contains(needle),
            "attestation mutation {name}: expected {needle:?} in {err}"
        );
    }

    let truncated_att = dir.path().join("truncated-att.json");
    write_file(&truncated_att, "{\"format\":");
    let err = load_attestation(&truncated_att).unwrap_err().to_string();
    assert!(err.contains("not valid JSON"), "{err}");

    let duplicate_att = dir.path().join("duplicate-att.json");
    let att_text = serde_json::to_string_pretty(&att0).unwrap();
    let dup_text = att_text.replacen(
        "\"signer_id\": \"oracle-0\",",
        "\"signer_id\": \"oracle-0\", \"signer_id\": \"oracle-1\",",
        1,
    );
    assert_ne!(att_text, dup_text, "fixture must contain duplicate key");
    write_file(&duplicate_att, &dup_text);
    let err = load_attestation(&duplicate_att).unwrap_err().to_string();
    assert!(err.contains("duplicate JSON object key"), "{err}");

    // init-signer keystore/public-argument mismatch and invalid signer fields.
    let ks = make_ks(dir.path(), "ks.json", 2);
    let ks_str = ks.to_str().unwrap();
    let public = load_keystore_public(&ks).unwrap();
    let bad_init_cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "ceremony".into(),
                "init-signer".into(),
                "--keystore".into(),
                ks_str.into(),
                "--signer-id".into(),
                "oracle-0".into(),
                "--role".into(),
                "oracle".into(),
                "--root".into(),
                hex_fill(0x99),
            ],
            "--root does not match",
        ),
        (
            vec![
                "ceremony".into(),
                "init-signer".into(),
                "--keystore".into(),
                ks_str.into(),
                "--signer-id".into(),
                "oracle-0".into(),
                "--role".into(),
                "oracle".into(),
                "--pk-seed".into(),
                hex_fill(0x99),
            ],
            "--pk-seed does not match",
        ),
        (
            vec![
                "ceremony".into(),
                "init-signer".into(),
                "--keystore".into(),
                ks_str.into(),
                "--signer-id".into(),
                "oracle-0".into(),
                "--role".into(),
                "oracle".into(),
                "--height".into(),
                "4".into(),
            ],
            "--height does not match",
        ),
        (
            vec![
                "ceremony".into(),
                "init-signer".into(),
                "--root".into(),
                "zz".into(),
                "--pk-seed".into(),
                public.pk_seed_hex.clone(),
                "--height".into(),
                "3".into(),
                "--signer-id".into(),
                "oracle-0".into(),
                "--role".into(),
                "oracle".into(),
            ],
            "--root must be 64 hex characters",
        ),
        (
            vec![
                "ceremony".into(),
                "init-signer".into(),
                "--root".into(),
                public.root_hex.clone(),
                "--pk-seed".into(),
                public.pk_seed_hex.clone(),
                "--height".into(),
                "1".into(),
                "--signer-id".into(),
                "oracle-0".into(),
                "--role".into(),
                "oracle".into(),
            ],
            "height must be in 2..=16",
        ),
        (
            vec![
                "ceremony".into(),
                "init-signer".into(),
                "--keystore".into(),
                ks_str.into(),
                "--signer-id".into(),
                "bad id!".into(),
                "--role".into(),
                "oracle".into(),
            ],
            "may contain only ASCII alphanumerics",
        ),
        (
            vec![
                "ceremony".into(),
                "init-signer".into(),
                "--signer-id".into(),
                "oracle-0".into(),
            ],
            "missing required --role",
        ),
    ];

    for (args, needle) in bad_init_cases {
        let out = run_cli_vec(&args, None);
        assert_fail(&out, &args.join(" "));
        let err = stderr_string(&out);
        assert!(
            err.contains(needle),
            "args {:?}: expected {needle:?} in stderr: {err}",
            args
        );
    }
}

#[test]
fn incident_malformed_fields_and_address_parser_fail_closed() {
    let dir = tempdir().unwrap();
    let ks = make_ks(dir.path(), "ks.json", 3);
    let ks_str = ks.to_str().unwrap();
    let before = fs::read(&ks).unwrap();
    let target = raw_addr(0x44);
    let guardian = raw_addr(0x77);
    let valid = incident_value(&target, 42, &guardian);
    let inc_path = dir.path().join("incident.json");
    let out_path = dir.path().join("cosig.json");

    let cases: Vec<(&str, ValueMutation, &str)> = vec![
        (
            "format",
            Box::new(|v| v["format"] = json!("other")),
            "unsupported incident format",
        ),
        (
            "version",
            Box::new(|v| v["version"] = json!(2)),
            "unsupported incident version",
        ),
        (
            "op-missing",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("op");
            }),
            "missing string field 'op'",
        ),
        (
            "op-wrong",
            Box::new(|v| v["op"] = json!("OP_OTHER")),
            "is not OP_GOV_INSTANT_PAUSE",
        ),
        (
            "opcode-missing",
            Box::new(|v| {
                let obj = v.as_object_mut().unwrap();
                obj.remove("opcode");
                obj.remove("opcodeHex");
            }),
            "missing opcode/opcodeHex",
        ),
        (
            "opcode-disagree",
            Box::new(|v| v["opcode"] = json!(0xae50_0002u32)),
            "opcode/opcodeHex disagree",
        ),
        (
            "opcode-wrong",
            Box::new(|v| {
                v["opcode"] = json!("0xae500002");
                v["opcodeHex"] = json!("0xae500002");
            }),
            "is not OP_GOV_INSTANT_PAUSE",
        ),
        (
            "opcode-negative",
            Box::new(|v| {
                let obj = v.as_object_mut().unwrap();
                obj.remove("opcodeHex");
                obj.insert("opcode".to_string(), json!(-1));
            }),
            "unsigned 32-bit opcode",
        ),
        (
            "opid-zero",
            Box::new(|v| v["opId"] = json!(0)),
            "opId must be non-zero",
        ),
        (
            "opid-missing",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("opId");
            }),
            "missing field 'opId'",
        ),
        (
            "opid-negative",
            Box::new(|v| v["opId"] = json!(-5)),
            "unsigned 64-bit integer",
        ),
        (
            "target-missing",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("targetPool");
            }),
            "missing field 'targetPool'",
        ),
        (
            "target-zero",
            Box::new(|v| v["targetPool"] = json!(raw_addr(0x00))),
            "placeholder zero address",
        ),
        (
            "payload-hash-missing",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("payloadHashHex");
            }),
            "missing field 'payloadHashHex'",
        ),
        (
            "payload-hash-nonstring",
            Box::new(|v| v["payloadHashHex"] = json!(123)),
            "must be a 64-char hex string",
        ),
        (
            "payload-hash-hex",
            Box::new(|v| v["payloadHashHex"] = json!("zz")),
            "payloadHashHex must be 64 hex characters",
        ),
        (
            "payload-hash-len",
            Box::new(|v| v["payloadHashHex"] = json!("00")),
            "payloadHashHex must decode to exactly 32 bytes",
        ),
        (
            "preimage-hex",
            Box::new(|v| v["payloadPreimageHex"] = json!("zz")),
            "payloadPreimageHex is not valid hex",
        ),
        (
            "preimage-len",
            Box::new(|v| v["payloadPreimageHex"] = json!("00")),
            "payloadPreimageHex must be 53 bytes",
        ),
        (
            "preimage-nonstring",
            Box::new(|v| v["payloadPreimageHex"] = json!(123)),
            "payloadPreimageHex must be a hex string",
        ),
        (
            "network-mismatch",
            Box::new(|v| v["networkId"] = json!(1)),
            "does not match --network-id",
        ),
        (
            "guardian-mismatch",
            Box::new(|v| v["guardianTimelock"] = json!(raw_addr(0x88))),
            "does not match --guardian-addr",
        ),
        (
            "guardian-invalid",
            Box::new(|v| v["guardianTimelock"] = json!("not-an-address")),
            "invalid TON address",
        ),
    ];

    for (name, mutate, needle) in cases {
        let mut value = valid.clone();
        mutate(&mut value);
        write_json(&inc_path, &value);
        let out = run_cli(
            [
                "sign-incident",
                "--incident",
                inc_path.to_str().unwrap(),
                "--keystore",
                ks_str,
                "--guardian-addr",
                &guardian,
                "--out",
                out_path.to_str().unwrap(),
            ],
            Some(PASS),
        );
        assert_fail(&out, name);
        let err = stderr_string(&out);
        assert!(
            err.contains(needle),
            "incident case {name}: expected {needle:?} in stderr: {err}"
        );
        assert_eq!(next_leaf(&ks, 0), 0, "case {name} burned leaf");
        assert_eq!(fs::read(&ks).unwrap(), before, "case {name} changed ks");
        assert!(!out_path.exists(), "case {name} wrote output");
    }

    write_file(&inc_path, "[]");
    let out = run_cli(
        [
            "sign-incident",
            "--incident",
            inc_path.to_str().unwrap(),
            "--keystore",
            ks_str,
            "--guardian-addr",
            &guardian,
        ],
        Some(PASS),
    );
    assert_fail(&out, "incident array");
    assert!(stderr_string(&out).contains("incident JSON must be an object"));

    write_file(&inc_path, "{not json");
    let out = run_cli(
        [
            "sign-incident",
            "--incident",
            inc_path.to_str().unwrap(),
            "--keystore",
            ks_str,
            "--guardian-addr",
            &guardian,
        ],
        Some(PASS),
    );
    assert_fail(&out, "incident malformed json");
    assert!(stderr_string(&out).contains("not valid JSON"));

    fs::write(&inc_path, [0xffu8, 0xfe]).unwrap();
    let out = run_cli(
        [
            "sign-incident",
            "--incident",
            inc_path.to_str().unwrap(),
            "--keystore",
            ks_str,
            "--guardian-addr",
            &guardian,
        ],
        Some(PASS),
    );
    assert_fail(&out, "incident invalid utf8");
    assert!(stderr_string(&out).contains("not valid UTF-8"));

    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);

    // BasechainAddress rejects every placeholder/malformed raw address form.
    let h = hex_fill(0x11);
    let bad_addrs: Vec<(String, &str)> = vec![
        (String::new(), "empty TON address"),
        (format!("0:{}", "a".repeat(130)), "exceeds 128 chars"),
        ("0: aa".to_string(), "whitespace/control"),
        (format!("anycast:0:{h}"), "placeholder TON address"),
        (format!("addr_0:{h}"), "placeholder TON address"),
        (format!("ton://0:{h}"), "placeholder TON address"),
        (format!("mc:0:{h}"), "placeholder TON address"),
        (format!("0:placeholder{h}"), "placeholder TON address"),
        (format!("0:todo{h}"), "placeholder TON address"),
        (format!("0:pending{h}"), "placeholder TON address"),
        (format!("<{h}>"), "placeholder TON address"),
        ("not-an-address".to_string(), "expected raw Basechain"),
        (format!("0:{}", "a".repeat(63)), "must be 0:<64 hex chars>"),
        (format!("0:{}", "g".repeat(64)), "must be 0:<64 hex chars>"),
        (format!(":{h}"), "invalid raw workchain"),
        (format!("abc:{h}"), "invalid raw workchain"),
        (format!("-a:{h}"), "invalid raw workchain"),
        (format!("999:{h}"), "out of int8 range"),
        (format!("-1:{h}"), "masterchain (-1)"),
        (format!("2:{h}"), "non-Basechain workchain 2"),
        (raw_addr(0x00), "placeholder zero address"),
    ];
    for (addr, needle) in bad_addrs {
        let err = BasechainAddress::parse_raw(&addr, "--addr", false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(needle),
            "address {addr:?}: expected {needle:?} in {err}"
        );
    }
    assert!(BasechainAddress::parse_raw(&raw_addr(0x11), "--addr", false).is_ok());
    let zero = raw_addr(0x00);
    assert!(BasechainAddress::parse_raw(&zero, "--addr", true).is_ok());
    let err = BasechainAddress::parse_raw(&zero, "--addr", false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("placeholder zero address"), "{err}");
}

#[test]
fn pause_quorum_bounds_duplicate_pk_and_malformed_cosignatures() {
    let guardian = BasechainAddress::parse_raw(&raw_addr(0x77), "--guardian-addr", false).unwrap();
    let dir = tempdir().unwrap();
    let missing = dir.path().join("missing.json");

    let err = combine_pause_cosignatures(&missing, &[], 1, &guardian, -239)
        .unwrap_err()
        .to_string();
    assert!(err.contains("at least 1 signature path"), "{err}");

    let six: Vec<PathBuf> = (0..6)
        .map(|i| dir.path().join(format!("s{i}.json")))
        .collect();
    let err = combine_pause_cosignatures(&missing, &six, 2, &guardian, -239)
        .unwrap_err()
        .to_string();
    assert!(err.contains("at most 5 signers"), "{err}");

    let one = vec![dir.path().join("s0.json")];
    for threshold in [0u32, 2] {
        let err = combine_pause_cosignatures(&missing, &one, threshold, &guardian, -239)
            .unwrap_err()
            .to_string();
        assert!(err.contains("1 <= k <= n"), "{err}");
    }

    let two = vec![dir.path().join("s0.json"), dir.path().join("s1.json")];
    let err = combine_pause_cosignatures(&missing, &two, 1, &guardian, -239)
        .unwrap_err()
        .to_string();
    assert!(err.contains("weak 1-of-2 quorum rejected"), "{err}");

    let empty_sigs = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            missing.to_str().unwrap(),
            "--sigs",
            "",
            "--threshold",
            "1",
            "--guardian-addr",
            &raw_addr(0x77),
        ],
        None,
    );
    assert_fail(&empty_sigs, "empty --sigs");
    assert!(stderr_string(&empty_sigs).contains("--sigs must supply at least 1"));

    let bad_threshold = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            missing.to_str().unwrap(),
            "--sigs",
            missing.to_str().unwrap(),
            "--threshold",
            "abc",
            "--guardian-addr",
            &raw_addr(0x77),
        ],
        None,
    );
    assert_fail(&bad_threshold, "malformed threshold");
    assert!(stderr_string(&bad_threshold).contains("must be an unsigned 32-bit integer"));

    let bad_guardian = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            missing.to_str().unwrap(),
            "--sigs",
            missing.to_str().unwrap(),
            "--threshold",
            "1",
            "--guardian-addr",
            &raw_addr(0x00),
        ],
        None,
    );
    assert_fail(&bad_guardian, "zero guardian address");
    assert!(stderr_string(&bad_guardian).contains("placeholder zero address"));

    // Duplicate pk_seed across distinct signer roots is rejected.
    let incident = incident_value(&raw_addr(0x44), 42, &raw_addr(0x77));
    let inc_path = dir.path().join("incident.json");
    write_json(&inc_path, &incident);
    let pk_seed = [0x22u8; 32];
    let mut sig_paths = Vec::new();
    for (i, master) in [[0x11u8; 32], [0x12u8; 32]].iter().enumerate() {
        let ks = create_keystore_from_seeds(master, &pk_seed, 2, PASS.as_bytes()).unwrap();
        let ks_path = dir.path().join(format!("dup-pk-{i}.json"));
        save_keystore(&ks_path, &ks).unwrap();
        let out_path = dir.path().join(format!("dup-pk-cosig-{i}.json"));
        let out = run_cli(
            [
                "sign-incident",
                "--incident",
                inc_path.to_str().unwrap(),
                "--keystore",
                ks_path.to_str().unwrap(),
                "--guardian-addr",
                &raw_addr(0x77),
                "--out",
                out_path.to_str().unwrap(),
            ],
            Some(PASS),
        );
        assert_ok(&out, &format!("sign duplicate-pk case {i}"));
        sig_paths.push(out_path);
    }
    let pair = format!(
        "{},{}",
        sig_paths[0].display(),
        sig_paths[1].display()
    );
    let dup_pk_out = dir.path().join("dup-pk-quorum.json");
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            &pair,
            "--threshold",
            "2",
            "--guardian-addr",
            &raw_addr(0x77),
            "--out",
            dup_pk_out.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "duplicate pk_seed quorum");
    assert!(stderr_string(&out).contains("duplicate signer pk_seed_hex"));
    assert!(!dup_pk_out.exists());

    // Malformed/tampered cosignature fields are refused before quorum output.
    let valid_sig = read_json(&sig_paths[0]);
    let bad_path = dir.path().join("bad-cosig.json");
    let bad_cosig_cases: Vec<(&str, ValueMutation, &str)> = vec![
        (
            "op",
            Box::new(|v| v["op"] = json!("OP_OTHER")),
            "is not OP_GOV_INSTANT_PAUSE",
        ),
        (
            "target",
            Box::new(|v| v["targetPool"] = json!(raw_addr(0x45))),
            "targetPool mismatch",
        ),
        (
            "network",
            Box::new(|v| v["networkId"] = json!(-238)),
            "networkId mismatch",
        ),
        (
            "root-hex",
            Box::new(|v| v["signerRootHex"] = json!("zz")),
            "must be 64 hex characters",
        ),
        (
            "height",
            Box::new(|v| v["height"] = json!(17)),
            "height must be in 2..=16",
        ),
        (
            "leaf-type",
            Box::new(|v| v["leafIdx"] = json!("abc")),
            "must be an unsigned 64-bit integer",
        ),
        (
            "nested-malformed",
            Box::new(|v| v["signature"] = json!("not-an-object")),
            "malformed cosignature.signature",
        ),
        (
            "nested-leaf",
            Box::new(|v| v["signature"]["leaf_idx"] = json!(1)),
            "nested signature leaf_idx",
        ),
        (
            "nested-valid-until",
            Box::new(|v| v["signature"]["valid_until"] = json!(1)),
            "nested signature valid_until",
        ),
        (
            "nested-msg-hash",
            Box::new(|v| v["signature"]["msg_hash"] = json!(hex_fill(0xaa))),
            "nested signature msg_hash",
        ),
    ];

    for (name, mutate, needle) in bad_cosig_cases {
        let mut value = valid_sig.clone();
        mutate(&mut value);
        write_json(&bad_path, &value);
        let out = run_cli(
            [
                "combine-pause-sigs",
                "--incident",
                inc_path.to_str().unwrap(),
                "--sigs",
                &format!("{},{}", sig_paths[0].display(), bad_path.display()),
                "--threshold",
                "2",
                "--guardian-addr",
                &raw_addr(0x77),
            ],
            None,
        );
        assert_fail(&out, name);
        let err = stderr_string(&out);
        assert!(
            err.contains(needle),
            "cosignature case {name}: expected {needle:?} in stderr: {err}"
        );
    }

    // Recomputed msgHashHex mismatch with both nested and outer hashes consistent.
    let mut recomputed_mismatch = valid_sig.clone();
    recomputed_mismatch["msgHashHex"] = json!(hex_fill(0xaa));
    recomputed_mismatch["signature"]["msg_hash"] = json!(hex_fill(0xaa));
    write_json(&bad_path, &recomputed_mismatch);
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            &format!("{},{}", sig_paths[0].display(), bad_path.display()),
            "--threshold",
            "2",
            "--guardian-addr",
            &raw_addr(0x77),
        ],
        None,
    );
    assert_fail(&out, "recomputed msgHashHex mismatch");
    assert!(stderr_string(&out).contains("does not match recomputed"));
}

#[test]
fn oracle_bundle_and_epoch_validation_fail_closed_without_leaf_burn() {
    let dir = tempdir().unwrap();
    let ks = make_ks(dir.path(), "ks.json", 2);
    let ks_str = ks.to_str().unwrap();
    let before = fs::read(&ks).unwrap();
    let oracle = raw_addr(0x33);
    let root_hex = hex_fill(0x55);
    let payload_hex = "81f40860e3414f795e48679e88d7e2c5c47011cfe0b1a3ec7eab4272d4a70ca1";
    let out_path = dir.path().join("oracle-sig.json");
    let out_str = out_path.to_str().unwrap();

    let base = || -> Vec<String> {
        vec![
            "sign-oracle-epoch".into(),
            "--epoch-id".into(),
            "42".into(),
            "--epoch-ts".into(),
            "1700000000".into(),
            "--root-hex".into(),
            root_hex.clone(),
            "--oracle-addr".into(),
            oracle.clone(),
            "--keystore".into(),
            ks_str.into(),
            "--out".into(),
            out_str.into(),
        ]
    };

    let bad_epoch_cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
            ],
            "missing required --epoch-id",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
            ],
            "missing required --epoch-ts",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
            ],
            "missing required --root-hex",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "abc".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
            ],
            "must be an unsigned 64-bit integer",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "abc".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
            ],
            "must be an unsigned 32-bit integer",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                "zz".into(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
            ],
            "--root-hex must be 64 hex characters",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
                "--slot".into(),
                "4".into(),
            ],
            "slot must be in 0..=3",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
                "--valid-until-sec".into(),
                "0".into(),
            ],
            "--valid-until-sec must be >= 1",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
                "--signer-id".into(),
                "300".into(),
            ],
            "must be an unsigned 8-bit integer",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
                "--inline-pools".into(),
                format!("{},,{}", oracle, raw_addr(0x44)),
            ],
            "contains an empty address",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
                "--inline-pools".into(),
                format!("{},{}", oracle, oracle),
            ],
            "duplicate address",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
                "--inline-pools".into(),
                vec![oracle.clone(); 33].join(","),
            ],
            "exceeds max 32 entries",
        ),
        (
            vec![
                "sign-oracle-epoch".into(),
                "--epoch-id".into(),
                "42".into(),
                "--epoch-ts".into(),
                "1700000000".into(),
                "--root-hex".into(),
                root_hex.clone(),
                "--oracle-addr".into(),
                oracle.clone(),
                "--keystore".into(),
                ks_str.into(),
                "--inline-pools".into(),
                "not-an-address".into(),
            ],
            "invalid TON address",
        ),
    ];

    for (args, needle) in bad_epoch_cases {
        let out = run_cli_vec(&args, Some(PASS));
        assert_fail(&out, &args.join(" "));
        let err = stderr_string(&out);
        assert!(
            err.contains(needle),
            "args {:?}: expected {needle:?} in stderr: {err}",
            args
        );
        assert_eq!(next_leaf(&ks, 0), 0, "args {:?} burned leaf", args);
        assert_eq!(fs::read(&ks).unwrap(), before, "args {:?} changed ks", args);
        assert!(!out_path.exists(), "args {:?} wrote output", args);
    }

    // Bundle malformed/cross-check failures must not burn a leaf.
    let bundle_path = dir.path().join("bundle.json");
    let bundle_cases: Vec<(&str, Value, Vec<String>, &str)> = vec![
        (
            "not-object",
            json!([]),
            Vec::new(),
            "oracle bundle JSON must be an object",
        ),
        (
            "empty",
            json!({}),
            Vec::new(),
            "does not contain epochId",
        ),
        (
            "conflicting-alias",
            json!({"epochId": 42, "epoch_id": 43}),
            Vec::new(),
            "conflicting alias keys",
        ),
        (
            "nested-alias-conflict",
            json!({
                "lastUnsignedBundle": {"epochId": 42},
                "last_unsigned_bundle": {"epochId": 43}
            }),
            Vec::new(),
            "conflicting alias keys",
        ),
        (
            "nested-merge-conflict",
            json!({
                "epochId": 42,
                "lastUnsignedBundle": {"epochId": 43}
            }),
            Vec::new(),
            "conflicting epochId values",
        ),
        (
            "summary-merge-conflict",
            json!({
                "lastEpochId": 43,
                "lastUnsignedBundle": {"epochId": 42}
            }),
            Vec::new(),
            "conflicting epochId values",
        ),
        (
            "epoch-id-format",
            json!({"epochId": "0xzz"}),
            Vec::new(),
            "is not valid hex",
        ),
        (
            "epoch-ts-negative",
            json!({"epochTs": -1}),
            Vec::new(),
            "must be an unsigned 64-bit integer",
        ),
        (
            "root-hex-len",
            json!({"rootHex": "00"}),
            Vec::new(),
            "must decode to exactly 32 bytes",
        ),
        (
            "inline-pools-not-string",
            json!({"inlinePools": [1]}),
            Vec::new(),
            "inlinePools[0] must be a string",
        ),
        (
            "inline-pools-empty-entry",
            json!({"inlinePools": [oracle.clone(), ""]}),
            Vec::new(),
            "is an empty address",
        ),
        (
            "inline-pools-invalid",
            json!({"inlinePools": ["not-an-address"]}),
            Vec::new(),
            "invalid TON address",
        ),
        (
            "inline-pools-too-many",
            json!({"inlinePools": vec![oracle.clone(); 33]}),
            Vec::new(),
            "exceeds max 32 entries",
        ),
        (
            "epoch-id-mismatch",
            json!({"epochId": 43}),
            Vec::new(),
            "bundle epochId mismatch",
        ),
        (
            "epoch-ts-mismatch",
            json!({"epochTs": 1700000001u64}),
            Vec::new(),
            "bundle epochTs mismatch",
        ),
        (
            "root-mismatch",
            json!({"rootHex": hex_fill(0x66)}),
            Vec::new(),
            "bundle rootHex mismatch",
        ),
        (
            "payload-mismatch",
            json!({"payloadHashHex": hex_fill(0xaa)}),
            Vec::new(),
            "bundle payloadHashHex mismatch",
        ),
        (
            "inline-pools-mismatch",
            json!({"inlinePools": [raw_addr(0x44)]}),
            vec!["--inline-pools".into(), oracle.clone()],
            "bundle inlinePools mismatch",
        ),
    ];

    for (name, value, extra, needle) in bundle_cases {
        write_json(&bundle_path, &value);
        let mut args = base();
        args.extend(["--bundle".into(), bundle_path.to_str().unwrap().into()]);
        args.extend(extra);
        let out = run_cli_vec(&args, Some(PASS));
        assert_fail(&out, name);
        let err = stderr_string(&out);
        assert!(
            err.contains(needle),
            "bundle case {name}: expected {needle:?} in stderr: {err}"
        );
        assert_eq!(next_leaf(&ks, 0), 0, "bundle case {name} burned leaf");
        assert_eq!(fs::read(&ks).unwrap(), before, "bundle case {name} changed ks");
        assert!(!out_path.exists(), "bundle case {name} wrote output");
    }

    // Matching checkpoint summary fields are accepted and sign exactly one leaf.
    write_json(
        &bundle_path,
        &json!({
            "lastEpochId": 42,
            "lastEpochTs": 1700000000u64,
            "lastRootHex": root_hex,
            "lastPayloadHashHex": payload_hex
        }),
    );
    let mut summary_ok = base();
    summary_ok.extend(["--bundle".into(), bundle_path.to_str().unwrap().into()]);
    let out = run_cli_vec(&summary_ok, Some(PASS));
    assert_ok(&out, "checkpoint summary bundle signing");
    assert_eq!(next_leaf(&ks, 0), 1);

    // packet list cell bounds are enforced before hashing.
    let err = pack_address_list_cell_hash(&[]).unwrap_err().to_string();
    assert!(err.contains("non-empty"), "{err}");
    let too_many = vec![[0u8; 32]; 33];
    let err = pack_address_list_cell_hash(&too_many).unwrap_err().to_string();
    assert!(err.contains("exceeds max 32 entries"), "{err}");
}

#[test]
fn oracle_feeds_and_tree_malformed_reorder_duplicate_rejected() {
    let dir = tempdir().unwrap();
    let err = parse_feeds_json("42").unwrap_err().to_string();
    assert!(err.contains("must be an array or an object"), "{err}");
    let err = parse_feeds_json("{}").unwrap_err().to_string();
    assert!(err.contains("must be an array or an object"), "{err}");
    let err = parse_feeds_json(r#"{"feeds":{}}"#).unwrap_err().to_string();
    assert!(err.contains("must be an array or an object"), "{err}");
    let err = parse_feeds_json(
        r#"[{"feed_id":0,"feedId":1,"price_wad":"1","sigma_wad":"2","sample_ts":3}]"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("conflicting alias keys"), "{err}");
    let err = parse_feeds_json(r#"[{"feed_id":0,"price_wad":"1","sigma_wad":"2"}]"#)
        .unwrap_err()
        .to_string();
    assert!(err.contains("invalid feed[0]"), "{err}");
    let err = parse_feeds_json(
        r#"[{"feed_id":0,"price_wad":-1,"sigma_wad":2,"sample_ts":3}]"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("invalid feed[0]"), "{err}");
    let err = parse_feeds_json(
        r#"[{"feed_id":0,"price_wad":"0xzz","sigma_wad":2,"sample_ts":3}]"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("invalid feed[0]"), "{err}");

    let feeds_path = dir.path().join("feeds.json");
    fs::write(&feeds_path, [0xffu8, 0xfe]).unwrap();
    let err = load_feeds_file(&feeds_path).unwrap_err().to_string();
    assert!(err.contains("not valid UTF-8"), "{err}");

    let feeds = vec![
        FeedInput {
            feed_id: 0,
            price_wad: 1,
            sigma_wad: 2,
            sample_ts: 3,
        },
        FeedInput {
            feed_id: 1,
            price_wad: 4,
            sigma_wad: 5,
            sample_ts: 6,
        },
    ];
    let tree = build_oracle_tree(&feeds, 42, 100).unwrap();
    assert!(verify_oracle_tree(&tree, None, None, None).unwrap().valid);

    // Reordered oracle feed input changes the root and is rejected with --input parity.
    let reordered = vec![feeds[1].clone(), feeds[0].clone()];
    let outcome = verify_oracle_tree(&tree, Some(&reordered), None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("rebuilt tree root"));

    // Duplicate input feed IDs are rejected during rebuild.
    let duplicate_feeds = vec![feeds[0].clone(), feeds[0].clone()];
    let outcome = verify_oracle_tree(&tree, Some(&duplicate_feeds), None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("could not rebuild tree"));

    // Duplicate proof feed IDs are rejected.
    let mut duplicate_proof = tree.clone();
    duplicate_proof.proofs[1].feed_id = duplicate_proof.proofs[0].feed_id;
    let outcome = verify_oracle_tree(&duplicate_proof, None, None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("duplicate proof for feed_id"));

    // Malformed proof sibling hex is rejected without panic.
    let mut bad_sibling = tree.clone();
    bad_sibling.proofs[0].steps[0].sibling_hex = "zz".to_string();
    let outcome = verify_oracle_tree(&bad_sibling, None, None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("malformed proof steps"));

    let mut bad_leaf_hash = tree.clone();
    bad_leaf_hash.proofs[0].leaf_hash_hex = hex_fill(0xaa);
    let outcome = verify_oracle_tree(&bad_leaf_hash, None, None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("leaf_hash_hex mismatch"));

    let mut bad_root = tree.clone();
    bad_root.root_hex = "zz".to_string();
    let outcome = verify_oracle_tree(&bad_root, None, None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("invalid root_hex"));

    let mut zero_leaves = tree.clone();
    zero_leaves.leaf_count = 0;
    zero_leaves.padded_leaf_count = 0;
    zero_leaves.proofs.clear();
    let outcome = verify_oracle_tree(&zero_leaves, None, None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("zero leaves"));

    let mut bad_padded = tree.clone();
    bad_padded.padded_leaf_count = 8;
    let outcome = verify_oracle_tree(&bad_padded, None, None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("padded_leaf_count"));

    let mut bad_proof_count = tree.clone();
    bad_proof_count.proofs.pop();
    let outcome = verify_oracle_tree(&bad_proof_count, None, None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("expected 2 proofs"));

    let mut bad_input_values = tree.clone();
    bad_input_values.proofs[0].price_wad = 999;
    let outcome = verify_oracle_tree(&bad_input_values, Some(&feeds), None, None).unwrap();
    assert!(!outcome.valid);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("proof leaf values"));

    let mut bad_format = tree.clone();
    bad_format.format = "other".to_string();
    let err = verify_oracle_tree(&bad_format, None, None, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unsupported Oracle Merkle output format"), "{err}");

    let mut bad_version = tree.clone();
    bad_version.version = 2;
    let err = verify_oracle_tree(&bad_version, None, None, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unsupported Oracle Merkle output version"), "{err}");

    // load_oracle_tree_file rejects truncated JSON, bad UTF-8, and header mismatches.
    let tree_path = dir.path().join("tree.json");
    write_json(&tree_path, &serde_json::to_value(&tree).unwrap());
    let loaded = load_oracle_tree_file(&tree_path).unwrap();
    assert_eq!(loaded.leaf_count, 2);

    let truncated_tree = dir.path().join("truncated-tree.json");
    let tree_text = serde_json::to_string_pretty(&tree).unwrap();
    write_file(&truncated_tree, &tree_text[..tree_text.len() / 2]);
    let err = load_oracle_tree_file(&truncated_tree).unwrap_err().to_string();
    assert!(err.contains("not valid JSON"), "{err}");

    let invalid_utf8_tree = dir.path().join("invalid-utf8-tree.json");
    fs::write(&invalid_utf8_tree, [0xffu8, 0xfe]).unwrap();
    let err = load_oracle_tree_file(&invalid_utf8_tree)
        .unwrap_err()
        .to_string();
    assert!(err.contains("not valid UTF-8"), "{err}");

    write_json(&tree_path, &serde_json::to_value(&bad_format).unwrap());
    let err = load_oracle_tree_file(&tree_path).unwrap_err().to_string();
    assert!(err.contains("unsupported Oracle Merkle output format"), "{err}");

    write_json(&tree_path, &serde_json::to_value(&bad_version).unwrap());
    let err = load_oracle_tree_file(&tree_path).unwrap_err().to_string();
    assert!(err.contains("unsupported Oracle Merkle output version"), "{err}");
}

#[test]
fn preflight_and_passphrase_additional_edges_fail_closed() {
    let dir = tempdir().unwrap();
    let err = preflight_output_path(Path::new(""), &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("must not be empty"), "{err}");

    let err = preflight_output_path(Path::new("/"), &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("invalid output path"), "{err}");

    let blocker = dir.path().join("blocker");
    write_file(&blocker, "not a directory");
    let err = preflight_output_path(&blocker.join("out.json"), &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("not a directory"), "{err}");

    let out_dir = dir.path().join("out-dir");
    fs::create_dir(&out_dir).unwrap();
    let err = preflight_output_path(&out_dir, &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("not a regular file"), "{err}");

    let empty_pass = dir.path().join("empty.pass");
    write_file(&empty_pass, "");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&empty_pass, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = aegis_cli::load_passphrase_file(&empty_pass)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("passphrase must not be empty"), "{err}");
}
