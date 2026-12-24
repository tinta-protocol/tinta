mod common;

use std::fs;
use std::path::Path;

use aegis_cli::cosign::{
    OP_GOV_INSTANT_PAUSE, PAUSE_COSIGNER_SCHEMA, PAUSE_QUORUM_SCHEMA,
};
use aegis_cli::{
    create_keystore_from_seeds, load_keystore_public, parse_hash32, save_keystore,
    verify_signature_json, SignatureJson,
};
use common::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

const PASS: &str = "cosign-passphrase";

fn raw_addr(byte: u8) -> String {
    format!("0:{}", hex_fill(byte))
}

fn make_keystore(
    dir: &Path,
    idx: u8,
    height: u8,
    pass: &str,
) -> (std::path::PathBuf, String, String) {
    let mut master = [0u8; 32];
    master[0] = 0x10 + idx;
    master[1] = 0x20 + idx;
    let mut pk = [0u8; 32];
    pk[0] = 0x40 + idx;
    pk[1] = 0x50 + idx;
    let ks = create_keystore_from_seeds(&master, &pk, height, pass.as_bytes()).unwrap();
    let path = dir.join(format!("ks-{idx}.json"));
    save_keystore(&path, &ks).unwrap();
    (path, ks.public.root_hex.clone(), ks.public.pk_seed_hex.clone())
}

fn next_leaf(ks_path: &Path, slot: usize) -> u32 {
    load_keystore_public(ks_path).unwrap().slots[slot].next_leaf
}

fn pause_preimage_and_hash(target_pool: &str, op_id: u64) -> (Vec<u8>, String) {
    let hash_hex = target_pool.strip_prefix("0:").expect("raw 0: address");
    let target_hash = hex::decode(hash_hex).unwrap();
    let mut pre = Vec::with_capacity(53);
    pre.extend_from_slice(b"AEGISGOV");
    pre.extend_from_slice(&OP_GOV_INSTANT_PAUSE.to_be_bytes());
    pre.extend_from_slice(&op_id.to_be_bytes());
    pre.push(0u8);
    pre.extend_from_slice(&target_hash);
    assert_eq!(pre.len(), 53);
    let hash = Sha256::digest(&pre);
    (pre, hex::encode(hash))
}

fn pause_incident_json(
    target_pool: &str,
    op_id: u64,
    guardian: Option<&str>,
    network_id: i32,
    opcode: Value,
) -> Value {
    let (pre, hash) = pause_preimage_and_hash(target_pool, op_id);
    json!({
        "format": "aegis-sentinel-incident",
        "version": 1,
        "incidentId": format!("{op_id}-0-00000000"),
        "createdAt": 1766260000u64,
        "severity": "CRITICAL",
        "marketId": 0,
        "targetPool": target_pool,
        "op": "OP_GOV_INSTANT_PAUSE",
        "opcode": opcode,
        "opcodeHex": "0xae500001",
        "opId": op_id,
        "guardianTimelock": guardian,
        "networkId": network_id,
        "payloadHashHex": hash,
        "payloadPreimageHex": hex::encode(&pre),
        "reasons": []
    })
}

fn msg_hash_independent(
    workchain: i8,
    contract_hash: &[u8; 32],
    network_id: i32,
    leaf_idx: u32,
    valid_until: u32,
    payload_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"AEGISMSG");
    h.update([workchain as u8]);
    h.update(contract_hash);
    h.update(network_id.to_be_bytes());
    h.update(leaf_idx.to_be_bytes());
    h.update(valid_until.to_be_bytes());
    h.update(payload_hash);
    h.finalize().into()
}

fn verify_cosigner_signature(
    json: &Value,
    root_hex: &str,
    pk_hex: &str,
    height: u8,
    msg_hash: &[u8; 32],
) {
    let sig: SignatureJson = serde_json::from_value(json["signature"].clone()).unwrap();
    let root = parse_hash32(root_hex, "root").unwrap();
    let pk = parse_hash32(pk_hex, "pk").unwrap();
    let outcome = verify_signature_json(&sig, &root, &pk, height, Some(msg_hash)).unwrap();
    assert!(outcome.valid, "WOTS signature must verify: {:?}", outcome.reason);
}

#[test]
fn sign_incident_happy_path_and_exact_53_byte_guardian_timelock_hash_parity() {
    let dir = tempdir().unwrap();
    let pass = PASS;
    let (ks, root, pk) = make_keystore(dir.path(), 0, 3, pass);
    let target = raw_addr(0x44);
    let guardian = raw_addr(0x77);
    let op_id = 0x0102_0304_0506_0708u64;
    let incident = pause_incident_json(
        &target,
        op_id,
        Some(&guardian),
        -239,
        json!(OP_GOV_INSTANT_PAUSE),
    );
    let inc_path = dir.path().join("incident.json");
    write_file(&inc_path, &serde_json::to_string_pretty(&incident).unwrap());
    let out_path = dir.path().join("pause-cosig.json");

    let out = run_cli(
        [
            "sign-incident",
            "--incident",
            inc_path.to_str().unwrap(),
            "--keystore",
            ks.to_str().unwrap(),
            "--guardian-addr",
            &guardian,
            "--slot",
            "0",
            "--valid-until-sec",
            "600",
            "--out",
            out_path.to_str().unwrap(),
        ],
        Some(pass),
    );
    assert_ok(&out, "sign-incident happy path");
    let stdout = stdout_string(&out);
    assert_eq!(fs::read_to_string(&out_path).unwrap(), stdout);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&out_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let j: Value = serde_json::from_str(&stdout).unwrap();
    let (expected_pre, expected_payload_hex) = pause_preimage_and_hash(&target, op_id);
    assert_eq!(expected_pre.len(), 53);
    // Independent parity check against the exact guardian_timelock.tolk layout:
    // DOM_GOV[64] || opcode[32] || opId[64] || wc[int8] || targetHash[256]
    assert_eq!(j["schema"], PAUSE_COSIGNER_SCHEMA);
    assert_eq!(j["op"], "OP_GOV_INSTANT_PAUSE");
    assert_eq!(j["opId"], op_id);
    assert_eq!(j["targetPool"], target);
    assert_eq!(j["guardianAddr"], guardian);
    assert_eq!(j["networkId"], -239);
    assert_eq!(j["payloadHashHex"], expected_payload_hex);
    assert_eq!(j["signerRootHex"], root);
    assert_eq!(j["signerPkSeedHex"], pk);
    assert_eq!(j["height"], 3);
    assert_eq!(j["leafIdx"], 0);
    let valid_until = j["validUntil"].as_u64().unwrap() as u32;
    assert!(valid_until > 1_700_000_000, "validUntil={valid_until}");
    let payload_hash = parse_hash32(&expected_payload_hex, "payload").unwrap();
    let guardian_hash = parse_hash32(&guardian[2..], "guardian").unwrap();
    let expected_msg = msg_hash_independent(0, &guardian_hash, -239, 0, valid_until, &payload_hash);
    assert_eq!(j["msgHashHex"], hex::encode(expected_msg));
    verify_cosigner_signature(&j, &root, &pk, 3, &expected_msg);
    assert_eq!(next_leaf(&ks, 0), 1, "exactly one leaf consumed");

    // opcode accepted as hex string (in addition to JSON integer).
    let (ks2, root2, pk2) = make_keystore(dir.path(), 1, 3, pass);
    let incident_hex = pause_incident_json(
        &target,
        op_id + 1,
        Some(&guardian),
        -239,
        json!("0xae500001"),
    );
    let inc_hex_path = dir.path().join("incident-hex-opcode.json");
    write_file(
        &inc_hex_path,
        &serde_json::to_string_pretty(&incident_hex).unwrap(),
    );
    let out_hex_path = dir.path().join("pause-cosig-hex.json");
    let out2 = run_cli(
        [
            "sign-incident",
            "--incident",
            inc_hex_path.to_str().unwrap(),
            "--keystore",
            ks2.to_str().unwrap(),
            "--guardian-addr",
            &guardian,
            "--out",
            out_hex_path.to_str().unwrap(),
        ],
        Some(pass),
    );
    assert_ok(&out2, "sign-incident hex opcode + default slot/network");
    let j2: Value = serde_json::from_str(&stdout_string(&out2)).unwrap();
    let (_, expected_payload_hex2) = pause_preimage_and_hash(&target, op_id + 1);
    assert_eq!(j2["payloadHashHex"], expected_payload_hex2);
    assert_eq!(j2["networkId"], -239);
    assert_eq!(j2["leafIdx"], 0);
    verify_cosigner_signature(&j2, &root2, &pk2, 3, &{
        let pu = parse_hash32(&expected_payload_hex2, "payload2").unwrap();
        let v = j2["validUntil"].as_u64().unwrap() as u32;
        msg_hash_independent(0, &guardian_hash, -239, 0, v, &pu)
    });
    assert_eq!(next_leaf(&ks2, 0), 1);
}

#[test]
fn sign_incident_tampered_hash_hard_refused_with_zero_leaf_burned() {
    let dir = tempdir().unwrap();
    let (ks, _root, _pk) = make_keystore(dir.path(), 2, 3, PASS);
    let target = raw_addr(0x44);
    let guardian = raw_addr(0x77);
    let op_id = 99u64;

    // 1) Tampered payloadHashHex.
    let mut incident = pause_incident_json(
        &target,
        op_id,
        Some(&guardian),
        -239,
        json!(OP_GOV_INSTANT_PAUSE),
    );
    incident["payloadHashHex"] = json!(hex_fill(0xaa));
    let bad_path = dir.path().join("tampered-hash.json");
    write_file(&bad_path, &serde_json::to_string_pretty(&incident).unwrap());
    let out_path = dir.path().join("tampered-out.json");
    let out = run_cli(
        [
            "sign-incident",
            "--incident",
            bad_path.to_str().unwrap(),
            "--keystore",
            ks.to_str().unwrap(),
            "--guardian-addr",
            &guardian,
            "--out",
            out_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_fail(&out, "tampered payloadHashHex");
    let err = stderr_string(&out);
    assert!(
        err.contains("payloadHashHex") || err.contains("mismatch"),
        "unexpected stderr: {err}"
    );
    assert_eq!(next_leaf(&ks, 0), 0, "no leaf may be burned on hash mismatch");
    assert!(!out_path.exists(), "no cosigner output may be written");

    // 2) Tampered payloadPreimageHex (hash still correct) also refused.
    let mut incident2 = pause_incident_json(
        &target,
        op_id + 1,
        Some(&guardian),
        -239,
        json!(OP_GOV_INSTANT_PAUSE),
    );
    let mut bad_pre = hex::decode(incident2["payloadPreimageHex"].as_str().unwrap()).unwrap();
    bad_pre[0] ^= 0x01;
    incident2["payloadPreimageHex"] = json!(hex::encode(bad_pre));
    let bad_path2 = dir.path().join("tampered-preimage.json");
    write_file(&bad_path2, &serde_json::to_string_pretty(&incident2).unwrap());
    let out2 = run_cli(
        [
            "sign-incident",
            "--incident",
            bad_path2.to_str().unwrap(),
            "--keystore",
            ks.to_str().unwrap(),
            "--guardian-addr",
            &guardian,
        ],
        Some(PASS),
    );
    assert_fail(&out2, "tampered payloadPreimageHex");
    assert_eq!(next_leaf(&ks, 0), 0, "no leaf may be burned on preimage mismatch");
}

#[test]
fn sign_incident_invalid_placeholder_masterchain_guardian_hard_refused_zero_leaf_burned() {
    let dir = tempdir().unwrap();
    let (ks, _root, _pk) = make_keystore(dir.path(), 3, 3, PASS);
    let target = raw_addr(0x44);
    let valid_guardian = raw_addr(0x77);
    let incident = pause_incident_json(
        &target,
        7,
        Some(&valid_guardian),
        -239,
        json!(OP_GOV_INSTANT_PAUSE),
    );
    let inc_path = dir.path().join("incident.json");
    write_file(&inc_path, &serde_json::to_string_pretty(&incident).unwrap());

    let bad_guardians = [
        "not-an-address".to_string(),
        raw_addr(0x00), // placeholder zero address
        format!("-1:{}", hex_fill(0x77)), // masterchain
        format!("2:{}", hex_fill(0x77)),  // non-basechain workchain
        "<guardian-addr>".to_string(),    // placeholder token
        "0:1234".to_string(),             // malformed hash length
    ];
    for bad in &bad_guardians {
        let out_path = dir.path().join("bad-guardian-out.json");
        let out = run_cli(
            [
                "sign-incident",
                "--incident",
                inc_path.to_str().unwrap(),
                "--keystore",
                ks.to_str().unwrap(),
                "--guardian-addr",
                bad,
                "--out",
                out_path.to_str().unwrap(),
            ],
            Some(PASS),
        );
        assert_fail(&out, &format!("invalid guardian {bad}"));
        let err = stderr_string(&out).to_lowercase();
        assert!(
            err.contains("guardian")
                || err.contains("address")
                || err.contains("basechain")
                || err.contains("placeholder")
                || err.contains("workchain"),
            "unexpected stderr for {bad}: {err}"
        );
        assert_eq!(
            next_leaf(&ks, 0),
            0,
            "invalid guardian {bad} must not burn a leaf"
        );
        assert!(!out_path.exists());
    }

    // Masterchain incident targetPool also refused before leaf burn.
    let mut bad_incident = pause_incident_json(
        &target,
        8,
        Some(&valid_guardian),
        -239,
        json!(OP_GOV_INSTANT_PAUSE),
    );
    bad_incident["targetPool"] = json!(format!("-1:{}", hex_fill(0x44)));
    let bad_inc_path = dir.path().join("bad-target.json");
    write_file(
        &bad_inc_path,
        &serde_json::to_string_pretty(&bad_incident).unwrap(),
    );
    let out = run_cli(
        [
            "sign-incident",
            "--incident",
            bad_inc_path.to_str().unwrap(),
            "--keystore",
            ks.to_str().unwrap(),
            "--guardian-addr",
            &valid_guardian,
        ],
        Some(PASS),
    );
    assert_fail(&out, "masterchain targetPool");
    assert_eq!(next_leaf(&ks, 0), 0);
}

#[test]
fn combine_pause_sigs_2_of_3_happy_path_and_rejections() {
    let dir = tempdir().unwrap();
    let target = raw_addr(0x44);
    let guardian = raw_addr(0x77);
    let op_id = 42u64;
    let incident = pause_incident_json(
        &target,
        op_id,
        Some(&guardian),
        -239,
        json!(OP_GOV_INSTANT_PAUSE),
    );
    let inc_path = dir.path().join("incident.json");
    write_file(&inc_path, &serde_json::to_string_pretty(&incident).unwrap());

    let mut sig_paths = Vec::new();
    let mut roots = Vec::new();
    for idx in 0..3u8 {
        let (ks, root, pk) = make_keystore(dir.path(), 10 + idx, 3, PASS);
        let out_path = dir.path().join(format!("cosig-{idx}.json"));
        let out = run_cli(
            [
                "sign-incident",
                "--incident",
                inc_path.to_str().unwrap(),
                "--keystore",
                ks.to_str().unwrap(),
                "--guardian-addr",
                &guardian,
                "--out",
                out_path.to_str().unwrap(),
            ],
            Some(PASS),
        );
        assert_ok(&out, "sign-incident for quorum");
        let j = read_json(&out_path);
        let valid_until = j["validUntil"].as_u64().unwrap() as u32;
        let payload_hash = parse_hash32(j["payloadHashHex"].as_str().unwrap(), "payload").unwrap();
        let gh = parse_hash32(&guardian[2..], "guardian").unwrap();
        let mh = msg_hash_independent(0, &gh, -239, 0, valid_until, &payload_hash);
        verify_cosigner_signature(&j, &root, &pk, 3, &mh);
        roots.push(root);
        sig_paths.push(out_path);
    }

    let s0 = sig_paths[0].to_str().unwrap();
    let s1 = sig_paths[1].to_str().unwrap();
    let s2 = sig_paths[2].to_str().unwrap();
    let pair = format!("{s0},{s1}");
    let triple = format!("{s0},{s1},{s2}");
    let quorum_path = dir.path().join("quorum.json");
    let (_, expected_payload_hex) = pause_preimage_and_hash(&target, op_id);

    // 2-of-3 happy path (two signatures supplied).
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
            &guardian,
            "--out",
            quorum_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&out, "combine 2-of-3");
    let stdout = stdout_string(&out);
    assert_eq!(fs::read_to_string(&quorum_path).unwrap(), stdout);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&quorum_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let q: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(q["schema"], PAUSE_QUORUM_SCHEMA);
    assert_eq!(q["op"], "OP_GOV_INSTANT_PAUSE");
    assert_eq!(q["opcode"], OP_GOV_INSTANT_PAUSE);
    assert_eq!(q["opId"], op_id);
    assert_eq!(q["targetPool"], target);
    assert_eq!(q["guardianAddr"], guardian);
    assert_eq!(q["networkId"], -239);
    assert_eq!(q["threshold"], 2);
    assert_eq!(q["sigCount"], 2);
    assert_eq!(q["totalSigners"], 2);
    assert_eq!(q["payloadHashHex"], expected_payload_hex);
    let qsigs = q["signatures"].as_array().unwrap();
    assert_eq!(qsigs.len(), 2);
    let mut got_roots: Vec<String> = qsigs
        .iter()
        .map(|s| s["signerRootHex"].as_str().unwrap().to_string())
        .collect();
    got_roots.sort();
    let mut want_roots = vec![roots[0].clone(), roots[1].clone()];
    want_roots.sort();
    assert_eq!(got_roots, want_roots);

    // Full 3 supplied with threshold 2 still succeeds.
    let out3 = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            &triple,
            "--threshold",
            "2",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_ok(&out3, "combine 2-of-3 with all 3");
    let q3: Value = serde_json::from_str(&stdout_string(&out3)).unwrap();
    assert_eq!(q3["sigCount"], 3);
    assert_eq!(q3["threshold"], 2);

    // Duplicate signer/root rejection (same file twice, and mixed duplicate).
    let dup_pair = format!("{s0},{s0}");
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            &dup_pair,
            "--threshold",
            "2",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_fail(&out, "duplicate root");
    assert!(stderr_string(&out).contains("duplicate"));

    // Tampered signature rejection.
    let sig1 = read_json(&sig_paths[1]);
    let mut tampered = sig1.clone();
    let chain0 = tampered["signature"]["chains"][0].as_str().unwrap().to_string();
    let mut chain_bytes = hex::decode(chain0).unwrap();
    chain_bytes[0] ^= 0x01;
    tampered["signature"]["chains"][0] = json!(hex::encode(chain_bytes));
    let tampered_path = dir.path().join("cosig-tampered.json");
    write_file(
        &tampered_path,
        &serde_json::to_string_pretty(&tampered).unwrap(),
    );
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            &format!("{s0},{}", tampered_path.display()),
            "--threshold",
            "2",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_fail(&out, "tampered signature");
    let err = stderr_string(&out).to_lowercase();
    assert!(
        err.contains("verification failed") || err.contains("wots"),
        "unexpected stderr: {err}"
    );

    // Weak threshold=1 with >= 2 signatures rejected.
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            &pair,
            "--threshold",
            "1",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_fail(&out, "weak threshold=1");
    let err = stderr_string(&out).to_lowercase();
    assert!(err.contains("weak") && err.contains("threshold"), "unexpected stderr: {err}");

    // threshold > sigs.len() rejected.
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            &pair,
            "--threshold",
            "3",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_fail(&out, "threshold > n");

    // Mismatched opId rejected.
    let mut bad_opid = sig1.clone();
    bad_opid["opId"] = json!(op_id + 1);
    let bad_opid_path = dir.path().join("cosig-bad-opid.json");
    write_file(
        &bad_opid_path,
        &serde_json::to_string_pretty(&bad_opid).unwrap(),
    );
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            &format!("{s0},{}", bad_opid_path.display()),
            "--threshold",
            "2",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_fail(&out, "mismatched opId");
    assert!(stderr_string(&out).contains("opId mismatch"));

    // Mismatched guardianAddr rejected.
    let mut bad_guardian = sig1.clone();
    bad_guardian["guardianAddr"] = json!(raw_addr(0x88));
    let bad_guardian_path = dir.path().join("cosig-bad-guardian.json");
    write_file(
        &bad_guardian_path,
        &serde_json::to_string_pretty(&bad_guardian).unwrap(),
    );
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            &format!("{s0},{}", bad_guardian_path.display()),
            "--threshold",
            "2",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_fail(&out, "mismatched guardianAddr");
    assert!(stderr_string(&out).contains("guardianAddr mismatch"));
}

#[test]
fn sign_oracle_epoch_legacy_inline_parity_and_bundle_refusal() {
    let dir = tempdir().unwrap();
    let root_hex = hex_fill(0x55);
    let root_bytes = parse_hash32(&root_hex, "root").unwrap();
    let oracle = raw_addr(0x33);
    let oracle_hash = parse_hash32(&oracle[2..], "oracle").unwrap();
    let epoch_id = 42u64;
    let epoch_ts = 1_700_000_000u32;
    let legacy_payload_hex =
        "81f40860e3414f795e48679e88d7e2c5c47011cfe0b1a3ec7eab4272d4a70ca1";
    let inline_payload_hex =
        "8a3799c62aaff2245ea4819774a3617898b2c99bccea6e54210f317e5f04fa22";

    // Independent legacy hash parity: SHA256("AEGISORC" || epochId[64] || epochTs[32] || root[256]).
    let mut legacy_ref = Sha256::new();
    legacy_ref.update(b"AEGISORC");
    legacy_ref.update(epoch_id.to_be_bytes());
    legacy_ref.update(epoch_ts.to_be_bytes());
    legacy_ref.update(root_bytes);
    assert_eq!(hex::encode(legacy_ref.finalize()), legacy_payload_hex);

    // 1) Legacy (no inline pools) + oracle_epoch.tolk payload hash parity.
    let (ks, root, pk) = make_keystore(dir.path(), 20, 3, PASS);
    let out_path = dir.path().join("oracle-sig-legacy.json");
    let out = run_cli(
        [
            "sign-oracle-epoch",
            "--epoch-id",
            &epoch_id.to_string(),
            "--epoch-ts",
            &epoch_ts.to_string(),
            "--root-hex",
            &root_hex,
            "--oracle-addr",
            &oracle,
            "--keystore",
            ks.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&out, "sign-oracle-epoch legacy");
    let stdout = stdout_string(&out);
    assert_eq!(fs::read_to_string(&out_path).unwrap(), stdout);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&out_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let j: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(j["schema"], "aegis-pq-oracle-epoch-cosignature-v1");
    assert_eq!(j["op"], "OP_ORACLE_UPDATE_EPOCH");
    assert_eq!(j["epochId"], epoch_id);
    assert_eq!(j["epochTs"], epoch_ts);
    assert_eq!(j["rootHex"], root_hex);
    assert_eq!(j["oracleAddr"], oracle);
    assert_eq!(j["networkId"], -239);
    assert_eq!(j["payloadHashHex"], legacy_payload_hex);
    assert_eq!(j["signerRootHex"], root);
    assert_eq!(j["signerPkSeedHex"], pk);
    assert_eq!(j["height"], 3);
    assert_eq!(j["leafIdx"], 0);
    // Relayer cosigner-directory required fields.
    assert!(j.get("signerId").is_some());
    assert!(j["signature"].is_object());
    let valid_until = j["validUntil"].as_u64().unwrap() as u32;
    let payload_hash = parse_hash32(legacy_payload_hex, "legacy payload").unwrap();
    let expected_msg = msg_hash_independent(0, &oracle_hash, -239, 0, valid_until, &payload_hash);
    assert_eq!(j["msgHashHex"], hex::encode(expected_msg));
    verify_cosigner_signature(&j, &root, &pk, 3, &expected_msg);
    assert_eq!(next_leaf(&ks, 0), 1);

    // 2) Inline pools parity with oracle_epoch.tolk inlinePoolCell.hash golden vector.
    let (ks_inline, root_i, pk_i) = make_keystore(dir.path(), 21, 3, PASS);
    let pool0 = format!("0:{}", hex_fill(0x00));
    let pool1 = format!("0:{}", hex_fill(0x01));
    let inline_arg = format!("{pool0},{pool1}");
    let out_inline_path = dir.path().join("oracle-sig-inline.json");
    let out_inline = run_cli(
        [
            "sign-oracle-epoch",
            "--epoch-id",
            &epoch_id.to_string(),
            "--epoch-ts",
            &epoch_ts.to_string(),
            "--root-hex",
            &root_hex,
            "--oracle-addr",
            &oracle,
            "--inline-pools",
            &inline_arg,
            "--keystore",
            ks_inline.to_str().unwrap(),
            "--out",
            out_inline_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&out_inline, "sign-oracle-epoch inline pools");
    let ji: Value = serde_json::from_str(&stdout_string(&out_inline)).unwrap();
    assert_eq!(ji["payloadHashHex"], inline_payload_hex);
    assert_eq!(ji["inlinePools"], json!([pool0, pool1]));
    let valid_until_i = ji["validUntil"].as_u64().unwrap() as u32;
    let inline_payload = parse_hash32(inline_payload_hex, "inline payload").unwrap();
    let expected_msg_i =
        msg_hash_independent(0, &oracle_hash, -239, 0, valid_until_i, &inline_payload);
    assert_eq!(ji["msgHashHex"], hex::encode(expected_msg_i));
    verify_cosigner_signature(&ji, &root_i, &pk_i, 3, &expected_msg_i);
    assert_eq!(next_leaf(&ks_inline, 0), 1);

    // Matching bundle cross-check succeeds.
    let matching_bundle = json!({
        "epochId": epoch_id,
        "epochTs": epoch_ts,
        "rootHex": root_hex,
        "payloadHashHex": legacy_payload_hex,
    });
    let matching_bundle_path = dir.path().join("bundle-ok.json");
    write_file(
        &matching_bundle_path,
        &serde_json::to_string_pretty(&matching_bundle).unwrap(),
    );
    let (ks_bundle, _, _) = make_keystore(dir.path(), 22, 3, PASS);
    let out = run_cli(
        [
            "sign-oracle-epoch",
            "--epoch-id",
            &epoch_id.to_string(),
            "--epoch-ts",
            &epoch_ts.to_string(),
            "--root-hex",
            &root_hex,
            "--oracle-addr",
            &oracle,
            "--bundle",
            matching_bundle_path.to_str().unwrap(),
            "--keystore",
            ks_bundle.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&out, "sign-oracle-epoch matching bundle");
    assert_eq!(next_leaf(&ks_bundle, 0), 1);

    // 3) Tampered bundle payloadHashHex: hard refused with zero leaf burned.
    let (ks_bad, _, _) = make_keystore(dir.path(), 23, 3, PASS);
    let mut bad_bundle = matching_bundle.clone();
    bad_bundle["payloadHashHex"] = json!(hex_fill(0xaa));
    let bad_bundle_path = dir.path().join("bundle-bad-payload.json");
    write_file(
        &bad_bundle_path,
        &serde_json::to_string_pretty(&bad_bundle).unwrap(),
    );
    let bad_out_path = dir.path().join("oracle-bad-out.json");
    let out = run_cli(
        [
            "sign-oracle-epoch",
            "--epoch-id",
            &epoch_id.to_string(),
            "--epoch-ts",
            &epoch_ts.to_string(),
            "--root-hex",
            &root_hex,
            "--oracle-addr",
            &oracle,
            "--bundle",
            bad_bundle_path.to_str().unwrap(),
            "--keystore",
            ks_bad.to_str().unwrap(),
            "--out",
            bad_out_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_fail(&out, "tampered bundle payloadHashHex");
    let err = stderr_string(&out);
    assert!(
        err.contains("payloadHashHex") || err.contains("bundle"),
        "unexpected stderr: {err}"
    );
    assert_eq!(next_leaf(&ks_bad, 0), 0, "no leaf burned on bundle mismatch");
    assert!(!bad_out_path.exists());

    // Tampered bundle epoch fields (nested relayer checkpoint style) refused.
    let mut bad_epoch_bundle = matching_bundle.clone();
    bad_epoch_bundle["epochId"] = json!(epoch_id + 1);
    let checkpoint = json!({ "lastUnsignedBundle": bad_epoch_bundle });
    let checkpoint_path = dir.path().join("oracle-state.json");
    write_file(
        &checkpoint_path,
        &serde_json::to_string_pretty(&checkpoint).unwrap(),
    );
    let out = run_cli(
        [
            "sign-oracle-epoch",
            "--epoch-id",
            &epoch_id.to_string(),
            "--epoch-ts",
            &epoch_ts.to_string(),
            "--root-hex",
            &root_hex,
            "--oracle-addr",
            &oracle,
            "--bundle",
            checkpoint_path.to_str().unwrap(),
            "--keystore",
            ks_bad.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_fail(&out, "tampered relayer checkpoint epochId");
    assert!(stderr_string(&out).contains("epochId mismatch"));
    assert_eq!(next_leaf(&ks_bad, 0), 0);

    // Invalid oracle address (placeholder zero / masterchain) refused before leaf burn.
    for bad_addr in [raw_addr(0x00), format!("-1:{}", hex_fill(0x33))] {
        let out = run_cli(
            [
                "sign-oracle-epoch",
                "--epoch-id",
                &epoch_id.to_string(),
                "--epoch-ts",
                &epoch_ts.to_string(),
                "--root-hex",
                &root_hex,
                "--oracle-addr",
                &bad_addr,
                "--keystore",
                ks_bad.to_str().unwrap(),
            ],
            Some(PASS),
        );
        assert_fail(&out, "invalid oracle address");
        assert_eq!(next_leaf(&ks_bad, 0), 0);
    }
}
