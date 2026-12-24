mod common;

use std::fs;
use std::path::{Path, PathBuf};

use aegis_cli::{
    build_attestation, create_keystore_from_seeds, fingerprint_sha256, manifest_checksum,
    save_keystore, verify_manifest_checksum, Attestation, DeploymentManifest,
};
use common::*;
use serde_json::Value;
use tempfile::tempdir;

fn make_signer_keystore(dir: &Path, idx: u8, height: u8) -> (PathBuf, [u8; 32], [u8; 32]) {
    let master = [0x10 + idx; 32];
    let pk = [0x40 + idx; 32];
    let ks = create_keystore_from_seeds(&master, &pk, height, b"ceremony-pass").unwrap();
    let path = dir.join(format!("ks-{idx}.json"));
    save_keystore(&path, &ks).unwrap();
    (path, master, pk)
}

fn export_attestation(
    dir: &Path,
    ks_path: &Path,
    signer_id: &str,
    role: &str,
    out_name: &str,
) -> PathBuf {
    let out_path = dir.join(out_name);
    let out = run_cli(
        [
            "ceremony",
            "init-signer",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--signer-id",
            signer_id,
            "--role",
            role,
            "--out",
            out_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&out, "ceremony init-signer");
    out_path
}

#[test]
fn ceremony_3_of_5_oracle_and_deterministic_manifest() {
    let dir = tempdir().unwrap();
    let mut att_paths = Vec::new();
    for i in 0..5u8 {
        let (ks_path, _master, pk) = make_signer_keystore(dir.path(), i, 3);
        let signer_id = format!("oracle-{i}");
        let att_path = export_attestation(
            dir.path(),
            &ks_path,
            &signer_id,
            "oracle",
            &format!("att-{i}.json"),
        );
        let att: Value = read_json(&att_path);
        assert_eq!(att["format"], "aegis-pq-attestation");
        assert_eq!(att["version"], 1);
        assert_eq!(att["signer_id"], signer_id.as_str());
        assert_eq!(att["role"], "oracle");
        assert_eq!(att["height"], 3);
        assert_eq!(att["root_hex"].as_str().unwrap().len(), 64);
        assert_eq!(att["pk_seed_hex"], hex::encode(pk));
        let root = parse_hex32(att["root_hex"].as_str().unwrap());
        assert_eq!(
            att["fingerprint_sha256"],
            fingerprint_sha256(&root, &pk, 3)
        );
        // public-only: no crypto / seed material fields
        let text = fs::read_to_string(&att_path).unwrap();
        assert!(!text.contains("ciphertext"));
        assert!(!text.contains("master_seed"));
        assert!(!text.contains("salt"));
        assert!(!text.contains("ceremony-pass"));
        att_paths.push(att_path);
    }

    let comma_list = att_paths
        .iter()
        .map(|p| p.to_str().unwrap())
        .collect::<Vec<_>>()
        .join(",");
    let manifest_path = dir.path().join("manifest.json");
    let out = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            &comma_list,
            "--threshold",
            "3",
            "--role",
            "oracle",
            "--out",
            manifest_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&out, "ceremony combine 3-of-5");
    let stdout1 = stdout_string(&out);
    let manifest_json: Value = serde_json::from_str(&stdout1).unwrap();
    assert_eq!(manifest_json["format"], "aegis-pq-deployment-manifest");
    assert_eq!(manifest_json["version"], 1);
    assert_eq!(manifest_json["scheme"], "WOTS+C-256-Fast");
    assert_eq!(manifest_json["role"], "oracle");
    assert_eq!(manifest_json["threshold"], 3);
    assert_eq!(manifest_json["total_signers"], 5);
    assert_eq!(manifest_json["height"], 3);
    let signers = manifest_json["signers"].as_array().unwrap();
    assert_eq!(signers.len(), 5);
    let ids: Vec<&str> = signers
        .iter()
        .map(|s| s["signer_id"].as_str().unwrap())
        .collect();
    let mut sorted_ids = ids.clone();
    sorted_ids.sort_unstable();
    assert_eq!(ids, sorted_ids, "manifest signers must be sorted deterministically");
    for s in signers {
        assert_eq!(s["role"], "oracle");
        assert_eq!(s["height"], 3);
        assert_eq!(s["fingerprint_sha256"].as_str().unwrap().len(), 64);
    }
    let checksum = manifest_json["checksum_sha256"].as_str().unwrap();
    assert_eq!(checksum.len(), 64);
    let parsed: DeploymentManifest = serde_json::from_str(&stdout1).unwrap();
    assert!(verify_manifest_checksum(&parsed));
    assert_eq!(parsed.checksum_sha256, manifest_checksum(&parsed));
    assert_eq!(fs::read_to_string(&manifest_path).unwrap(), stdout1);

    // Deterministic: reversed attestation input order + repeated --attestation flags -> identical output
    let mut args: Vec<String> = vec![
        "ceremony".into(),
        "combine".into(),
        "--threshold".into(),
        "3".into(),
    ];
    for p in att_paths.iter().rev() {
        args.push("--attestation".into());
        args.push(p.to_str().unwrap().to_string());
    }
    let out2 = run_cli(&args, None);
    assert_ok(&out2, "ceremony combine reversed");
    assert_eq!(stdout1, stdout_string(&out2));

    // Positional attestation files also accepted and deterministic
    let mut pos_args: Vec<String> = vec![
        "ceremony".into(),
        "combine".into(),
        "--threshold".into(),
        "3".into(),
    ];
    for p in att_paths.iter() {
        pos_args.push(p.to_str().unwrap().to_string());
    }
    let out3 = run_cli(&pos_args, None);
    assert_ok(&out3, "ceremony combine positional");
    assert_eq!(stdout1, stdout_string(&out3));

    // Guardian Timelock 2-of-3 ceremony from the same keys with role=guardian
    let mut g_paths = Vec::new();
    for i in 0..3u8 {
        let ks_path = dir.path().join(format!("ks-{i}.json"));
        let g = export_attestation(
            dir.path(),
            &ks_path,
            &format!("guardian-{i}"),
            "guardian",
            &format!("guardian-att-{i}.json"),
        );
        g_paths.push(g);
    }
    let g_list = g_paths
        .iter()
        .map(|p| p.to_str().unwrap())
        .collect::<Vec<_>>()
        .join(",");
    let gout = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            &g_list,
            "--threshold",
            "2",
            "--role",
            "guardian",
        ],
        None,
    );
    assert_ok(&gout, "guardian combine 2-of-3");
    let gjson: Value = serde_json::from_str(&stdout_string(&gout)).unwrap();
    assert_eq!(gjson["role"], "guardian");
    assert_eq!(gjson["threshold"], 2);
    assert_eq!(gjson["total_signers"], 3);
}

fn parse_hex32(s: &str) -> [u8; 32] {
    let raw = hex::decode(s).unwrap();
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    out
}

#[test]
fn ceremony_rejects_duplicate_roots_pk_seeds_and_invalid_k_n() {
    let dir = tempdir().unwrap();
    let (ks0, _m0, _pk0) = make_signer_keystore(dir.path(), 0, 3);
    let (ks1, _m1, _pk1) = make_signer_keystore(dir.path(), 1, 3);
    let a0 = export_attestation(dir.path(), &ks0, "oracle-0", "oracle", "a0.json");
    let a1 = export_attestation(dir.path(), &ks1, "oracle-1", "oracle", "a1.json");

    let write_att = |name: &str, att: &Attestation| -> PathBuf {
        let p = dir.path().join(name);
        write_file(&p, &serde_json::to_string_pretty(att).unwrap());
        p
    };

    let root0 = [0xAAu8; 32];
    let root1 = [0xBBu8; 32];
    let pk0 = [0xCCu8; 32];
    let pk1 = [0xDDu8; 32];

    // Duplicate root with different pk_seed and signer_id
    let dup_root_a = write_att(
        "dup-root-a.json",
        &build_attestation("r-a", "oracle", &root0, &pk0, 3).unwrap(),
    );
    let dup_root_b = write_att(
        "dup-root-b.json",
        &build_attestation("r-b", "oracle", &root0, &pk1, 3).unwrap(),
    );
    let out = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            &format!("{},{}", dup_root_a.display(), dup_root_b.display()),
            "--threshold",
            "1",
        ],
        None,
    );
    assert_fail(&out, "duplicate root");
    assert!(stderr_string(&out).contains("duplicate root_hex"));

    // Duplicate pk_seed with different root and signer_id
    let dup_pk_a = write_att(
        "dup-pk-a.json",
        &build_attestation("p-a", "oracle", &root0, &pk0, 3).unwrap(),
    );
    let dup_pk_b = write_att(
        "dup-pk-b.json",
        &build_attestation("p-b", "oracle", &root1, &pk0, 3).unwrap(),
    );
    let out = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            &format!("{},{}", dup_pk_a.display(), dup_pk_b.display()),
            "--threshold",
            "1",
        ],
        None,
    );
    assert_fail(&out, "duplicate pk_seed");
    assert!(stderr_string(&out).contains("duplicate pk_seed_hex"));

    // Duplicate signer_id
    let dup_id_a = write_att(
        "dup-id-a.json",
        &build_attestation("same-id", "oracle", &root0, &pk0, 3).unwrap(),
    );
    let dup_id_b = write_att(
        "dup-id-b.json",
        &build_attestation("same-id", "oracle", &root1, &pk1, 3).unwrap(),
    );
    let out = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            &format!("{},{}", dup_id_a.display(), dup_id_b.display()),
            "--threshold",
            "1",
        ],
        None,
    );
    assert_fail(&out, "duplicate signer_id");
    assert!(stderr_string(&out).contains("duplicate signer_id"));

    let pair = format!("{},{}", a0.display(), a1.display());

    // k = 0 rejected
    let out = run_cli(
        ["ceremony", "combine", "--attestations", &pair, "--threshold", "0"],
        None,
    );
    assert_fail(&out, "k=0");
    assert!(stderr_string(&out).contains("1 <= k <= n"));

    // k > n rejected
    let out = run_cli(
        ["ceremony", "combine", "--attestations", &pair, "--threshold", "3"],
        None,
    );
    assert_fail(&out, "k>n");
    assert!(stderr_string(&out).contains("1 <= k <= n"));

    // weak 1-of-2 rejected
    let out = run_cli(
        ["ceremony", "combine", "--attestations", &pair, "--threshold", "1"],
        None,
    );
    assert_fail(&out, "1-of-2");
    assert!(stderr_string(&out).contains("weak 1-of-2 quorum rejected"));

    // n > 5 rejected (5 real + 1 duplicated path length => 6)
    let five_list = format!(
        "{},{},{},{},{},{}",
        a0.display(),
        a1.display(),
        a0.display(),
        a1.display(),
        a0.display(),
        a1.display()
    );
    let out = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            &five_list,
            "--threshold",
            "1",
        ],
        None,
    );
    assert_fail(&out, "n>5");
    assert!(stderr_string(&out).contains("at most 5"));

    // n = 0 rejected
    let out = run_cli(["ceremony", "combine", "--threshold", "1"], None);
    assert_fail(&out, "n=0");

    // Role mismatch rejected
    let out = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            &pair,
            "--threshold",
            "1",
            "--role",
            "guardian",
        ],
        None,
    );
    assert_fail(&out, "role mismatch");
    assert!(stderr_string(&out).contains("expected"));

    // Listed role mismatch among attestations
    let guardian_att = export_attestation(dir.path(), &ks0, "guardian-0", "guardian", "g0.json");
    let mixed = format!("{},{}", a0.display(), guardian_att.display());
    let out = run_cli(
        ["ceremony", "combine", "--attestations", &mixed, "--threshold", "1"],
        None,
    );
    assert_fail(&out, "mixed roles");

    // Mixed height rejected
    let other_height = write_att(
        "h4.json",
        &build_attestation("h4", "oracle", &[0x11; 32], &[0x22; 32], 4).unwrap(),
    );
    let mixed_h = format!("{},{}", a0.display(), other_height.display());
    let out = run_cli(
        ["ceremony", "combine", "--attestations", &mixed_h, "--threshold", "1"],
        None,
    );
    assert_fail(&out, "mixed heights");

    // Tampered fingerprint rejected
    let mut bad = serde_json::from_str::<Attestation>(&fs::read_to_string(&a1).unwrap()).unwrap();
    bad.fingerprint_sha256 = hex_fill(0x00);
    let bad_path = write_att("bad-fp.json", &bad);
    let out = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            &format!("{},{}", a0.display(), bad_path.display()),
            "--threshold",
            "1",
        ],
        None,
    );
    assert_fail(&out, "bad fingerprint");
    assert!(stderr_string(&out).contains("fingerprint"));

    // Invalid role on init-signer
    let out = run_cli(
        [
            "ceremony",
            "init-signer",
            "--keystore",
            ks0.to_str().unwrap(),
            "--signer-id",
            "bad-role",
            "--role",
            "admin",
        ],
        None,
    );
    assert_fail(&out, "invalid role");
    assert!(stderr_string(&out).contains("role must be"));
}
