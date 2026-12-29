mod common;

use std::fs;
use std::path::{Path, PathBuf};

use aegis_cli::cosign::{OP_GOV_INSTANT_PAUSE, PAUSE_COSIGNER_SCHEMA};
use aegis_cli::{
    create_keystore_from_seeds, load_keystore_public, save_keystore, write_keystore_atomic,
};
use common::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

const PASS: &str = "e5-hardening-passphrase";
const FUTURE: &str = "4102444800";

fn make_ks(dir: &Path, name: &str, height: u8) -> PathBuf {
    let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], height, PASS.as_bytes())
        .unwrap();
    let path = dir.join(name);
    save_keystore(&path, &ks).unwrap();
    path
}

fn lock_sidecar(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn make_ks_without_lock(dir: &Path, name: &str, height: u8) -> PathBuf {
    let ks = create_keystore_from_seeds(&[0x11u8; 32], &[0x22u8; 32], height, PASS.as_bytes())
        .unwrap();
    let path = dir.join(name);
    // write_keystore_atomic does not create the `<keystore>.lock` sidecar.
    write_keystore_atomic(&path, &ks).unwrap();
    path
}

fn run_cli_in(dir: &Path, args: &[&str], passphrase: Option<&str>) -> std::process::Output {
    let mut cmd = std::process::Command::new(BIN);
    cmd.current_dir(dir);
    cmd.args(args);
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    cmd.env_remove("AEGIS_PASSPHRASE");
    if let Some(p) = passphrase {
        cmd.env("AEGIS_PASSPHRASE", p);
    }
    cmd.output().expect("spawn aegis-cli")
}

fn next_leaf(ks_path: &Path, slot: usize) -> u32 {
    load_keystore_public(ks_path).unwrap().slots[slot].next_leaf
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn raw_addr(byte: u8) -> String {
    format!("0:{}", hex_fill(byte))
}

fn pause_preimage_and_hash(target_pool: &str, op_id: u64) -> (Vec<u8>, String) {
    let target_hash = hex::decode(target_pool.trim_start_matches("0:")).unwrap();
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
        "payloadPreimageHex": hex::encode(&pre)
    })
}

fn write_feeds(path: &Path) {
    let feeds = json!([
        {"feed_id": 0, "price_wad": "1", "sigma_wad": "2", "sample_ts": 3},
        {"feed_id": 1, "price_wad": "4", "sigma_wad": "5", "sample_ts": 6}
    ]);
    write_file(path, &serde_json::to_string_pretty(&feeds).unwrap());
}

#[test]
fn out_preflight_rejects_input_alias_and_symlink_before_burning_leaves() {
    let dir = tempdir().unwrap();
    let ks = make_ks(dir.path(), "ks.json", 3);
    let before = fs::read(&ks).unwrap();
    let msg_hash = hex_fill(0x61);
    let target = raw_addr(0x44);
    let guardian = raw_addr(0x77);
    let inc = dir.path().join("incident.json");
    write_file(
        &inc,
        &serde_json::to_string_pretty(&incident_value(&target, 42, &guardian)).unwrap(),
    );
    let oracle = raw_addr(0x33);
    let root_hex = hex_fill(0x55);
    let feeds = dir.path().join("feeds.json");
    write_feeds(&feeds);
    let feeds_before = fs::read(&feeds).unwrap();

    let victim = dir.path().join("victim.json");
    write_file(&victim, "do-not-touch");
    #[cfg(unix)]
    let symlink_out = {
        let link = dir.path().join("out-link.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        link
    };

    // sign --out <keystore> or <symlink>
    let out_alias = run_cli(
        [
            "sign",
            "--keystore",
            ks.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &msg_hash,
            "--valid-until",
            FUTURE,
            "--out",
            ks.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_fail(&out_alias, "sign --out keystore");
    assert!(
        stderr_string(&out_alias).contains("refusing") || stderr_string(&out_alias).contains("same"),
        "stderr: {}",
        stderr_string(&out_alias)
    );
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);

    #[cfg(unix)]
    {
        let out_link = run_cli(
            [
                "sign",
                "--keystore",
                ks.to_str().unwrap(),
                "--slot",
                "0",
                "--msg-hash",
                &msg_hash,
                "--valid-until",
                FUTURE,
                "--out",
                symlink_out.to_str().unwrap(),
            ],
            Some(PASS),
        );
        assert_fail(&out_link, "sign --out symlink");
        assert!(stderr_string(&out_link).contains("symlink"));
        assert_eq!(next_leaf(&ks, 0), 0);
        assert_eq!(fs::read(&ks).unwrap(), before);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-touch");
    }

    // sign-incident --out <keystore> / <symlink>
    let inc_alias = run_cli(
        [
            "sign-incident",
            "--incident",
            inc.to_str().unwrap(),
            "--keystore",
            ks.to_str().unwrap(),
            "--guardian-addr",
            &guardian,
            "--out",
            ks.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_fail(&inc_alias, "sign-incident --out keystore");
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);
    #[cfg(unix)]
    {
        let inc_link = run_cli(
            [
                "sign-incident",
                "--incident",
                inc.to_str().unwrap(),
                "--keystore",
                ks.to_str().unwrap(),
                "--guardian-addr",
                &guardian,
                "--out",
                symlink_out.to_str().unwrap(),
            ],
            Some(PASS),
        );
        assert_fail(&inc_link, "sign-incident --out symlink");
        assert!(stderr_string(&inc_link).contains("symlink"));
        assert_eq!(next_leaf(&ks, 0), 0);
        assert_eq!(fs::read(&ks).unwrap(), before);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-touch");
    }

    // sign-oracle-epoch --out <keystore> / <symlink>
    let oracle_alias = run_cli(
        [
            "sign-oracle-epoch",
            "--epoch-id",
            "42",
            "--epoch-ts",
            "1700000000",
            "--root-hex",
            &root_hex,
            "--oracle-addr",
            &oracle,
            "--keystore",
            ks.to_str().unwrap(),
            "--out",
            ks.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_fail(&oracle_alias, "sign-oracle-epoch --out keystore");
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);
    #[cfg(unix)]
    {
        let oracle_link = run_cli(
            [
                "sign-oracle-epoch",
                "--epoch-id",
                "42",
                "--epoch-ts",
                "1700000000",
                "--root-hex",
                &root_hex,
                "--oracle-addr",
                &oracle,
                "--keystore",
                ks.to_str().unwrap(),
                "--out",
                symlink_out.to_str().unwrap(),
            ],
            Some(PASS),
        );
        assert_fail(&oracle_link, "sign-oracle-epoch --out symlink");
        assert!(stderr_string(&oracle_link).contains("symlink"));
        assert_eq!(next_leaf(&ks, 0), 0);
        assert_eq!(fs::read(&ks).unwrap(), before);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-touch");
    }

    // ceremony init-signer --out <keystore>
    let init_alias = run_cli(
        [
            "ceremony",
            "init-signer",
            "--keystore",
            ks.to_str().unwrap(),
            "--signer-id",
            "oracle-0",
            "--role",
            "oracle",
            "--out",
            ks.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&init_alias, "ceremony init-signer --out keystore");
    assert_eq!(fs::read(&ks).unwrap(), before);

    // oracle-merkle build --out <input feeds>
    let build_alias = run_cli(
        [
            "oracle-merkle",
            "build",
            "--input",
            feeds.to_str().unwrap(),
            "--out",
            feeds.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&build_alias, "oracle-merkle build --out input");
    assert_eq!(fs::read(&feeds).unwrap(), feeds_before);

    // Missing output directory and pre-existing output are refused.
    let missing_parent = dir.path().join("missing").join("out.json");
    let missing = run_cli(
        [
            "oracle-merkle",
            "build",
            "--input",
            feeds.to_str().unwrap(),
            "--out",
            missing_parent.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&missing, "missing output parent");

    let existing = dir.path().join("existing.json");
    write_file(&existing, "keep");
    let overwrite = run_cli(
        [
            "oracle-merkle",
            "build",
            "--input",
            feeds.to_str().unwrap(),
            "--out",
            existing.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&overwrite, "existing output overwrite");
    assert_eq!(fs::read_to_string(&existing).unwrap(), "keep");

    // keygen also refuses symlink-existing output targets without touching victim.
    #[cfg(unix)]
    {
        let keygen_link = run_cli(
            [
                "keygen",
                "--out",
                symlink_out.to_str().unwrap(),
                "--height",
                "2",
            ],
            Some(PASS),
        );
        assert_fail(&keygen_link, "keygen --out symlink");
        assert!(stderr_string(&keygen_link).contains("symlink"));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-touch");

        // Hardlinked output targets are refused before burning a leaf.
        let hardlink_out = dir.path().join("out-hardlink.json");
        fs::hard_link(&victim, &hardlink_out).unwrap();
        let out_hardlink = run_cli(
            [
                "sign",
                "--keystore",
                ks.to_str().unwrap(),
                "--slot",
                "0",
                "--msg-hash",
                &msg_hash,
                "--valid-until",
                FUTURE,
                "--out",
                hardlink_out.to_str().unwrap(),
            ],
            Some(PASS),
        );
        assert_fail(&out_hardlink, "sign --out hardlink");
        assert!(stderr_string(&out_hardlink).contains("hardlink"));
        assert_eq!(next_leaf(&ks, 0), 0);
        assert_eq!(fs::read(&ks).unwrap(), before);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-touch");
    }

    // ceremony combine --out <attestation input>
    let att_path = dir.path().join("att.json");
    let init_ok = run_cli(
        [
            "ceremony",
            "init-signer",
            "--keystore",
            ks.to_str().unwrap(),
            "--signer-id",
            "oracle-0",
            "--role",
            "oracle",
            "--out",
            att_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&init_ok, "init-signer for combine preflight");
    let att_before = fs::read(&att_path).unwrap();
    let combine_alias = run_cli(
        [
            "ceremony",
            "combine",
            "--attestations",
            att_path.to_str().unwrap(),
            "--threshold",
            "1",
            "--out",
            att_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&combine_alias, "ceremony combine --out attestation");
    assert_eq!(fs::read(&att_path).unwrap(), att_before);
}

#[test]
fn out_preflight_rejects_keystore_lock_sidecar_and_aliases_before_burning_leaf() {
    let dir = tempdir().unwrap();
    let ks = make_ks_without_lock(dir.path(), "ks-lock.json", 3);
    let lock = lock_sidecar(&ks);
    assert!(
        !lock.exists(),
        "test requires a fresh keystore whose .lock sidecar does not exist"
    );
    let before = fs::read(&ks).unwrap();
    let msg_hash = hex_fill(0x61);
    let target = raw_addr(0x44);
    let guardian = raw_addr(0x77);
    let inc = dir.path().join("incident-lock.json");
    write_file(
        &inc,
        &serde_json::to_string_pretty(&incident_value(&target, 42, &guardian)).unwrap(),
    );
    let oracle = raw_addr(0x33);
    let root_hex = hex_fill(0x55);
    fs::create_dir(dir.path().join("sub")).unwrap();

    let ks_str = ks.to_str().unwrap();
    let lock_str = lock.to_str().unwrap();
    let inc_str = inc.to_str().unwrap();
    let dot_alias = "./ks-lock.json.lock";
    let parent_alias = "sub/../ks-lock.json.lock";

    let assert_refused = |output: &std::process::Output, context: &str| {
        assert_fail(output, context);
        let err = stderr_string(output);
        assert!(
            err.contains("refusing") && err.contains("lock"),
            "{context}: stderr: {err}"
        );
        assert_eq!(next_leaf(&ks, 0), 0, "{context}");
        assert_eq!(fs::read(&ks).unwrap(), before, "{context}");
        assert!(
            !lock.exists(),
            "{context}: .lock sidecar must not be created by refused preflight"
        );
    };

    // sign --out <keystore>.lock: direct path, `./` alias, and `sub/../` alias.
    let sign_direct = run_cli(
        [
            "sign",
            "--keystore",
            ks_str,
            "--slot",
            "0",
            "--msg-hash",
            msg_hash.as_str(),
            "--valid-until",
            FUTURE,
            "--out",
            lock_str,
        ],
        Some(PASS),
    );
    assert_refused(&sign_direct, "sign --out <keystore>.lock");

    let sign_dot = run_cli_in(
        dir.path(),
        &[
            "sign",
            "--keystore",
            "ks-lock.json",
            "--slot",
            "0",
            "--msg-hash",
            msg_hash.as_str(),
            "--valid-until",
            FUTURE,
            "--out",
            dot_alias,
        ],
        Some(PASS),
    );
    assert_refused(&sign_dot, "sign --out ./ks-lock.json.lock");

    let sign_parent = run_cli_in(
        dir.path(),
        &[
            "sign",
            "--keystore",
            "ks-lock.json",
            "--slot",
            "0",
            "--msg-hash",
            msg_hash.as_str(),
            "--valid-until",
            FUTURE,
            "--out",
            parent_alias,
        ],
        Some(PASS),
    );
    assert_refused(&sign_parent, "sign --out sub/../ks-lock.json.lock");

    // sign-incident --out <keystore>.lock: direct path, `./` alias, and `sub/../` alias.
    let incident_direct = run_cli(
        [
            "sign-incident",
            "--incident",
            inc_str,
            "--keystore",
            ks_str,
            "--guardian-addr",
            guardian.as_str(),
            "--out",
            lock_str,
        ],
        Some(PASS),
    );
    assert_refused(&incident_direct, "sign-incident --out <keystore>.lock");

    let incident_dot = run_cli_in(
        dir.path(),
        &[
            "sign-incident",
            "--incident",
            inc_str,
            "--keystore",
            "ks-lock.json",
            "--guardian-addr",
            guardian.as_str(),
            "--out",
            dot_alias,
        ],
        Some(PASS),
    );
    assert_refused(&incident_dot, "sign-incident --out ./ks-lock.json.lock");

    let incident_parent = run_cli_in(
        dir.path(),
        &[
            "sign-incident",
            "--incident",
            inc_str,
            "--keystore",
            "ks-lock.json",
            "--guardian-addr",
            guardian.as_str(),
            "--out",
            parent_alias,
        ],
        Some(PASS),
    );
    assert_refused(
        &incident_parent,
        "sign-incident --out sub/../ks-lock.json.lock",
    );

    // sign-oracle-epoch --out <keystore>.lock: direct path, `./` alias, and `sub/../` alias.
    let oracle_direct = run_cli(
        [
            "sign-oracle-epoch",
            "--epoch-id",
            "42",
            "--epoch-ts",
            "1700000000",
            "--root-hex",
            root_hex.as_str(),
            "--oracle-addr",
            oracle.as_str(),
            "--keystore",
            ks_str,
            "--out",
            lock_str,
        ],
        Some(PASS),
    );
    assert_refused(&oracle_direct, "sign-oracle-epoch --out <keystore>.lock");

    let oracle_dot = run_cli_in(
        dir.path(),
        &[
            "sign-oracle-epoch",
            "--epoch-id",
            "42",
            "--epoch-ts",
            "1700000000",
            "--root-hex",
            root_hex.as_str(),
            "--oracle-addr",
            oracle.as_str(),
            "--keystore",
            "ks-lock.json",
            "--out",
            dot_alias,
        ],
        Some(PASS),
    );
    assert_refused(&oracle_dot, "sign-oracle-epoch --out ./ks-lock.json.lock");

    let oracle_parent = run_cli_in(
        dir.path(),
        &[
            "sign-oracle-epoch",
            "--epoch-id",
            "42",
            "--epoch-ts",
            "1700000000",
            "--root-hex",
            root_hex.as_str(),
            "--oracle-addr",
            oracle.as_str(),
            "--keystore",
            "ks-lock.json",
            "--out",
            parent_alias,
        ],
        Some(PASS),
    );
    assert_refused(
        &oracle_parent,
        "sign-oracle-epoch --out sub/../ks-lock.json.lock",
    );

    // keygen also has no separate input keystore; reserved .lock outputs are refused.
    let keygen_lock = dir.path().join("new-keystore.json.lock");
    let keygen = run_cli(
        [
            "keygen",
            "--out",
            keygen_lock.to_str().unwrap(),
            "--height",
            "2",
        ],
        Some(PASS),
    );
    assert_fail(&keygen, "keygen --out <keystore>.lock");
    assert!(
        stderr_string(&keygen).contains("lock"),
        "stderr: {}",
        stderr_string(&keygen)
    );
    assert!(!keygen_lock.exists());
    assert!(!lock_sidecar(&keygen_lock).exists());

    // An existing lock sidecar is never overwritten and no leaf is burned.
    fs::write(&lock, b"existing-lock-sentinel").unwrap();
    let sign_existing_lock = run_cli(
        [
            "sign",
            "--keystore",
            ks_str,
            "--slot",
            "0",
            "--msg-hash",
            msg_hash.as_str(),
            "--valid-until",
            FUTURE,
            "--out",
            lock_str,
        ],
        Some(PASS),
    );
    assert_fail(&sign_existing_lock, "sign --out existing <keystore>.lock");
    assert!(stderr_string(&sign_existing_lock).contains("lock"));
    assert_eq!(fs::read(&lock).unwrap(), b"existing-lock-sentinel");
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);
}

#[test]
fn out_preflight_rejects_case_insensitive_lock_suffix_before_burning_leaf() {
    let dir = tempdir().unwrap();
    let ks = make_ks_without_lock(dir.path(), "ks-lock.json", 3);
    let before = fs::read(&ks).unwrap();
    let msg_hash = hex_fill(0x61);
    let target = raw_addr(0x44);
    let guardian = raw_addr(0x77);
    let inc = dir.path().join("incident-lock-case.json");
    write_file(
        &inc,
        &serde_json::to_string_pretty(&incident_value(&target, 42, &guardian)).unwrap(),
    );
    let oracle_addr = raw_addr(0x33);
    let root_hex = hex_fill(0x55);
    fs::create_dir(dir.path().join("sub")).unwrap();

    let sidecars = [
        dir.path().join("ks-lock.json.lock"),
        dir.path().join("ks-lock.json.LOCK"),
        dir.path().join("ks-lock.json.Lock"),
        dir.path().join("ks-lock.json.loc\u{212A}"),
        dir.path().join("ks-lock.json.LOC\u{212A}"),
        dir.path().join("ks-lock.json.lo\u{200B}c\u{212A}"),
        dir.path().join("ks-lock.json.lock\u{200B}"),
        dir.path().join("ks-lock.json.loc\u{212A}\u{FEFF}"),
    ];
    assert!(
        sidecars.iter().all(|path| !path.exists()),
        "test requires a fresh keystore whose .lock sidecar does not exist"
    );
    let mut initial_entries: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    initial_entries.sort();

    let lock_outputs = [
        "ks-lock.json.LOCK",
        "./ks-lock.json.Lock",
        "sub/../ks-lock.json.LOCK",
        "ks-lock.json.LOCK/.",
        "ks-lock.json.loc\u{212A}",
        "./ks-lock.json.LOC\u{212A}",
        "sub/../ks-lock.json.lo\u{200B}c\u{212A}",
        "ks-lock.json.loc\u{212A}/.",
        "ks-lock.json.lock\u{200B}",
        "./ks-lock.json.lock\u{FEFF}",
        "sub/../ks-lock.json.loc\u{212A}\u{FEFF}",
    ];

    let assert_refused = |output: &std::process::Output, context: &str| {
        assert_fail(output, context);
        let err = stderr_string(output);
        assert!(
            err.contains("refusing") && err.contains("lock"),
            "{context}: stderr: {err}"
        );
        assert_eq!(next_leaf(&ks, 0), 0, "{context}");
        assert_eq!(fs::read(&ks).unwrap(), before, "{context}");
        for sidecar in &sidecars {
            assert!(
                !sidecar.exists(),
                "{context}: reserved lock sidecar {} must not be created",
                sidecar.display()
            );
        }
        let mut entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        assert_eq!(
            entries, initial_entries,
            "{context}: refused output must not create any file"
        );
    };

    for out in lock_outputs {
        let sign = run_cli_in(
            dir.path(),
            &[
                "sign",
                "--keystore",
                "ks-lock.json",
                "--slot",
                "0",
                "--msg-hash",
                msg_hash.as_str(),
                "--valid-until",
                FUTURE,
                "--out",
                out,
            ],
            Some(PASS),
        );
        assert_refused(&sign, &format!("sign --out {out}"));

        let incident_cmd = run_cli_in(
            dir.path(),
            &[
                "sign-incident",
                "--incident",
                inc.to_str().unwrap(),
                "--keystore",
                "ks-lock.json",
                "--guardian-addr",
                guardian.as_str(),
                "--out",
                out,
            ],
            Some(PASS),
        );
        assert_refused(&incident_cmd, &format!("sign-incident --out {out}"));

        let oracle_cmd = run_cli_in(
            dir.path(),
            &[
                "sign-oracle-epoch",
                "--epoch-id",
                "42",
                "--epoch-ts",
                "1700000000",
                "--root-hex",
                root_hex.as_str(),
                "--oracle-addr",
                oracle_addr.as_str(),
                "--keystore",
                "ks-lock.json",
                "--out",
                out,
            ],
            Some(PASS),
        );
        assert_refused(&oracle_cmd, &format!("sign-oracle-epoch --out {out}"));
    }

    for out in [
        "new.LOCK",
        "new.Lock",
        "new.loc\u{212A}",
        "new.lo\u{FEFF}c\u{212A}",
        "new.lock\u{200B}",
        "new.loc\u{212A}\u{FEFF}",
    ] {
        let keygen_cmd = run_cli_in(
            dir.path(),
            &["keygen", "--out", out, "--height", "2"],
            Some(PASS),
        );
        assert_refused(&keygen_cmd, &format!("keygen --out {out}"));
        assert!(
            !dir.path().join(out).exists(),
            "keygen --out {out}: output must not be created"
        );
        assert!(
            !dir.path().join("new.lock").exists(),
            "keygen --out {out}: reserved .lock alias must not be created"
        );
        assert!(
            !dir.path().join("new.loc\u{212A}").exists(),
            "keygen --out {out}: reserved .loc\u{212A} alias must not be created"
        );
        let mut entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        assert_eq!(
            entries, initial_entries,
            "keygen --out {out}: refused output must not create any file"
        );
    }
}

#[cfg(unix)]
#[test]
fn passphrase_file_permissions_whitespace_and_no_secret_echo() {
    let dir = tempdir().unwrap();
    let ks = make_ks(dir.path(), "ks.json", 3);
    let before = fs::read(&ks).unwrap();
    let pass_file = dir.path().join("pass.txt");
    write_file(&pass_file, &format!("{PASS}\n"));

    set_mode(&pass_file, 0o644);
    let open_perms = run_cli(
        [
            "sign",
            "--keystore",
            ks.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x71),
            "--valid-until",
            FUTURE,
            "--passphrase-file",
            pass_file.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&open_perms, "0644 passphrase file");
    let err = stderr_string(&open_perms);
    assert!(err.contains("permissions") || err.contains("0600"), "stderr: {err}");
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);

    let ws_file = dir.path().join("ws.txt");
    write_file(&ws_file, " \t\r\n");
    set_mode(&ws_file, 0o600);
    let ws_pass = run_cli(
        [
            "sign",
            "--keystore",
            ks.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x72),
            "--valid-until",
            FUTURE,
            "--passphrase-file",
            ws_file.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&ws_pass, "whitespace passphrase file");
    assert!(stderr_string(&ws_pass).contains("whitespace"));
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);

    let ws_env = run_cli(
        [
            "sign",
            "--keystore",
            ks.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x73),
            "--valid-until",
            FUTURE,
        ],
        Some("   \t"),
    );
    assert_fail(&ws_env, "whitespace env passphrase");
    assert!(stderr_string(&ws_env).contains("whitespace"));
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);

    let marker = "SUPER_SECRET_PASSPHRASE_MARKER_9f31";
    let malformed = run_cli(
        [
            "keygen",
            "--out",
            dir.path().join("new-ks.json").to_str().unwrap(),
            &format!("--passphrase-stdin={marker}"),
        ],
        None,
    );
    assert_fail(&malformed, "malformed passphrase-stdin value");
    let combined = format!(
        "{}{}",
        stdout_string(&malformed),
        stderr_string(&malformed)
    );
    assert!(!combined.contains(marker), "secret echoed: {combined}");

    let malformed_sep = run_cli(
        [
            "keygen",
            "--out",
            dir.path().join("new-ks2.json").to_str().unwrap(),
            "--passphrase-stdin",
            marker,
        ],
        None,
    );
    assert_fail(&malformed_sep, "malformed separate passphrase-stdin value");
    let combined_sep = format!(
        "{}{}",
        stdout_string(&malformed_sep),
        stderr_string(&malformed_sep)
    );
    assert!(
        !combined_sep.contains(marker),
        "secret echoed: {combined_sep}"
    );

    // 0600 passphrase file is accepted and signs once.
    set_mode(&pass_file, 0o600);
    let ok = run_cli(
        [
            "sign",
            "--keystore",
            ks.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x74),
            "--valid-until",
            FUTURE,
            "--passphrase-file",
            pass_file.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&ok, "0600 passphrase file");
    assert_eq!(next_leaf(&ks, 0), 1);
}

#[test]
fn oracle_tree_huge_leaf_count_and_wrong_proof_depth_are_rejected_without_panic() {
    let dir = tempdir().unwrap();
    let feeds = dir.path().join("feeds.json");
    write_feeds(&feeds);
    let build = run_cli(
        [
            "oracle-merkle",
            "build",
            "--input",
            feeds.to_str().unwrap(),
            "--epoch-id",
            "42",
            "--epoch-ts",
            "1700000000",
        ],
        None,
    );
    assert_ok(&build, "build tree");
    let tree: Value = serde_json::from_str(&stdout_string(&build)).unwrap();

    let mut huge = tree.clone();
    huge["leaf_count"] = json!(usize::MAX as u64);
    huge["padded_leaf_count"] = json!(usize::MAX as u64);
    let huge_path = dir.path().join("huge.json");
    write_file(&huge_path, &serde_json::to_string_pretty(&huge).unwrap());
    let out = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            huge_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "huge leaf_count");
    assert!(!stderr_string(&out).contains("panicked"));
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
    assert!(j["reason"].as_str().unwrap_or("").contains("leaf_count"));

    let mut wrong_depth = tree.clone();
    wrong_depth["proofs"][0]["steps"]
        .as_array_mut()
        .unwrap()
        .pop();
    let wrong_path = dir.path().join("wrong-depth.json");
    write_file(&wrong_path, &serde_json::to_string_pretty(&wrong_depth).unwrap());
    let out = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            wrong_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "wrong proof depth");
    assert!(!stderr_string(&out).contains("panicked"));
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
    assert!(j["reason"].as_str().unwrap_or("").contains("expected depth"));
}

#[test]
fn strict_json_duplicate_keys_and_alias_conflicts_are_rejected() {
    let dir = tempdir().unwrap();
    let feeds_path = dir.path().join("dup-feeds.json");
    write_file(
        &feeds_path,
        r#"{"feeds":[{"feed_id":0,"price_wad":"1","sigma_wad":"2","sample_ts":3}],"feeds":[]}"#,
    );
    let out = run_cli(
        [
            "oracle-merkle",
            "build",
            "--input",
            feeds_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "duplicate feed JSON key");
    assert!(stderr_string(&out).contains("duplicate"));

    let conflict_path = dir.path().join("alias-feeds.json");
    write_file(
        &conflict_path,
        r#"{"feeds":[{"feed_id":0,"price_wad":"1","sigma_wad":"2","sample_ts":3}],"leaves":[{"feed_id":1,"price_wad":"4","sigma_wad":"5","sample_ts":6}]}"#,
    );
    let out = run_cli(
        [
            "oracle-merkle",
            "build",
            "--input",
            conflict_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&out, "feeds/leaves conflict");
    assert!(stderr_string(&out).contains("conflicting alias"));

    let ks = make_ks(dir.path(), "ks.json", 3);
    let before = fs::read(&ks).unwrap();
    let target = raw_addr(0x44);
    let guardian = raw_addr(0x77);
    let mut incident = incident_value(&target, 42, &guardian);
    incident["network_id"] = json!(1);
    let inc_path = dir.path().join("network-conflict.json");
    write_file(&inc_path, &serde_json::to_string_pretty(&incident).unwrap());
    let out = run_cli(
        [
            "sign-incident",
            "--incident",
            inc_path.to_str().unwrap(),
            "--keystore",
            ks.to_str().unwrap(),
            "--guardian-addr",
            &guardian,
        ],
        Some(PASS),
    );
    assert_fail(&out, "incident networkId/network_id conflict");
    assert!(stderr_string(&out).contains("conflicting alias"));
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);

    let mut guardian_conflict = incident_value(&target, 43, &guardian);
    guardian_conflict["guardian_timelock"] = json!(raw_addr(0x88));
    let inc_path2 = dir.path().join("guardian-conflict.json");
    write_file(
        &inc_path2,
        &serde_json::to_string_pretty(&guardian_conflict).unwrap(),
    );
    let out = run_cli(
        [
            "sign-incident",
            "--incident",
            inc_path2.to_str().unwrap(),
            "--keystore",
            ks.to_str().unwrap(),
            "--guardian-addr",
            &guardian,
        ],
        Some(PASS),
    );
    assert_fail(&out, "incident guardianTimelock conflict");
    assert!(stderr_string(&out).contains("conflicting alias"));
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);

    // Duplicate keys inside incident JSON are also rejected.
    let valid_inc = serde_json::to_string_pretty(&incident_value(&target, 44, &guardian)).unwrap();
    let dup_inc = valid_inc.replacen("\"opId\": 44,", "\"opId\": 44, \"opId\": 45,", 1);
    assert_ne!(valid_inc, dup_inc, "test fixture must insert duplicate key");
    let dup_path = dir.path().join("dup-incident.json");
    write_file(&dup_path, &dup_inc);
    let out = run_cli(
        [
            "sign-incident",
            "--incident",
            dup_path.to_str().unwrap(),
            "--keystore",
            ks.to_str().unwrap(),
            "--guardian-addr",
            &guardian,
        ],
        Some(PASS),
    );
    assert_fail(&out, "duplicate incident key");
    assert!(stderr_string(&out).contains("duplicate"));
    assert_eq!(next_leaf(&ks, 0), 0);

    // Bundle alias conflict rejected before leaf burn.
    let oracle = raw_addr(0x33);
    let root_hex = hex_fill(0x55);
    let mut bundle = json!({
        "epochId": 42,
        "epoch_id": 43,
        "epochTs": 1700000000u32,
        "rootHex": root_hex,
    });
    bundle["epochId"] = json!(42);
    let bundle_path = dir.path().join("bundle-conflict.json");
    write_file(&bundle_path, &serde_json::to_string_pretty(&bundle).unwrap());
    let out = run_cli(
        [
            "sign-oracle-epoch",
            "--epoch-id",
            "42",
            "--epoch-ts",
            "1700000000",
            "--root-hex",
            &root_hex,
            "--oracle-addr",
            &oracle,
            "--keystore",
            ks.to_str().unwrap(),
            "--bundle",
            bundle_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_fail(&out, "bundle alias conflict");
    assert!(stderr_string(&out).contains("conflicting alias"));
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);
}

#[test]
fn combine_rejects_bad_schema_zero_or_expired_valid_until_and_verify_consistency() {
    let dir = tempdir().unwrap();
    let ks = make_ks(dir.path(), "ks.json", 3);
    let target = raw_addr(0x44);
    let guardian = raw_addr(0x77);
    let incident = incident_value(&target, 42, &guardian);
    let inc_path = dir.path().join("incident.json");
    write_file(&inc_path, &serde_json::to_string_pretty(&incident).unwrap());
    let cosig_path = dir.path().join("cosig.json");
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
            cosig_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&out, "sign incident for combine tests");
    let cosig = read_json(&cosig_path);
    let cosig_before = fs::read(&cosig_path).unwrap();
    let combine_alias = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            cosig_path.to_str().unwrap(),
            "--threshold",
            "1",
            "--guardian-addr",
            &guardian,
            "--out",
            cosig_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&combine_alias, "combine-pause-sigs --out cosignature input");
    assert_eq!(fs::read(&cosig_path).unwrap(), cosig_before);

    let mut bad_schema = cosig.clone();
    bad_schema["schema"] = json!(format!("{PAUSE_COSIGNER_SCHEMA} "));
    let bad_schema_path = dir.path().join("bad-schema.json");
    write_file(
        &bad_schema_path,
        &serde_json::to_string_pretty(&bad_schema).unwrap(),
    );
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            bad_schema_path.to_str().unwrap(),
            "--threshold",
            "1",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_fail(&out, "bad schema");
    assert!(stderr_string(&out).contains("schema"));

    let mut zero_until = cosig.clone();
    zero_until["validUntil"] = json!(0);
    zero_until["signature"]["valid_until"] = json!(0);
    let zero_path = dir.path().join("zero-until.json");
    write_file(
        &zero_path,
        &serde_json::to_string_pretty(&zero_until).unwrap(),
    );
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            zero_path.to_str().unwrap(),
            "--threshold",
            "1",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_fail(&out, "zero validUntil");
    assert!(stderr_string(&out).contains("validUntil"));

    let mut expired = cosig.clone();
    expired["validUntil"] = json!(1);
    expired["signature"]["valid_until"] = json!(1);
    let expired_path = dir.path().join("expired-until.json");
    write_file(
        &expired_path,
        &serde_json::to_string_pretty(&expired).unwrap(),
    );
    let out = run_cli(
        [
            "combine-pause-sigs",
            "--incident",
            inc_path.to_str().unwrap(),
            "--sigs",
            expired_path.to_str().unwrap(),
            "--threshold",
            "1",
            "--guardian-addr",
            &guardian,
        ],
        None,
    );
    assert_fail(&out, "expired validUntil");
    assert!(stderr_string(&out).contains("expired"));

    // Relative --valid-until-sec bound rejected before leaf burn.
    let ks_bound = make_ks(dir.path(), "ks-bound.json", 3);
    let before = fs::read(&ks_bound).unwrap();
    let too_long = run_cli(
        [
            "sign-incident",
            "--incident",
            inc_path.to_str().unwrap(),
            "--keystore",
            ks_bound.to_str().unwrap(),
            "--guardian-addr",
            &guardian,
            "--valid-until-sec",
            "31536001",
        ],
        Some(PASS),
    );
    assert_fail(&too_long, "oversized valid-until-sec");
    assert!(stderr_string(&too_long).contains("valid-until-sec"));
    assert_eq!(next_leaf(&ks_bound, 0), 0);
    assert_eq!(fs::read(&ks_bound).unwrap(), before);

    // verify --msg-hash override must match embedded msg_hash.
    let ks_verify = make_ks(dir.path(), "ks-verify.json", 3);
    let sig_path = dir.path().join("sig-fields.json");
    let contract = hex_fill(0x33);
    let payload = hex_fill(0x44);
    let signed = run_cli(
        [
            "sign",
            "--keystore",
            ks_verify.to_str().unwrap(),
            "--slot",
            "0",
            "--contract-addr",
            &contract,
            "--network-id",
            "-239",
            "--valid-until",
            FUTURE,
            "--payload-hash",
            &payload,
            "--out",
            sig_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&signed, "sign fields for verify consistency");
    let sig = read_json(&sig_path);
    let orig_msg_hash = sig["msg_hash"].as_str().unwrap().to_string();

    let mut tampered_msg = sig.clone();
    tampered_msg["msg_hash"] = json!(hex_fill(0xaa));
    let tampered_msg_path = dir.path().join("tampered-msg-hash.json");
    write_file(
        &tampered_msg_path,
        &serde_json::to_string_pretty(&tampered_msg).unwrap(),
    );
    let out = run_cli(
        [
            "verify",
            "--keystore",
            ks_verify.to_str().unwrap(),
            "--signature",
            tampered_msg_path.to_str().unwrap(),
            "--msg-hash",
            &orig_msg_hash,
        ],
        None,
    );
    assert_fail(&out, "tampered embedded msg_hash");
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
    assert!(j["reason"].as_str().unwrap_or("").contains("msg_hash"));

    let mut tampered_valid_until = sig.clone();
    tampered_valid_until["valid_until"] = json!(4102444801u64);
    let tampered_valid_path = dir.path().join("tampered-valid-until.json");
    write_file(
        &tampered_valid_path,
        &serde_json::to_string_pretty(&tampered_valid_until).unwrap(),
    );
    let out = run_cli(
        [
            "verify",
            "--keystore",
            ks_verify.to_str().unwrap(),
            "--signature",
            tampered_valid_path.to_str().unwrap(),
            "--contract-addr",
            &contract,
            "--network-id",
            "-239",
            "--valid-until",
            FUTURE,
            "--payload-hash",
            &payload,
        ],
        None,
    );
    assert_fail(&out, "tampered embedded valid_until");
    let j: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(j["valid"], false);
    assert!(j["reason"].as_str().unwrap_or("").contains("valid_until"));
}

#[test]
fn public_only_commands_reject_naive_public_metadata_tampering() {
    let dir = tempdir().unwrap();
    let ks = make_ks(dir.path(), "ks.json", 3);
    let sig_path = dir.path().join("sig.json");
    let signed = run_cli(
        [
            "sign",
            "--keystore",
            ks.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x91),
            "--valid-until",
            FUTURE,
            "--out",
            sig_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&signed, "sign before tamper");

    let mut tampered = read_json(&ks);
    tampered["public"]["slots"][0]["next_leaf"] = json!(0);
    let tampered_path = dir.path().join("tampered-ks.json");
    write_file(
        &tampered_path,
        &serde_json::to_string_pretty(&tampered).unwrap(),
    );

    let inspect = run_cli(
        ["inspect", "--keystore", tampered_path.to_str().unwrap()],
        None,
    );
    assert_fail(&inspect, "inspect tampered keystore");
    assert!(stderr_string(&inspect).contains("AAD hash mismatch"));

    let init = run_cli(
        [
            "ceremony",
            "init-signer",
            "--keystore",
            tampered_path.to_str().unwrap(),
            "--signer-id",
            "oracle-0",
            "--role",
            "oracle",
        ],
        None,
    );
    assert_fail(&init, "init-signer tampered keystore");
    assert!(stderr_string(&init).contains("AAD hash mismatch"));

    let verify = run_cli(
        [
            "verify",
            "--keystore",
            tampered_path.to_str().unwrap(),
            "--signature",
            sig_path.to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&verify, "verify tampered keystore");
    assert!(stderr_string(&verify).contains("AAD hash mismatch"));
}

#[test]
fn conflicting_repeated_and_alias_cli_flags_are_rejected() {
    let dir = tempdir().unwrap();
    let ks = make_ks(dir.path(), "ks.json", 3);
    let before = fs::read(&ks).unwrap();
    let contract_a = hex_fill(0x33);
    let contract_b = hex_fill(0x34);
    let payload = hex_fill(0x44);

    let alias_conflict = run_cli(
        [
            "sign",
            "--keystore",
            ks.to_str().unwrap(),
            "--slot",
            "0",
            "--contract-addr",
            &contract_a,
            "--contract",
            &contract_b,
            "--network-id",
            "-239",
            "--valid-until",
            FUTURE,
            "--payload-hash",
            &payload,
        ],
        Some(PASS),
    );
    assert_fail(&alias_conflict, "contract alias conflict");
    assert!(stderr_string(&alias_conflict).contains("different values"));
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);

    let repeated_conflict = run_cli(
        [
            "sign",
            "--keystore",
            ks.to_str().unwrap(),
            "--keystore",
            dir.path().join("other.json").to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x61),
            "--valid-until",
            FUTURE,
        ],
        Some(PASS),
    );
    assert_fail(&repeated_conflict, "repeated keystore conflict");
    assert!(stderr_string(&repeated_conflict).contains("conflicting repeated values"));
    assert_eq!(next_leaf(&ks, 0), 0);
    assert_eq!(fs::read(&ks).unwrap(), before);

    let oracle_alias_conflict = run_cli(
        [
            "oracle-merkle",
            "verify",
            "--proofs",
            dir.path().join("a.json").to_str().unwrap(),
            "--tree",
            dir.path().join("b.json").to_str().unwrap(),
        ],
        None,
    );
    assert_fail(&oracle_alias_conflict, "proofs/tree alias conflict");
    assert!(stderr_string(&oracle_alias_conflict).contains("different values"));

    // Identical alias values are accepted.
    let ok = run_cli(
        [
            "sign",
            "--keystore",
            ks.to_str().unwrap(),
            "--slot",
            "0",
            "--contract-addr",
            &contract_a,
            "--contract",
            &contract_a,
            "--network-id",
            "-239",
            "--valid-until",
            FUTURE,
            "--payload-hash",
            &payload,
        ],
        Some(PASS),
    );
    assert_ok(&ok, "identical alias values");
    assert_eq!(next_leaf(&ks, 0), 1);
}
