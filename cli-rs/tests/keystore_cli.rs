mod common;

use std::fs;
use std::path::Path;

use aegis_cli::{
    create_keystore_from_seeds, decrypt_master_seed, fingerprint_sha256, load_keystore,
    make_public_metadata, save_keystore, serialize_keystore, verify_signature_json, CryptoSection,
    Keystore, PublicMetadata, SlotInfo, CIPHER_ALGORITHM, KEYSTORE_FORMAT, KEYSTORE_VERSION,
    KDF_ALGORITHM, KDF_ITERATIONS,
};
use common::*;
use serde_json::Value;
use tempfile::tempdir;

const PASS: &str = "correct horse battery staple";
const MASTER_SEED: [u8; 32] = [0x11; 32];
const PK_SEED: [u8; 32] = [0x22; 32];
const FUTURE_VALID_UNTIL: &str = "4102444800";

#[test]
fn keystore_encrypt_decrypt_roundtrip_and_wrong_password() {
    let ks = create_keystore_from_seeds(&MASTER_SEED, &PK_SEED, 2, PASS.as_bytes()).unwrap();
    assert_eq!(ks.format, KEYSTORE_FORMAT);
    assert_eq!(ks.version, KEYSTORE_VERSION);
    assert_eq!(ks.kdf, KDF_ALGORITHM);
    assert_eq!(ks.kdf_iterations, KDF_ITERATIONS);
    assert_eq!(ks.cipher, CIPHER_ALGORITHM);
    assert_eq!(ks.kdf_iterations, 310_000);
    assert_eq!(ks.crypto.salt_hex.len(), 32);
    assert_eq!(ks.crypto.iv_hex.len(), 24);
    assert_eq!(ks.crypto.ciphertext_hex.len(), (32 + 16) * 2);
    // Full H=2 root golden vector from crypto-rs cross_vectors.rs
    assert_eq!(
        ks.public.root_hex,
        "f01b908d41902c61df71130de9d25756d3db343263f3d79af3196c75b03933da"
    );
    assert_eq!(ks.public.pk_seed_hex, hex_fill(0x22));
    let mut root_arr = [0u8; 32];
    root_arr.copy_from_slice(&hex::decode(&ks.public.root_hex).unwrap());
    assert_eq!(
        ks.public.fingerprint_sha256,
        fingerprint_sha256(&root_arr, &PK_SEED, 2)
    );
    assert_eq!(ks.public.slots.len(), 4);
    for (i, s) in ks.public.slots.iter().enumerate() {
        assert_eq!(s.slot as usize, i);
        assert_eq!(s.capacity, 1);
        assert_eq!(s.next_leaf, 0);
        assert_eq!(s.bitmap, "0x0000000000000000");
    }

    // Roundtrip
    let seed = decrypt_master_seed(&ks, PASS.as_bytes()).unwrap();
    assert_eq!(seed.expose(), &MASTER_SEED);

    // Wrong password rejection
    let err = decrypt_master_seed(&ks, b"wrong password").unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("wrong passphrase") || msg.contains("decryption failed"),
        "unexpected error: {msg}"
    );
    assert!(!msg.contains("wrong password"));

    // Fresh salt/IV and ciphertext on each encryption, both decryptable
    let ks2 = create_keystore_from_seeds(&MASTER_SEED, &PK_SEED, 2, PASS.as_bytes()).unwrap();
    assert_ne!(ks.crypto.salt_hex, ks2.crypto.salt_hex);
    assert_ne!(ks.crypto.iv_hex, ks2.crypto.iv_hex);
    assert_ne!(ks.crypto.ciphertext_hex, ks2.crypto.ciphertext_hex);
    assert_eq!(
        decrypt_master_seed(&ks2, PASS.as_bytes()).unwrap().expose(),
        &MASTER_SEED
    );

    // Tampering with public mutable state invalidates AAD/decryption
    let mut tampered = ks.clone();
    tampered.public.slots[0].next_leaf = 1;
    let err = decrypt_master_seed(&tampered, PASS.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("AAD hash mismatch") || err.to_string().contains("modified"));

    // Tampering with ciphertext fails GCM authentication
    let mut bad_ct = ks.clone();
    let mut bytes = hex::decode(&bad_ct.crypto.ciphertext_hex).unwrap();
    bytes[0] ^= 0x01;
    bad_ct.crypto.ciphertext_hex = hex::encode(bytes);
    let err = decrypt_master_seed(&bad_ct, PASS.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("decryption failed"));

    // Tampering with the root without updating fingerprint is caught by validation
    let mut bad_root = ks.clone();
    bad_root.public.root_hex = hex_fill(0x99);
    let err = decrypt_master_seed(&bad_root, PASS.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("fingerprint"));

    // Wrong kdf iteration count rejected
    let mut bad_iters = ks.clone();
    bad_iters.kdf_iterations = 1000;
    assert!(decrypt_master_seed(&bad_iters, PASS.as_bytes()).is_err());
}

#[test]
fn cli_keygen_schema_mode_and_inspect_without_password() {
    let dir = tempdir().unwrap();
    let ks_path = dir.path().join("keystore.json");
    let out = run_cli(
        [
            "keygen",
            "--out",
            ks_path.to_str().unwrap(),
            "--height",
            "2",
        ],
        Some(PASS),
    );
    assert_ok(&out, "keygen");
    let stdout: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(stdout["format"], KEYSTORE_FORMAT);
    assert_eq!(stdout["version"], 1);
    assert_eq!(stdout["scheme"], "WOTS+C-256-Fast");
    assert_eq!(stdout["height"], 2);
    assert_eq!(stdout["leaf_count"], 4);
    assert_eq!(stdout["slot_capacity"], 1);
    assert_eq!(stdout["root_hex"].as_str().unwrap().len(), 64);
    assert_eq!(stdout["pk_seed_hex"].as_str().unwrap().len(), 64);
    assert_eq!(stdout["slots"].as_array().unwrap().len(), 4);
    assert_eq!(stdout["slots"][0]["first_leaf"], 0);
    assert_eq!(stdout["slots"][0]["last_leaf"], 0);
    assert_eq!(stdout["slots"][3]["first_leaf"], 3);
    assert_eq!(stdout["slots"][3]["last_leaf"], 3);
    assert_eq!(stdout["fingerprint_sha256"].as_str().unwrap().len(), 64);

    // File mode 0600 on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ks_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "keystore file must be mode 0600");
    }

    // JSON schema checks
    let ks_json = read_json(&ks_path);
    assert_eq!(ks_json["format"], "aegis-pq-keystore");
    assert_eq!(ks_json["version"], 1);
    assert_eq!(ks_json["kdf"], "PBKDF2-HMAC-SHA256");
    assert_eq!(ks_json["kdf_iterations"], 310_000);
    assert_eq!(ks_json["cipher"], "AES-256-GCM");
    assert_eq!(ks_json["public"]["root_hex"], stdout["root_hex"]);
    assert_eq!(ks_json["public"]["pk_seed_hex"], stdout["pk_seed_hex"]);
    assert_eq!(ks_json["public"]["height"], 2);
    assert_eq!(ks_json["public"]["leaf_count"], 4);
    assert_eq!(ks_json["public"]["slots"].as_array().unwrap().len(), 4);
    assert_eq!(ks_json["crypto"]["salt_hex"].as_str().unwrap().len(), 32);
    assert_eq!(ks_json["crypto"]["iv_hex"].as_str().unwrap().len(), 24);
    assert_eq!(
        ks_json["crypto"]["ciphertext_hex"].as_str().unwrap().len(),
        96
    );
    assert_eq!(
        ks_json["crypto"]["aad_sha256_hex"].as_str().unwrap().len(),
        64
    );

    // decrypt keystore with library to know master_seed for leak check
    let ks = load_keystore(&ks_path).unwrap();
    let seed = decrypt_master_seed(&ks, PASS.as_bytes()).unwrap();
    let master_hex = hex::encode(seed.expose());

    // inspect works without password (stdin closed, env removed) and leaks no secret
    let out = run_cli(["inspect", "--keystore", ks_path.to_str().unwrap()], None);
    assert_ok(&out, "inspect");
    let inspect_stdout = stdout_string(&out);
    let inspect: Value = serde_json::from_str(&inspect_stdout).unwrap();
    assert_eq!(inspect["format"], "aegis-pq-keystore");
    assert_eq!(inspect["root_hex"], stdout["root_hex"]);
    assert_eq!(inspect["pk_seed_hex"], stdout["pk_seed_hex"]);
    assert_eq!(inspect["height"], 2);
    assert_eq!(inspect["leaf_count"], 4);
    assert_eq!(inspect["slot_capacity"], 1);
    assert_eq!(inspect["total_remaining"], 4);
    assert_eq!(inspect["slots"].as_array().unwrap().len(), 4);
    for slot in inspect["slots"].as_array().unwrap() {
        assert_eq!(slot["capacity"], 1);
        assert_eq!(slot["used"], 0);
        assert_eq!(slot["remaining"], 1);
        assert_eq!(slot["exhausted"], false);
        assert_eq!(slot["bitmap"], "0x0000000000000000");
    }
    assert!(
        !inspect_stdout.contains(&master_hex),
        "inspect must never leak master_seed"
    );
    assert!(
        !inspect_stdout.contains(&ks.crypto.ciphertext_hex),
        "inspect must not output ciphertext"
    );
    assert!(
        !inspect_stdout.contains("ciphertext"),
        "inspect output should contain only public metadata"
    );
    assert!(!inspect_stdout.contains(PASS));
    assert_eq!(stderr_string(&out), "");
}

#[test]
fn cli_sign_persists_state_atomically_and_sequentially() {
    let dir = tempdir().unwrap();
    let ks_path = dir.path().join("ks.json");
    let ks = create_keystore_from_seeds(&MASTER_SEED, &PK_SEED, 4, PASS.as_bytes()).unwrap();
    save_keystore(&ks_path, &ks).unwrap();
    let initial = load_keystore(&ks_path).unwrap();
    assert_eq!(initial.public.slot_capacity, 4);

    let sig0_path = dir.path().join("sig0.json");
    let out0 = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0xa1),
            "--valid-until",
            FUTURE_VALID_UNTIL,
            "--out",
            sig0_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&out0, "sign 0");
    assert!(sig0_path.exists());
    assert!(!dir.path().join("ks.json.tmp").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ks_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let after1 = load_keystore(&ks_path).unwrap();
    assert_eq!(after1.public.slots[0].next_leaf, 1);
    assert_eq!(after1.public.slots[0].bitmap, "0x0000000000000001");
    assert_eq!(after1.public.slots[1].next_leaf, 0);
    assert_eq!(after1.public.root_hex, initial.public.root_hex);
    assert_eq!(after1.public.pk_seed_hex, initial.public.pk_seed_hex);
    // fresh salt/IV + ciphertext per write, same master_seed decrypts
    assert_ne!(after1.crypto.salt_hex, initial.crypto.salt_hex);
    assert_ne!(after1.crypto.iv_hex, initial.crypto.iv_hex);
    assert_ne!(after1.crypto.ciphertext_hex, initial.crypto.ciphertext_hex);
    let seed1 = decrypt_master_seed(&after1, PASS.as_bytes()).unwrap();
    assert_eq!(seed1.expose(), &MASTER_SEED);
    let sig0_json: Value = serde_json::from_str(&stdout_string(&out0)).unwrap();
    assert_eq!(sig0_json["leaf_idx"], 0);
    assert_eq!(sig0_json["slot"], 0);
    assert_eq!(sig0_json["slot_offset"], 0);

    // Verify sig0 with CLI
    let ver0 = run_cli(
        [
            "verify",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--signature",
            sig0_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&ver0, "verify sig0");
    let ver0_json: Value = serde_json::from_str(&stdout_string(&ver0)).unwrap();
    assert_eq!(ver0_json["valid"], true);

    // Second sequential invocation sees committed state and reserves leaf 1
    let sig1_path = dir.path().join("sig1.json");
    let out1 = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0xa2),
            "--valid-until",
            "4102444801",
            "--out",
            sig1_path.to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&out1, "sign 1");
    let sig1_json: Value = serde_json::from_str(&stdout_string(&out1)).unwrap();
    assert_eq!(sig1_json["leaf_idx"], 1);
    assert_eq!(sig1_json["slot_offset"], 1);
    let after2 = load_keystore(&ks_path).unwrap();
    assert_eq!(after2.public.slots[0].next_leaf, 2);
    assert_eq!(after2.public.slots[0].bitmap, "0x0000000000000003");
    assert_ne!(after2.crypto.salt_hex, after1.crypto.salt_hex);
    assert_ne!(after2.crypto.iv_hex, after1.crypto.iv_hex);
    assert_ne!(after2.crypto.ciphertext_hex, after1.crypto.ciphertext_hex);
    let seed2 = decrypt_master_seed(&after2, PASS.as_bytes()).unwrap();
    assert_eq!(seed2.expose(), &MASTER_SEED);
    assert!(!dir.path().join("ks.json.tmp").exists());

    let ver1 = run_cli(
        [
            "verify",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--signature",
            sig1_path.to_str().unwrap(),
        ],
        None,
    );
    assert_ok(&ver1, "verify sig1");

    // inspect reflects the persisted slots
    let insp = run_cli(["inspect", "--keystore", ks_path.to_str().unwrap()], None);
    assert_ok(&insp, "inspect");
    let insp_json: Value = serde_json::from_str(&stdout_string(&insp)).unwrap();
    assert_eq!(insp_json["slots"][0]["used"], 2);
    assert_eq!(insp_json["slots"][0]["remaining"], 2);
    assert_eq!(insp_json["slots"][0]["next_leaf_index"], 2);
    assert_eq!(insp_json["slots"][1]["remaining"], 4);
}

#[test]
fn cli_wrong_password_rejected_and_does_not_advance_state() {
    let dir = tempdir().unwrap();
    let ks_path = dir.path().join("ks.json");
    let ks = create_keystore_from_seeds(&MASTER_SEED, &PK_SEED, 2, PASS.as_bytes()).unwrap();
    save_keystore(&ks_path, &ks).unwrap();
    let before = fs::read(&ks_path).unwrap();

    let out = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x55),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some("definitely-wrong-passphrase"),
    );
    assert_fail(&out, "wrong password sign");
    let stderr = stderr_string(&out);
    assert!(
        stderr.contains("wrong passphrase") || stderr.contains("decryption failed"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("definitely-wrong-passphrase"));
    assert!(!stdout_string(&out).contains("definitely-wrong-passphrase"));
    assert_eq!(fs::read(&ks_path).unwrap(), before);
    let after = load_keystore(&ks_path).unwrap();
    assert_eq!(after.public.slots[0].next_leaf, 0);

    // Correct password works after failed attempt
    let ok = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x55),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some(PASS),
    );
    assert_ok(&ok, "correct password sign");
}

#[test]
fn cli_strict_anti_reuse_and_exhaustion_and_out_of_range() {
    let dir = tempdir().unwrap();
    let ks_path = dir.path().join("ks.json");
    // H=2 => each slot has capacity 1
    let ks = create_keystore_from_seeds(&MASTER_SEED, &PK_SEED, 2, PASS.as_bytes()).unwrap();
    save_keystore(&ks_path, &ks).unwrap();

    let ok = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x01),
            "--valid-until",
            FUTURE_VALID_UNTIL,
            "--out",
            dir.path().join("s0.json").to_str().unwrap(),
        ],
        Some(PASS),
    );
    assert_ok(&ok, "first sign slot 0");
    let after_first = load_keystore(&ks_path).unwrap();
    assert_eq!(after_first.public.slots[0].next_leaf, 1);
    let bytes_after_first = fs::read(&ks_path).unwrap();

    // Explicit reuse of leaf 0 refused (hard refusal)
    let reuse = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--leaf",
            "0",
            "--msg-hash",
            &hex_fill(0x02),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some(PASS),
    );
    assert_fail(&reuse, "leaf reuse");
    let reuse_err = stderr_string(&reuse);
    assert!(
        reuse_err.contains("reuse") || reuse_err.contains("already consumed"),
        "stderr: {reuse_err}"
    );
    assert_eq!(fs::read(&ks_path).unwrap(), bytes_after_first);

    // Exhausted slot refused
    let exhausted = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x03),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some(PASS),
    );
    assert_fail(&exhausted, "exhausted slot");
    let ex_err = stderr_string(&exhausted);
    assert!(ex_err.contains("exhausted"), "stderr: {ex_err}");
    assert_eq!(fs::read(&ks_path).unwrap(), bytes_after_first);

    // Out-of-range absolute leaf (H=2 allows only 0..=3)
    let oor = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--leaf",
            "4",
            "--msg-hash",
            &hex_fill(0x04),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some(PASS),
    );
    assert_fail(&oor, "out of range leaf");
    assert_eq!(fs::read(&ks_path).unwrap(), bytes_after_first);

    // Leaf belonging to a different slot than requested
    let mismatch = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--leaf",
            "1",
            "--msg-hash",
            &hex_fill(0x05),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some(PASS),
    );
    assert_fail(&mismatch, "slot mismatch");
    assert!(stderr_string(&mismatch).contains("belongs to slot"));
    assert_eq!(fs::read(&ks_path).unwrap(), bytes_after_first);

    // Explicit forward leaf allocation (spec §4 sliding-window state machine) still
    // obeys anti-reuse and exhaustion: H=4, slot 0 capacity 4.
    let ks4_path = dir.path().join("ks4.json");
    let ks4 = create_keystore_from_seeds(&MASTER_SEED, &PK_SEED, 4, PASS.as_bytes()).unwrap();
    save_keystore(&ks4_path, &ks4).unwrap();
    let jump = run_cli(
        [
            "sign",
            "--keystore",
            ks4_path.to_str().unwrap(),
            "--leaf",
            "2",
            "--msg-hash",
            &hex_fill(0x06),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some(PASS),
    );
    assert_ok(&jump, "explicit leaf 2");
    let jump_json: Value = serde_json::from_str(&stdout_string(&jump)).unwrap();
    assert_eq!(jump_json["leaf_idx"], 2);
    assert_eq!(jump_json["slot"], 0);
    assert_eq!(jump_json["slot_offset"], 2);
    let ks4_after_jump = load_keystore(&ks4_path).unwrap();
    assert_eq!(ks4_after_jump.public.slots[0].next_leaf, 3);
    assert_eq!(ks4_after_jump.public.slots[0].bitmap, "0x0000000000000001");

    // Reusing explicitly consumed leaf 2 is refused even though next_leaf is 3
    let reuse2 = run_cli(
        [
            "sign",
            "--keystore",
            ks4_path.to_str().unwrap(),
            "--slot",
            "0",
            "--leaf",
            "2",
            "--msg-hash",
            &hex_fill(0x07),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some(PASS),
    );
    assert_fail(&reuse2, "reuse explicit leaf 2");
    assert!(stderr_string(&reuse2).contains("reuse"));
    assert_eq!(
        load_keystore(&ks4_path).unwrap().public.slots[0].next_leaf,
        3
    );

    // Normal slot reservation now takes the next unused leaf 3, then exhausts slot 0
    let next3 = run_cli(
        [
            "sign",
            "--keystore",
            ks4_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x08),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some(PASS),
    );
    assert_ok(&next3, "next leaf 3");
    let next3_json: Value = serde_json::from_str(&stdout_string(&next3)).unwrap();
    assert_eq!(next3_json["leaf_idx"], 3);
    let ks4_after = load_keystore(&ks4_path).unwrap();
    assert_eq!(ks4_after.public.slots[0].next_leaf, 4);
    let exhausted4 = run_cli(
        [
            "sign",
            "--keystore",
            ks4_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x09),
            "--valid-until",
            FUTURE_VALID_UNTIL,
        ],
        Some(PASS),
    );
    assert_fail(&exhausted4, "H=4 slot exhausted");
    assert!(stderr_string(&exhausted4).contains("exhausted"));
}

#[test]
fn cli_concurrent_signs_never_reuse_leaf() {
    use std::process::{Command, Stdio};
    let dir = tempdir().unwrap();
    let ks_path = dir.path().join("ks.json");
    let ks = create_keystore_from_seeds(&MASTER_SEED, &PK_SEED, 4, PASS.as_bytes()).unwrap();
    save_keystore(&ks_path, &ks).unwrap();

    let mut children = Vec::new();
    for i in 0..4u8 {
        let mut cmd = Command::new(BIN);
        cmd.args([
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0xb0 + i),
            "--valid-until",
            FUTURE_VALID_UNTIL,
            "--out",
            dir.path().join(format!("sig{i}.json")).to_str().unwrap(),
        ]);
        cmd.env_remove("AEGIS_PASSPHRASE");
        cmd.env("AEGIS_PASSPHRASE", PASS);
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        children.push(cmd.spawn().expect("spawn concurrent sign"));
    }
    let mut leaf_indices = Vec::new();
    let mut sig_paths = Vec::new();
    for (i, child) in children.into_iter().enumerate() {
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "concurrent sign {i} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let sig: Value = serde_json::from_slice(&output.stdout).unwrap();
        leaf_indices.push(sig["leaf_idx"].as_u64().unwrap() as u32);
        sig_paths.push(dir.path().join(format!("sig{i}.json")));
    }
    leaf_indices.sort_unstable();
    assert_eq!(leaf_indices, vec![0, 1, 2, 3]);
    let after = load_keystore(&ks_path).unwrap();
    assert_eq!(after.public.slots[0].next_leaf, 4);
    assert_eq!(after.public.slots[0].bitmap, "0x000000000000000f");
    assert!(!dir.path().join("ks.json.tmp").exists());

    // All signatures verify against the final keystore public metadata
    for path in sig_paths {
        let sig_json: aegis_cli::SignatureJson =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let root = hex::decode(&after.public.root_hex).unwrap();
        let pk = hex::decode(&after.public.pk_seed_hex).unwrap();
        let mut root_arr = [0u8; 32];
        let mut pk_arr = [0u8; 32];
        root_arr.copy_from_slice(&root);
        pk_arr.copy_from_slice(&pk);
        let outcome = verify_signature_json(&sig_json, &root_arr, &pk_arr, 4, None).unwrap();
        assert!(outcome.valid, "verification failed: {:?}", outcome.reason);
    }
}

#[test]
fn cli_sign_rejects_missing_zero_and_expired_valid_until_without_burning_leaf() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = tempdir().unwrap();
    let ks_path = dir.path().join("ks.json");
    let ks = create_keystore_from_seeds(&MASTER_SEED, &PK_SEED, 3, PASS.as_bytes()).unwrap();
    save_keystore(&ks_path, &ks).unwrap();
    let before = fs::read(&ks_path).unwrap();

    // --msg-hash without an explicit --valid-until must be rejected.
    let missing = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x61),
        ],
        Some(PASS),
    );
    assert_fail(&missing, "missing valid-until");
    let missing_err = stderr_string(&missing);
    assert!(missing_err.contains("--valid-until"), "stderr: {missing_err}");

    // Explicit zero is rejected.
    let zero = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x62),
            "--valid-until",
            "0",
        ],
        Some(PASS),
    );
    assert_fail(&zero, "zero valid-until");
    let zero_err = stderr_string(&zero);
    assert!(zero_err.contains("valid-until"), "stderr: {zero_err}");

    // Current/expired timestamp is rejected for both signing modes.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expired = u32::try_from(now).unwrap_or(u32::MAX).to_string();
    let expired_msg = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--msg-hash",
            &hex_fill(0x63),
            "--valid-until",
            expired.as_str(),
        ],
        Some(PASS),
    );
    assert_fail(&expired_msg, "expired valid-until with msg-hash");
    let expired_err = stderr_string(&expired_msg);
    assert!(expired_err.contains("expired"), "stderr: {expired_err}");

    let expired_fields = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            "0",
            "--contract-addr",
            &hex_fill(0x33),
            "--network-id",
            "-239",
            "--valid-until",
            expired.as_str(),
            "--payload-hash",
            &hex_fill(0x44),
        ],
        Some(PASS),
    );
    assert_fail(&expired_fields, "expired valid-until with fields");
    let expired_fields_err = stderr_string(&expired_fields);
    assert!(
        expired_fields_err.contains("expired"),
        "stderr: {expired_fields_err}"
    );

    assert_eq!(load_keystore(&ks_path).unwrap().public.slots[0].next_leaf, 0);
    assert_eq!(fs::read(&ks_path).unwrap(), before);
}

#[test]
fn inspect_never_leaks_secret_for_deterministic_keystore() {
    let dir = tempdir().unwrap();
    let ks_path = dir.path().join("det.json");
    let master = [0xab; 32];
    let pk = [0xcd; 32];
    let ks = create_keystore_from_seeds(&master, &pk, 2, PASS.as_bytes()).unwrap();
    save_keystore(&ks_path, &ks).unwrap();
    let out = run_cli(["inspect", "--keystore", ks_path.to_str().unwrap()], None);
    assert_ok(&out, "inspect deterministic");
    let stdout = stdout_string(&out);
    assert!(!stdout.contains(&hex_fill(0xab)));
    assert!(!stdout.contains(PASS));
    assert!(!stdout.contains("master_seed"));
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["root_hex"], ks.public.root_hex);
    assert_eq!(json["pk_seed_hex"], hex_fill(0xcd));
    assert_eq!(json["slots"][0]["remaining"], 1);
}

// Silences unused import warning if helpers are only used in some cfgs.
#[allow(dead_code)]
fn _touch_types(_: Option<CryptoSection>, _: Option<PublicMetadata>, _: Option<SlotInfo>, _: Option<Keystore>) {
    let _ = serialize_keystore;
    let _ = make_public_metadata;
    let _ = Path::new(".");
}
