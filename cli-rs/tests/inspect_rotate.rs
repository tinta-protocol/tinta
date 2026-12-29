mod common;

use aegis_cli::{create_keystore_from_seeds, save_keystore};
use common::*;
use serde_json::Value;
use tempfile::tempdir;

const PASS: &str = "rotate-pass";

fn make_ks(path: &std::path::Path, height: u8) {
    let ks = create_keystore_from_seeds(&[0x31; 32], &[0x32; 32], height, PASS.as_bytes()).unwrap();
    save_keystore(path, &ks).unwrap();
}

fn sign_slot(ks_path: &std::path::Path, slot: &str, msg_byte: u8) {
    let out = run_cli(
        [
            "sign",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--slot",
            slot,
            "--msg-hash",
            &hex_fill(msg_byte),
            "--valid-until",
            "4102444800",
        ],
        Some(PASS),
    );
    assert_ok(&out, "sign for rotate test");
}

#[test]
fn rotate_check_threshold_and_exit_code_behavior() {
    let dir = tempdir().unwrap();

    // H=2: each slot has capacity 1 -> remaining starts at 100%, 0% when used
    let ks2 = dir.path().join("ks2.json");
    make_ks(&ks2, 2);

    let fresh = run_cli(
        ["rotate-check", "--keystore", ks2.to_str().unwrap()],
        None,
    );
    assert_ok(&fresh, "fresh H=2 default threshold");
    let fresh_json: Value = serde_json::from_str(&stdout_string(&fresh)).unwrap();
    assert_eq!(fresh_json["rotation_needed"], false);
    assert_eq!(fresh_json["threshold_percent"], 10.0);
    assert_eq!(fresh_json["slot_capacity"], 1);
    assert_eq!(fresh_json["slots"].as_array().unwrap().len(), 4);
    assert_eq!(fresh_json["slots"][0]["remaining"], 1);
    assert_eq!(fresh_json["slots"][0]["used"], 0);
    assert_eq!(fresh_json["slots"][0]["needs_rotation"], false);
    assert_eq!(fresh_json["triggering_slots"].as_array().unwrap().len(), 0);

    // Threshold 100%: remaining 1 <= 100% of 1 -> rotation needed, exit non-zero
    let t100 = run_cli(
        [
            "rotate-check",
            "--keystore",
            ks2.to_str().unwrap(),
            "--threshold",
            "100",
        ],
        None,
    );
    assert_fail(&t100, "threshold 100");
    assert_eq!(t100.status.code(), Some(2));
    let t100_json: Value = serde_json::from_str(&stdout_string(&t100)).unwrap();
    assert_eq!(t100_json["rotation_needed"], true);
    assert_eq!(t100_json["triggering_slots"].as_array().unwrap().len(), 4);

    // Threshold 0%: remaining 1 > 0 -> no rotation needed
    let t0 = run_cli(
        [
            "rotate-check",
            "--keystore",
            ks2.to_str().unwrap(),
            "--threshold",
            "0",
        ],
        None,
    );
    assert_ok(&t0, "threshold 0 fresh");

    // Consume slot 0 (capacity 1 -> remaining 0) => default 10% triggers rotation
    sign_slot(&ks2, "0", 0x01);
    let used = run_cli(
        ["rotate-check", "--keystore", ks2.to_str().unwrap()],
        None,
    );
    assert_fail(&used, "used H=2 default threshold");
    assert_eq!(used.status.code(), Some(2));
    let used_json: Value = serde_json::from_str(&stdout_string(&used)).unwrap();
    assert_eq!(used_json["rotation_needed"], true);
    assert_eq!(used_json["slots"][0]["used"], 1);
    assert_eq!(used_json["slots"][0]["remaining"], 0);
    assert_eq!(used_json["slots"][0]["needs_rotation"], true);
    assert_eq!(used_json["slots"][1]["needs_rotation"], false);
    assert_eq!(used_json["triggering_slots"], serde_json::json!([0]));

    // H=4: capacity 4; after 3 signs remaining 1 => 25%
    let ks4 = dir.path().join("ks4.json");
    make_ks(&ks4, 4);
    for i in 0..3u8 {
        sign_slot(&ks4, "0", 0x10 + i);
    }
    let r10 = run_cli(
        ["rotate-check", "--keystore", ks4.to_str().unwrap()],
        None,
    );
    assert_ok(&r10, "H=4 remaining 25% threshold 10");
    let r10_json: Value = serde_json::from_str(&stdout_string(&r10)).unwrap();
    assert_eq!(r10_json["rotation_needed"], false);
    assert_eq!(r10_json["slots"][0]["used"], 3);
    assert_eq!(r10_json["slots"][0]["remaining"], 1);
    assert!((r10_json["slots"][0]["remaining_percent"].as_f64().unwrap() - 25.0).abs() < 1e-9);

    let r25 = run_cli(
        [
            "rotate-check",
            "--keystore",
            ks4.to_str().unwrap(),
            "--threshold",
            "25",
        ],
        None,
    );
    assert_fail(&r25, "H=4 threshold 25 inclusive");
    assert_eq!(r25.status.code(), Some(2));
    let r25_json: Value = serde_json::from_str(&stdout_string(&r25)).unwrap();
    assert_eq!(r25_json["rotation_needed"], true);
    assert_eq!(r25_json["triggering_slots"], serde_json::json!([0]));

    let r249 = run_cli(
        [
            "rotate-check",
            "--keystore",
            ks4.to_str().unwrap(),
            "--threshold",
            "24.9",
        ],
        None,
    );
    assert_ok(&r249, "H=4 threshold 24.9 not needed");

    // Invalid thresholds rejected
    for bad in ["101", "-1", "nan"] {
        let out = run_cli(
            [
                "rotate-check",
                "--keystore",
                ks4.to_str().unwrap(),
                "--threshold",
                bad,
            ],
            None,
        );
        assert_fail(&out, &format!("invalid threshold {bad}"));
    }
}

#[test]
fn inspect_shows_per_slot_remaining_counts_after_signs() {
    let dir = tempdir().unwrap();
    let ks_path = dir.path().join("ks.json");
    make_ks(&ks_path, 4);

    sign_slot(&ks_path, "0", 0x21);
    sign_slot(&ks_path, "2", 0x22);

    let out = run_cli(["inspect", "--keystore", ks_path.to_str().unwrap()], None);
    assert_ok(&out, "inspect after signs");
    let json: Value = serde_json::from_str(&stdout_string(&out)).unwrap();
    assert_eq!(json["height"], 4);
    assert_eq!(json["slot_capacity"], 4);
    assert_eq!(json["total_remaining"], 14);
    assert_eq!(json["slots"][0]["used"], 1);
    assert_eq!(json["slots"][0]["remaining"], 3);
    assert_eq!(json["slots"][0]["next_leaf_index"], 1);
    assert_eq!(json["slots"][1]["used"], 0);
    assert_eq!(json["slots"][1]["remaining"], 4);
    assert_eq!(json["slots"][1]["next_leaf_index"], 4);
    assert_eq!(json["slots"][2]["used"], 1);
    assert_eq!(json["slots"][2]["remaining"], 3);
    assert_eq!(json["slots"][2]["next_leaf_index"], 9);
    assert_eq!(json["slots"][3]["remaining"], 4);
    assert_eq!(json["slots"][3]["first_leaf"], 12);
    assert_eq!(json["slots"][3]["last_leaf"], 15);
}
