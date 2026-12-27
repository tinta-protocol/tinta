use std::time::Instant;

use aegis_pq::{
    chain_hash, compute_leaf_public_key, compute_msg_hash, derive_chain_sk, extract_digits,
    grind_counter, hash_node, hash_oracle_epoch_payload, hash_oracle_leaf, hash_oracle_node,
    leaf_slot_and_offset, verify_with_height, DeviceSlotTracker, Hash32, OracleMerkleTree,
    OraclePriceLeaf, PqError, SlotState, XmssTree, DOM_CHAIN, DOM_CHUNK, DOM_DIGEST, DOM_LEAF,
    DOM_MSG, DOM_NODE, DOM_ORACLE, DOM_SK, WOTS_TARGET_SUM, WOTS_VERIFY_STEPS,
};

fn h32(fill: u8) -> Hash32 {
    [fill; 32]
}

#[test]
fn domain_tags_match_spec_04() {
    assert_eq!(u64::from_be_bytes(*DOM_SK), 0x4145474953534B5F);
    assert_eq!(u64::from_be_bytes(*DOM_MSG), 0x41454749534D5347);
    assert_eq!(u64::from_be_bytes(*DOM_DIGEST), 0x4145474953444947);
    assert_eq!(u64::from_be_bytes(*DOM_CHAIN), 0x414547495343484E);
    assert_eq!(u64::from_be_bytes(*DOM_CHUNK), 0x414547495343484B);
    assert_eq!(u64::from_be_bytes(*DOM_LEAF), 0x41454749534C4541);
    assert_eq!(u64::from_be_bytes(*DOM_NODE), 0x41454749534E4F44);
    assert_eq!(u64::from_be_bytes(*DOM_ORACLE), 0x41454749534F5243);
}

#[test]
fn cross_language_golden_vectors_match_ts_wrappers() {
    let master_seed = h32(0x11);
    let pk_seed = h32(0x22);
    let contract_hash = h32(0x33);
    let payload_hash = h32(0x44);
    let workchain: i8 = 0;
    let network_id: i32 = -239;
    let leaf_idx: u32 = 5;
    let valid_until: u32 = 1766260000;

    let msg_hash = compute_msg_hash(
        workchain,
        &contract_hash,
        network_id,
        leaf_idx,
        valid_until,
        &payload_hash,
    );
    assert_eq!(
        hex::encode(msg_hash),
        "b45ffd9685c44f20c241ad3e795691d7898c54542fa5b4e4eb5d3843a78bd07d"
    );

    let (counter, digits) = grind_counter(&msg_hash, 5_000_000).expect("counter found");
    assert_eq!(counter, 49191);
    let sum: u16 = digits.iter().map(|&d| d as u16).sum();
    assert_eq!(sum, WOTS_TARGET_SUM);
    assert_eq!(136 * 3 - sum, WOTS_VERIFY_STEPS);
    assert_eq!(
        &digits[..16],
        &[1, 3, 1, 3, 2, 3, 3, 2, 2, 1, 1, 3, 1, 3, 2, 2]
    );
    let (digits2, sum2) = extract_digits(&msg_hash, counter);
    assert_eq!(digits, digits2);
    assert_eq!(sum2, WOTS_TARGET_SUM);

    let sk0 = derive_chain_sk(&master_seed, &pk_seed, leaf_idx, 0);
    assert_eq!(
        hex::encode(sk0),
        "7c251c8a57fe64ee9055515c994869ba8cdac4dcd6711ab3f8f8275c74a47ee4"
    );

    let chain0_end = chain_hash(&sk0, &pk_seed, leaf_idx, 0, 0, 3);
    assert_eq!(
        hex::encode(chain0_end),
        "722bbc13a839fbc96cc1f1bdd7246a1c72294c13ad7f735b32e537c35ec4adef"
    );

    let leaf_pk5 = compute_leaf_public_key(&master_seed, &pk_seed, leaf_idx);
    assert_eq!(
        hex::encode(leaf_pk5),
        "3543091488c4ee052af261d4a3b82284544ae711e44c534842f5b93cc702f335"
    );

    let node_sample = hash_node(&pk_seed, 0, 2, &h32(0xaa), &h32(0xbb));
    assert_eq!(
        hex::encode(node_sample),
        "e0600c7f5ebbf691f36f7365ed456e65a0f7c54d0f0290859a6fb3b1a080b933"
    );

    // Sparse H=12 tree with active leaves [0, 5, 1024, 3071]
    let sparse12 =
        XmssTree::new_sparse(master_seed, pk_seed, 12, &[0, 5, 1024, 3071]).expect("sparse H=12");
    assert_eq!(
        hex::encode(sparse12.root()),
        "996995601a9fdca32e4097bee79311f6a3d09093cb20041141ae4c86c7923d35"
    );

    let sig = sparse12.sign(5, valid_until, &msg_hash).expect("sign");
    assert_eq!(sig.counter, 49191);
    assert_eq!(
        hex::encode(sig.auth_path[0]),
        "f9f26405db253bb1222d639d562a947579d31836edcdc7e8bdab0253578267ce"
    );
    assert_eq!(
        hex::encode(sig.auth_path[11]),
        "5aac97ea3372a4d14f3f748331f5c5c5bff30c354cbc1cd08b4b9e57e2df20f6"
    );
    assert_eq!(
        hex::encode(sig.chains[0]),
        "23bf3d292dc7996a0d1999d2afead5da1d1be4ed5d646db1af5f0f1997a412d7"
    );
    assert_eq!(
        hex::encode(sig.chains[135]),
        "f6be6390c3652f3201a9378bb17714b4945927ccb595b3e7ae8226675647bdd6"
    );
    assert!(sparse12.verify(&sig, &msg_hash));

    // Tampered message must fail
    let mut bad_msg = msg_hash;
    bad_msg[0] ^= 1;
    assert!(!verify_with_height(&sig, &bad_msg, &pk_seed, &sparse12.root(), 12));

    // Full H=2 tree (4 leaves)
    let small2 = XmssTree::new(master_seed, pk_seed, 2).expect("full H=2");
    assert_eq!(
        hex::encode(small2.root()),
        "f01b908d41902c61df71130de9d25756d3db343263f3d79af3196c75b03933da"
    );
    let sig_small = small2.sign(3, valid_until, &msg_hash).expect("sign H=2");
    assert!(small2.verify(&sig_small, &msg_hash));

    // Oracle Merkle Tree (3 feeds -> padded to 4)
    let leaves = [
        OraclePriceLeaf {
            feed_id: 0,
            price_wad: 5_250_000_000_000_000_000,
            sigma_wad: 10_000_000_000_000_000,
            sample_ts: 1766259990,
        },
        OraclePriceLeaf {
            feed_id: 1,
            price_wad: 1_000_000_000_000_000_000,
            sigma_wad: 500_000_000_000_000,
            sample_ts: 1766259991,
        },
        OraclePriceLeaf {
            feed_id: 2,
            price_wad: 5_565_000_000_000_000_000,
            sigma_wad: 15_000_000_000_000_000,
            sample_ts: 1766259992,
        },
    ];
    let ot = OracleMerkleTree::new(&leaves).expect("oracle tree");
    let ol0 = hash_oracle_leaf(&leaves[0]);
    let ol1 = hash_oracle_leaf(&leaves[1]);
    let on01 = hash_oracle_node(&ol0, &ol1);
    assert_eq!(
        hex::encode(ol0),
        "db817651191578069e6dc73800617a6a764957d002a55fa50290d48053da2e8d"
    );
    assert_eq!(
        hex::encode(ol1),
        "18f9c03b6079e261e82a1e89b2c0c6e79abb946baf0eda76a27fc3b79cd8fa11"
    );
    assert_eq!(
        hex::encode(on01),
        "2ce3f0903f4a9a288e35f93b15c0d4c0b8275a185bc0e0ddc5b69f974076547b"
    );
    assert_eq!(
        hex::encode(ot.root()),
        "cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51"
    );
    let epoch_payload = hash_oracle_epoch_payload(42, 1766259995, &ot.root());
    assert_eq!(
        hex::encode(epoch_payload),
        "6c32588ff0c9fd4af6cc7c364f39514b737d24c0aae5cbbcc07495be70851fd4"
    );

    for feed_id in 0..=2u16 {
        let proof = ot.proof_for_feed(feed_id).expect("proof");
        assert!(OracleMerkleTree::verify_proof(&proof, &ot.root()));
        let mut tampered = proof.clone();
        tampered.price_wad += 1;
        assert!(!OracleMerkleTree::verify_proof(&tampered, &ot.root()));
    }
}

#[test]
fn sparse_h16_sign_and_verify() {
    let master_seed = h32(0x55);
    let pk_seed = h32(0x66);
    let leaf_idx = (3u32 << 14) + 77; // slot 3, offset 77
    let tree = XmssTree::new_sparse(master_seed, pk_seed, 16, &[0, leaf_idx]).expect("sparse H=16");
    let msg = compute_msg_hash(0, &h32(0x77), -239, leaf_idx, 1800000000, &h32(0x88));
    let sig = tree.sign(leaf_idx, 1800000000, &msg).expect("sign H=16");
    assert_eq!(sig.auth_path.len(), 16);
    assert!(tree.verify(&sig, &msg));
}

#[test]
fn four_device_slot_sliding_window_anti_reuse() {
    // H=12 -> 4 slots of 1024 leaves each
    assert_eq!(leaf_slot_and_offset(0, 12).unwrap(), (0, 0));
    assert_eq!(leaf_slot_and_offset(1023, 12).unwrap(), (0, 1023));
    assert_eq!(leaf_slot_and_offset(1024, 12).unwrap(), (1, 0));
    assert_eq!(leaf_slot_and_offset(3071, 12).unwrap(), (2, 1023));
    assert_eq!(leaf_slot_and_offset(4095, 12).unwrap(), (3, 1023));
    assert_eq!(
        leaf_slot_and_offset(4096, 12),
        Err(PqError::LeafOutOfRange(4096))
    );

    // H=16 -> 4 slots of 16384 leaves each
    assert_eq!(leaf_slot_and_offset(16384, 16).unwrap(), (1, 0));
    assert_eq!(leaf_slot_and_offset(65535, 16).unwrap(), (3, 16383));

    // Sliding window edge cases
    let mut s = SlotState::new();
    assert!(s.accept(5).is_ok()); // next=6, bitmap=0b1
    assert_eq!(s.accept(5), Err(PqError::LeafReused(5)));
    assert!(s.accept(0).is_ok()); // back=5
    assert_eq!(s.accept(0), Err(PqError::LeafReused(0)));
    assert!(s.accept(4).is_ok()); // out-of-order fill

    // Jump ahead by 64 leaves -> old leaves fall out of window
    assert!(s.accept(100).is_ok()); // next=101, bitmap=0b1
    assert_eq!(s.accept(36), Err(PqError::LeafReused(36))); // back=64 -> rejected
    assert!(s.accept(37).is_ok()); // back=63 -> exact boundary accepted
    assert_eq!(s.accept(37), Err(PqError::LeafReused(37)));

    // Jump ahead by >= 64 resets bitmap cleanly
    assert!(s.accept(200).is_ok());
    assert_eq!(s.next_leaf, 201);
    assert_eq!(s.bitmap, 1);

    // Device isolation across 4 slots
    let mut tracker = DeviceSlotTracker::new(12).unwrap();
    assert_eq!(tracker.accept_leaf(0).unwrap(), 0);
    assert_eq!(tracker.accept_leaf(1024).unwrap(), 1);
    assert_eq!(tracker.accept_leaf(2048).unwrap(), 2);
    assert_eq!(tracker.accept_leaf(3072).unwrap(), 3);
    assert_eq!(tracker.accept_leaf(0), Err(PqError::LeafReused(0)));
    assert!(tracker.accept_leaf(1).is_ok());
}

#[test]
fn benchmark_grinding_20_signatures() {
    let master_seed = h32(0x11);
    let pk_seed = h32(0x22);
    let contract_hash = h32(0x33);
    let active: Vec<u32> = (0..20).collect();
    let tree = XmssTree::new_sparse(master_seed, pk_seed, 12, &active).expect("sparse H=12");

    let mut latencies_ms = Vec::with_capacity(20);
    let mut trials_list = Vec::with_capacity(20);

    for i in 0..20u32 {
        let mut payload = [0u8; 32];
        payload[0] = i as u8;
        payload[1] = 0xa5;
        let msg = compute_msg_hash(0, &contract_hash, -239, i, 1766260000 + i, &payload);

        let t0 = Instant::now();
        let (sig, trials) = tree
            .sign_with_max_attempts(i, 1766260000 + i, &msg, 5_000_000)
            .expect("sign");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

        assert!(tree.verify(&sig, &msg));
        latencies_ms.push(elapsed_ms);
        trials_list.push(trials as u64);
    }

    let mean_ms = latencies_ms.iter().sum::<f64>() / latencies_ms.len() as f64;
    let mean_trials = trials_list.iter().sum::<u64>() as f64 / trials_list.len() as f64;

    let mut sorted_ms = latencies_ms.clone();
    sorted_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50_ms = (sorted_ms[9] + sorted_ms[10]) / 2.0;
    let p95_ms = sorted_ms[18];

    println!(
        "\n[BENCH] WOTS+C-256-Fast H=12 (20 real sigs): mean_trials={:.1}, mean={:.2} ms, p50={:.2} ms, p95={:.2} ms, min={:.2} ms, max={:.2} ms",
        mean_trials,
        mean_ms,
        p50_ms,
        p95_ms,
        sorted_ms[0],
        sorted_ms[19]
    );
}
