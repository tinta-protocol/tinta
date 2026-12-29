use aegis_pq_wasm::*;

fn h32(fill: u8) -> [u8; 32] {
    [fill; 32]
}

fn hex32(s: &str) -> [u8; 32] {
    let raw = hex::decode(s).unwrap();
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    out
}

fn leaf_bytes(feed_id: u16, price_wad: u128, sigma_wad: u128, sample_ts: u32) -> [u8; 38] {
    let mut out = [0u8; 38];
    out[0..2].copy_from_slice(&feed_id.to_be_bytes());
    out[2..18].copy_from_slice(&price_wad.to_be_bytes());
    out[18..34].copy_from_slice(&sigma_wad.to_be_bytes());
    out[34..38].copy_from_slice(&sample_ts.to_be_bytes());
    out
}

fn golden_feeds() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&leaf_bytes(
        0,
        5_250_000_000_000_000_000,
        10_000_000_000_000_000,
        1_766_259_990,
    ));
    out.extend_from_slice(&leaf_bytes(
        1,
        1_000_000_000_000_000_000,
        500_000_000_000_000,
        1_766_259_991,
    ));
    out.extend_from_slice(&leaf_bytes(
        2,
        5_565_000_000_000_000_000,
        15_000_000_000_000_000,
        1_766_259_992,
    ));
    out
}

fn active_leaves_bytes(leaves: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(leaves.len() * 4);
    for l in leaves {
        out.extend_from_slice(&l.to_le_bytes());
    }
    out
}

#[test]
fn alloc_zero_init_and_zeroize_free() {
    assert!(aegis_alloc(0).is_null());
    let p = aegis_alloc(64);
    assert!(!p.is_null());
    unsafe {
        let slice = std::slice::from_raw_parts(p, 64);
        assert!(slice.iter().all(|&b| b == 0));
        std::slice::from_raw_parts_mut(p, 64).fill(0xAB);
        assert!(std::slice::from_raw_parts(p, 64).iter().all(|&b| b == 0xAB));
        aegis_zeroize_free(p, 64);
    }
    // Null/zero frees are safe no-ops.
    aegis_zeroize_free(std::ptr::null_mut(), 0);
    aegis_zeroize_free(std::ptr::null_mut(), 10);
}

#[test]
fn msg_hash_and_epoch_payload_hash_match_crypto_rs_golden_vectors() {
    let contract = h32(0x33);
    let payload = h32(0x44);
    let mut out = [0u8; 32];
    let rc = aegis_msg_hash(
        0,
        contract.as_ptr(),
        -239,
        5,
        1_766_260_000,
        payload.as_ptr(),
        out.as_mut_ptr(),
    );
    assert_eq!(rc, 0);
    assert_eq!(
        hex::encode(out),
        "b45ffd9685c44f20c241ad3e795691d7898c54542fa5b4e4eb5d3843a78bd07d"
    );

    let root = hex32("cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51");
    let mut out2 = [0u8; 32];
    let rc = aegis_epoch_payload_hash(42, 1_766_259_995, root.as_ptr(), out2.as_mut_ptr());
    assert_eq!(rc, 0);
    assert_eq!(
        hex::encode(out2),
        "6c32588ff0c9fd4af6cc7c364f39514b737d24c0aae5cbbcc07495be70851fd4"
    );
    // Workchain out of i8 range rejected
    assert_eq!(
        aegis_msg_hash(
            128,
            contract.as_ptr(),
            -239,
            5,
            1,
            payload.as_ptr(),
            out.as_mut_ptr()
        ),
        ERR_INVALID_ARG
    );
}

#[test]
fn xmss_roots_match_full_and_sparse_golden_vectors() {
    let master = h32(0x11);
    let pk = h32(0x22);

    // Sparse H=12 with active leaves [0, 5, 1024, 3071]
    let active = active_leaves_bytes(&[0, 5, 1024, 3071]);
    let mut sparse_root = [0u8; 32];
    let rc = aegis_xmss_compute_root(
        master.as_ptr(),
        pk.as_ptr(),
        12,
        1,
        active.as_ptr(),
        active.len() as u32 / 4,
        sparse_root.as_mut_ptr(),
    );
    assert_eq!(rc, 0);
    assert_eq!(
        hex::encode(sparse_root),
        "996995601a9fdca32e4097bee79311f6a3d09093cb20041141ae4c86c7923d35"
    );

    // Full H=2 golden root
    let mut root2 = [0u8; 32];
    let rc = aegis_xmss_compute_root(
        master.as_ptr(),
        pk.as_ptr(),
        2,
        0,
        std::ptr::null(),
        0,
        root2.as_mut_ptr(),
    );
    assert_eq!(rc, 0);
    assert_eq!(
        hex::encode(root2),
        "f01b908d41902c61df71130de9d25756d3db343263f3d79af3196c75b03933da"
    );

    // Full H=12 golden root
    let mut full_root = [0u8; 32];
    let rc = aegis_xmss_compute_root(
        master.as_ptr(),
        pk.as_ptr(),
        12,
        0,
        std::ptr::null(),
        0,
        full_root.as_mut_ptr(),
    );
    assert_eq!(rc, 0);
    assert_eq!(
        hex::encode(full_root),
        "3419f4522d75c443de3d68d4bf4e4bb899901894760fd0eb9673f31d7108379c"
    );

    // Invalid height / mode / out-of-range active leaf
    assert_eq!(
        aegis_xmss_compute_root(
            master.as_ptr(),
            pk.as_ptr(),
            1,
            0,
            std::ptr::null(),
            0,
            full_root.as_mut_ptr()
        ),
        ERR_INVALID_ARG
    );
    assert_eq!(
        aegis_xmss_compute_root(
            master.as_ptr(),
            pk.as_ptr(),
            17,
            0,
            std::ptr::null(),
            0,
            full_root.as_mut_ptr()
        ),
        ERR_INVALID_ARG
    );
    assert_eq!(
        aegis_xmss_compute_root(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            2,
            std::ptr::null(),
            0,
            full_root.as_mut_ptr()
        ),
        ERR_INVALID_ARG
    );
    let bad_active = active_leaves_bytes(&[4096]);
    assert_eq!(
        aegis_xmss_compute_root(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            bad_active.as_ptr(),
            1,
            full_root.as_mut_ptr()
        ),
        ERR_INVALID_ARG
    );
}

#[test]
fn wots_sign_and_verify_sparse_h12_golden_vector() {
    let master = h32(0x11);
    let pk = h32(0x22);
    let msg_hash = hex32("b45ffd9685c44f20c241ad3e795691d7898c54542fa5b4e4eb5d3843a78bd07d");
    let root = hex32("996995601a9fdca32e4097bee79311f6a3d09093cb20041141ae4c86c7923d35");
    let active = active_leaves_bytes(&[0, 5, 1024, 3071]);
    let expected_len = 4 + 136 * 32 + 12 * 32;
    let mut sig = vec![0u8; expected_len];
    let rc = aegis_wots_sign(
        master.as_ptr(),
        pk.as_ptr(),
        12,
        1,
        active.as_ptr(),
        4,
        5,
        1_766_260_000,
        msg_hash.as_ptr(),
        5_000_000,
        sig.as_mut_ptr(),
        sig.len() as u32,
    );
    assert_eq!(rc, 0);
    let counter = u32::from_be_bytes([sig[0], sig[1], sig[2], sig[3]]);
    assert_eq!(counter, 49191);
    // chains[0] at bytes 4..36, chains[135] near the end of chains region
    let chain0 = &sig[4..36];
    assert_eq!(
        hex::encode(chain0),
        "23bf3d292dc7996a0d1999d2afead5da1d1be4ed5d646db1af5f0f1997a412d7"
    );
    let chain135_off = 4 + 135 * 32;
    assert_eq!(
        hex::encode(&sig[chain135_off..chain135_off + 32]),
        "f6be6390c3652f3201a9378bb17714b4945927ccb595b3e7ae8226675647bdd6"
    );
    let auth_off = 4 + 136 * 32;
    assert_eq!(
        hex::encode(&sig[auth_off..auth_off + 32]),
        "f9f26405db253bb1222d639d562a947579d31836edcdc7e8bdab0253578267ce"
    );
    assert_eq!(
        hex::encode(&sig[auth_off + 11 * 32..auth_off + 12 * 32]),
        "5aac97ea3372a4d14f3f748331f5c5c5bff30c354cbc1cd08b4b9e57e2df20f6"
    );

    let ok = aegis_wots_verify(
        msg_hash.as_ptr(),
        pk.as_ptr(),
        root.as_ptr(),
        12,
        5,
        sig.as_ptr(),
        sig.len() as u32,
    );
    assert_eq!(ok, 1);

    // Tampered signature -> 0
    let mut bad = sig.clone();
    bad[4] ^= 0x01;
    assert_eq!(
        aegis_wots_verify(
            msg_hash.as_ptr(),
            pk.as_ptr(),
            root.as_ptr(),
            12,
            5,
            bad.as_ptr(),
            bad.len() as u32
        ),
        0
    );
    // Tampered message -> 0
    let mut bad_msg = msg_hash;
    bad_msg[0] ^= 0x01;
    assert_eq!(
        aegis_wots_verify(
            bad_msg.as_ptr(),
            pk.as_ptr(),
            root.as_ptr(),
            12,
            5,
            sig.as_ptr(),
            sig.len() as u32
        ),
        0
    );
    // Wrong leaf index -> 0 (signature bound to leaf 5)
    assert_eq!(
        aegis_wots_verify(
            msg_hash.as_ptr(),
            pk.as_ptr(),
            root.as_ptr(),
            12,
            6,
            sig.as_ptr(),
            sig.len() as u32
        ),
        0
    );
    // Malformed length -> negative
    assert_eq!(
        aegis_wots_verify(
            msg_hash.as_ptr(),
            pk.as_ptr(),
            root.as_ptr(),
            12,
            5,
            sig.as_ptr(),
            (sig.len() - 1) as u32
        ),
        ERR_INVALID_ARG
    );
    // Malformed height -> negative
    assert_eq!(
        aegis_wots_verify(
            msg_hash.as_ptr(),
            pk.as_ptr(),
            root.as_ptr(),
            1,
            5,
            sig.as_ptr(),
            sig.len() as u32
        ),
        ERR_INVALID_ARG
    );
    // Out-of-range leaf -> negative (malformed input)
    assert_eq!(
        aegis_wots_verify(
            msg_hash.as_ptr(),
            pk.as_ptr(),
            root.as_ptr(),
            12,
            4096,
            sig.as_ptr(),
            sig.len() as u32
        ),
        ERR_INVALID_ARG
    );

    // Sign error paths
    let mut small = vec![0u8; expected_len - 1];
    assert_eq!(
        aegis_wots_sign(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            active.as_ptr(),
            4,
            5,
            1_766_260_000,
            msg_hash.as_ptr(),
            5_000_000,
            small.as_mut_ptr(),
            small.len() as u32
        ),
        ERR_OUTPUT_TOO_SMALL
    );
    // Inactive sparse leaf -> ERR_LEAF_NOT_ACTIVE
    assert_eq!(
        aegis_wots_sign(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            active.as_ptr(),
            4,
            1,
            1_766_260_000,
            msg_hash.as_ptr(),
            5_000_000,
            sig.as_mut_ptr(),
            sig.len() as u32
        ),
        ERR_LEAF_NOT_ACTIVE
    );
    // Out-of-range leaf -> ERR_INVALID_ARG
    assert_eq!(
        aegis_wots_sign(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            active.as_ptr(),
            4,
            4096,
            1_766_260_000,
            msg_hash.as_ptr(),
            5_000_000,
            sig.as_mut_ptr(),
            sig.len() as u32
        ),
        ERR_INVALID_ARG
    );
    // Grinding exhaustion small max attempts on a msg requiring counter 49191 -> ERR_GRINDING_EXHAUSTED
    assert_eq!(
        aegis_wots_sign(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            active.as_ptr(),
            4,
            5,
            1_766_260_000,
            msg_hash.as_ptr(),
            100,
            sig.as_mut_ptr(),
            sig.len() as u32
        ),
        ERR_GRINDING_EXHAUSTED
    );
}

#[test]
fn full_h2_sign_verify_and_sparse_h16() {
    let master = h32(0x55);
    let pk = h32(0x66);
    let mut root = [0u8; 32];
    assert_eq!(
        aegis_xmss_compute_root(
            master.as_ptr(),
            pk.as_ptr(),
            2,
            0,
            std::ptr::null(),
            0,
            root.as_mut_ptr()
        ),
        0
    );
    let msg = h32(0x77);
    let mut sig = vec![0u8; 4 + 136 * 32 + 2 * 32];
    assert_eq!(
        aegis_wots_sign(
            master.as_ptr(),
            pk.as_ptr(),
            2,
            0,
            std::ptr::null(),
            0,
            3,
            1234,
            msg.as_ptr(),
            0,
            sig.as_mut_ptr(),
            sig.len() as u32
        ),
        0
    );
    assert_eq!(
        aegis_wots_verify(
            msg.as_ptr(),
            pk.as_ptr(),
            root.as_ptr(),
            2,
            3,
            sig.as_ptr(),
            sig.len() as u32
        ),
        1
    );

    // Sparse H=16 boundary leaf (slot 3, offset 77) from crypto-rs test
    let master16 = h32(0x55);
    let pk16 = h32(0x66);
    let leaf_idx = (3u32 << 14) + 77;
    let active = active_leaves_bytes(&[0, leaf_idx]);
    let mut root16 = [0u8; 32];
    assert_eq!(
        aegis_xmss_compute_root(
            master16.as_ptr(),
            pk16.as_ptr(),
            16,
            1,
            active.as_ptr(),
            2,
            root16.as_mut_ptr()
        ),
        0
    );
    let msg16 = h32(0x88);
    let mut sig16 = vec![0u8; 4 + 136 * 32 + 16 * 32];
    assert_eq!(
        aegis_wots_sign(
            master16.as_ptr(),
            pk16.as_ptr(),
            16,
            1,
            active.as_ptr(),
            2,
            leaf_idx,
            1_800_000_000,
            msg16.as_ptr(),
            0,
            sig16.as_mut_ptr(),
            sig16.len() as u32
        ),
        0
    );
    assert_eq!(
        aegis_wots_verify(
            msg16.as_ptr(),
            pk16.as_ptr(),
            root16.as_ptr(),
            16,
            leaf_idx,
            sig16.as_ptr(),
            sig16.len() as u32
        ),
        1
    );
}

#[test]
fn oracle_merkle_root_proof_verify_golden_vectors() {
    let leaves = golden_feeds();
    let mut root = [0u8; 32];
    assert_eq!(
        aegis_oracle_merkle_root(leaves.as_ptr(), 3, root.as_mut_ptr()),
        0
    );
    assert_eq!(
        hex::encode(root),
        "cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51"
    );

    for feed_id in [0u32, 1, 2] {
        let mut proof = vec![0u8; 2 * ORACLE_PROOF_STEP_BYTES];
        let plen = aegis_oracle_merkle_proof(
            leaves.as_ptr(),
            3,
            feed_id,
            proof.as_mut_ptr(),
            proof.len() as u32,
        );
        assert_eq!(plen, 2 * ORACLE_PROOF_STEP_BYTES as i32);
        let leaf = &leaves[(feed_id as usize) * 38..(feed_id as usize + 1) * 38];
        assert_eq!(
            aegis_oracle_merkle_verify(
                leaf.as_ptr(),
                root.as_ptr(),
                proof.as_ptr(),
                plen as u32
            ),
            1
        );
        // Tamper proof -> 0
        proof[10] ^= 0x01;
        assert_eq!(
            aegis_oracle_merkle_verify(
                leaf.as_ptr(),
                root.as_ptr(),
                proof.as_ptr(),
                plen as u32
            ),
            0
        );
    }
    let leaf0 = &leaves[0..38];
    // Small output buffer -> ERR_OUTPUT_TOO_SMALL
    let mut tiny = [0u8; 65];
    assert_eq!(
        aegis_oracle_merkle_proof(leaves.as_ptr(), 3, 0, tiny.as_mut_ptr(), 65),
        ERR_OUTPUT_TOO_SMALL
    );
    // Missing feed
    let mut proof = vec![0u8; 2 * ORACLE_PROOF_STEP_BYTES];
    assert_eq!(
        aegis_oracle_merkle_proof(
            leaves.as_ptr(),
            3,
            99,
            proof.as_mut_ptr(),
            proof.len() as u32
        ),
        ERR_ORACLE_FEED_NOT_FOUND
    );
    // Wrong root
    let mut bad_root = root;
    bad_root[0] ^= 1;
    assert_eq!(
        aegis_oracle_merkle_verify(
            leaf0.as_ptr(),
            bad_root.as_ptr(),
            proof.as_ptr(),
            0
        ),
        0
    );
    // Malformed proof lengths / dir byte
    assert_eq!(
        aegis_oracle_merkle_verify(leaf0.as_ptr(), root.as_ptr(), proof.as_ptr(), 32),
        ERR_INVALID_ARG
    );
    let mut bad_dir = vec![0u8; ORACLE_PROOF_STEP_BYTES];
    bad_dir[0] = 2;
    assert_eq!(
        aegis_oracle_merkle_verify(
            leaf0.as_ptr(),
            root.as_ptr(),
            bad_dir.as_ptr(),
            bad_dir.len() as u32
        ),
        ERR_INVALID_ARG
    );
    // Empty leaves / duplicate feed / sentinel feed
    let mut out = [0u8; 32];
    assert_eq!(
        aegis_oracle_merkle_root(leaves.as_ptr(), 0, out.as_mut_ptr()),
        ERR_ORACLE_EMPTY
    );
    let mut dup = Vec::new();
    dup.extend_from_slice(&leaf_bytes(1, 1, 2, 3));
    dup.extend_from_slice(&leaf_bytes(1, 4, 5, 6));
    assert_eq!(
        aegis_oracle_merkle_root(dup.as_ptr(), 2, out.as_mut_ptr()),
        ERR_ORACLE_INVALID
    );
    let sentinel = leaf_bytes(0xffff, 1, 2, 3);
    assert_eq!(
        aegis_oracle_merkle_root(sentinel.as_ptr(), 1, out.as_mut_ptr()),
        ERR_ORACLE_INVALID
    );
    // CW-4: padded 3-leaf tree must refuse proof generation and verification for 0xffff sentinel.
    assert_eq!(
        aegis_oracle_merkle_proof(
            leaves.as_ptr(),
            3,
            0xffff,
            proof.as_mut_ptr(),
            proof.len() as u32
        ),
        ERR_ORACLE_INVALID
    );
    let pad_leaf = leaf_bytes(0xffff, 0, 0, 0);
    let pad_root = aegis_pq::hash_oracle_leaf(&aegis_pq::OraclePriceLeaf {
        feed_id: 0xffff,
        price_wad: 0,
        sigma_wad: 0,
        sample_ts: 0,
    });
    assert_eq!(
        aegis_oracle_merkle_verify(pad_leaf.as_ptr(), pad_root.as_ptr(), std::ptr::null(), 0),
        0
    );
    // Single-leaf tree -> zero-length proof valid
    let single = leaf_bytes(7, 1, 2, 3);
    let mut sroot = [0u8; 32];
    assert_eq!(
        aegis_oracle_merkle_root(single.as_ptr(), 1, sroot.as_mut_ptr()),
        0
    );
    assert_eq!(
        aegis_oracle_merkle_proof(single.as_ptr(), 1, 7, std::ptr::null_mut(), 0),
        0
    );
    assert_eq!(
        aegis_oracle_merkle_verify(single.as_ptr(), sroot.as_ptr(), std::ptr::null(), 0),
        1
    );
}

#[test]
fn null_pointers_and_malformed_inputs_return_negative_errors() {
    let mut out = [0u8; 32];
    let mut sig = [0u8; 4 + 136 * 32 + 32 * 32];
    let p = std::ptr::null();
    let mp = std::ptr::null_mut();
    assert_eq!(aegis_msg_hash(0, p, -239, 0, 0, p, mp), ERR_NULL_PTR);
    assert_eq!(aegis_epoch_payload_hash(0, 0, p, mp), ERR_NULL_PTR);
    assert_eq!(
        aegis_xmss_compute_root(p, p, 12, 0, p, 0, mp),
        ERR_NULL_PTR
    );
    assert_eq!(
        aegis_wots_sign(p, p, 12, 0, p, 0, 0, 0, p, 0, mp, 0),
        ERR_NULL_PTR
    );
    assert_eq!(
        aegis_wots_verify(p, p, p, 12, 0, p, 0),
        ERR_NULL_PTR
    );
    assert_eq!(aegis_oracle_merkle_root(p, 1, out.as_mut_ptr()), ERR_NULL_PTR);
    assert_eq!(
        aegis_oracle_merkle_root(out.as_ptr(), 1, mp),
        ERR_NULL_PTR
    );
    assert_eq!(
        aegis_oracle_merkle_verify(p, out.as_ptr(), p, 0),
        ERR_NULL_PTR
    );
    let leaf38 = leaf_bytes(0, 1, 2, 3);
    assert_eq!(
        aegis_oracle_merkle_verify(leaf38.as_ptr(), out.as_ptr(), p, 1),
        ERR_INVALID_ARG
    );
    // Null blob pointer with valid length for verify
    let valid32 = [0u8; 32];
    assert_eq!(
        aegis_wots_verify(
            valid32.as_ptr(),
            valid32.as_ptr(),
            valid32.as_ptr(),
            2,
            0,
            p,
            4 + 136 * 32 + 2 * 32
        ),
        ERR_NULL_PTR
    );
    let _ = &mut sig;
}

#[test]
fn hostile_counts_oversized_alloc_and_bad_capacities_are_bounded() {
    let master = h32(0x11);
    let pk = h32(0x22);
    let msg = h32(0x33);
    let mut out = [0u8; 32];
    let mut sig = vec![0u8; 4 + 136 * 32 + 12 * 32];

    // A single allocation cannot exceed the 64 MiB hard cap and returns null.
    assert!(aegis_alloc(MAX_ALLOC_BYTES + 1).is_null());
    assert!(aegis_alloc(usize::MAX).is_null());
    // A valid allocation can still be zeroize-freed; hostile lengths are ignored
    // without touching memory or trapping.
    let p = aegis_alloc(16);
    assert!(!p.is_null());
    aegis_zeroize_free(p, usize::MAX);
    aegis_zeroize_free(p, 16);

    // Huge active_leaves count is rejected before any allocation/copy.
    assert_eq!(
        aegis_xmss_compute_root(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            std::ptr::null(),
            (MAX_ACTIVE_LEAVES + 1) as u32,
            out.as_mut_ptr()
        ),
        ERR_INVALID_ARG
    );
    assert_eq!(
        aegis_wots_sign(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            std::ptr::null(),
            (MAX_ACTIVE_LEAVES + 1) as u32,
            0,
            0,
            msg.as_ptr(),
            5_000_000,
            sig.as_mut_ptr(),
            sig.len() as u32
        ),
        ERR_INVALID_ARG
    );
    // Active leaf index out of range for height is rejected before tree build.
    let bad_active = active_leaves_bytes(&[4096]);
    assert_eq!(
        aegis_wots_sign(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            bad_active.as_ptr(),
            1,
            0,
            0,
            msg.as_ptr(),
            5_000_000,
            sig.as_mut_ptr(),
            sig.len() as u32
        ),
        ERR_INVALID_ARG
    );

    // Huge Oracle leaf_count is rejected before allocating leaf_count * 38 bytes.
    assert_eq!(
        aegis_oracle_merkle_root(std::ptr::null(), u32::MAX, out.as_mut_ptr()),
        ERR_INVALID_ARG
    );
    assert_eq!(
        aegis_oracle_merkle_verify(msg.as_ptr(), out.as_ptr(), std::ptr::null(), u32::MAX),
        ERR_INVALID_ARG
    );
    // Proof capacity arithmetic and step bounds.
    let single = leaf_bytes(7, 1, 2, 3);
    let mut sroot = [0u8; 32];
    assert_eq!(
        aegis_oracle_merkle_root(single.as_ptr(), 1, sroot.as_mut_ptr()),
        0
    );
    assert_eq!(
        aegis_oracle_merkle_proof(
            single.as_ptr(),
            1,
            7,
            std::ptr::null_mut(),
            u32::MAX
        ),
        0
    );
    // > 64 proof steps rejected
    let mut huge_proof = vec![0u8; 65 * 33];
    assert_eq!(
        aegis_oracle_merkle_verify(
            single.as_ptr(),
            sroot.as_ptr(),
            huge_proof.as_mut_ptr(),
            huge_proof.len() as u32
        ),
        ERR_INVALID_ARG
    );
    // Leaf count cap exactly at boundary accepted when pointer is null? No:
    // null pointer with valid capped count must be rejected as null pointer.
    assert_eq!(
        aegis_oracle_merkle_root(std::ptr::null(), MAX_ORACLE_LEAVES as u32, out.as_mut_ptr()),
        ERR_NULL_PTR
    );
}

#[test]
fn wots_sign_grinding_failure_is_zeroized_and_writes_no_signature() {
    let master = h32(0x11);
    let pk = h32(0x22);
    let active = active_leaves_bytes(&[0, 5, 1024, 3071]);
    let msg = hex32("b45ffd9685c44f20c241ad3e795691d7898c54542fa5b4e4eb5d3843a78bd07d");
    let mut sig = vec![0xAAu8; 4 + 136 * 32 + 12 * 32];
    let rc = aegis_wots_sign(
        master.as_ptr(),
        pk.as_ptr(),
        12,
        1,
        active.as_ptr(),
        4,
        5,
        1_766_260_000,
        msg.as_ptr(),
        10,
        sig.as_mut_ptr(),
        sig.len() as u32,
    );
    assert_eq!(rc, ERR_GRINDING_EXHAUSTED);
    // Output buffer untouched on error.
    assert!(sig.iter().all(|&b| b == 0xAA));
    // Null output pointer returns ERR_NULL_PTR after capacity validation passes.
    assert_eq!(
        aegis_wots_sign(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            active.as_ptr(),
            4,
            5,
            1_766_260_000,
            msg.as_ptr(),
            10,
            std::ptr::null_mut(),
            0
        ),
        ERR_NULL_PTR
    );
    // Tiny non-null capacity returns ERR_OUTPUT_TOO_SMALL before reading secrets.
    let mut tiny = [0u8; 8];
    assert_eq!(
        aegis_wots_sign(
            master.as_ptr(),
            pk.as_ptr(),
            12,
            1,
            active.as_ptr(),
            4,
            5,
            1_766_260_000,
            msg.as_ptr(),
            10,
            tiny.as_mut_ptr(),
            tiny.len() as u32
        ),
        ERR_OUTPUT_TOO_SMALL
    );
}
