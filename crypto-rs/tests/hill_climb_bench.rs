use std::collections::HashSet;
use std::time::Instant;

use aegis_pq::{
    chain_hash, compute_leaf_public_key, compute_msg_hash, derive_chain_sk, extract_digits,
    grind_counter_with_stats, leaf_slot_and_offset, verify_with_height, DeviceSlotTracker, Hash32,
    OracleMerkleTree, OraclePriceLeaf, PqError, XmssTree, WOTS_L, WOTS_TARGET_SUM,
};
use sha2::{Digest, Sha256};

const CORPUS_SIZE: usize = 100;
const PASSES: usize = 3;
const MAX_ATTEMPTS: u32 = 5_000_000;

fn h32(fill: u8) -> Hash32 {
    [fill; 32]
}

fn median_f64(vals: &mut [f64]) -> f64 {
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = vals.len();
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        (vals[n / 2 - 1] + vals[n / 2]) / 2.0
    }
}

fn percentile_f64(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn stats_summary(vals: &[f64]) -> (f64, f64, f64, f64, f64) {
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = s.iter().sum::<f64>() / s.len() as f64;
    let p50 = percentile_f64(&s, 0.50);
    let p95 = percentile_f64(&s, 0.95);
    let min = s[0];
    let max = s[s.len() - 1];
    (mean, p50, p95, min, max)
}

fn deterministic_msg(contract_hash: &Hash32, i: u32) -> Hash32 {
    let mut payload = [0u8; 32];
    let mut x = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_1234_5678;
    for chunk in payload.chunks_exact_mut(8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        chunk.copy_from_slice(&v.to_le_bytes());
    }
    compute_msg_hash(0, contract_hash, -239, i, 1766260000 + i, &payload)
}

fn sig_corpus_fingerprint(sigs: &[aegis_pq::WotsSignature]) -> Hash32 {
    let mut h = Sha256::new();
    for sig in sigs {
        h.update(sig.leaf_idx.to_be_bytes());
        h.update(sig.valid_until.to_be_bytes());
        h.update(sig.counter.to_be_bytes());
        for c in &sig.chains {
            h.update(c);
        }
        for a in &sig.auth_path {
            h.update(a);
        }
    }
    h.finalize().into()
}

#[test]
fn hill_climb_edge_cases() {
    let master_seed = h32(0x11);
    let pk_seed = h32(0x22);
    let contract_hash = h32(0x33);

    // 1. H=16 sparse tree at exact slot boundaries
    let boundary_leaves = [0u32, 16383u32, 16384u32, 65535u32];
    let tree16 =
        XmssTree::new_sparse(master_seed, pk_seed, 16, &boundary_leaves).expect("sparse H=16");
    for &leaf in &boundary_leaves {
        let msg = deterministic_msg(&contract_hash, leaf);
        let sig = tree16.sign(leaf, 1800000000, &msg).expect("sign H=16");
        assert_eq!(sig.auth_path.len(), 16);
        assert!(tree16.verify(&sig, &msg), "verify H=16 leaf {leaf}");
        // Verify slot mapping matches H=16 boundaries
        let (slot, off) = leaf_slot_and_offset(leaf, 16).unwrap();
        match leaf {
            0 => assert_eq!((slot, off), (0, 0)),
            16383 => assert_eq!((slot, off), (0, 16383)),
            16384 => assert_eq!((slot, off), (1, 0)),
            65535 => assert_eq!((slot, off), (3, 16383)),
            _ => unreachable!(),
        }
    }
    assert_eq!(tree16.auth_path(1), Err(PqError::LeafNotActive(1)));
    assert_eq!(tree16.auth_path(65536), Err(PqError::LeafOutOfRange(65536)));

    // 2. 4-slot sliding-window 10,000-op out-of-order replay/eviction stress test
    let mut tracker = DeviceSlotTracker::new(16).expect("tracker H=16");
    let mut used_sets: [HashSet<u16>; 4] = Default::default();
    let mut next_expected: [u16; 4] = [0; 4];
    let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let mut next_u64 = || {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let mut accepted_ops = 0usize;
    let mut rejected_ops = 0usize;
    for _ in 0..10_000 {
        let slot = (next_u64() & 3) as usize;
        let mode = next_u64() % 10;
        let cur_next = next_expected[slot];
        if cur_next >= 16300 {
            // Keep within slot range; test replay of old offset
            let off = (next_u64() % (cur_next as u64)) as u16;
            let leaf_idx = ((slot as u32) << 14) | (off as u32);
            let res = tracker.accept_leaf(leaf_idx);
            let should_ok =
                off >= cur_next || (cur_next - 1 - off < 64 && !used_sets[slot].contains(&off));
            assert_eq!(
                res.is_ok(),
                should_ok,
                "slot={slot} off={off} cur_next={cur_next}"
            );
            if should_ok {
                used_sets[slot].insert(off);
                accepted_ops += 1;
            } else {
                rejected_ops += 1;
            }
            continue;
        }
        let off: u16 = match mode {
            // Forward step by 0..=4
            0..=4 => cur_next + (next_u64() % 5) as u16,
            // Out-of-order within window (may be used or unused)
            5..=7 if cur_next > 0 => {
                let back = (next_u64() % 64) as u16;
                cur_next.saturating_sub(1 + back)
            }
            // Boundary / evicted replay (back = 63, 64, 65, or 0)
            8 if cur_next >= 65 => cur_next - 1 - (63 + (next_u64() % 3) as u16),
            // Large forward jump >= 64
            9 => cur_next + 64 + (next_u64() % 20) as u16,
            _ => cur_next,
        };
        if off >= 16384 {
            continue;
        }
        let leaf_idx = ((slot as u32) << 14) | (off as u32);
        let should_ok = if off >= cur_next {
            true
        } else {
            (cur_next - 1 - off < 64) && !used_sets[slot].contains(&off)
        };
        let res = tracker.accept_leaf(leaf_idx);
        assert_eq!(
            res.is_ok(),
            should_ok,
            "mismatch slot={slot} off={off} cur_next={cur_next} res={res:?}"
        );
        if should_ok {
            used_sets[slot].insert(off);
            if off >= cur_next {
                next_expected[slot] = off + 1;
            }
            accepted_ops += 1;
        } else {
            rejected_ops += 1;
        }
    }
    assert!(accepted_ops > 1000 && rejected_ops > 1000);

    // 3. Exact minimum-counter determinism verification
    let golden_msg = compute_msg_hash(0, &h32(0x33), -239, 5, 1766260000, &h32(0x44));
    let mut check_msgs = vec![("golden".to_string(), golden_msg, Some(49191u32))];
    for i in [0u32, 7, 42, 99] {
        check_msgs.push((
            format!("corpus_{i}"),
            deterministic_msg(&contract_hash, i),
            None,
        ));
    }
    for (label, msg, expected_c) in check_msgs {
        let (counter, digits, trials) =
            grind_counter_with_stats(&msg, MAX_ATTEMPTS).expect("grind");
        if let Some(exp) = expected_c {
            assert_eq!(counter, exp, "{label} expected counter");
        }
        assert_eq!(trials, counter + 1, "{label} trials must equal counter + 1");
        let (d_check, s_check) = extract_digits(&msg, counter);
        assert_eq!(s_check, WOTS_TARGET_SUM, "{label} sum at counter");
        assert_eq!(d_check, digits, "{label} digits at counter");
        // Brute-force verify NO smaller counter sums to WOTS_TARGET_SUM
        for c in 0..counter {
            let (_, s) = extract_digits(&msg, c);
            assert_ne!(
                s, WOTS_TARGET_SUM,
                "{label} found smaller valid counter {c} < {counter}"
            );
        }
    }

    // 4. Tampered signature / root / wrong-counter / exhausted grinding rejection
    let msg = deterministic_msg(&contract_hash, 0);
    let sig = tree16.sign(0, 1800000000, &msg).expect("sign 0");
    assert!(tree16.verify(&sig, &msg));

    let mut bad_chain = sig.clone();
    bad_chain.chains[0][0] ^= 1;
    assert!(!tree16.verify(&bad_chain, &msg));

    let mut bad_chain_last = sig.clone();
    bad_chain_last.chains[WOTS_L - 1][31] ^= 0x80;
    assert!(!tree16.verify(&bad_chain_last, &msg));

    let mut bad_auth = sig.clone();
    bad_auth.auth_path[0][0] ^= 1;
    assert!(!tree16.verify(&bad_auth, &msg));

    let mut bad_leaf = sig.clone();
    bad_leaf.leaf_idx = 1;
    assert!(!tree16.verify(&bad_leaf, &msg));

    let mut bad_trunc = sig.clone();
    bad_trunc.chains.pop();
    assert!(!tree16.verify(&bad_trunc, &msg));

    let mut bad_counter = sig.clone();
    bad_counter.counter = sig.counter.wrapping_add(1);
    let (_, bad_sum) = extract_digits(&msg, bad_counter.counter);
    if bad_sum != WOTS_TARGET_SUM {
        assert!(!tree16.verify(&bad_counter, &msg));
    }

    let mut bad_root = tree16.root();
    bad_root[0] ^= 1;
    assert!(!verify_with_height(&sig, &msg, &pk_seed, &bad_root, 16));

    assert_eq!(
        grind_counter_with_stats(&golden_msg, 100),
        Err(PqError::GrindingExhausted(100))
    );
}

#[test]
fn hill_climb_benchmark_suite() {
    let master_seed = h32(0x11);
    let pk_seed = h32(0x22);
    let contract_hash = h32(0x33);

    // Precompute 100 deterministic messages
    let msgs: Vec<Hash32> = (0..CORPUS_SIZE as u32)
        .map(|i| deterministic_msg(&contract_hash, i))
        .collect();

    // Full H=12 keygen benchmark (3 passes)
    let mut keygen_ms_passes = Vec::with_capacity(PASSES);
    let mut full_tree = None;
    for _ in 0..PASSES {
        let t0 = Instant::now();
        let tree = XmssTree::new(master_seed, pk_seed, 12).expect("full H=12 keygen");
        keygen_ms_passes.push(t0.elapsed().as_secs_f64() * 1000.0);
        full_tree = Some(tree);
    }
    let tree = full_tree.unwrap();
    let keygen_med = median_f64(&mut keygen_ms_passes.clone());

    // Warmup sign (not timed)
    let _ = tree.sign(0, 1766260000, &msgs[0]).expect("warmup sign");

    // Primary metric: 100-message H=12 sign latency, 3 passes
    let mut pass_means = Vec::with_capacity(PASSES);
    let mut pass_p50s = Vec::with_capacity(PASSES);
    let mut pass_p95s = Vec::with_capacity(PASSES);
    let mut pass_mins = Vec::with_capacity(PASSES);
    let mut pass_maxs = Vec::with_capacity(PASSES);
    let mut pass_totals = Vec::with_capacity(PASSES);
    let mut last_sigs = Vec::with_capacity(CORPUS_SIZE);
    let mut total_trials = 0u64;

    for pass in 0..PASSES {
        let mut lats = Vec::with_capacity(CORPUS_SIZE);
        let mut sigs = Vec::with_capacity(CORPUS_SIZE);
        let t_pass = Instant::now();
        for (i, msg) in msgs.iter().enumerate() {
            let t0 = Instant::now();
            let (sig, trials) = tree
                .sign_with_max_attempts(i as u32, 1766260000 + i as u32, msg, MAX_ATTEMPTS)
                .expect("sign");
            lats.push(t0.elapsed().as_secs_f64() * 1000.0);
            if pass == 0 {
                total_trials += trials as u64;
            }
            sigs.push(sig);
        }
        pass_totals.push(t_pass.elapsed().as_secs_f64() * 1000.0);
        let (mean, p50, p95, min, max) = stats_summary(&lats);
        pass_means.push(mean);
        pass_p50s.push(p50);
        pass_p95s.push(p95);
        pass_mins.push(min);
        pass_maxs.push(max);
        last_sigs = sigs;
    }

    // Verify all 100 sigs and compute deterministic corpus fingerprint
    let fp = sig_corpus_fingerprint(&last_sigs);

    // Phase breakdown profile across the 100 messages (1 pass)
    let mut auth_us = 0.0f64;
    let mut grind_us = 0.0f64;
    let mut chain_us = 0.0f64;
    for (i, msg) in msgs.iter().enumerate() {
        let t0 = Instant::now();
        let _auth = tree.auth_path(i as u32).unwrap();
        let t1 = Instant::now();
        let (_c, digits, _trials) = grind_counter_with_stats(msg, MAX_ATTEMPTS).unwrap();
        let t2 = Instant::now();
        let mut out = [[0u8; 32]; WOTS_L];
        for j in 0..WOTS_L {
            let sk = derive_chain_sk(&master_seed, &pk_seed, i as u32, j as u8);
            out[j] = chain_hash(&sk, &pk_seed, i as u32, j as u8, 0, digits[j]);
        }
        let t3 = Instant::now();
        std::hint::black_box(out);
        auth_us += t1.duration_since(t0).as_secs_f64() * 1e6;
        grind_us += t2.duration_since(t1).as_secs_f64() * 1e6;
        chain_us += t3.duration_since(t2).as_secs_f64() * 1e6;
    }
    let total_prof_us = auth_us + grind_us + chain_us;

    // Guardrail 1: verify mean latency (µs) over the 100 signatures (3 passes)
    let mut verify_us_passes = Vec::with_capacity(PASSES);
    for _ in 0..PASSES {
        let t0 = Instant::now();
        for (sig, msg) in last_sigs.iter().zip(msgs.iter()) {
            assert!(tree.verify(sig, msg));
        }
        verify_us_passes.push(t0.elapsed().as_secs_f64() * 1e6 / CORPUS_SIZE as f64);
    }
    let verify_med_us = median_f64(&mut verify_us_passes.clone());

    // Guardrail 2: compute_leaf_public_key mean latency (µs) over 100 leaves (3 passes)
    let mut leaf_pk_us_passes = Vec::with_capacity(PASSES);
    for _ in 0..PASSES {
        let t0 = Instant::now();
        for i in 0..CORPUS_SIZE as u32 {
            let pk = compute_leaf_public_key(&master_seed, &pk_seed, i);
            std::hint::black_box(pk);
        }
        leaf_pk_us_passes.push(t0.elapsed().as_secs_f64() * 1e6 / CORPUS_SIZE as f64);
    }
    let leaf_pk_med_us = median_f64(&mut leaf_pk_us_passes.clone());

    // Guardrail 3: OracleMerkleTree build + proof + verify latency (µs), 64 feeds, 50 reps x 3 passes
    let oracle_leaves: Vec<OraclePriceLeaf> = (0..64u16)
        .map(|id| OraclePriceLeaf {
            feed_id: id,
            price_wad: 5_000_000_000_000_000_000 + id as u128,
            sigma_wad: 10_000_000_000_000_000,
            sample_ts: 1766260000 + id as u32,
        })
        .collect();
    let oracle_reps = 50usize;
    let mut oracle_us_passes = Vec::with_capacity(PASSES);
    for _ in 0..PASSES {
        let t0 = Instant::now();
        for _ in 0..oracle_reps {
            let ot = OracleMerkleTree::new(&oracle_leaves).expect("oracle tree");
            let root = ot.root();
            for feed_id in 0..64u16 {
                let proof = ot.proof_for_feed(feed_id).expect("proof");
                assert!(OracleMerkleTree::verify_proof(&proof, &root));
            }
        }
        oracle_us_passes.push(t0.elapsed().as_secs_f64() * 1e6 / oracle_reps as f64);
    }
    let oracle_med_us = median_f64(&mut oracle_us_passes.clone());

    let sign_mean_med = median_f64(&mut pass_means.clone());
    let sign_p50_med = median_f64(&mut pass_p50s.clone());
    let sign_p95_med = median_f64(&mut pass_p95s.clone());
    let sign_min_med = median_f64(&mut pass_mins.clone());
    let sign_max_med = median_f64(&mut pass_maxs.clone());
    let mean_spread = pass_means.iter().cloned().fold(f64::NEG_INFINITY, f64::max)
        - pass_means.iter().cloned().fold(f64::INFINITY, f64::min);
    let p95_spread = pass_p95s.iter().cloned().fold(f64::NEG_INFINITY, f64::max)
        - pass_p95s.iter().cloned().fold(f64::INFINITY, f64::min);

    println!("\n=== HILL CLIMB BENCH (H=12, {CORPUS_SIZE} msgs, {PASSES} passes) ===");
    println!("CORPUS_FINGERPRINT : {}", hex::encode(fp));
    println!("FULL_H12_ROOT      : {}", hex::encode(tree.root()));
    println!(
        "MEAN_TRIALS        : {:.1} (total={total_trials})",
        total_trials as f64 / CORPUS_SIZE as f64
    );
    println!(
        "SIGN_MEAN_MS       : median={sign_mean_med:.4} spread={mean_spread:.4} passes={pass_means:.4?}"
    );
    println!("SIGN_P50_MS        : median={sign_p50_med:.4} passes={pass_p50s:.4?}");
    println!(
        "SIGN_P95_MS        : median={sign_p95_med:.4} spread={p95_spread:.4} passes={pass_p95s:.4?}"
    );
    println!(
        "SIGN_MIN_MAX_MS    : min={sign_min_med:.4} max={sign_max_med:.4} total_passes={pass_totals:.2?}"
    );
    println!(
        "PROFILE_PER_SIG    : auth={:.2}us ({:.2}%) | grind={:.2}us ({:.2}%) | chain={:.2}us ({:.2}%)",
        auth_us / CORPUS_SIZE as f64,
        100.0 * auth_us / total_prof_us,
        grind_us / CORPUS_SIZE as f64,
        100.0 * grind_us / total_prof_us,
        chain_us / CORPUS_SIZE as f64,
        100.0 * chain_us / total_prof_us,
    );
    println!("VERIFY_MEAN_US     : median={verify_med_us:.2} passes={verify_us_passes:.2?}");
    println!("LEAF_PK_MEAN_US    : median={leaf_pk_med_us:.2} passes={leaf_pk_us_passes:.2?}");
    println!("KEYGEN_H12_MS      : median={keygen_med:.2} passes={keygen_ms_passes:.2?}");
    println!("ORACLE_64_US       : median={oracle_med_us:.2} passes={oracle_us_passes:.2?}");
    println!("============================================================");
}
