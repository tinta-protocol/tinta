mod common;

use std::fs;
use std::process::Command;

use aegis_cli::{create_keystore_from_seeds, decrypt_master_seed, load_keystore, save_keystore};
use common::*;
use tempfile::tempdir;

const JS_SCRIPT: &str = r#"
import { webcrypto as crypto } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const [mode, ksPath, pass, seedHex, outPath] = process.argv.slice(2);
const hexToBytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const bytesToHex = (b) => Buffer.from(b).toString('hex');

function aadFor(ks) {
  const p = ks.public;
  const slots = p.slots.map((s) => {
    const bm = BigInt(s.bitmap).toString(16).padStart(16, '0');
    return `${s.slot}:${s.next_leaf}:0x${bm}`;
  }).join('|');
  return `aegis-pq-keystore:v${ks.version}:${p.scheme}:${p.root_hex.toLowerCase()}:${p.pk_seed_hex.toLowerCase()}:${p.height}:${slots}`;
}

const ks = JSON.parse(readFileSync(ksPath, 'utf8'));
const aadBytes = new TextEncoder().encode(aadFor(ks));
const passKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);

if (mode === 'decrypt') {
  const salt = hexToBytes(ks.crypto.salt_hex);
  const iv = hexToBytes(ks.crypto.iv_hex);
  const ct = hexToBytes(ks.crypto.ciphertext_hex);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ks.kdf_iterations, hash: 'SHA-256' },
    passKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt', 'encrypt']
  );
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes },
    key,
    ct
  );
  const got = bytesToHex(new Uint8Array(pt));
  if (got !== seedHex) {
    throw new Error(`plaintext mismatch: got ${got}, expected ${seedHex}`);
  }
  // Wrong passphrase must fail authentication
  const wrongKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ks.kdf_iterations, hash: 'SHA-256' },
    await crypto.subtle.importKey('raw', new TextEncoder().encode(pass + '-wrong'), 'PBKDF2', false, ['deriveKey']),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  let wrongFailed = false;
  try {
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aadBytes }, wrongKey, ct);
  } catch {
    wrongFailed = true;
  }
  if (!wrongFailed) throw new Error('wrong passphrase unexpectedly decrypted');
  console.log('WEBCRYPTO_DECRYPT_OK');
} else if (mode === 'encrypt') {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ks.kdf_iterations, hash: 'SHA-256' },
    passKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const pt = hexToBytes(seedHex);
  if (pt.length !== 32) throw new Error('seed must be 32 bytes');
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes },
    key,
    pt
  ));
  const aadHash = new Uint8Array(await crypto.subtle.digest('SHA-256', aadBytes));
  ks.crypto = {
    salt_hex: bytesToHex(salt),
    iv_hex: bytesToHex(iv),
    ciphertext_hex: bytesToHex(ct),
    aad_sha256_hex: bytesToHex(aadHash),
  };
  writeFileSync(outPath, JSON.stringify(ks, null, 2) + '\n');
  console.log('WEBCRYPTO_ENCRYPT_OK');
} else {
  throw new Error('unknown mode ' + mode);
}
"#;

#[test]
fn keystore_webcrypto_interoperability() {
    let dir = tempdir().unwrap();
    let script_path = dir.path().join("webcrypto_interop.mjs");
    write_file(&script_path, JS_SCRIPT);

    // Skip cleanly if Node.js is not installed on the test host.
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipping WebCrypto interop test: node not available");
        return;
    }

    let pass = "webcrypto-interop-pass";
    let master = [0x5au8; 32];
    let pk = [0xa5u8; 32];
    let ks_path = dir.path().join("rust-ks.json");
    let ks = create_keystore_from_seeds(&master, &pk, 2, pass.as_bytes()).unwrap();
    save_keystore(&ks_path, &ks).unwrap();

    // 1) WebCrypto decrypts a Rust-produced keystore (PBKDF2 310k + AES-256-GCM + AAD)
    let out = Command::new("node")
        .arg(&script_path)
        .args([
            "decrypt",
            ks_path.to_str().unwrap(),
            pass,
            &hex::encode(master),
            "-",
        ])
        .output()
        .expect("run node");
    assert!(
        out.status.success(),
        "WebCrypto decrypt failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("WEBCRYPTO_DECRYPT_OK"));

    // 2) WebCrypto encrypts a fresh keystore that Rust decrypts successfully
    let node_ks_path = dir.path().join("webcrypto-ks.json");
    let out = Command::new("node")
        .arg(&script_path)
        .args([
            "encrypt",
            ks_path.to_str().unwrap(),
            pass,
            &hex::encode(master),
            node_ks_path.to_str().unwrap(),
        ])
        .output()
        .expect("run node");
    assert!(
        out.status.success(),
        "WebCrypto encrypt failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("WEBCRYPTO_ENCRYPT_OK"));
    let webcrypto_ks = fs::read_to_string(&node_ks_path).unwrap();
    assert!(webcrypto_ks.contains("salt_hex"));
    let parsed = load_keystore(&node_ks_path).expect("Rust loads WebCrypto keystore");
    assert_ne!(parsed.crypto.salt_hex, ks.crypto.salt_hex);
    assert_ne!(parsed.crypto.iv_hex, ks.crypto.iv_hex);
    assert_ne!(parsed.crypto.ciphertext_hex, ks.crypto.ciphertext_hex);
    let decrypted = decrypt_master_seed(&parsed, pass.as_bytes()).expect("Rust decrypts WebCrypto keystore");
    assert_eq!(decrypted.expose(), &master);
    // Wrong passphrase on WebCrypto-produced keystore rejected by Rust
    assert!(decrypt_master_seed(&parsed, b"wrong").is_err());
}
