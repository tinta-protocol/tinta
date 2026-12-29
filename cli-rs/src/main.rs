//! `aegis-cli`: air-gapped post-quantum keystore, ceremony, signer, verifier,
//! rotation checker, and Oracle Epoch Merkle CLI for Aegis TON-PQ.

use std::collections::BTreeMap;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aegis_cli::cosign::{
    self, BasechainAddress, OracleEpochCosignature, DEFAULT_NETWORK_ID,
    DEFAULT_VALID_UNTIL_SEC, MAX_VALID_UNTIL_SEC, OP_ORACLE_UPDATE_EPOCH,
};
use aegis_cli::{
    build_attestation, build_oracle_tree, combine_attestations, inspect_keystore, keygen,
    load_feeds_file, load_keystore_public, load_oracle_tree_file, load_passphrase_file,
    normalize_role, parse_hash32, parse_strict_json_value, preflight_output_path,
    read_stdin_text_limited, read_utf8_file_limited, rotate_check, save_keystore, sign_and_commit,
    sign_with_message_fields, validate_passphrase, validate_valid_until_future, verify_oracle_tree,
    verify_signature_json, verify_signature_json_with_fields, write_bytes_atomic, zeroize_bytes,
    CliError, FeedInput, MessageFields, SecretVec, SignatureJson, DEFAULT_HEIGHT,
    DEFAULT_ROTATION_THRESHOLD_PERCENT, KEYSTORE_FORMAT, KEYSTORE_VERSION, MAX_HEIGHT,
    MAX_JSON_INPUT_BYTES, MAX_PASSPHRASE_BYTES, MIN_HEIGHT, SCHEME, SLOT_COUNT,
};
use serde::Serialize;

const USAGE: &str = r#"aegis-cli — Air-Gapped PQ Keystore, Ceremony & Signer CLI (Aegis TON-PQ)

USAGE:
  aegis-cli keygen --out <keystore.json> [--height <2..=16, default 12>] [passphrase opts]
  aegis-cli ceremony init-signer --signer-id <id> --role <oracle|guardian>
                                 (--keystore <keystore.json> | --root <hex> --pk-seed <hex> --height <h>)
                                 [--out <attestation.json>]
  aegis-cli ceremony combine --attestations <a.json,b.json,...> --threshold <k>
                             [--role <oracle|guardian>] [--out <manifest.json>]
                             (also accepts repeated --attestation <file> or positional files)
  aegis-cli sign --keystore <keystore.json> (--slot <0..=3> | --leaf <u32>) [--out <sig.json>]
                 (--msg-hash <hex> | --contract-addr <hex> [--network-id <i32>]
                  --payload-hash <hex> [--workchain <i8>])
                 --valid-until <u32 future unix timestamp> [passphrase opts]
  aegis-cli verify --signature <sig.json|-> [--keystore <keystore.json> |
                   --root <hex> --pk-seed <hex> --height <h>]
                   [--msg-hash <hex> | --contract-addr <hex> --network-id <i32>
                    --valid-until <u32> --payload-hash <hex> [--workchain <i8>]]
  aegis-cli inspect --keystore <keystore.json>
  aegis-cli rotate-check --keystore <keystore.json> [--threshold <percent, default 10>]
  aegis-cli oracle-merkle build --input <feeds.json> [--epoch-id <u64>] [--epoch-ts <u32>]
                                [--out <tree.json>]
  aegis-cli oracle-merkle verify --proofs <tree.json> [--input <feeds.json>]
                                 [--feed-id <u16>] [--root <hex>]
  aegis-cli sign-incident --incident <incident.json> --keystore <keystore.json>
                          --guardian-addr <0:...> [--network-id -239] [--slot 0]
                          [--valid-until-sec 600] [--out <sig.json>] [passphrase opts]
  aegis-cli combine-pause-sigs --incident <incident.json> --sigs <p1,p2,...>
                               --threshold <k> --guardian-addr <0:...>
                               [--network-id -239] [--out <quorum.json>]
  aegis-cli sign-oracle-epoch --epoch-id <u64> --epoch-ts <u32> --root-hex <64hex>
                              --oracle-addr <0:...> [--inline-pools <addr1,addr2,...>]
                              [--bundle <checkpoint-or-bundle.json>] [--network-id -239]
                              --keystore <keystore.json> [--slot 0]
                              [--valid-until-sec 600] [--out <oracle-sig.json>]
                              [passphrase opts]

PASSPHRASE OPTIONS (keygen, sign, sign-incident, sign-oracle-epoch):
  --passphrase-file <path>   Read passphrase from file (trailing newline stripped)
  --passphrase-env <VAR>     Read passphrase from environment variable VAR
  --passphrase-stdin         Read passphrase from stdin (prompts on TTY)
  If none is given, AEGIS_PASSPHRASE is used when set, otherwise stdin is read.

EXIT CODES:
  0  success (verify: signature valid; rotate-check: no rotation needed)
  1  error / verification failed
  2  rotate-check: rotation needed
"#;

// ============================================================================
// Minimal flag parser (all options take a value except --passphrase-stdin)
// ============================================================================

const BOOLEAN_FLAGS: &[&str] = &["passphrase-stdin", "help", "version"];
const PASS_FLAGS: &[&str] = &["passphrase-file", "passphrase-env", "passphrase-stdin"];

#[derive(Default)]
struct Parsed {
    values: BTreeMap<String, Vec<String>>,
    positionals: Vec<String>,
}

impl Parsed {
    fn parse(args: &[String]) -> Result<Self, CliError> {
        let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut positionals = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if let Some(rest) = arg.strip_prefix("--") {
                if rest.is_empty() {
                    return Err(CliError::invalid("unexpected '--'"));
                }
                if let Some((key, value)) = rest.split_once('=') {
                    if key.is_empty() {
                        return Err(CliError::invalid(format!("malformed option {arg:?}")));
                    }
                    values
                        .entry(key.to_string())
                        .or_default()
                        .push(value.to_string());
                    i += 1;
                } else if BOOLEAN_FLAGS.contains(&rest) {
                    values
                        .entry(rest.to_string())
                        .or_default()
                        .push("true".to_string());
                    i += 1;
                } else {
                    if i + 1 >= args.len() {
                        return Err(CliError::invalid(format!(
                            "missing value for --{rest}"
                        )));
                    }
                    values
                        .entry(rest.to_string())
                        .or_default()
                        .push(args[i + 1].clone());
                    i += 2;
                }
            } else {
                positionals.push(arg.clone());
                i += 1;
            }
        }
        Ok(Self {
            values,
            positionals,
        })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .and_then(|v| v.last())
            .map(|s| s.as_str())
    }

    fn get_all(&self, key: &str) -> Vec<String> {
        self.values.get(key).cloned().unwrap_or_default()
    }

    fn has(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    fn require(&self, key: &str) -> Result<&str, CliError> {
        self.get(key)
            .ok_or_else(|| CliError::invalid(format!("missing required --{key}")))
    }

    fn reject_unknown(&self, allowed: &[&str]) -> Result<(), CliError> {
        for key in self.values.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(CliError::invalid(format!("unknown option --{key}")));
            }
        }
        self.reject_conflicting_values()
    }

    fn reject_conflicting_values(&self) -> Result<(), CliError> {
        const MULTI_VALUE_FLAGS: &[&str] = &["attestations", "attestation", "sigs"];
        for (key, values) in &self.values {
            if values.len() < 2 || MULTI_VALUE_FLAGS.contains(&key.as_str()) {
                continue;
            }
            let first = &values[0];
            if values.iter().any(|v| v != first) {
                return Err(CliError::invalid(format!(
                    "conflicting repeated values for --{key}"
                )));
            }
        }
        Ok(())
    }
}

fn reject_conflicting_aliases(
    p: &Parsed,
    alias_pairs: &[(&str, &str)],
) -> Result<(), CliError> {
    for (first, second) in alias_pairs {
        if let (Some(a), Some(b)) = (p.get(first), p.get(second)) {
            if a != b {
                return Err(CliError::invalid(format!(
                    "--{first} and --{second} were both supplied with different values"
                )));
            }
        }
    }
    Ok(())
}

fn allowed_with_pass(base: &[&'static str]) -> Vec<&'static str> {
    let mut v = base.to_vec();
    v.extend_from_slice(PASS_FLAGS);
    v
}

fn parse_u8(v: &str, name: &str) -> Result<u8, CliError> {
    v.parse::<u8>()
        .map_err(|_| CliError::invalid(format!("{name} must be an unsigned 8-bit integer, got {v:?}")))
}
fn parse_u16(v: &str, name: &str) -> Result<u16, CliError> {
    v.parse::<u16>()
        .map_err(|_| CliError::invalid(format!("{name} must be an unsigned 16-bit integer, got {v:?}")))
}
fn parse_u32(v: &str, name: &str) -> Result<u32, CliError> {
    v.parse::<u32>()
        .map_err(|_| CliError::invalid(format!("{name} must be an unsigned 32-bit integer, got {v:?}")))
}
fn parse_u64(v: &str, name: &str) -> Result<u64, CliError> {
    v.parse::<u64>()
        .map_err(|_| CliError::invalid(format!("{name} must be an unsigned 64-bit integer, got {v:?}")))
}
fn parse_i8(v: &str, name: &str) -> Result<i8, CliError> {
    v.parse::<i8>()
        .map_err(|_| CliError::invalid(format!("{name} must be a signed 8-bit integer, got {v:?}")))
}
fn parse_i32(v: &str, name: &str) -> Result<i32, CliError> {
    v.parse::<i32>()
        .map_err(|_| CliError::invalid(format!("{name} must be a signed 32-bit integer, got {v:?}")))
}
fn parse_f64(v: &str, name: &str) -> Result<f64, CliError> {
    v.parse::<f64>()
        .map_err(|_| CliError::invalid(format!("{name} must be a number, got {v:?}")))
}

// ============================================================================
// Passphrase input (volatile-zeroized buffers only)
// ============================================================================

struct PassphraseOpts {
    file: Option<String>,
    env: Option<String>,
    stdin: bool,
}

fn parse_passphrase_opts(p: &Parsed) -> Result<PassphraseOpts, CliError> {
    let file = p.get("passphrase-file").map(str::to_string);
    let env = p.get("passphrase-env").map(str::to_string);
    let stdin = match p.get("passphrase-stdin") {
        None => false,
        Some("true") | Some("1") => true,
        Some("false") | Some("0") => false,
        Some(_) => {
            return Err(CliError::invalid(
                "--passphrase-stdin must be boolean (true/false/1/0)",
            ))
        }
    };
    let selected = file.is_some() as u8 + env.is_some() as u8 + stdin as u8;
    if selected > 1 {
        return Err(CliError::invalid(
            "choose only one of --passphrase-file, --passphrase-env, --passphrase-stdin",
        ));
    }
    Ok(PassphraseOpts { file, env, stdin })
}

fn trim_trailing_newline(bytes: &mut Vec<u8>) {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
}

fn finish_passphrase(mut bytes: Vec<u8>) -> Result<SecretVec, CliError> {
    match validate_passphrase(&bytes) {
        Ok(()) => Ok(SecretVec::new(bytes)),
        Err(e) => {
            zeroize_bytes(&mut bytes);
            Err(e)
        }
    }
}

fn read_passphrase(p: &Parsed) -> Result<SecretVec, CliError> {
    let opts = parse_passphrase_opts(p)?;
    if let Some(file) = opts.file {
        return finish_passphrase(load_passphrase_file(Path::new(&file))?.as_bytes().to_vec());
    }
    let bytes = if let Some(var) = opts.env {
        let val = std::env::var(&var)
            .map_err(|_| CliError::invalid(format!("environment variable {var} is not set")))?;
        std::env::remove_var(&var);
        val.into_bytes()
    } else if opts.stdin {
        read_passphrase_from_stdin()?
    } else if let Ok(val) = std::env::var("AEGIS_PASSPHRASE") {
        std::env::remove_var("AEGIS_PASSPHRASE");
        val.into_bytes()
    } else {
        read_passphrase_from_stdin()?
    };
    finish_passphrase(bytes)
}

fn read_passphrase_from_stdin() -> Result<Vec<u8>, CliError> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        eprint!("Enter passphrase: ");
        io::stderr().flush().ok();
    }
    let mut bytes = Vec::new();
    {
        let locked = stdin.lock();
        let mut reader = locked.take(MAX_PASSPHRASE_BYTES as u64 + 2);
        reader
            .read_until(b'\n', &mut bytes)
            .map_err(|e| {
                zeroize_bytes(&mut bytes);
                CliError::invalid(format!("failed to read passphrase from stdin: {e}"))
            })?;
    }
    if bytes.len() > MAX_PASSPHRASE_BYTES + 2
        || (!bytes.ends_with(b"\n") && bytes.len() > MAX_PASSPHRASE_BYTES)
    {
        zeroize_bytes(&mut bytes);
        return Err(CliError::invalid(format!(
            "passphrase exceeds max size {MAX_PASSPHRASE_BYTES} bytes"
        )));
    }
    trim_trailing_newline(&mut bytes);
    if bytes.len() > MAX_PASSPHRASE_BYTES {
        zeroize_bytes(&mut bytes);
        return Err(CliError::invalid(format!(
            "passphrase exceeds max size {MAX_PASSPHRASE_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

// ============================================================================
// Output helpers
// ============================================================================

fn write_stdout_line(line: &str) -> Result<(), CliError> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    writeln!(handle, "{line}")
        .map_err(|e| CliError::Io(io::Error::new(e.kind(), format!("failed to write stdout: {e}"))))?;
    handle
        .flush()
        .map_err(|e| CliError::Io(io::Error::new(e.kind(), format!("failed to flush stdout: {e}"))))?;
    Ok(())
}

fn print_json<T: Serialize>(value: &T) -> Result<(), CliError> {
    let s = serde_json::to_string_pretty(value)?;
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    writeln!(handle, "{s}")
        .map_err(|e| CliError::Io(io::Error::new(e.kind(), format!("failed to write stdout: {e}"))))?;
    handle
        .flush()
        .map_err(|e| CliError::Io(io::Error::new(e.kind(), format!("failed to flush stdout: {e}"))))?;
    Ok(())
}

fn preflight_optional_out(
    p: &Parsed,
    inputs: &[&Path],
) -> Result<(), CliError> {
    if let Some(out) = p.get("out") {
        preflight_output_path(Path::new(out), inputs)?;
    }
    Ok(())
}

fn maybe_write_out(path: Option<&str>, value: &impl Serialize) -> Result<(), CliError> {
    if let Some(p) = path {
        let mut s = serde_json::to_string_pretty(value)?;
        s.push('\n');
        write_bytes_atomic(Path::new(p), s.as_bytes(), 0o600)?;
    }
    Ok(())
}

// ============================================================================
// keygen
// ============================================================================

#[derive(Debug, Serialize)]
struct SlotRange {
    slot: u8,
    first_leaf: u32,
    last_leaf: u32,
    capacity: u32,
}

#[derive(Debug, Serialize)]
struct KeygenOutput {
    keystore: String,
    format: String,
    version: u32,
    scheme: String,
    root_hex: String,
    pk_seed_hex: String,
    height: u8,
    leaf_count: u32,
    slot_capacity: u32,
    fingerprint_sha256: String,
    slots: Vec<SlotRange>,
}

fn cmd_keygen(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&allowed_with_pass(&["out", "height"]))?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let out = p.require("out")?.to_string();
    let height = match p.get("height") {
        Some(h) => parse_u8(h, "--height")?,
        None => DEFAULT_HEIGHT,
    };
    if !(MIN_HEIGHT..=MAX_HEIGHT).contains(&height) {
        return Err(CliError::invalid(format!(
            "--height must be in {MIN_HEIGHT}..={MAX_HEIGHT}, got {height}"
        )));
    }
    let out_path = PathBuf::from(&out);
    let mut input_paths: Vec<&Path> = Vec::new();
    if let Some(pass_file) = p.get("passphrase-file") {
        input_paths.push(Path::new(pass_file));
    }
    preflight_output_path(&out_path, &input_paths)?;
    let passphrase = read_passphrase(&p)?;
    let generated = keygen(height, passphrase.as_bytes())?;
    drop(passphrase);
    save_keystore(&out_path, &generated.keystore)?;
    let public = &generated.keystore.public;
    let capacity = public.slot_capacity;
    let slots = public
        .slots
        .iter()
        .map(|s| {
            let first_leaf = s.slot as u32 * capacity;
            SlotRange {
                slot: s.slot,
                first_leaf,
                last_leaf: first_leaf + capacity - 1,
                capacity,
            }
        })
        .collect();
    let output = KeygenOutput {
        keystore: out,
        format: KEYSTORE_FORMAT.to_string(),
        version: KEYSTORE_VERSION,
        scheme: SCHEME.to_string(),
        root_hex: hex::encode(generated.root),
        pk_seed_hex: public.pk_seed_hex.clone(),
        height: public.height,
        leaf_count: public.leaf_count,
        slot_capacity: capacity,
        fingerprint_sha256: generated.fingerprint_sha256.clone(),
        slots,
    };
    print_json(&output)
}

// ============================================================================
// ceremony
// ============================================================================

fn cmd_ceremony(args: &[String]) -> Result<(), CliError> {
    if args.is_empty() {
        return Err(CliError::invalid(
            "ceremony requires a subcommand: init-signer | combine",
        ));
    }
    match args[0].as_str() {
        "init-signer" => cmd_ceremony_init_signer(&args[1..]),
        "combine" => cmd_ceremony_combine(&args[1..]),
        other => Err(CliError::invalid(format!(
            "unknown ceremony subcommand {other:?}; expected init-signer or combine"
        ))),
    }
}

fn cmd_ceremony_init_signer(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&[
        "signer-id",
        "role",
        "keystore",
        "root",
        "pk-seed",
        "height",
        "out",
    ])?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let signer_id = p.require("signer-id")?;
    let role = normalize_role(p.require("role")?)?;
    let mut input_paths: Vec<&Path> = Vec::new();
    if let Some(ks_path) = p.get("keystore") {
        input_paths.push(Path::new(ks_path));
    }
    preflight_optional_out(&p, &input_paths)?;
    let (root, pk_seed, height) = if let Some(ks_path) = p.get("keystore") {
        // Public-only export: never decrypts master_seed, never needs a passphrase.
        let public = load_keystore_public(Path::new(ks_path))?;
        let root = parse_hash32(&public.root_hex, "keystore.public.root_hex")?;
        let pk_seed = parse_hash32(&public.pk_seed_hex, "keystore.public.pk_seed_hex")?;
        if let Some(r) = p.get("root") {
            if parse_hash32(r, "--root")? != root {
                return Err(CliError::invalid(
                    "--root does not match the keystore public root",
                ));
            }
        }
        if let Some(s) = p.get("pk-seed") {
            if parse_hash32(s, "--pk-seed")? != pk_seed {
                return Err(CliError::invalid(
                    "--pk-seed does not match the keystore public pk_seed",
                ));
            }
        }
        if let Some(h) = p.get("height") {
            if parse_u8(h, "--height")? != public.height {
                return Err(CliError::invalid(
                    "--height does not match the keystore height",
                ));
            }
        }
        (root, pk_seed, public.height)
    } else {
        let root = parse_hash32(p.require("root")?, "--root")?;
        let pk_seed = parse_hash32(p.require("pk-seed")?, "--pk-seed")?;
        let height = parse_u8(p.require("height")?, "--height")?;
        (root, pk_seed, height)
    };
    let att = build_attestation(signer_id, &role, &root, &pk_seed, height)?;
    maybe_write_out(p.get("out"), &att)?;
    print_json(&att)
}

fn cmd_ceremony_combine(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&["attestations", "attestation", "threshold", "k", "role", "out"])?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for list in p.get_all("attestations") {
        for item in list.split(',') {
            let t = item.trim();
            if !t.is_empty() {
                paths.push(PathBuf::from(t));
            }
        }
    }
    for one in p.get_all("attestation") {
        let t = one.trim();
        if !t.is_empty() {
            paths.push(PathBuf::from(t));
        }
    }
    for pos in &p.positionals {
        let t = pos.trim();
        if !t.is_empty() {
            paths.push(PathBuf::from(t));
        }
    }
    reject_conflicting_aliases(&p, &[("threshold", "k")])?;
    let threshold_raw = match (p.get("threshold"), p.get("k")) {
        (Some(a), Some(b)) if a != b => {
            return Err(CliError::invalid(
                "--threshold and --k were both supplied with different values",
            ))
        }
        (Some(a), _) => a,
        (_, Some(b)) => b,
        _ => return Err(CliError::invalid("missing required --threshold")),
    };
    let threshold = parse_u32(threshold_raw, "--threshold")?;
    let input_refs: Vec<&Path> = paths.iter().map(|path| path.as_path()).collect();
    preflight_optional_out(&p, &input_refs)?;
    let manifest = combine_attestations(&paths, threshold, p.get("role"))?;
    maybe_write_out(p.get("out"), &manifest)?;
    print_json(&manifest)
}

// ============================================================================
// sign
// ============================================================================

fn collect_msg_fields(p: &Parsed) -> Result<MessageFields, CliError> {
    let contract_raw = p
        .get("contract-addr")
        .or_else(|| p.get("contract"))
        .ok_or_else(|| CliError::invalid("missing required --contract-addr"))?;
    let contract_addr = parse_hash32(contract_raw, "--contract-addr")?;
    let payload_hash = parse_hash32(p.require("payload-hash")?, "--payload-hash")?;
    let valid_until = parse_u32(p.require("valid-until")?, "--valid-until")?;
    let workchain = match p.get("workchain") {
        Some(w) => parse_i8(w, "--workchain")?,
        None => 0,
    };
    let network_id = match p.get("network-id") {
        Some(n) => parse_i32(n, "--network-id")?,
        None => -239,
    };
    Ok(MessageFields {
        workchain,
        contract_addr,
        network_id,
        valid_until,
        payload_hash,
    })
}

fn cmd_sign(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&allowed_with_pass(&[
        "keystore",
        "slot",
        "leaf",
        "msg-hash",
        "workchain",
        "contract-addr",
        "contract",
        "network-id",
        "valid-until",
        "payload-hash",
        "out",
    ]))?;
    reject_conflicting_aliases(&p, &[("contract-addr", "contract")])?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let keystore_path = PathBuf::from(p.require("keystore")?);
    let slot = match p.get("slot") {
        Some(s) => {
            let v = parse_u8(s, "--slot")?;
            if v as usize >= SLOT_COUNT {
                return Err(CliError::invalid(format!(
                    "--slot must be in 0..={}, got {v}",
                    SLOT_COUNT - 1
                )));
            }
            Some(v)
        }
        None => None,
    };
    let leaf = match p.get("leaf") {
        Some(l) => Some(parse_u32(l, "--leaf")?),
        None => None,
    };
    if slot.is_none() && leaf.is_none() {
        return Err(CliError::invalid(
            "either --slot <0..=3> or --leaf <index> is required",
        ));
    }
    enum SignMode {
        Prehashed {
            valid_until: u32,
            msg_hash: [u8; 32],
        },
        Fields(MessageFields),
    }
    let mode = if let Some(msg_hash_hex) = p.get("msg-hash") {
        if p.has("contract-addr")
            || p.has("contract")
            || p.has("payload-hash")
            || p.has("workchain")
            || p.has("network-id")
        {
            return Err(CliError::invalid(
                "--msg-hash cannot be combined with --contract-addr/--payload-hash/--workchain/--network-id",
            ));
        }
        let msg_hash = parse_hash32(msg_hash_hex, "--msg-hash")?;
        let valid_until_raw = p.get("valid-until").ok_or_else(|| {
            CliError::invalid(
                "--msg-hash requires an explicit future --valid-until <u32> Unix timestamp",
            )
        })?;
        let valid_until = parse_u32(valid_until_raw, "--valid-until")?;
        validate_valid_until_future(valid_until)?;
        SignMode::Prehashed {
            valid_until,
            msg_hash,
        }
    } else {
        let fields = collect_msg_fields(&p)?;
        validate_valid_until_future(fields.valid_until)?;
        SignMode::Fields(fields)
    };
    let mut input_paths: Vec<&Path> = vec![keystore_path.as_path()];
    if let Some(pass_file) = p.get("passphrase-file") {
        input_paths.push(Path::new(pass_file));
    }
    preflight_optional_out(&p, &input_paths)?;
    let passphrase = read_passphrase(&p)?;
    let output = match &mode {
        SignMode::Prehashed {
            valid_until,
            msg_hash,
        } => sign_and_commit(
            &keystore_path,
            slot,
            leaf,
            passphrase.as_bytes(),
            *valid_until,
            msg_hash,
        )?,
        SignMode::Fields(fields) => {
            sign_with_message_fields(&keystore_path, slot, leaf, passphrase.as_bytes(), fields)?
        }
    };
    drop(passphrase);
    maybe_write_out(p.get("out"), &output.signature)?;
    print_json(&output.signature)
}

// ============================================================================
// verify
// ============================================================================

fn read_signature_json(path: &str) -> Result<SignatureJson, CliError> {
    let text = if path == "-" {
        read_stdin_text_limited(MAX_JSON_INPUT_BYTES)?
    } else {
        read_utf8_file_limited(Path::new(path), MAX_JSON_INPUT_BYTES)?
    };
    let value = parse_strict_json_value(&text, "signature")?;
    Ok(serde_json::from_value(value)?)
}

fn cmd_verify(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&[
        "signature",
        "keystore",
        "root",
        "pk-seed",
        "height",
        "msg-hash",
        "workchain",
        "contract-addr",
        "contract",
        "network-id",
        "valid-until",
        "payload-hash",
    ])?;
    reject_conflicting_aliases(&p, &[("contract-addr", "contract")])?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let sig_path = p.require("signature")?;
    let sig_json = read_signature_json(sig_path)?;

    let mut root: Option<[u8; 32]> = None;
    let mut pk_seed: Option<[u8; 32]> = None;
    let mut height: Option<u8> = None;
    if let Some(ks_path) = p.get("keystore") {
        let public = load_keystore_public(Path::new(ks_path))?;
        root = Some(parse_hash32(&public.root_hex, "keystore.public.root_hex")?);
        pk_seed = Some(parse_hash32(&public.pk_seed_hex, "keystore.public.pk_seed_hex")?);
        height = Some(public.height);
    }
    if let Some(r) = p.get("root") {
        let parsed = parse_hash32(r, "--root")?;
        if let Some(existing) = root {
            if existing != parsed {
                return Err(CliError::invalid(
                    "--root does not match the keystore public root",
                ));
            }
        }
        root = Some(parsed);
    }
    if let Some(s) = p.get("pk-seed") {
        let parsed = parse_hash32(s, "--pk-seed")?;
        if let Some(existing) = pk_seed {
            if existing != parsed {
                return Err(CliError::invalid(
                    "--pk-seed does not match the keystore public pk_seed",
                ));
            }
        }
        pk_seed = Some(parsed);
    }
    if let Some(h) = p.get("height") {
        let parsed = parse_u8(h, "--height")?;
        if let Some(existing) = height {
            if existing != parsed {
                return Err(CliError::invalid(
                    "--height does not match the keystore height",
                ));
            }
        }
        height = Some(parsed);
    }
    let root = root.ok_or_else(|| {
        CliError::invalid("public parameters required: --keystore or --root/--pk-seed/--height")
    })?;
    let pk_seed = pk_seed.ok_or_else(|| {
        CliError::invalid("public parameters required: --keystore or --root/--pk-seed/--height")
    })?;
    let height = height.ok_or_else(|| {
        CliError::invalid("public parameters required: --keystore or --root/--pk-seed/--height")
    })?;

    enum VerifyMode {
        Embedded,
        Prehashed([u8; 32]),
        Fields(MessageFields),
    }
    let mode = if let Some(mh) = p.get("msg-hash") {
        if p.has("contract-addr")
            || p.has("contract")
            || p.has("payload-hash")
            || p.has("workchain")
            || p.has("network-id")
            || p.has("valid-until")
        {
            return Err(CliError::invalid(
                "--msg-hash cannot be combined with message field options",
            ));
        }
        VerifyMode::Prehashed(parse_hash32(mh, "--msg-hash")?)
    } else if p.has("contract-addr")
        || p.has("contract")
        || p.has("payload-hash")
        || p.has("valid-until")
        || p.has("workchain")
        || p.has("network-id")
    {
        VerifyMode::Fields(collect_msg_fields(&p)?)
    } else {
        VerifyMode::Embedded
    };

    let outcome = match &mode {
        VerifyMode::Embedded => verify_signature_json(&sig_json, &root, &pk_seed, height, None)?,
        VerifyMode::Prehashed(hash) => {
            verify_signature_json(&sig_json, &root, &pk_seed, height, Some(hash))?
        }
        VerifyMode::Fields(fields) => {
            verify_signature_json_with_fields(&sig_json, &root, &pk_seed, height, fields)?
        }
    };
    print_json(&outcome)?;
    if outcome.valid {
        Ok(())
    } else {
        let _ = io::stdout().flush();
        std::process::exit(1);
    }
}

// ============================================================================
// inspect / rotate-check
// ============================================================================

fn cmd_inspect(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&["keystore"])?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let path = PathBuf::from(p.require("keystore")?);
    let out = inspect_keystore(&path)?;
    print_json(&out)
}

fn cmd_rotate_check(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&["keystore", "threshold"])?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let path = PathBuf::from(p.require("keystore")?);
    let threshold = match p.get("threshold") {
        Some(t) => parse_f64(t, "--threshold")?,
        None => DEFAULT_ROTATION_THRESHOLD_PERCENT,
    };
    let out = rotate_check(&path, threshold)?;
    let needed = out.rotation_needed;
    print_json(&out)?;
    if needed {
        let _ = io::stdout().flush();
        std::process::exit(2);
    }
    Ok(())
}

// ============================================================================
// oracle-merkle
// ============================================================================

fn cmd_oracle_merkle(args: &[String]) -> Result<(), CliError> {
    if args.is_empty() {
        return Err(CliError::invalid(
            "oracle-merkle requires a subcommand: build | verify",
        ));
    }
    match args[0].as_str() {
        "build" => cmd_oracle_build(&args[1..]),
        "verify" => cmd_oracle_verify(&args[1..]),
        other => Err(CliError::invalid(format!(
            "unknown oracle-merkle subcommand {other:?}; expected build or verify"
        ))),
    }
}

fn cmd_oracle_build(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&["input", "epoch-id", "epoch-ts", "out"])?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let input = p.require("input")?;
    let input_path = Path::new(input);
    preflight_optional_out(&p, &[input_path])?;
    let feeds: Vec<FeedInput> = load_feeds_file(input_path)?;
    let epoch_id = match p.get("epoch-id") {
        Some(v) => parse_u64(v, "--epoch-id")?,
        None => 0,
    };
    let epoch_ts = match p.get("epoch-ts") {
        Some(v) => parse_u32(v, "--epoch-ts")?,
        None => 0,
    };
    let out = build_oracle_tree(&feeds, epoch_id, epoch_ts)?;
    maybe_write_out(p.get("out"), &out)?;
    print_json(&out)
}

fn cmd_oracle_verify(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&["proofs", "tree", "input", "feed-id", "root"])?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    reject_conflicting_aliases(&p, &[("proofs", "tree")])?;
    let tree_path = p
        .get("proofs")
        .or_else(|| p.get("tree"))
        .ok_or_else(|| CliError::invalid("missing required --proofs <tree.json>"))?;
    let tree = load_oracle_tree_file(Path::new(tree_path))?;
    let feeds = match p.get("input") {
        Some(path) => Some(load_feeds_file(Path::new(path))?),
        None => None,
    };
    let root_override = match p.get("root") {
        Some(r) => Some(parse_hash32(r, "--root")?),
        None => None,
    };
    let feed_filter = match p.get("feed-id") {
        Some(v) => Some(parse_u16(v, "--feed-id")?),
        None => None,
    };
    let outcome = verify_oracle_tree(&tree, feeds.as_deref(), root_override.as_ref(), feed_filter)?;
    let valid = outcome.valid;
    print_json(&outcome)?;
    if !valid {
        let _ = io::stdout().flush();
        std::process::exit(1);
    }
    Ok(())
}

// ============================================================================
// sign-incident / combine-pause-sigs / sign-oracle-epoch
// ============================================================================

fn parse_default_slot(p: &Parsed) -> Result<u8, CliError> {
    match p.get("slot") {
        None => Ok(0),
        Some(raw) => {
            let slot = parse_u8(raw, "--slot")?;
            if slot as usize >= SLOT_COUNT {
                return Err(CliError::invalid(format!(
                    "--slot must be in 0..={}, got {slot}",
                    SLOT_COUNT - 1
                )));
            }
            Ok(slot)
        }
    }
}

fn parse_default_network_id(p: &Parsed) -> Result<i32, CliError> {
    match p.get("network-id") {
        Some(raw) => parse_i32(raw, "--network-id"),
        None => Ok(DEFAULT_NETWORK_ID),
    }
}

fn parse_valid_until_sec(p: &Parsed) -> Result<u32, CliError> {
    let raw = match p.get("valid-until-sec") {
        Some(v) => parse_u32(v, "--valid-until-sec")?,
        None => DEFAULT_VALID_UNTIL_SEC,
    };
    if raw == 0 {
        return Err(CliError::invalid("--valid-until-sec must be >= 1"));
    }
    if raw > MAX_VALID_UNTIL_SEC {
        return Err(CliError::invalid(format!(
            "--valid-until-sec must be <= {MAX_VALID_UNTIL_SEC} seconds, got {raw}"
        )));
    }
    Ok(raw)
}

fn cmd_sign_incident(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&allowed_with_pass(&[
        "incident",
        "keystore",
        "guardian-addr",
        "network-id",
        "slot",
        "valid-until-sec",
        "out",
    ]))?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let incident_path = PathBuf::from(p.require("incident")?);
    let keystore_path = PathBuf::from(p.require("keystore")?);
    let guardian = BasechainAddress::parse_raw(
        p.require("guardian-addr")?,
        "--guardian-addr",
        false,
    )?;
    let network_id = parse_default_network_id(&p)?;
    let slot = parse_default_slot(&p)?;
    let valid_until_sec = parse_valid_until_sec(&p)?;
    let mut input_paths: Vec<&Path> = vec![incident_path.as_path(), keystore_path.as_path()];
    if let Some(pass_file) = p.get("passphrase-file") {
        input_paths.push(Path::new(pass_file));
    }
    preflight_optional_out(&p, &input_paths)?;

    // All verification and hash recomputation MUST happen before passphrase
    // loading / keystore leaf reservation (no leaf burn on any refusal).
    let verified = cosign::load_and_verify_incident(&incident_path, &guardian.hash, network_id)?;
    let valid_until = cosign::compute_valid_until(valid_until_sec)?;

    let passphrase = read_passphrase(&p)?;
    let fields = MessageFields {
        workchain: 0,
        contract_addr: guardian.hash,
        network_id,
        valid_until,
        payload_hash: verified.payload_hash,
    };
    let signed = cosign::sign_fields_and_self_verify(
        &keystore_path,
        slot,
        passphrase.as_bytes(),
        &fields,
    )?;
    drop(passphrase);

    let cosig = cosign::build_pause_cosignature(
        &verified,
        &guardian,
        network_id,
        valid_until,
        signed,
    );
    maybe_write_out(p.get("out"), &cosig)?;
    print_json(&cosig)
}

fn cmd_combine_pause_sigs(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&[
        "incident",
        "sigs",
        "threshold",
        "guardian-addr",
        "network-id",
        "out",
    ])?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let incident_path = PathBuf::from(p.require("incident")?);
    let mut sig_paths = Vec::new();
    for list in p.get_all("sigs") {
        for item in list.split(',') {
            let t = item.trim();
            if !t.is_empty() {
                sig_paths.push(PathBuf::from(t));
            }
        }
    }
    if sig_paths.is_empty() {
        return Err(CliError::invalid(
            "--sigs must supply at least 1 cosigner signature path",
        ));
    }
    let threshold = parse_u32(p.require("threshold")?, "--threshold")?;
    let guardian = BasechainAddress::parse_raw(
        p.require("guardian-addr")?,
        "--guardian-addr",
        false,
    )?;
    let network_id = parse_default_network_id(&p)?;
    let mut input_paths: Vec<&Path> = vec![incident_path.as_path()];
    input_paths.extend(sig_paths.iter().map(|path| path.as_path()));
    preflight_optional_out(&p, &input_paths)?;

    let quorum = cosign::combine_pause_cosignatures(
        &incident_path,
        &sig_paths,
        threshold,
        &guardian,
        network_id,
    )?;
    maybe_write_out(p.get("out"), &quorum)?;
    print_json(&quorum)
}

fn cmd_sign_oracle_epoch(args: &[String]) -> Result<(), CliError> {
    let p = Parsed::parse(args)?;
    p.reject_unknown(&allowed_with_pass(&[
        "epoch-id",
        "epoch-ts",
        "root-hex",
        "oracle-addr",
        "inline-pools",
        "bundle",
        "network-id",
        "keystore",
        "slot",
        "valid-until-sec",
        "signer-id",
        "out",
    ]))?;
    if !p.positionals.is_empty() {
        return Err(CliError::invalid(format!(
            "unexpected positional arguments ({} provided)",
            p.positionals.len()
        )));
    }
    let keystore_path = PathBuf::from(p.require("keystore")?);
    let oracle = BasechainAddress::parse_raw(p.require("oracle-addr")?, "--oracle-addr", false)?;
    let network_id = parse_default_network_id(&p)?;
    let slot = parse_default_slot(&p)?;
    let valid_until_sec = parse_valid_until_sec(&p)?;
    let mut input_paths: Vec<&Path> = vec![keystore_path.as_path()];
    if let Some(bundle_path) = p.get("bundle") {
        input_paths.push(Path::new(bundle_path));
    }
    if let Some(pass_file) = p.get("passphrase-file") {
        input_paths.push(Path::new(pass_file));
    }
    preflight_optional_out(&p, &input_paths)?;

    let inline_pools = match p.get("inline-pools") {
        Some(raw) => cosign::parse_inline_pools(raw, true)?,
        None => Vec::new(),
    };
    let inline_hashes: Vec<[u8; 32]> = inline_pools.iter().map(|a| a.hash).collect();

    let flag_epoch_id = p
        .get("epoch-id")
        .map(|v| parse_u64(v, "--epoch-id"))
        .transpose()?;
    let flag_epoch_ts = p
        .get("epoch-ts")
        .map(|v| parse_u32(v, "--epoch-ts"))
        .transpose()?;
    let flag_root = p
        .get("root-hex")
        .map(|v| parse_hash32(v, "--root-hex"))
        .transpose()?;

    let bundle_fields = match p.get("bundle") {
        Some(path) => Some(cosign::load_oracle_bundle_fields(Path::new(path))?),
        None => None,
    };

    let epoch_id = match (
        flag_epoch_id,
        bundle_fields.as_ref().and_then(|b| b.epoch_id),
    ) {
        (Some(v), _) => v,
        (None, Some(v)) => v,
        (None, None) => {
            return Err(CliError::invalid("missing required --epoch-id"));
        }
    };
    let epoch_ts = match (
        flag_epoch_ts,
        bundle_fields.as_ref().and_then(|b| b.epoch_ts),
    ) {
        (Some(v), _) => v,
        (None, Some(v)) => v,
        (None, None) => {
            return Err(CliError::invalid("missing required --epoch-ts"));
        }
    };
    let root = match (flag_root, bundle_fields.as_ref().and_then(|b| b.root)) {
        (Some(v), _) => v,
        (None, Some(v)) => v,
        (None, None) => {
            return Err(CliError::invalid("missing required --root-hex"));
        }
    };

    let payload_hash =
        cosign::compute_oracle_epoch_payload_hash(epoch_id, epoch_ts, &root, &inline_hashes)?;
    if let Some(bundle) = &bundle_fields {
        cosign::cross_check_oracle_bundle(
            bundle,
            epoch_id,
            epoch_ts,
            &root,
            &payload_hash,
            &inline_pools,
        )?;
    }

    let valid_until = cosign::compute_valid_until(valid_until_sec)?;
    let signer_id = match p.get("signer-id") {
        Some(v) => parse_u8(v, "--signer-id")?,
        None => 0,
    };

    let passphrase = read_passphrase(&p)?;
    let fields = MessageFields {
        workchain: 0,
        contract_addr: oracle.hash,
        network_id,
        valid_until,
        payload_hash,
    };
    let signed = cosign::sign_fields_and_self_verify(
        &keystore_path,
        slot,
        passphrase.as_bytes(),
        &fields,
    )?;
    drop(passphrase);

    let cosig = OracleEpochCosignature {
        schema: cosign::ORACLE_COSIGNER_SCHEMA.to_string(),
        op: "OP_ORACLE_UPDATE_EPOCH".to_string(),
        opcode: OP_ORACLE_UPDATE_EPOCH,
        epoch_id,
        epoch_ts,
        root_hex: hex::encode(root),
        oracle_addr: oracle.to_raw(),
        network_id,
        valid_until,
        payload_hash_hex: hex::encode(payload_hash),
        inline_pools: inline_pools.iter().map(|a| a.to_raw()).collect(),
        signer_id,
        signer_root_hex: signed.root_hex,
        signer_pk_seed_hex: signed.pk_seed_hex,
        height: signed.height,
        leaf_idx: signed.leaf_idx,
        msg_hash_hex: hex::encode(signed.msg_hash),
        signature: signed.signature,
    };
    maybe_write_out(p.get("out"), &cosig)?;
    print_json(&cosig)
}

// ============================================================================
// main
// ============================================================================

fn run() -> Result<(), CliError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty()
        || args[0] == "--help"
        || args[0] == "-h"
        || args[0] == "help"
        || args.iter().skip(1).any(|a| a == "--help" || a == "-h")
    {
        return write_stdout_line(USAGE);
    }
    if args[0] == "--version" || args[0] == "-V" {
        return write_stdout_line(&format!("aegis-cli {}", env!("CARGO_PKG_VERSION")));
    }
    match args[0].as_str() {
        "keygen" => cmd_keygen(&args[1..]),
        "ceremony" => cmd_ceremony(&args[1..]),
        "sign" => cmd_sign(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "rotate-check" => cmd_rotate_check(&args[1..]),
        "oracle-merkle" => cmd_oracle_merkle(&args[1..]),
        "sign-incident" => cmd_sign_incident(&args[1..]),
        "combine-pause-sigs" => cmd_combine_pause_sigs(&args[1..]),
        "sign-oracle-epoch" => cmd_sign_oracle_epoch(&args[1..]),
        other => Err(CliError::invalid(format!(
            "unknown subcommand {other:?}; run with --help"
        ))),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let stderr = io::stderr();
            let mut handle = stderr.lock();
            let _ = writeln!(handle, "error: {e}");
            ExitCode::from(1)
        }
    }
}
