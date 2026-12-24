#![allow(dead_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

pub const BIN: &str = env!("CARGO_BIN_EXE_aegis-cli");

pub fn run_cli<I, S>(args: I, passphrase: Option<&str>) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.env_remove("AEGIS_PASSPHRASE");
    if let Some(p) = passphrase {
        cmd.env("AEGIS_PASSPHRASE", p);
    }
    cmd.output().expect("spawn aegis-cli")
}

pub fn stdout_string(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn stderr_string(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[track_caller]
pub fn assert_ok(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context}: expected success, got status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        stdout_string(out),
        stderr_string(out)
    );
}

#[track_caller]
pub fn assert_fail(out: &Output, context: &str) {
    assert!(
        !out.status.success(),
        "{context}: expected failure, got success\nstdout:\n{}\nstderr:\n{}",
        stdout_string(out),
        stderr_string(out)
    );
}

pub fn hex_fill(byte: u8) -> String {
    format!("{:02x}", byte).repeat(32)
}

pub fn write_file(path: &Path, content: &str) {
    fs::write(path, content).expect("write test fixture");
}

pub fn read_json(path: &Path) -> serde_json::Value {
    let text = fs::read_to_string(path).expect("read json file");
    serde_json::from_str(&text).expect("parse json file")
}
