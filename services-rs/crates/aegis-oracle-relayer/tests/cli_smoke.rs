use std::process::Command;
use tempfile::tempdir;

#[test]
fn help_and_version_exit_zero_without_disk_io() {
    let dir = tempdir().unwrap();
    for arg in ["--help", "-h"] {
        let output = Command::new(env!("CARGO_BIN_EXE_aegis-oracle-relayer"))
            .arg(arg)
            .current_dir(dir.path())
            .env_clear()
            .output()
            .unwrap();
        assert!(output.status.success(), "{arg}: {:?}", output.status);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("USAGE"), "{stdout}");
        assert!(stdout.contains("--help"), "{stdout}");
        assert!(stdout.contains("--version"), "{stdout}");
        assert!(!dir.path().join("data").exists());
    }
    for arg in ["--version", "-V"] {
        let output = Command::new(env!("CARGO_BIN_EXE_aegis-oracle-relayer"))
            .arg(arg)
            .current_dir(dir.path())
            .env_clear()
            .output()
            .unwrap();
        assert!(output.status.success(), "{arg}: {:?}", output.status);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("aegis-oracle-relayer"), "{stdout}");
        assert!(!dir.path().join("data").exists());
    }
}

#[test]
fn empty_env_startup_fails_closed_without_disk_io() {
    let dir = tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-oracle-relayer"))
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.to_lowercase().contains("no oracle relayer operating mode"),
        "{stderr}"
    );
    assert!(stderr.contains("ORACLE_EPOCH_ADDRESS"), "{stderr}");
    assert!(stderr.contains("ORACLE_DRY_RUN"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(!stderr.contains("RUST_BACKTRACE"), "{stderr}");
    assert!(!dir.path().join("data").exists());
}
