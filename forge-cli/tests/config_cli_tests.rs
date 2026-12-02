use std::{fs, io, process::Command};

#[test]
fn scan_honors_configuration_precedence() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("forge-config-test-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let result = (|| {
        fs::write(dir.join("fixture.py"), "print('fixture')\n")?;
        let scan = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_forge"))
                .current_dir(&dir)
                .args(args)
                .args(["run", "scan", "fixture.py", "--json"])
                .output()
        };
        let counts = |args: &[&str]| -> io::Result<(u64, u64)> {
            let output = scan(args)?;
            assert!(output.status.success(), "{:?}", output);
            let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
            Ok((
                json["files_scanned"].as_u64().unwrap(),
                json["files_skipped"].as_u64().unwrap(),
            ))
        };

        assert_eq!(counts(&[])?, (1, 0));
        fs::write(dir.join(".forgec.yaml"), "scan: {max_file_bytes: 1}\n")?;
        assert_eq!(counts(&[])?, (0, 1));
        fs::write(dir.join(".forgerc.yaml"), "scan: {max_file_bytes: 100}\n")?;
        assert_eq!(counts(&[])?, (1, 0));
        assert_eq!(counts(&["--config", ".forgec.yaml"])?, (0, 1));

        let missing = scan(&["--config", "missing.yaml"])?;
        assert!(!missing.status.success());
        assert!(String::from_utf8_lossy(&missing.stderr).contains("missing.yaml"));

        fs::write(dir.join(".forgerc.yaml"), "scan: [\n")?;
        let invalid = scan(&[])?;
        assert!(!invalid.status.success());
        assert!(String::from_utf8_lossy(&invalid.stderr).contains(".forgerc.yaml"));
        Ok(())
    })();
    let cleanup = fs::remove_dir_all(dir);
    result.and(cleanup)
}
