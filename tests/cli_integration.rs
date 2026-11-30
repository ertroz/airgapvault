use std::fs;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agv")
}

#[test]
fn end_to_end_cli_workflow() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("vault.agv");
    let keyfile1 = dir.path().join("key1.key");
    let keyfile2 = dir.path().join("key2.key");
    let dotenv_path = dir.path().join("app.env");

    fs::write(&keyfile1, "master-key-one\n").unwrap();
    fs::write(&keyfile2, "master-key-two\n").unwrap();
    fs::write(
        &dotenv_path,
        "DB_HOST=localhost\nAPI_KEY=\"secret value\"\n",
    )
    .unwrap();

    // 1. init
    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile1.to_str().unwrap(),
            "init",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "init failed: {:?}", out);
    assert!(vault_path.exists());

    // 2. import --delete-source
    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile1.to_str().unwrap(),
            "import",
            "myapp/prod",
            dotenv_path.to_str().unwrap(),
            "--delete-source",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "import failed: {:?}", out);
    assert!(
        !dotenv_path.exists(),
        "source .env should have been deleted"
    );

    // 3. set & get (piped output omits trailing newline)
    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile1.to_str().unwrap(),
            "set",
            "myapp/prod",
            "EXTRA_TOKEN=tok_123",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "set failed: {:?}", out);

    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile1.to_str().unwrap(),
            "get",
            "myapp/prod",
            "API_KEY",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "get failed: {:?}", out);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "secret value");

    // 4. list & export
    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile1.to_str().unwrap(),
            "list",
            "myapp/prod",
            "--reveal",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "list failed: {:?}", out);
    let listed = String::from_utf8_lossy(&out.stdout);
    assert!(listed.contains("API_KEY=secret value"));
    assert!(listed.contains("DB_HOST=localhost"));
    assert!(listed.contains("EXTRA_TOKEN=tok_123"));

    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile1.to_str().unwrap(),
            "export",
            "myapp/prod",
            "--format",
            "dotenv",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "export failed: {:?}", out);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "API_KEY=\"secret value\"\nDB_HOST=localhost\nEXTRA_TOKEN=tok_123\n"
    );

    // 5. run injects env and propagates exit code
    #[cfg(unix)]
    {
        let out = Command::new(bin())
            .args([
                "--vault",
                vault_path.to_str().unwrap(),
                "--keyfile",
                keyfile1.to_str().unwrap(),
                "run",
                "-p",
                "myapp",
                "-e",
                "prod",
                "--",
                "sh",
                "-c",
                r#"printf "%s|%s" "$DB_HOST" "$EXTRA_TOKEN"; exit 7"#,
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "localhost|tok_123");
    }

    #[cfg(windows)]
    {
        let out = Command::new(bin())
            .args([
                "--vault",
                vault_path.to_str().unwrap(),
                "--keyfile",
                keyfile1.to_str().unwrap(),
                "run",
                "-p",
                "myapp",
                "-e",
                "prod",
                "--",
                "cmd",
                "/C",
                "echo %DB_HOST%^|%EXTRA_TOKEN% & exit /b 7",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "localhost|tok_123"
        );
    }

    // 6. passwd rotates keyfile
    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile1.to_str().unwrap(),
            "passwd",
            "--new-keyfile",
            keyfile2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "passwd failed: {:?}", out);

    // Old keyfile must fail now
    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile1.to_str().unwrap(),
            "list",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // New keyfile succeeds
    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile2.to_str().unwrap(),
            "list",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "myapp");

    // 7. rm key, env, project
    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile2.to_str().unwrap(),
            "rm",
            "myapp/prod",
            "EXTRA_TOKEN",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(bin())
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            keyfile2.to_str().unwrap(),
            "rm",
            "myapp",
            "-y",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
}

#[test]
fn version_command_and_flag() {
    let expected = format!("agv {}", env!("CARGO_PKG_VERSION"));

    let out = Command::new(bin()).arg("version").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&expected));
    assert!(stdout.contains("AGV2"));

    let out_flag = Command::new(bin()).arg("--version").output().unwrap();
    assert!(out_flag.status.success());
    assert_eq!(String::from_utf8_lossy(&out_flag.stdout).trim(), expected);
}
