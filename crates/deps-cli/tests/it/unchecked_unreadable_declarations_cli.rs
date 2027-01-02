//! #2387: `--fail-on unchecked` fails when a declaration could not be read.

#![cfg(feature = "cargo")]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

fn run(args: &[&str]) -> std::process::Output {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical tempdir");
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = 5\n",
    )
    .expect("manifest");

    isolate::deps_cli::<std::process::Command>()
        .arg("check")
        .args(args)
        .arg("Cargo.toml")
        .current_dir(&root)
        .output()
        .expect("run the real deps-cli binary")
}

/// The only declaration is unreadable, so no registry or OSV request is made.
#[test]
fn unreadable_declaration_fails_only_the_unchecked_gate() {
    let strict = run(&["--fail-on", "unchecked"]);
    let stderr = String::from_utf8_lossy(&strict.stderr);
    assert_eq!(strict.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("could not be read"), "{stderr}");

    assert_eq!(run(&[]).status.code(), Some(0));
}
