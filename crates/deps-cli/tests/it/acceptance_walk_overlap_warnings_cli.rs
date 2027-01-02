//! Acceptance tests (tester-owned) for #2215: overlapping walk paths report each excluded
//! manifest and each unresolvable manifest symlink once.

#![cfg(feature = "npm")]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::path::Path;
use std::process::Output;

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    std::fs::write(path, content).expect("write");
}

fn check(root: &Path, paths: &[&str]) -> Output {
    isolate::deps_cli::<std::process::Command>()
        .args(["check", "--offline"])
        .args(paths)
        .current_dir(root)
        .output()
        .expect("run deps-cli")
}

#[test]
fn excluded_manifest_reached_by_overlapping_paths_is_warned_about_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    write(&root, "package.json", r#"{"name":"x","version":"1.0.0"}"#);
    write(
        &root,
        "vendor/package.json",
        r#"{"name":"v","version":"1.0.0"}"#,
    );

    let output = check(&root, &[".", ".", "./"]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr
            .matches("looks like a manifest but was excluded")
            .count(),
        1,
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn unresolvable_manifest_symlink_reached_by_overlapping_paths_is_warned_about_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    write(&root, "package.json", r#"{"name":"x","version":"1.0.0"}"#);
    std::fs::create_dir_all(root.join("sub")).expect("dirs");
    std::os::unix::fs::symlink(root.join("missing.json"), root.join("sub/package.json"))
        .expect("symlink");

    let output = check(&root, &[".", "."]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr.matches("manifest-shaped symlink").count(),
        1,
        "{stderr}"
    );
}
