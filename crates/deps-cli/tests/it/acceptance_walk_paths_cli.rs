//! Acceptance tests (tester-owned) for #2201 (overlapping walk paths) and #2202 (a
//! sibling-declared `deps.toml` catalog in a tree without git).

#![cfg(all(feature = "npm", feature = "gradle"))]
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
        .args(["check", "--offline", "--format", "json"])
        .args(paths)
        .current_dir(root)
        .output()
        .expect("run deps-cli")
}

// #2201
#[test]
fn check_manifest_reached_by_several_walk_paths_is_reported_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    write(
        &root,
        "package.json",
        r#"{"name":"x","version":"1.0.0","optionalDependencies":{"b":null}}"#,
    );

    let output = check(&root, &[".", "package.json", "./package.json"]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.matches("is not checked").count(), 1, "{stdout}");
}

// #2202
#[test]
fn check_of_a_directory_inside_cwd_reads_a_sibling_declared_catalog_as_a_catalog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    write(
        &root,
        "project/settings.gradle.kts",
        "dependencyResolutionManagement { versionCatalogs { create(\"deps\") { from(files(\"../shared/deps.toml\")) } } }\n",
    );
    write(
        &root,
        "shared/deps.toml",
        "[libraries]\nbad-short = \"not-a-coordinate\"\n",
    );

    let output = check(&root, &["shared/"]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("invalid configuration"), "{stderr}");
    assert!(stdout.contains("bad-short"), "{stdout}; stderr: {stderr}");
}
