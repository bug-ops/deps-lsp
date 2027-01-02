//! #2208 (spec 051 T016): `deps-cli check --offline` answers from an entry an earlier run left
//! in the disk cache, and `--cache-persistence memory` ignores it.
//!
//! Loopback hosts are never persisted outside `deps-core`'s own tests, so the entry of a public
//! registry URL is written here in the on-disk format.

#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::assert_matches;
use std::path::{Path, PathBuf};
use std::process::Output;

const URL: &str = "https://index.crates.io/se/rd/serde";

/// The sparse-index response listing the declared version and a newer one.
fn index_body() -> String {
    ["1.0.0", "7.7.7"]
        .map(|version| {
            format!(
                r#"{{"name":"serde","vers":"{version}","deps":[],"cksum":"0","features":{{}},"yanked":false}}"#
            )
        })
        .join("\n")
}

/// `<cache root>` as the platform resolves it from the environment set by [`check`].
fn cache_root(home: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library").join("Caches")
    } else if cfg!(windows) {
        home.to_path_buf()
    } else {
        home.join(".cache")
    }
}

fn seed_entry(home: &Path) {
    let mut dir = cache_root(home);
    std::fs::create_dir_all(&dir).expect("cache root");
    for component in ["deps-lsp", "http", "v1"] {
        dir.push(component);
        std::fs::create_dir(&dir).expect("store directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("private directory");
        }
    }
    let body = index_body();
    let header = format!(
        r#"{{"url":"{URL}","accept":"","etag":null,"last_modified":null,"link":null,"body_len":{},"body_fnv1a64":{}}}"#,
        body.len(),
        deps_core::hash::fnv1a64(body.as_bytes()),
    );
    let mut entry = b"DEPSLSPC".to_vec();
    entry.extend_from_slice(&1u16.to_le_bytes());
    entry.extend_from_slice(&u32::try_from(header.len()).expect("short").to_le_bytes());
    entry.extend_from_slice(header.as_bytes());
    entry.extend_from_slice(body.as_bytes());
    let path = dir.join(format!(
        "{:016x}.entry",
        deps_core::hash::fnv1a64(URL.as_bytes())
    ));
    std::fs::write(&path, entry).expect("entry");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("private entry");
    }
}

fn check(root: &Path, args: &[&str]) -> Output {
    let home = root.join("home");
    isolate::deps_cli::<std::process::Command>()
        .args(["check", "--offline", "--format", "json"])
        .args(args)
        .arg("Cargo.toml")
        .current_dir(root)
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("LOCALAPPDATA", &home)
        .output()
        .expect("run deps-cli")
}

/// A project depending on `serde` whose home holds a seeded cache entry listing a newer version.
fn seeded_project() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("temp dir");
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0.0\"\n",
    )
    .expect("manifest");
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    seed_entry(&home);
    root
}

/// Whether the run answered from the seeded entry.
fn read_the_disk_cache(output: &Output) -> bool {
    assert_matches!(
        output.status.code(),
        Some(0 | 1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).contains("7.7.7")
}

#[test]
fn offline_check_reads_the_disk_cache_only_when_persistence_is_on() {
    let root = seeded_project();

    let restored = check(root.path(), &[]);
    let memory = check(root.path(), &["--cache-persistence", "memory"]);

    assert!(read_the_disk_cache(&restored));
    assert!(!read_the_disk_cache(&memory));
}

/// The flag wins over `[cache] persistence` in both directions (spec 051 T016).
#[test]
fn flag_overrides_the_configured_persistence() {
    let root = seeded_project();
    for (configured, flag, reads_disk) in [
        ("disk", None, true),
        ("memory", None, false),
        ("disk", Some("memory"), false),
        ("memory", Some("disk"), true),
    ] {
        std::fs::write(
            root.path().join("deps.toml"),
            format!("[cache]\npersistence = \"{configured}\"\n"),
        )
        .expect("config");
        let mut args = vec!["--config", "deps.toml"];
        if let Some(flag) = flag {
            args.extend(["--cache-persistence", flag]);
        }

        let output = check(root.path(), &args);

        assert_eq!(
            read_the_disk_cache(&output),
            reads_disk,
            "configured={configured}, flag={flag:?}"
        );
    }
}

/// Spec 062 FR-013 / SC-004: against a partially-warm cache, `--offline` answers the warm
/// entry from disk and makes no request for the cold dependency, which gets no per-dependency
/// finding (#1884) while the run-wide offline notice is reported. The registry is unreachable
/// by construction: the cold crate has no cache entry and offline mode blocks the send.
#[test]
fn offline_check_with_a_partially_warm_cache_answers_warm_and_leaves_cold_without_a_finding() {
    let root = seeded_project();
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0.0\"\nanyhow = \"1.0.0\"\n",
    )
    .expect("manifest");

    let output = check(root.path(), &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(read_the_disk_cache(&output), "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json report");
    let findings = report["findings"].as_array().expect("findings array");
    let for_dependency = |name: &str| {
        findings
            .iter()
            .filter(|f| f["dependency_name"] == name)
            .map(|f| f["message"].as_str().expect("message").to_owned())
            .collect::<Vec<_>>()
    };
    assert!(
        for_dependency("serde").iter().any(|m| m.contains("7.7.7")),
        "{stdout}"
    );
    assert!(
        for_dependency("anyhow").is_empty(),
        "an offline cache miss is not a per-dependency finding (#1884): {stdout}"
    );
    assert!(
        findings.iter().any(|f| f["category"] == "other"
            && f["message"]
                .as_str()
                .is_some_and(|m| m.contains("is offline"))),
        "the run-wide offline notice must be present: {stdout}"
    );
}

/// Both commands wait for queued cache writes before the process ends.
#[test]
fn check_and_update_flush_the_disk_cache_before_exit() {
    let root = tempfile::tempdir().expect("temp dir");
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n",
    )
    .expect("manifest");
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    for command in [&["check"][..], &["update", "--dry-run"]] {
        let output = isolate::deps_cli::<std::process::Command>()
            .args(command)
            .args(["--offline", "--cache-persistence", "disk", "Cargo.toml"])
            .current_dir(root.path())
            .env("HOME", &home)
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("LOCALAPPDATA", &home)
            .env("RUST_LOG", "deps_cli=debug")
            .output()
            .expect("run deps-cli");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("flushed the disk cache"),
            "{command:?}: {stderr}"
        );
        assert!(stderr.contains("Drained"), "{command:?}: {stderr}");
    }
}
