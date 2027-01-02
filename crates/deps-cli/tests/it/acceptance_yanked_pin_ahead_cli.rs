//! A pin ahead of the latest release is kept by `deps-cli update` unless it is yanked: a yanked
//! pin cannot be resolved, so the older latest release is written.
//!
//! The registry is a `mockito` sparse index reached through a source replacement, OSV is a
//! `mockito` server reached through `DEPS_OSV_BASE_URL`, and the home and cache directories are
//! temporary.

#![cfg(feature = "cargo")]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use deps_core::net_policy::PRIVATE_REGISTRY_HOSTS_ENV;

const MANIFEST: &str =
    "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n\n[dependencies]\nwidget = \"=2.0.0-rc.1\"\n";

/// The manifest after `deps-cli update`, with the pinned pre-release `yanked` or not.
async fn updated_manifest(yanked: bool) -> String {
    let line = |version: &str, yanked: bool| {
        format!(
            r#"{{"name":"widget","vers":"{version}","deps":[],"cksum":"0","features":{{}},"yanked":{yanked},"pubtime":"2020-01-01T00:00:00Z"}}"#
        )
    };
    let mut index = mockito::Server::new_async().await;
    let _versions = index
        .mock("GET", "/wi/dg/widget")
        .with_body([line("1.9.0", false), line("2.0.0-rc.1", yanked)].join("\n"))
        .expect_at_least(1)
        .create_async()
        .await;
    let mut osv = mockito::Server::new_async().await;
    let _batch = osv
        .mock("POST", "/v1/querybatch")
        .with_body_from_request(|request| {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let queries = body
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            let results = vec![serde_json::json!({"vulns": []}); queries];
            serde_json::json!({ "results": results })
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(root.join(".cargo")).expect("cargo dir");
    std::fs::write(
        root.join(".cargo/config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"mirror\"\n[source.mirror]\nregistry = \"sparse+{}\"\n",
            index.url()
        ),
    )
    .expect("config");
    std::fs::write(root.join("Cargo.toml"), MANIFEST).expect("manifest");
    std::fs::write(
        root.join("explicit.toml"),
        "[registries]\nworkspace_registries = \"all\"\n",
    )
    .expect("deps config");
    let host = index.host_with_port();

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--cache-persistence", "memory"])
        .args(["--config", "explicit.toml", "Cargo.toml"])
        .current_dir(&root)
        .env("HOME", &home)
        .env("CARGO_HOME", home.join("cargo"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("DEPS_OSV_BASE_URL", osv.url())
        .env(
            PRIVATE_REGISTRY_HOSTS_ENV,
            host.split(':').next().expect("host"),
        )
        .output()
        .expect("run deps-cli");

    assert_eq!(
        output.status.code(),
        Some(0),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read_to_string(root.join("Cargo.toml")).expect("manifest")
}

#[tokio::test]
async fn yanked_pin_ahead_of_latest_is_moved_to_latest() {
    let manifest = updated_manifest(true).await;
    assert!(manifest.contains("widget = \"=1.9.0\""), "{manifest}");
}

#[tokio::test]
async fn pin_ahead_of_latest_that_is_not_yanked_is_left_alone() {
    assert_eq!(updated_manifest(false).await, MANIFEST);
}
