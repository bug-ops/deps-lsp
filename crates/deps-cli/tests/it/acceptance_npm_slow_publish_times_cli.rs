//! #2227 acceptance: a publish-time lookup slower than the engine's fetch timeout does not fail
//! the fetch, so `deps-cli update` runs and reports the age as unchecked.
//!
//! The registry is a `mockito` server reached through the `test-util` seam
//! (`DEPS_CLI_TEST_NPM_PUBLIC_BASE`), OSV is a `mockito` server reached through
//! `DEPS_OSV_BASE_URL`, and the home and cache directories are temporary.

#![cfg(all(feature = "npm", feature = "test-util"))]

#[path = "../common/isolate.rs"]
mod isolate;

use std::time::Duration;

#[tokio::test]
async fn slow_publish_times_do_not_abort_the_update() {
    let mut registry = mockito::Server::new_async().await;
    let _abbreviated = registry
        .mock("GET", "/widget")
        .match_header("accept", "application/vnd.npm.install-v1+json")
        .with_status(200)
        .with_body(r#"{"dist-tags":{"latest":"1.0.0"},"versions":{"0.9.0":{},"1.0.0":{}}}"#)
        .expect_at_least(0)
        .create_async()
        .await;
    let _full = registry
        .mock("GET", "/widget")
        .match_header("accept", "application/json")
        .with_status(200)
        .with_chunked_body(|writer| {
            std::thread::sleep(Duration::from_secs(3));
            writer.write_all(br#"{"time":{"1.0.0":"2020-01-01T00:00:00Z"}}"#)
        })
        .expect_at_least(0)
        .create_async()
        .await;
    let mut osv = mockito::Server::new_async().await;
    let _batch = osv
        .mock("POST", "/v1/querybatch")
        .with_status(200)
        .with_body(r#"{"results":[{"vulns":[]}]}"#)
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home dir");
    std::fs::write(
        root.join("package.json"),
        "{\"dependencies\":{\"widget\":\"^0.9.0\"}}\n",
    )
    .expect("manifest");
    std::fs::write(root.join("slow.toml"), "[cache]\nfetch_timeout_secs = 1\n").expect("config");

    let output = isolate::deps_cli::<std::process::Command>()
        .args([
            "update",
            "--dry-run",
            "--config",
            "slow.toml",
            "package.json",
        ])
        .current_dir(&root)
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("DEPS_OSV_BASE_URL", osv.url())
        .env("DEPS_CLI_TEST_NPM_PUBLIC_BASE", registry.url())
        .output()
        .expect("run deps-cli");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let context = format!("{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(output.status.code(), Some(0), "{context}");
    assert!(
        stdout.contains("publish time could not be checked"),
        "{context}"
    );
}
