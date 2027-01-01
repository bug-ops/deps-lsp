//! Spec 062 FR-015 (tasks T024): `--offline` on the command line overrides `network.offline =
//! false` in the loaded `deps.toml`, through the real `deps-cli` binary against a `mockito` npm
//! registry reached through the fixture's `.npmrc`.
//!
//! `--cooldown` is covered by the `apply_overrides` unit tests in `src/config.rs`: the local
//! freshness cooldown is not observable through a workspace-declared (`.npmrc`) registry,
//! which is never the public tier. `--fail-on` has no `deps.toml` counterpart (the file has no
//! such key and rejects unknown keys), so there is no configured value for it to override.

#![cfg(feature = "npm")]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::process::Output;

#[path = "../native_advisory/mod.rs"]
mod native_advisory;

const MANIFEST: &str =
    "{\"name\":\"fx\",\"version\":\"1.0.0\",\"dependencies\":{\"widget\":\"1.0.0\"}}\n";
const CONFIG: &str = "[registries]\nworkspace_registries = \"all\"\n\n[diagnostics]\nvulnerabilities_enabled = false\n\n[network]\noffline = false\n";

/// Whether the registry is expected to be contacted during the run.
#[derive(Clone, Copy)]
enum RegistryContact {
    Required,
    Forbidden,
}

/// Runs `deps-cli check --config deps.toml <extra_args>` against a fresh mock registry,
/// asserting the expected registry contact.
async fn run_check(extra_args: &[&str], contact: RegistryContact) -> Output {
    let mut registry = mockito::Server::new_async().await;
    let packument = format!(
        r#"{{"dist-tags":{{"latest":"1.1.0"}},"versions":{{"1.0.0":{{}},"1.1.0":{{}}}},"time":{{"1.0.0":"{}","1.1.0":"{}"}}}}"#,
        native_advisory::rfc3339(native_advisory::now_secs() - 100 * native_advisory::DAY),
        native_advisory::rfc3339(native_advisory::now_secs() - 3600),
    );
    let abbreviated = registry
        .mock("GET", "/widget")
        .match_header("accept", "application/vnd.npm.install-v1+json")
        .with_status(200)
        .with_body(&packument)
        .create_async()
        .await;
    let full = registry
        .mock("GET", "/widget")
        .match_header("accept", "application/json")
        .with_status(200)
        .with_body(&packument)
        .create_async()
        .await;
    let (abbreviated, full) = match contact {
        RegistryContact::Required => (abbreviated.expect_at_least(1), full.expect_at_least(0)),
        RegistryContact::Forbidden => (abbreviated.expect(0), full.expect(0)),
    };

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    std::fs::write(
        root.join(".npmrc"),
        format!("registry={}/\n", registry.url()),
    )
    .expect("npmrc");
    std::fs::write(root.join("package.json"), MANIFEST).expect("manifest");
    std::fs::write(root.join("deps.toml"), CONFIG).expect("config");

    let host = registry.host_with_port();
    let output = isolate::deps_cli::<std::process::Command>()
        .args(["check", "--config", "deps.toml", "--format", "json"])
        .args(extra_args)
        .args(["--cache-persistence", "memory"])
        .arg("package.json")
        .current_dir(&root)
        .env(
            "DEPS_LSP_PRIVATE_REGISTRY_HOSTS",
            host.split(':').next().expect("host"),
        )
        .output()
        .expect("run the real deps-cli binary");
    abbreviated.assert_async().await;
    full.assert_async().await;
    output
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[tokio::test]
async fn file_alone_reports_the_newer_version_and_contacts_the_registry() {
    let output = run_check(&[], RegistryContact::Required).await;

    assert!(stdout(&output).contains("1.1.0"), "{}", stdout(&output));
}

#[tokio::test]
async fn offline_flag_overrides_the_files_online_setting() {
    let output = run_check(&["--offline"], RegistryContact::Forbidden).await;

    assert!(
        !stdout(&output).contains("Newer version available: 1.1.0"),
        "an offline run must not learn the registry's newer version: {}",
        stdout(&output)
    );
}
