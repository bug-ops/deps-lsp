//! Acceptance tests (tester-owned) for #2506 through `deps-cli update`: unrecognised requirement
//! text leaves the manifest byte-identical and is reported. npm is a mock behind
//! `DEPS_CLI_TEST_HTTP_MIRROR`; OSV checks are switched off.

#![cfg(all(feature = "test-util", feature = "npm"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

const PACKUMENT: &str = r#"{"dist-tags":{"latest":"2.0.0"},"versions":{"1.0.0":{},"2.0.0":{}}}"#;

/// Runs `update` on a `package.json` declaring `widget` as `requirement` next to a plain
/// `gadget`, and returns the manifest afterwards with everything the run printed.
async fn update(requirement: &str) -> (String, String, String) {
    let mut mock = mockito::Server::new_async().await;
    for name in ["widget", "gadget"] {
        mock.mock(
            "GET",
            mockito::Matcher::Regex(format!(r"^/registry\.npmjs\.org/{name}(\?.*)?$")),
        )
        .with_body(PACKUMENT)
        .create_async()
        .await;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let manifest = format!(
        "{{\n  \"dependencies\": {{\n    \"widget\": \"{requirement}\",\n    \"gadget\": \"^1.0.0\"\n  }}\n}}\n"
    );
    std::fs::write(dir.path().join("package.json"), &manifest).expect("manifest");
    std::fs::write(
        dir.path().join("deps.toml"),
        "[diagnostics]\nvulnerabilities_enabled = false\n",
    )
    .expect("config");

    let output = isolate::deps_cli::<tokio::process::Command>()
        .args(["update", "--cache-persistence", "memory"])
        .args(["--config", "deps.toml", "package.json"])
        .current_dir(dir.path())
        .env("NO_PROXY", "127.0.0.1")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .output()
        .await
        .expect("run deps-cli");
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let after = std::fs::read_to_string(dir.path().join("package.json")).expect("manifest");
    (manifest, after, printed)
}

/// #2506: `update` writes recognised requirements only, and names the refusal.
#[tokio::test]
async fn test_update_unrecognised_requirement_is_left_and_reported() {
    for requirement in ["=>1.0.0", "(foo)"] {
        let (before, after, printed) = update(requirement).await;

        assert_eq!(
            after,
            before.replace("\"^1.0.0\"", "\"^2.0.0\""),
            "{requirement}: {printed}"
        );
        assert!(
            printed.to_lowercase().contains("recogni"),
            "{requirement}: {printed}"
        );
    }
}
