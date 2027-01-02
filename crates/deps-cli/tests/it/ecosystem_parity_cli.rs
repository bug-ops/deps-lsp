//! #2349 (spec 062 T025): one manifest per ecosystem checked by the real binary against one
//! mock standing in for every registry (`DEPS_CLI_TEST_HTTP_MIRROR`, feature `test-util`).
//!
//! Each manifest declares one dependency at an old version while the mock publishes a newer one,
//! so every ecosystem must report exactly one `outdated` finding.

#![cfg(all(
    feature = "test-util",
    feature = "cargo",
    feature = "npm",
    feature = "pypi",
    feature = "go",
    feature = "bundler",
    feature = "dart",
    feature = "maven",
    feature = "gradle",
    feature = "swift",
    feature = "composer",
    feature = "nuget",
    feature = "deno",
    feature = "github-actions",
    feature = "gitlab-ci",
    feature = "pre-commit"
))]

#[path = "../common/isolate.rs"]
mod isolate;

use ecosystems::{MANIFESTS, responses};

#[path = "../fixtures/ecosystems.rs"]
mod ecosystems;

#[tokio::test]
async fn every_ecosystem_reports_its_outdated_dependency() {
    let mut mock = mockito::Server::new_async().await;
    for (path, body) in responses() {
        mock.mock(
            "GET",
            mockito::Matcher::Regex(format!(r"^{}(\?.*)?$", regex::escape(path))),
        )
        .with_body(body)
        .create_async()
        .await;
    }

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let (project, home) = (root.join("project"), root.join("home"));
    std::fs::create_dir_all(&home).expect("home dir");
    for (path, content) in MANIFESTS {
        let path = project.join(path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("manifest dir");
        std::fs::write(path, content).expect("manifest");
    }

    let output = isolate::deps_cli::<tokio::process::Command>()
        .args([
            "check",
            "--format",
            "json",
            "--cache-persistence",
            "memory",
            ".",
        ])
        .current_dir(&project)
        .env_remove("GITHUB_TOKEN")
        .env_remove("GITLAB_TOKEN")
        .env("NO_PROXY", "127.0.0.1")
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .output()
        .await
        .expect("run deps-cli");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let report: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}\n{stdout}\n{stderr}"));

    let mut outdated: Vec<String> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|finding| finding["category"] == "outdated")
        .map(|finding| {
            finding["manifest_path"]
                .as_str()
                .expect("manifest path")
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_owned()
        })
        .collect();
    outdated.sort();
    let mut expected: Vec<&str> = MANIFESTS.iter().map(|(path, _)| *path).collect();
    expected.sort_unstable();
    assert_eq!(outdated, expected, "{stdout}\n{stderr}");
}
