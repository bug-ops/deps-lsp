//! #2507 acceptance: `DEPS_GITHUB_BASE_URL` overrides the GitHub API base in `test-util` builds,
//! strips trailing slashes, forwards `GITHUB_TOKEN` only to loopback overrides (or default
//! `GITHUB_API`), and warns + falls back on invalid URLs.

#![cfg(all(feature = "test-util", feature = "github-actions"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::process::Output;

const WORKFLOW: &str = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.1.0\n";

fn setup_workflow() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let workflows = dir.path().join(".github/workflows");
    std::fs::create_dir_all(&workflows).expect("workflows dir");
    std::fs::write(workflows.join("ci.yml"), WORKFLOW).expect("workflow");
    std::fs::write(
        dir.path().join("deps.toml"),
        "[diagnostics]\nvulnerabilities_enabled = false\n",
    )
    .expect("config");
    dir
}

fn run_update(
    dir: &std::path::Path,
    base_url: Option<&str>,
    token: Option<&str>,
    offline: bool,
    rust_log: Option<&str>,
) -> Output {
    let mut cmd = isolate::deps_cli::<std::process::Command>();
    cmd.args([
        "update",
        "--dry-run",
        "--cache-persistence",
        "memory",
        "--config",
        "deps.toml",
    ]);
    if offline {
        cmd.arg("--offline");
    }
    cmd.arg(".github/workflows/ci.yml")
        .current_dir(dir)
        .env_remove("DEPS_GITHUB_BASE_URL")
        .env_remove("DEPS_CLI_TEST_HTTP_MIRROR")
        .env_remove("GITHUB_TOKEN")
        .env_remove("RUST_LOG")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost");
    if let Some(url) = base_url {
        cmd.env("DEPS_GITHUB_BASE_URL", url);
    }
    if let Some(tok) = token {
        cmd.env("GITHUB_TOKEN", tok);
    }
    if let Some(level) = rust_log {
        cmd.env("RUST_LOG", level);
    }
    cmd.output().expect("run deps-cli")
}

fn combined_output(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[tokio::test]
async fn loopback_github_base_url_routes_tags_and_sends_token() {
    let mut mock = mockito::Server::new_async().await;
    let tags = format!(
        r#"[{{"name":"v5.0.0","commit":{{"sha":"{}"}}}},{{"name":"v4.1.0","commit":{{"sha":"{}"}}}}]"#,
        "a".repeat(40),
        "b".repeat(40)
    );
    let tags_mock = mock
        .mock("GET", "/repos/actions/checkout/tags")
        .match_query(mockito::Matcher::Any)
        .match_header("authorization", "Bearer test-token-2507")
        .with_status(200)
        .with_body(tags)
        .expect_at_least(1)
        .create_async()
        .await;

    let dir = setup_workflow();
    let with_trailing_slash = format!("{}/", mock.url());
    let output = run_update(
        dir.path(),
        Some(&with_trailing_slash),
        Some("test-token-2507"),
        false,
        None,
    );
    let out = combined_output(&output);

    tags_mock.assert_async().await;
    assert_eq!(output.status.code(), Some(0), "{out}");
    assert!(
        out.contains("v5.0.0"),
        "expected dry-run update to v5.0.0 via DEPS_GITHUB_BASE_URL: {out}"
    );
}

#[tokio::test]
async fn invalid_github_base_url_warns_and_falls_back_without_hitting_override() {
    let mut mock = mockito::Server::new_async().await;
    let never_hit = mock
        .mock("GET", mockito::Matcher::Any)
        .expect(0)
        .create_async()
        .await;

    let dir = setup_workflow();
    for invalid in [
        "http://example.com",
        "https://user:pw@api.github.com",
        "https://169.254.169.254/",
        "https://api.github.com/?q=1",
        "not a url",
    ] {
        let output = run_update(dir.path(), Some(invalid), None, true, Some("warn"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(0),
            "offline fallback should succeed for {invalid}: {stderr}"
        );
        assert!(
            stderr.contains("DEPS_GITHUB_BASE_URL"),
            "expected warning mentioning DEPS_GITHUB_BASE_URL for {invalid}: {stderr}"
        );
    }

    never_hit.assert_async().await;

    for empty in [None, Some(""), Some("   ")] {
        let output = run_update(dir.path(), empty, None, true, Some("warn"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(
            !stderr.contains("DEPS_GITHUB_BASE_URL"),
            "unexpected warning for {empty:?}: {stderr}"
        );
    }
}
