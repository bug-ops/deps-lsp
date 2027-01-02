//! #2443: `update` of a workflow recorded in `actions.lock` says the lock file is now stale.
//!
//! GitHub is a mock behind `DEPS_CLI_TEST_HTTP_MIRROR`; OSV checks are switched off.

#![cfg(all(feature = "test-util", feature = "github-actions"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

const WARNING: &str = "stale; run `gh actions-lock`";

fn lock_of(workflow: &str) -> String {
    format!(
        "version: v0.0.3\nworkflows:\n  .github/workflows/{workflow}:\n    - \
         actions/checkout@v4.1.0\n"
    )
}

/// Runs `update` over a one-step workflow `ci.yml` and returns `(stderr, workflow afterwards)`.
async fn update(lock: &str, extra: &[&str]) -> (String, String) {
    let mut mock = mockito::Server::new_async().await;
    let tags = format!(
        r#"[{{"name":"v5.0.0","commit":{{"sha":"{}"}}}},{{"name":"v4.1.0","commit":{{"sha":"{}"}}}}]"#,
        "a".repeat(40),
        "b".repeat(40)
    );
    mock.mock(
        "GET",
        mockito::Matcher::Regex(r"^/api\.github\.com/repos/actions/checkout/tags".into()),
    )
    .with_body(tags)
    .create_async()
    .await;
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let (project, home) = (root.join("project"), root.join("home"));
    let workflows = project.join(".github/workflows");
    std::fs::create_dir_all(&workflows).expect("workflows dir");
    std::fs::create_dir_all(&home).expect("home dir");
    let workflow = workflows.join("ci.yml");
    std::fs::write(
        &workflow,
        "on: push\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4.1.0\n",
    )
    .expect("workflow");
    std::fs::write(workflows.join("actions.lock"), lock).expect("lock");

    std::fs::write(
        project.join("deps.toml"),
        "[diagnostics]\nvulnerabilities_enabled = false\n",
    )
    .expect("config");

    let output = isolate::deps_cli::<tokio::process::Command>()
        .args(["update", "--cache-persistence", "memory"])
        .args(["--config", "deps.toml"])
        .args(extra)
        .arg(".github/workflows/ci.yml")
        .current_dir(&project)
        .env_remove("GITHUB_TOKEN")
        .env("NO_PROXY", "127.0.0.1")
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .output()
        .await
        .expect("run deps-cli");
    (
        String::from_utf8_lossy(&output.stderr).into_owned(),
        std::fs::read_to_string(workflow).expect("workflow after"),
    )
}

#[tokio::test]
async fn a_written_lock_managed_ref_warns_that_the_lock_is_stale() {
    let (stderr, workflow) = update(&lock_of("ci.yml"), &[]).await;
    assert!(workflow.contains("actions/checkout@v5.0.0"), "{stderr}");
    assert!(stderr.contains("the update left"), "{stderr}");
    assert!(stderr.contains(WARNING), "{stderr}");
}

#[tokio::test]
async fn a_dry_run_says_the_lock_would_become_stale() {
    let (stderr, workflow) = update(&lock_of("ci.yml"), &["--dry-run"]).await;
    assert!(workflow.contains("actions/checkout@v4.1.0"), "{stderr}");
    assert!(stderr.contains("the update would leave"), "{stderr}");
    assert!(stderr.contains(WARNING), "{stderr}");
}

#[tokio::test]
async fn a_workflow_outside_the_lock_is_updated_silently() {
    let (stderr, workflow) = update(&lock_of("other.yml"), &[]).await;
    assert!(workflow.contains("actions/checkout@v5.0.0"), "{stderr}");
    assert!(!stderr.contains(WARNING), "{stderr}");
}
