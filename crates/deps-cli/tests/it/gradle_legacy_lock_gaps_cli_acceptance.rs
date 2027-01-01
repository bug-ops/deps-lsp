//! #2544 acceptance: an unreadable `gradle/dependency-locks/` directory must surface a
//! lock-file coverage gap instead of silently reporting `LockPresence::Absent`.

#![cfg(all(unix, feature = "gradle", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::process::Output;

use deps_core::fs_probe::deny_read;
use serde_json::Value;

fn setup_gradle_project(
    dep: &str,
) -> Option<(tempfile::TempDir, deps_core::fs_probe::DeniedDirectory)> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical tempdir");
    std::fs::write(
        root.join("build.gradle"),
        format!("dependencies {{\n    implementation '{dep}'\n}}\n"),
    )
    .expect("write build.gradle");
    let locks_dir = root.join("gradle/dependency-locks");
    std::fs::create_dir_all(&locks_dir).expect("mkdir dependency-locks");
    std::fs::write(locks_dir.join("compileClasspath.lockfile"), "empty=\n")
        .expect("write lockfile");
    let denied = deny_read(&locks_dir)?;
    Some((dir, denied))
}

async fn run_check_with_mocks(dir: &std::path::Path, extra_args: &[&str]) -> Output {
    let mut mirror = mockito::Server::new_async().await;
    let _maven_meta = mirror
        .mock(
            "GET",
            "/repo1.maven.org/maven2/com/example/lib/maven-metadata.xml",
        )
        .with_status(200)
        .with_body(
            "<metadata><groupId>com.example</groupId><artifactId>lib</artifactId><versioning><versions><version>1.0.0</version></versions></versioning></metadata>",
        )
        .expect_at_least(0)
        .create_async()
        .await;

    let mut osv = mockito::Server::new_async().await;
    let _osv_batch = osv
        .mock("POST", "/v1/querybatch")
        .with_status(200)
        .with_body(r#"{"results":[]}"#)
        .expect_at_least(0)
        .create_async()
        .await;

    isolate::deps_cli::<std::process::Command>()
        .args(["check", "--cache-persistence", "memory"])
        .args(extra_args)
        .arg("build.gradle")
        .current_dir(dir)
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("DEPS_OSV_BASE_URL", osv.url())
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mirror.url())
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .output()
        .expect("run deps-cli")
}

#[tokio::test]
async fn unreadable_legacy_dependency_locks_trips_fail_on_unchecked() {
    let Some((dir, _denied)) = setup_gradle_project("com.example:lib:1.+") else {
        return;
    };
    let output = run_check_with_mocks(dir.path(), &["--fail-on", "unchecked"]).await;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "unreadable gradle/dependency-locks/ must fail `--fail-on unchecked`: {combined}"
    );
}

#[tokio::test]
async fn unreadable_legacy_dependency_locks_records_scan_incomplete_in_json_report() {
    let Some((dir, _denied)) = setup_gradle_project("com.example:lib:1.+") else {
        return;
    };
    let output = run_check_with_mocks(dir.path(), &["--format", "json"]).await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let json: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!("valid JSON report expected ({err}): {stdout}; stderr: {stderr}")
    });
    assert!(
        stderr.contains("vulnerability scan incomplete"),
        "expected `vulnerability scan incomplete` note on stderr when gradle/dependency-locks/ is unreadable: {stderr}"
    );
    assert!(
        stderr.contains("deps-cli: warning:") && stderr.contains("dependency-locks"),
        "expected walk-gap warning naming dependency-locks on stderr: {stderr}"
    );
    let has_notice = json
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("message")
                    .and_then(Value::as_str)
                    .is_some_and(|msg| {
                        msg.contains("vulnerability data was not checked")
                            && msg.contains("no resolved or exact version was available to query")
                    })
            })
        });
    assert!(
        has_notice,
        "expected unchecked Notice diagnostic in JSON findings when gradle/dependency-locks/ is unreadable: {json}"
    );
}
