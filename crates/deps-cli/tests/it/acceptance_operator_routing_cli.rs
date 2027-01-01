//! Acceptance tests (tester-owned) for #2614 through `deps-cli`.

#![cfg(feature = "pypi")]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::process::Output;

const NOTICE: &str = "PIP_INDEX_URL may send PyPI packages to another source, so they were not checked against public registries";

fn check(index_url: Option<&str>, args: &[&str]) -> Output {
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join("requirements.txt"), "zzcorp==1.0.0\n").expect("manifest");
    let mut command = isolate::deps_cli::<std::process::Command>();
    command
        .args(["check", "--cache-persistence", "memory"])
        .args(args)
        .arg(dir.path())
        .env_remove("PIP_INDEX_URL")
        // Nothing but the fixture may leave the machine.
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    if let Some(url) = index_url {
        command.env("PIP_INDEX_URL", url);
    }
    command.output().expect("run deps-cli")
}

#[test]
fn check_names_the_operator_setting_without_its_value() {
    let output = check(
        Some("http://user:topsecret@pypi.corp.invalid/simple"),
        &["--fail-on", "unchecked"],
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(NOTICE), "{stderr}");
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    for leak in ["corp.invalid", "topsecret"] {
        assert!(
            !stderr.contains(leak) && !stdout.contains(leak),
            "{leak}: {stdout}\n{stderr}"
        );
    }
}

#[test]
fn check_prints_no_routing_notice_without_an_operator_setting() {
    let output = check(None, &[]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("may send PyPI packages to another source"),
        "{stderr}"
    );
}
