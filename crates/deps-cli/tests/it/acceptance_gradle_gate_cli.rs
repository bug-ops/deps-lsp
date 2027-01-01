//! #2424 and #2423 acceptance through the real `deps-cli check` binary.
//!
//! OSV is a `mockito` server reached through `DEPS_OSV_BASE_URL`; every other outbound request
//! goes to a dead proxy.

#![cfg(all(feature = "gradle", feature = "bundler", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::process::Output;

use native_advisory::{AdvisoryFixture, osv_with_advisory};

#[path = "../native_advisory/mod.rs"]
mod native_advisory;

fn check(files: &[(&str, &str)], osv_url: &str, args: &[&str]) -> Output {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let project = root.join("project");
    let home = root.join("home");
    std::fs::create_dir_all(&project).expect("project dir");
    std::fs::create_dir_all(&home).expect("home dir");
    for (name, content) in files {
        std::fs::write(project.join(name), content).expect("write fixture");
    }
    isolate::deps_cli::<std::process::Command>()
        .args(["check", "--cache-persistence", "memory"])
        .args(args)
        .current_dir(&project)
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", &home)
        .env("DEPS_OSV_BASE_URL", osv_url)
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .output()
        .expect("run deps-cli")
}

fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

async fn junit_osv() -> (mockito::ServerGuard, impl Sized) {
    osv_with_advisory(&AdvisoryFixture {
        ecosystem: "Maven",
        package: "junit:junit",
        range_type: "ECOSYSTEM",
        vulnerable: "4.12",
        fixed: "4.13.1",
    })
    .await
}

#[tokio::test]
async fn check_reports_the_advisory_declared_after_an_unclosed_call() {
    let (osv, _mocks) = junit_osv().await;
    let output = check(
        &[(
            "build.gradle.kts",
            "dependencies {\n    implementation(\n    implementation(\"junit:junit:4.12\")\n}\n",
        )],
        &osv.url(),
        &["--format", "json", "build.gradle.kts"],
    );
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("junit:junit"), "{out}");
}

async fn assert_private_dependency_is_unchecked(files: &[(&str, &str)], manifest: &str) {
    let (osv, _mocks) = junit_osv().await;
    let ungated = check(files, &osv.url(), &[manifest]);
    assert_eq!(ungated.status.code(), Some(0), "{}", text(&ungated));

    let gated = check(files, &osv.url(), &["--fail-on", "unchecked", manifest]);
    let out = text(&gated);
    assert_eq!(gated.status.code(), Some(1), "{out}");
    assert!(out.to_lowercase().contains("private"), "no note: {out}");
}

#[tokio::test]
async fn check_fail_on_unchecked_trips_for_a_gradle_private_repository() {
    assert_private_dependency_is_unchecked(
        &[(
            "build.gradle",
            "repositories {\n    maven { url 'https://p.example.invalid/m2'; content { includeGroup 'com.acme.verify' } }\n    mavenCentral()\n}\ndependencies { implementation 'com.acme.verify:lib:1.0' }\n",
        )],
        "build.gradle",
    )
    .await;
}

#[tokio::test]
async fn check_fail_on_unchecked_trips_for_a_bundler_private_source() {
    assert_private_dependency_is_unchecked(
        &[(
            "Gemfile",
            "source 'https://rubygems.org'\n\nsource 'https://gems.example.invalid' do\n  gem 'acme-lib', '1.0.0'\nend\n",
        )],
        "Gemfile",
    )
    .await;
}
