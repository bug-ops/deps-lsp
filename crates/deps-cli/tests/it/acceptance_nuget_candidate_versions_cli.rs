//! #2298: an item whose `<Version>` is conditional or declared more than once is scanned for
//! EVERY candidate version, with no lock file, and fails `--fail-on vulnerable` when any
//! candidate is vulnerable. A clean pair stays clean.
//!
//! Drives the real `check_manifest` pipeline and `exit_code` against a mock OSV server that
//! flags only version `12.0.1`.

#![cfg(feature = "nuget")]
#![expect(clippy::expect_used, reason = "test code")]

use std::sync::Arc;

use deps_cli::exit::{EXIT_CLEAN, EXIT_POLICY_VIOLATION, ExecutionOutcome, exit_code};
use deps_cli::report::{
    Category, CheckContext, CheckReport, FailOnPolicy, FailOnToken, OsvCoverage, check_manifest,
};
use deps_cli::walk;
use deps_core::lsp_helpers::exemption::OperatorExemptions;
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::osv::OsvClient;
use deps_core::policy_config::PolicyConfig;
use deps_core::{EcosystemRegistry, HttpCache};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const VULNERABLE: &str = "12.0.1";
const ADVISORY: &str = "GHSA-nuge-nuge-nuge";

/// A package id no registry knows, so the registry lookup is an instant miss.
const PACKAGE: &str = "Deps.Lsp.Fixture.Candidates";

fn project(item: &str) -> (&'static str, String) {
    (
        "App.csproj",
        format!("<Project><ItemGroup>{item}</ItemGroup></Project>"),
    )
}

fn props(item: &str) -> (&'static str, String) {
    (
        "Directory.Packages.props",
        format!("<Project><ItemGroup>{item}</ItemGroup></Project>"),
    )
}

fn reference(attrs: &str, children: &str) -> String {
    format!("<PackageReference Include=\"{PACKAGE}\"{attrs}>{children}</PackageReference>")
}

fn package_version(attrs: &str, children: &str) -> String {
    format!("<PackageVersion Include=\"{PACKAGE}\"{attrs}>{children}</PackageVersion>")
}

fn conditional(version: &str, condition: &str) -> String {
    format!("<Version Condition=\"{condition}\">{version}</Version>")
}

/// Runs `check` over the fixture and returns the exit code for `--fail-on vulnerable`.
async fn exit_for(file: &str, content: &str) -> i32 {
    check(
        &[(file, content)],
        &FailOnPolicy::new(vec![Category::Vulnerable]),
    )
    .await
    .0
}

/// Runs `check` over the files and returns the exit code under `fail_on` with the run's OSV
/// coverage, whose note is what `check` prints on stderr.
async fn check(files: &[(&str, &str)], fail_on: &FailOnPolicy) -> (i32, OsvCoverage) {
    let mut osv = mockito::Server::new_async().await;
    let _batch = osv
        .mock("POST", "/v1/querybatch")
        .with_body_from_request(|request| {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let results: Vec<serde_json::Value> = body
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .expect("queries")
                .iter()
                .map(|query| {
                    let hit = query.get("version").and_then(serde_json::Value::as_str)
                        == Some(VULNERABLE);
                    if hit {
                        serde_json::json!({"vulns": [
                            {"id": ADVISORY, "modified": "2023-01-01T00:00:00Z"}
                        ]})
                    } else {
                        serde_json::json!({"vulns": []})
                    }
                })
                .collect();
            serde_json::json!({ "results": results })
                .to_string()
                .into_bytes()
        })
        .expect_at_least(1)
        .create_async()
        .await;
    let _record = osv
        .mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
        .with_status(200)
        .with_body(format!(
            r#"{{"id":"{ADVISORY}","modified":"2023-01-01T00:00:00Z","summary":"s",
            "affected":[{{"package":{{"name":"{PACKAGE}","ecosystem":"NuGet"}},
            "ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"13.0.0"}}]}}]}}]}}"#
        ))
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("project dir");
    for (file, content) in files {
        std::fs::write(dir.path().join(file), content).expect("write file");
    }

    let policy = PolicyConfig::default();
    let runtime =
        EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&MapEnv::new()));
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
    let ctx = CheckContext {
        cache: Arc::clone(&cache),
        osv: Arc::new(OsvClient::for_test(Arc::clone(&cache), osv.url())),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        policy: policy.clone(),
        advisory_exemptions: Arc::new(OperatorExemptions::none()),
    };

    let outcome = walk::walk(
        &[dir.path().to_path_buf()],
        &registry,
        walk::GitignorePolicy::Ignore,
        walk::SymlinkPolicy::Skip,
    );
    let mut report = CheckReport::default();
    let mut coverage = OsvCoverage::default();
    for manifest in outcome.manifests() {
        let text = std::fs::read_to_string(&manifest.path).expect("read manifest");
        let result = check_manifest(
            &manifest.ecosystem,
            &manifest.uri_path,
            &manifest.display_path,
            &text,
            &ctx,
        )
        .await
        .expect("check_manifest");
        coverage.add(&result.osv_coverage);
        report.findings.extend(result.findings);
    }
    let code = exit_code(
        &report,
        fail_on,
        &coverage,
        policy.osv_checks(),
        ExecutionOutcome::Clean,
    );
    (code, coverage)
}

fn pairs(first: &str, second: &str) -> Vec<(&'static str, String)> {
    let both = |a: &str, b: &str| {
        format!(
            "{}{}",
            conditional(a, "'$(A)'=='1'"),
            conditional(b, "'$(A)'=='2'")
        )
    };
    vec![
        project(&reference("", &both(first, second))),
        project(&reference("", &both(second, first))),
        project(&reference(
            &format!(" Version=\"{first}\""),
            &conditional(second, "'$(A)'=='2'"),
        )),
        project(&reference(
            &format!(" Version=\"{second}\""),
            &conditional(first, "'$(A)'=='2'"),
        )),
        props(&package_version("", &both(first, second))),
        props(&package_version("", &both(second, first))),
        props(&package_version(
            &format!(" Version=\"{first}\""),
            &conditional(second, "'$(A)'=='2'"),
        )),
    ]
}

#[tokio::test]
async fn any_vulnerable_candidate_fails_vulnerable_without_a_lock_file() {
    for (file, content) in pairs("13.0.3", VULNERABLE) {
        assert_eq!(
            exit_for(file, &content).await,
            EXIT_POLICY_VIOLATION,
            "{file}: {content}"
        );
    }
}

#[tokio::test]
async fn a_clean_candidate_pair_stays_clean() {
    for (file, content) in pairs("13.0.3", "13.0.4") {
        assert_eq!(
            exit_for(file, &content).await,
            EXIT_CLEAN,
            "{file}: {content}"
        );
    }
}

/// Two conditional candidates that MSBuild properties decide: no version is readable.
fn unresolved_item() -> (&'static str, String) {
    project(&reference(
        "",
        &format!(
            "{}{}",
            conditional("$(Pinned)", "'$(A)'=='1'"),
            conditional("", "'$(A)'=='2'")
        ),
    ))
}

const LOCK_OF_ANOTHER_PACKAGE: &str = r#"{"version": 1, "dependencies": {"net8.0": {
    "Other.Package": {"type": "Direct", "requested": "[1.0.0, )", "resolved": "1.0.0"}
}}}"#;

/// #2298: the collapsed unresolved entry is an unchecked dependency once a lock file exists
/// that does not list it, so `check` prints the incomplete-scan note and `--fail-on unchecked`
/// exits 1.
#[tokio::test]
async fn unresolved_candidate_is_reported_unchecked_when_a_lock_file_does_not_list_it() {
    let (file, content) = unresolved_item();
    let (code, coverage) = check(
        &[
            (file, &content),
            ("packages.lock.json", LOCK_OF_ANOTHER_PACKAGE),
        ],
        &FailOnPolicy::from_tokens(&[FailOnToken::Unchecked]),
    )
    .await;

    assert_eq!(code, EXIT_POLICY_VIOLATION);
    assert_eq!(coverage.unchecked(), 1);
    let note = coverage.note().expect("the unchecked dependency is noted");
    assert!(
        note.contains("vulnerability scan incomplete for 1 dependency"),
        "{note}"
    );
}

/// Without a lock file nothing is expected to resolve, so the same entry is not a coverage gap
/// (#1946: input-limited skips never fail the gate).
#[tokio::test]
async fn unresolved_candidate_without_a_lock_file_is_not_a_coverage_gap() {
    let (file, content) = unresolved_item();
    let (code, coverage) = check(
        &[(file, &content)],
        &FailOnPolicy::from_tokens(&[FailOnToken::Unchecked]),
    )
    .await;

    assert_eq!(code, EXIT_CLEAN);
    assert_eq!(coverage.unchecked(), 0);
}
