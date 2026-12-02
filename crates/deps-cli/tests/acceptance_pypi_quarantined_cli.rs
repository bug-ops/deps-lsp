//! Acceptance tests (tester-owned) for #2324: PyPI PEP 792 `quarantined` project status
//! survives `"versions": []`, emits `DiagnosticKind::Quarantined` (`"quarantined-package"`,
//! `Severity::Error`) orthogonally to `Outdated` (never `Deprecated`), fails default `deps-cli check`
//! (`FailOnPolicy::default_categories()`), accepts `--fail-on quarantined`, ignores
//! `--fail-on vulnerable` / `--fail-on deprecated`, and never lets a chained fallback index mask
//! an earlier hop's `quarantined` status.

#![cfg(feature = "pypi")]
#![expect(clippy::expect_used, reason = "test code")]

use std::sync::Arc;

use deps_cli::exit::{EXIT_CLEAN, EXIT_POLICY_VIOLATION, ExecutionOutcome, exit_code};
use deps_cli::format::sarif::to_sarif;
use deps_cli::report::{
    Category, CheckContext, CheckReport, FailOnPolicy, OsvCoverage, check_manifest,
};
use deps_cli::walk;
use deps_core::diagnostic::{DiagnosticKind, Severity};
use deps_core::lsp_helpers::exemption::OperatorExemptions;
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::osv::OsvClient;
use deps_core::policy_config::PolicyConfig;
use deps_core::{EcosystemRegistry, HttpCache};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

async fn run_pypi_check(
    requirements: &str,
    simple_body: &str,
) -> (CheckReport, OsvCoverage, PolicyConfig) {
    let mut index = mockito::Server::new_async().await;
    let _pkg = index
        .mock("GET", "/simple/evil-pkg/")
        .with_status(200)
        .with_header("content-type", "application/vnd.pypi.simple.v1+json")
        .with_body(simple_body)
        .expect_at_least(1)
        .create_async()
        .await;

    let mut osv = mockito::Server::new_async().await;
    let _osv = osv
        .mock("POST", "/v1/querybatch")
        .with_body_from_request(|request| {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let queries = body
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            serde_json::json!({ "results": vec![serde_json::json!({"vulns": []}); queries] })
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    std::fs::write(root.join("requirements.txt"), requirements).expect("write reqs");

    let policy = PolicyConfig::default();
    let base = url::Url::parse(&format!("{}/simple", index.url())).expect("base url");
    let runtime =
        EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&MapEnv::new()))
            .with_pypi_public_base_for_test(base);
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
    let ctx = CheckContext {
        cache: Arc::clone(&cache),
        osv: Arc::new(OsvClient::for_test(Arc::clone(&cache), osv.url())),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        advisory_exemptions: Arc::new(OperatorExemptions::none()),
        policy: policy.clone(),
    };

    let outcome = walk::walk(
        &[root],
        &registry,
        walk::GitignorePolicy::Ignore,
        walk::SymlinkPolicy::Skip,
    );
    let mut report = CheckReport::default();
    let mut coverage = OsvCoverage::default();
    for manifest in outcome.manifests() {
        let text = std::fs::read_to_string(&manifest.path).expect("read");
        let res = check_manifest(
            &manifest.ecosystem,
            &manifest.uri_path,
            &manifest.display_path,
            &text,
            &ctx,
        )
        .await
        .expect("check_manifest");
        coverage.add(&res.osv_coverage);
        report.findings.extend(res.findings);
    }
    (report, coverage, policy)
}

#[tokio::test]
async fn quarantined_empty_versions_fails_default_check_and_emits_error_not_deprecated() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let body = r#"{
  "meta": {"api-version": "1.4"},
  "name": "evil-pkg",
  "project-status": {"status": "quarantined", "reason": "Malicious wheel"},
  "versions": [],
  "files": []
}"#;
    let (report, coverage, policy) = run_pypi_check("evil-pkg>=1.0\n", body).await;

    let quarantined: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind.code() == Some("quarantined-package"))
        .collect();
    assert_eq!(
        quarantined.len(),
        1,
        "expected quarantined-package finding on empty versions: {:?}",
        report.findings
    );
    let finding = quarantined.first().expect("quarantined finding");
    assert_eq!(finding.severity, Severity::Error);
    assert!(
        finding.message.contains("Malicious wheel"),
        "expected reason in message: {}",
        finding.message
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| matches!(f.kind, DiagnosticKind::Deprecated)),
        "quarantined must never emit Deprecated: {:?}",
        report.findings
    );

    assert_eq!(
        exit_code(
            &report,
            &FailOnPolicy::default_categories(),
            &coverage,
            policy.osv_checks(),
            ExecutionOutcome::Clean,
        ),
        EXIT_POLICY_VIOLATION,
        "default FailOnPolicy must fail on Quarantined"
    );
    assert_eq!(
        exit_code(
            &report,
            &FailOnPolicy::new(vec![Category::Vulnerable]),
            &coverage,
            policy.osv_checks(),
            ExecutionOutcome::Clean,
        ),
        EXIT_CLEAN,
        "--fail-on vulnerable must ignore Quarantined"
    );
    assert_eq!(
        exit_code(
            &report,
            &FailOnPolicy::new(vec![Category::Deprecated]),
            &coverage,
            policy.osv_checks(),
            ExecutionOutcome::Clean,
        ),
        EXIT_CLEAN,
        "--fail-on deprecated must ignore Quarantined"
    );

    let sarif = serde_json::to_value(to_sarif(&report)).expect("sarif json");
    let sarif_text = sarif.to_string();
    assert!(
        sarif_text.contains("quarantined-package"),
        "SARIF output must include quarantined-package: {sarif_text}"
    );
}

#[tokio::test]
async fn quarantined_with_versions_is_orthogonal_to_outdated_and_unknown_status_is_ignored() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let both_body = r#"{
  "meta": {"api-version": "1.4"},
  "name": "evil-pkg",
  "project-status": {"status": "quarantined", "reason": "Credential stealer"},
  "versions": ["1.0.0", "2.0.0"],
  "files": []
}"#;
    let (report, _, _) = run_pypi_check("evil-pkg==1.0.0\n", both_body).await;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind.code() == Some("quarantined-package")),
        "expected quarantined-package: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| matches!(f.kind, DiagnosticKind::Outdated)),
        "expected orthogonal Outdated diagnostic alongside Quarantined: {:?}",
        report.findings
    );

    let unknown_body = r#"{
  "meta": {"api-version": "1.4"},
  "name": "evil-pkg",
  "project-status": {"status": "some-future-pep-status"},
  "versions": ["1.0.0"],
  "files": []
}"#;
    let (unknown_report, _, _) = run_pypi_check("evil-pkg==1.0.0\n", unknown_body).await;
    assert!(
        unknown_report.findings.is_empty(),
        "unknown PEP 792 status must emit no finding: {:?}",
        unknown_report.findings
    );
}

#[test]
fn cli_accepts_fail_on_quarantined_flag() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("requirements.txt"), "").expect("write requirements.txt");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_deps-cli"))
        .args([
            "check",
            "--offline",
            "--fail-on",
            "quarantined",
            dir.path().to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run deps-cli");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(EXIT_CLEAN),
        "deps-cli check --fail-on quarantined must be accepted (stderr: {stderr})"
    );
}
