//! Regression for #2196: every constraint of Poetry's multiple-constraints form is scanned and
//! reported under its own OSV verdict, and a git constraint beside them gets none.

#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::lsp_helpers::{
    DiagnosticSeverities, generate_diagnostics_from_cache, resolve_in_use_versions,
};
use deps_core::osv::{
    OsvClient, OsvPackageName, OsvQueryName, ScanTarget, vuln_key_for, vulnerability_keys,
};
use deps_core::{EcosystemId, PackageKey, PublishTime, VersionData};
use deps_pypi::{PypiFormatter, PypiParser};

const VULNERABLE: &str = "2.19.0";
const ADVISORY: &str = "GHSA-aaaa-bbbb-cccc";

const SAFE_ELEMENT: &str = r#"{ version = "2.34.2", python = "<3.9" }"#;
const VULNERABLE_ELEMENT: &str = r#"{ version = "2.19.0", python = ">=3.9" }"#;
const GIT_ELEMENT: &str = r#"{ git = "https://github.com/psf/requests.git", python = ">=3.13" }"#;

async fn mock_osv() -> mockito::ServerGuard {
    let mut server = mockito::Server::new_async().await;
    server
        .mock("POST", "/v1/querybatch")
        .with_body_from_request(|request| {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let results: Vec<_> = body
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .expect("queries")
                .iter()
                .map(|query| {
                    if query["version"] == VULNERABLE {
                        serde_json::json!({"vulns": [
                            {"id": ADVISORY, "modified": "2025-01-01T00:00:00Z"}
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
    server
        .mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
        .with_body(format!(
            r#"{{"id":"{ADVISORY}","modified":"2025-01-01T00:00:00Z","summary":"Leaked header",
            "affected":[{{"package":{{"name":"requests","ecosystem":"PyPI"}},
            "ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"2.20.0"}}]}}]}}]}}"#
        ))
        .create_async()
        .await;
    server
}

/// Lines of the manifest that carry the advisory, scanning each occurrence as the engine does:
/// one query per distinct vulnerability key.
async fn advisory_lines(elements: &[&str]) -> Vec<u32> {
    let content = format!(
        "[tool.poetry.dependencies]\nrequests = [\n  {},\n]\n",
        elements.join(",\n  ")
    );
    let uri = deps_core::test_util::test_uri("/project/pyproject.toml");
    let parsed = PypiParser::new()
        .parse_content(&content, &uri)
        .expect("manifest");
    assert_eq!(parsed.dependencies.len(), elements.len());
    for (dep, element) in parsed.dependencies.iter().zip(elements) {
        assert_eq!(
            dep.version_range.is_none(),
            *element == GIT_ELEMENT,
            "{element}"
        );
    }

    let formatter = PypiFormatter;
    let resolved = HashMap::new();
    let keys = vulnerability_keys(&parsed, &resolved, None, &formatter, EcosystemId::Pypi);
    let mut targets: Vec<ScanTarget> = Vec::new();
    for dep in &parsed.dependencies {
        let package = PackageKey::new(&dep.name, &formatter);
        let Some(versions) = resolve_in_use_versions(
            dep,
            &package,
            &resolved,
            None,
            &formatter,
            EcosystemId::Pypi,
        ) else {
            continue;
        };
        let key = vuln_key_for(dep, Some(&keys), &formatter);
        if targets.iter().all(|target| target.key != key) {
            targets.push(ScanTarget::from_native(
                key,
                OsvQueryName::Confirmed(OsvPackageName::new("requests").expect("name")),
                versions.primary().clone(),
                &formatter,
            ));
        }
    }

    let server = mock_osv().await;
    let osv = OsvClient::for_test(Arc::new(deps_core::HttpCache::new()), server.url());
    let vulnerabilities = osv
        .scan(
            EcosystemId::Pypi,
            &targets,
            std::time::Duration::from_secs(30),
        )
        .await;

    let cached = HashMap::new();
    let diagnostics = generate_diagnostics_from_cache(
        &parsed,
        VersionData::new(&cached, &resolved)
            .with_vulnerabilities(&vulnerabilities)
            .with_ecosystem(EcosystemId::Pypi),
        &formatter,
        &uri,
        deps_core::freshness::FreshnessSettings::default(),
        DiagnosticSeverities::default(),
        PublishTime::now(),
    );
    let mut lines: Vec<u32> = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.message().contains(ADVISORY))
        .map(|diagnostic| diagnostic.range.start.line)
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn a_name_anchored_notice_is_not_repeated_per_constraint() {
    let content = format!(
        "[tool.poetry.dependencies]\nrequests = [\n  {SAFE_ELEMENT},\n  {VULNERABLE_ELEMENT},\n]\n"
    );
    let uri = deps_core::test_util::test_uri("/project/pyproject.toml");
    let parsed = PypiParser::new()
        .parse_content(&content, &uri)
        .expect("manifest");
    let (cached, resolved) = (HashMap::new(), HashMap::new());

    let diagnostics = generate_diagnostics_from_cache(
        &parsed,
        VersionData::new(&cached, &resolved),
        &PypiFormatter,
        &uri,
        deps_core::freshness::FreshnessSettings::default(),
        DiagnosticSeverities::default(),
        PublishTime::now(),
    );

    let unknown = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.message().contains("Unknown package"))
        .count();
    assert_eq!(unknown, 1, "{diagnostics:?}");
}

#[tokio::test]
async fn only_the_vulnerable_constraint_carries_the_advisory_in_either_order() {
    assert_eq!(
        advisory_lines(&[SAFE_ELEMENT, VULNERABLE_ELEMENT]).await,
        [3]
    );
    assert_eq!(
        advisory_lines(&[VULNERABLE_ELEMENT, SAFE_ELEMENT]).await,
        [2]
    );
}

#[tokio::test]
async fn a_git_constraint_beside_them_gets_no_advisory() {
    assert_eq!(
        advisory_lines(&[GIT_ELEMENT, VULNERABLE_ELEMENT, SAFE_ELEMENT]).await,
        [3]
    );
    assert_eq!(
        advisory_lines(&[VULNERABLE_ELEMENT, SAFE_ELEMENT, GIT_ELEMENT]).await,
        [2]
    );
}
