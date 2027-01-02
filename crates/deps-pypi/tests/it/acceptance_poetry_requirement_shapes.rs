//! Acceptance tests (tester-owned) for #2230: Poetry unions, space-separated clauses and the
//! single-equals exact form are understood, so an admitted latest release is not reported
//! outdated.

#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::lsp_helpers::{
    DiagnosticSeverities, PackageVersions, generate_diagnostics_from_cache,
};
use deps_core::{ConcreteVersion, EcosystemId, NormalizedName, PublishTime, VersionData};
use deps_pypi::{PypiFormatter, PypiParser};

fn diagnostics_for(requirement: &str, latest: &str, available: &[&str]) -> Vec<String> {
    let content = format!("[tool.poetry.dependencies]\nrequests = \"{requirement}\"\n");
    let uri = deps_core::test_util::test_uri("/project/pyproject.toml");
    let parsed = PypiParser::new()
        .parse_content(&content, &uri)
        .expect("manifest");
    let listed: Vec<ConcreteVersion> = available.iter().map(|v| ConcreteVersion::new(*v)).collect();
    let cached = HashMap::from([(
        NormalizedName::for_test("requests"),
        PackageVersions::new(ConcreteVersion::new(latest), Arc::from(listed)),
    )]);
    let resolved = HashMap::new();

    generate_diagnostics_from_cache(
        &parsed,
        VersionData::new(&cached, &resolved).with_ecosystem(EcosystemId::Pypi),
        &PypiFormatter,
        &uri,
        deps_core::freshness::FreshnessSettings::default(),
        DiagnosticSeverities::default(),
        PublishTime::now(),
    )
    .iter()
    .map(|diagnostic| diagnostic.message().to_owned())
    .collect()
}

#[test]
fn union_admitting_latest_is_not_outdated() {
    let control = diagnostics_for("^2.0", "3.0.0", &["3.0.0", "2.9.0"]);
    assert!(!control.is_empty(), "the check can report at all");

    let reported = diagnostics_for("^2.19 || ^3.0", "3.0.0", &["3.0.0", "2.19.0"]);

    assert!(reported.is_empty(), "{reported:?}");
}

#[test]
fn single_pipe_union_admitting_latest_is_not_outdated() {
    let reported = diagnostics_for("^2.19 | ^3.0", "3.0.0", &["3.0.0", "2.19.0"]);

    assert!(reported.is_empty(), "{reported:?}");
}

#[test]
fn space_separated_clauses_admitting_latest_are_not_outdated() {
    let reported = diagnostics_for(">=2.0 <3.0", "2.9.0", &["2.9.0", "2.0.0"]);

    assert!(reported.is_empty(), "{reported:?}");
}

#[test]
fn single_equals_exact_requirement_at_latest_is_not_outdated() {
    let reported = diagnostics_for("=2.34.2", "2.34.2", &["2.34.2", "2.30.0"]);

    assert!(reported.is_empty(), "{reported:?}");
}
