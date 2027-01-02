//! #2230: a Poetry `||` union is checked but never written: no single version replaces its
//! branches without dropping some.

#![expect(clippy::expect_used, reason = "test code")]

use std::assert_matches;
use std::collections::HashMap;
use std::sync::Arc;

use deps_core::edit::{UnplannableReason, UpdateCandidate, collect_update_candidates};
use deps_core::lsp_helpers::PackageVersions;
use deps_core::{ConcreteVersion, EcosystemId, NormalizedName, VersionData};
use deps_pypi::{PypiFormatter, PypiParser};

fn candidates(requirement: &str) -> Vec<UpdateCandidate> {
    let content = format!("[tool.poetry.dependencies]\nrequests = \"{requirement}\"\n");
    let uri = deps_core::test_util::test_uri("/project/pyproject.toml");
    let parsed = PypiParser::new()
        .parse_content(&content, &uri)
        .expect("manifest");
    let listed = [
        ConcreteVersion::new("4.0.0"),
        ConcreteVersion::new("3.0.0"),
        ConcreteVersion::new("1.0.0"),
    ];
    let cached = HashMap::from([(
        NormalizedName::for_test("requests"),
        PackageVersions::new(ConcreteVersion::new("4.0.0"), Arc::from(listed)),
    )]);
    let resolved = HashMap::new();

    collect_update_candidates(
        &parsed,
        &content,
        VersionData::new(&cached, &resolved).with_ecosystem(EcosystemId::Pypi),
        deps_core::freshness::FreshnessSettings::default(),
        &PypiFormatter,
    )
}

#[test]
fn single_branch_requirement_is_planned() {
    let found = candidates("^1.0");

    assert_matches!(
        found.as_slice(),
        [UpdateCandidate::Planned(_)],
        "the control must plan an edit"
    );
}

#[test]
fn union_is_not_rewritten() {
    for requirement in ["^1.0 || ^3.0", "^1.0 | ^3.0"] {
        let found = candidates(requirement);

        assert_matches!(
            found.as_slice(),
            [UpdateCandidate::Unplannable {
                reason: UnplannableReason::NoOpRewrite,
                ..
            }],
            "{requirement}"
        );
    }
}
