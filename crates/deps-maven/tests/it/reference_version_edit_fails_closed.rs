//! #2216: a version written with a character reference keeps its raw span, which never matches
//! the decoded text, so no edit is planned for it.

#![expect(clippy::expect_used, reason = "test code")]

use std::assert_matches;
use std::collections::HashMap;
use std::sync::Arc;

use deps_core::edit::{UnplannableReason, UpdateCandidate, collect_update_candidates};
use deps_core::lsp_helpers::PackageVersions;
use deps_core::{ConcreteVersion, EcosystemId, NormalizedName, VersionData};
use deps_maven::{MavenFormatter, parse_pom_xml};

fn candidates(version: &str) -> Vec<UpdateCandidate> {
    let content = format!(
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>{version}</version></dependency></dependencies></project>"
    );
    let uri = url::Url::parse("file:///project/pom.xml").expect("uri");
    let parsed = parse_pom_xml(&content, &uri).expect("parse");
    let listed = [ConcreteVersion::new("2.0.0"), ConcreteVersion::new("1.7.0")];
    let cached = HashMap::from([(
        NormalizedName::for_test("g:a"),
        PackageVersions::new(ConcreteVersion::new("2.0.0"), Arc::from(listed)),
    )]);
    let resolved = HashMap::new();

    collect_update_candidates(
        &parsed,
        &content,
        VersionData::new(&cached, &resolved).with_ecosystem(EcosystemId::Maven),
        deps_core::freshness::FreshnessSettings::default(),
        &MavenFormatter,
    )
}

#[test]
fn literal_version_is_planned() {
    let found = candidates("1.7.0");

    assert_matches!(
        found.as_slice(),
        [UpdateCandidate::Planned { .. }],
        "the control must plan an edit"
    );
}

#[test]
fn version_written_with_a_reference_plans_no_edit() {
    let found = candidates("1.&#55;.0");

    assert_matches!(
        found.as_slice(),
        [UpdateCandidate::Unplannable {
            reason: UnplannableReason::EntityEncodedLiteral,
            ..
        }]
    );
}
