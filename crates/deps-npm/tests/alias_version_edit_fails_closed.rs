//! #2358: an `npm:` alias keeps the whole specifier in its version span, so no edit is planned
//! for it and the skip names the alias and keeps the declared requirement.

#![expect(clippy::expect_used, reason = "test code")]

use std::assert_matches;
use std::collections::HashMap;
use std::sync::Arc;

use deps_core::edit::{
    PlannedCurrent, UnplannableReason, UpdateCandidate, collect_update_candidates,
};
use deps_core::lsp_helpers::PackageVersions;
use deps_core::{ConcreteVersion, EcosystemId, IndirectVersion, NormalizedName};
use deps_core::{ParseResult, VersionData};
use deps_npm::{NpmFormatter, NpmParseResult, parse_package_json};

fn parse(value: &str) -> (String, NpmParseResult) {
    let content = format!(r#"{{"dependencies":{{"my-react":"{value}"}}}}"#);
    let uri = url::Url::parse("file:///project/package.json").expect("uri");
    let parsed = parse_package_json(&content, &uri).expect("parse");
    (content, parsed)
}

fn candidates(value: &str, package: &str) -> Vec<UpdateCandidate> {
    let (content, parsed) = parse(value);
    let listed = [
        ConcreteVersion::new("19.0.0"),
        ConcreteVersion::new("17.0.2"),
    ];
    let cached = HashMap::from([(
        NormalizedName::for_test(package),
        PackageVersions::new(ConcreteVersion::new("19.0.0"), Arc::from(listed)),
    )]);
    let resolved = HashMap::new();

    collect_update_candidates(
        &parsed,
        &content,
        VersionData::new(&cached, &resolved).with_ecosystem(EcosystemId::Npm),
        deps_core::freshness::FreshnessSettings::default(),
        &NpmFormatter,
    )
}

#[test]
fn alias_dependency_reports_alias_spelling() {
    let (_, parsed) = parse("npm:react@^17.0.0");
    let dependencies = parsed.dependencies();
    let dep = dependencies.first().expect("dependency");
    assert_eq!(dep.indirect_version(), Some(IndirectVersion::Alias));
}

#[test]
fn plain_dependency_has_no_indirect_spelling() {
    let (_, parsed) = parse("^17.0.0");
    let dependencies = parsed.dependencies();
    let dep = dependencies.first().expect("dependency");
    assert_eq!(dep.indirect_version(), None);
}

#[test]
fn plain_dependency_is_planned() {
    assert_matches!(
        candidates("^17.0.0", "my-react").as_slice(),
        [UpdateCandidate::Planned { .. }],
        "the control must plan an edit"
    );
}

#[test]
fn alias_plans_no_edit_and_keeps_the_declared_requirement() {
    let found = candidates("npm:react@^17.0.0", "react");

    assert_matches!(
        found.as_slice(),
        [UpdateCandidate::Unplannable {
            reason: UnplannableReason::AliasedSpecifier,
            current: PlannedCurrent::Declared(req),
            ..
        }] if req.as_str() == "^17.0.0"
    );
}
