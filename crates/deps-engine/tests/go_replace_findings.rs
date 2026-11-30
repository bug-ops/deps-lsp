//! A replacement by another module path is queried and reported under that module, at the target
//! on the `replace` line (#2242).

#![cfg(all(feature = "go", feature = "lsp-responses"))]

use std::collections::HashMap;

use deps_core::lsp_helpers::{
    DiagnosticSeverities, PackageVersions, generate_diagnostics_from_cache,
};
use deps_core::test_util::stub_document_with;
use deps_core::{
    ConcreteVersion, EcosystemId, FreshnessSettings, NormalizedName, PublishTime, VersionData,
};
use deps_engine::classify::osv::build_scan_targets;
use deps_engine::classify::resolved::collect_in_use_versions;
use deps_go::{GoFormatter, parse_go_mod};
use url::Url;

const ORIGINAL: &str = "example.com/original";
const FORK: &str = "example.com/fork";

/// An excluded requirement with an unversioned replacement: the build uses the fork.
const GO_MOD: &str = "module m\n\n\
require example.com/original v1.0.0\n\n\
exclude example.com/original v1.0.0\n\n\
replace example.com/original => example.com/fork v1.2.0\n";

fn cached() -> HashMap<NormalizedName, PackageVersions> {
    [ORIGINAL, FORK]
        .into_iter()
        .map(|name| {
            let available = ["v2.0.0", "v1.2.0", "v1.0.0"].map(ConcreteVersion::new);
            (
                NormalizedName::for_test(name),
                PackageVersions::new(ConcreteVersion::new("v2.0.0"), available.into()),
            )
        })
        .collect()
}

#[test]
fn only_the_replacement_module_is_queried_and_reported() {
    let uri = Url::parse("file:///project/go.mod").unwrap();
    let result = parse_go_mod(GO_MOD, &uri).unwrap();
    let cached = cached();
    let resolved = HashMap::new();

    let lines: Vec<u32> = generate_diagnostics_from_cache(
        &result,
        VersionData::new(&cached, &resolved),
        &GoFormatter,
        &uri,
        FreshnessSettings::Disabled,
        DiagnosticSeverities::default(),
        PublishTime::now(),
    )
    .iter()
    .map(|diagnostic| diagnostic.range.start.line)
    .collect();
    assert_eq!(lines, [6]);

    let document = stub_document_with(result, GoFormatter, EcosystemId::Go);
    let (targets, _) = build_scan_targets(document.as_ref(), &resolved, &HashMap::new());
    let queried: Vec<(String, String)> = targets
        .iter()
        .map(|target| {
            (
                target.osv_name.name().as_str().to_owned(),
                target.display_version.to_string(),
            )
        })
        .collect();
    assert_eq!(queried, [(FORK.to_owned(), "v1.2.0".to_owned())]);
}

/// The versions that drive the retraction probe and the cooldown floors are those the build
/// uses, so a replaced or excluded `require` contributes none.
#[test]
fn overridden_requires_are_not_in_use() {
    let content = "module m\n\n\
require (\n\texample.com/original v1.10.1\n\texample.com/fork v1.9.0\n)\n\n\
exclude example.com/fork v1.9.0\n\n\
replace example.com/original => example.com/original v1.6.0\n";
    let uri = Url::parse("file:///project/go.mod").unwrap();
    let document = stub_document_with(
        parse_go_mod(content, &uri).unwrap(),
        GoFormatter,
        EcosystemId::Go,
    );

    let in_use = collect_in_use_versions(document.as_ref(), &HashMap::new(), &HashMap::new());

    assert_eq!(
        in_use,
        HashMap::from([(
            NormalizedName::for_test(ORIGINAL),
            vec![ConcreteVersion::new("v1.6.0")]
        )])
    );
}

/// #2251: a `+incompatible` version is concrete, as a `require` and as a replacement target.
#[test]
fn incompatible_versions_are_queried() {
    let content = "module m\n\n\
require (\n\tgithub.com/golang-jwt/jwt v3.2.1+incompatible\n\texample.com/original v1.0.0\n)\n\n\
replace example.com/original => example.com/fork v2.1.0+incompatible\n";
    let uri = Url::parse("file:///project/go.mod").unwrap();
    let document = stub_document_with(
        parse_go_mod(content, &uri).unwrap(),
        GoFormatter,
        EcosystemId::Go,
    );

    let (targets, _) = build_scan_targets(document.as_ref(), &HashMap::new(), &HashMap::new());

    let mut queried: Vec<String> = targets
        .iter()
        .map(|target| target.display_version.to_string())
        .collect();
    queried.sort();
    assert_eq!(queried, ["v2.1.0+incompatible", "v3.2.1+incompatible"]);
}
