//! Acceptance test (tester-owned) for #2256: the hover advisory list spells a Go fixed version
//! the way `go.mod` accepts it for a `+incompatible` module.

#![cfg(all(feature = "go", feature = "lsp-responses"))]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::lsp_helpers::{PackageVersions, generate_hover};
use deps_core::osv::{
    Advisory, Capped, DependencyVulnerabilities, OsvVersion, ScanOutcome, VulnSeverity,
    VulnerabilityMap,
};
use deps_core::test_util::{MockRegistry, MockVersion, vuln_key};
use deps_core::{
    ConcreteVersion, Dependency, FreshnessSettings, NormalizedName, PublishTime, TypedParseResult,
    VersionData,
};
use deps_go::{GoFormatter, parse_go_mod};
use url::Url;

const DOCKER: &str = "github.com/docker/docker";
const GO_MOD: &str =
    "module example.com/x\n\ngo 1.22\n\nrequire github.com/docker/docker v24.0.0+incompatible\n";

#[tokio::test]
async fn hover_spells_fixed_versions_of_an_incompatible_module_with_the_suffix() {
    let uri = Url::parse("file:///project/go.mod").unwrap();
    let parse = parse_go_mod(GO_MOD, &uri).unwrap();
    let now = PublishTime::now();
    let cached = HashMap::from([(
        NormalizedName::for_test(DOCKER),
        PackageVersions::new(
            ConcreteVersion::new("v27.1.1+incompatible"),
            Arc::from(vec![
                ConcreteVersion::new("v27.1.1+incompatible"),
                ConcreteVersion::new("v24.0.0+incompatible"),
            ]),
        ),
    )]);
    let resolved = HashMap::new();
    let advisory = Advisory::new(
        "GHSA-0000-0000-0000".to_owned(),
        "2024-01-01T00:00:00Z".to_owned(),
        VulnSeverity::High,
    )
    .unwrap()
    .with_fixed_versions(vec![OsvVersion::new("27.1.1")]);
    let mut vulns = VulnerabilityMap::new();
    vulns.insert(
        vuln_key(DOCKER),
        ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
            vec![Arc::new(advisory)],
            1,
        ))),
    );
    let registry = MockRegistry::new().with_versions(vec![
        MockVersion::new("v27.1.1+incompatible"),
        MockVersion::new("v24.0.0+incompatible"),
    ]);
    let dep = parse.own_dependencies().first().unwrap();

    let hover = generate_hover(
        &parse,
        dep.version_range().unwrap().start.into(),
        VersionData::new(&cached, &resolved).with_vulnerabilities(&vulns),
        &registry,
        &GoFormatter,
        FreshnessSettings::default(),
        now,
    )
    .await
    .unwrap();

    let markdown = hover.markdown();
    let fixed_in = markdown
        .lines()
        .find(|line| line.contains("Fixed in"))
        .unwrap_or_else(|| panic!("no `Fixed in` line: {markdown}"));
    assert!(fixed_in.contains("v27.1.1+incompatible"), "{fixed_in}");
}
