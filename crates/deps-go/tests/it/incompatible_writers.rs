//! #2251: a vulnerability fix of a `+incompatible` module keeps the marker `go` requires, in
//! the written text and in the quickfix title, for a `require` and a replacement target.

#![cfg(feature = "lsp-responses")]
#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::ecosystem::parse_manifest_now;
use deps_core::osv::{
    Advisory, Capped, DependencyVulnerabilities, OsvVersion, ScanOutcome, UpgradeStatus,
    VulnSeverity, VulnerabilityMap, vuln_key_for,
};
use deps_core::{ConcreteVersion, Ecosystem, FreshnessSettings, NetworkMode, VersionData};
use deps_go::{GoEcosystem, GoFormatter, parse_go_mod};
use url::Url;

const GO_MOD: &str = "module m\n\n\
require example.com/a v3.2.1+incompatible\n\n\
require example.com/b v1.0.0\n\n\
replace example.com/b => example.com/t v3.2.1+incompatible\n";

/// An advisory whose `fixed` omits the marker, with that fix verified as clean.
fn vulnerable() -> ScanOutcome {
    let advisory = Advisory::new(
        "GHSA-0000-0000-0001".to_string(),
        "2024-01-01T00:00:00Z".to_string(),
        VulnSeverity::High,
    )
    .expect("advisory")
    .with_fixed_versions(vec![OsvVersion::new("3.2.2")]);
    ScanOutcome::Vulnerable(
        DependencyVulnerabilities::new(Capped::new(vec![Arc::new(advisory)], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("v3.2.2"),
            }),
    )
}

#[tokio::test]
async fn quickfix_writes_and_names_the_incompatible_version() {
    let uri = Url::parse("file:///project/go.mod").expect("uri");
    let parsed = parse_go_mod(GO_MOD, &uri);
    let vulnerabilities: VulnerabilityMap = parsed
        .dependencies
        .iter()
        .filter(|dep| dep.module_path.as_str() != "example.com/b")
        .map(|dep| (vuln_key_for(dep, None, &GoFormatter), vulnerable()))
        .collect();
    let cache = Arc::new(deps_core::HttpCache::new());
    cache.set_offline(NetworkMode::Offline);
    let ecosystem: Arc<dyn Ecosystem> = Arc::new(GoEcosystem::new(cache));
    let manifest = parse_manifest_now(&ecosystem, GO_MOD, &uri).expect("parse");
    let cached = HashMap::new();
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved).with_vulnerabilities(&vulnerabilities);

    let targets: Vec<_> = parsed
        .dependencies
        .iter()
        .filter(|dep| dep.module_path.as_str() != "example.com/b")
        .filter_map(|dep| dep.version_range)
        .collect();
    assert_eq!(targets.len(), 2);
    for range in targets {
        let actions = manifest
            .generate_code_actions(
                range.start.into(),
                &uri,
                versions,
                FreshnessSettings::Disabled,
                GO_MOD,
            )
            .await;
        let fix = actions
            .iter()
            .find(|action| action.title.contains("GHSA-0000-0000-0001"))
            .expect("a vulnerability fix");
        assert!(
            fix.title.starts_with("Update to v3.2.2+incompatible "),
            "{}",
            fix.title
        );
        let written: Vec<&str> = fix
            .edit
            .as_ref()
            .and_then(|edit| edit.changes.as_ref())
            .expect("edit")
            .values()
            .flatten()
            .map(|edit| edit.new_text.as_str())
            .collect();
        assert_eq!(written, ["v3.2.2+incompatible"]);
    }
}
