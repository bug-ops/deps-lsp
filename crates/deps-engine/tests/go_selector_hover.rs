//! Hover on a `go.mod` version selector shows no verdict about the version it names (#2234).

#![cfg(all(feature = "go", feature = "lsp-responses"))]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::lsp_helpers::{PackageVersions, generate_hover};
use deps_core::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};
use deps_core::test_util::{MockRegistry, MockVersion, osv_id, vuln_key};
use deps_core::{
    ConcreteVersion, Dependency, FreshnessSettings, NormalizedName, PublishTime, TypedParseResult,
    VersionData,
};
use deps_go::{GoFormatter, parse_go_mod};
use url::Url;

const GIN: &str = "github.com/gin-gonic/gin";
const GO_MOD: &str = "module m\n\ngo 1.22\n\n\
require github.com/gin-gonic/gin v1.10.1\n\n\
exclude github.com/gin-gonic/gin v1.6.0\n";

#[tokio::test]
async fn selector_hover_has_no_current_version_cooldown_or_osv_verdict() {
    let uri = Url::parse("file:///project/go.mod").unwrap();
    let parse = parse_go_mod(GO_MOD, &uri).unwrap();
    let now = PublishTime::now();
    let yesterday = PublishTime::from_unix_secs(now.as_unix_secs() - 86_400);
    let cached = HashMap::from([(
        NormalizedName::for_test(GIN),
        PackageVersions::new(
            ConcreteVersion::new("v1.11.0"),
            Arc::from(vec![
                ConcreteVersion::new("v1.11.0"),
                ConcreteVersion::new("v1.10.1"),
            ]),
        )
        .with_published_at(yesterday),
    )]);
    let resolved = HashMap::new();
    // Without an ecosystem both declarations look the module up under one key.
    let latest_status = LatestStatusMap::from([(
        vuln_key(GIN),
        UpgradeStatus::CandidateVulnerable {
            version: ConcreteVersion::new("v1.11.0"),
            advisory_ids: Capped::new(vec![osv_id("GO-2023-0001")], 1),
            worst_severity: Some(VulnSeverity::High),
            via_sibling_tags: None,
        },
    )]);
    let registry = MockRegistry::new().with_versions(vec![
        MockVersion::new("v1.11.0").with_published_at(yesterday),
        MockVersion::new("v1.10.1"),
    ]);

    let mut hovers = Vec::new();
    for dep in parse.own_dependencies() {
        let hover = generate_hover(
            &parse,
            dep.version_range().unwrap().start.into(),
            VersionData::new(&cached, &resolved).with_latest_status(&latest_status),
            &registry,
            &GoFormatter,
            FreshnessSettings::default(),
            now,
        )
        .await
        .unwrap();
        hovers.push(format!("{hover:?}"));
    }
    let [require, exclude] = hovers.as_slice() else {
        panic!("one hover per declaration: {hovers:?}");
    };

    for verdict in ["**Current**", "flagged by OSV.dev"] {
        assert!(require.contains(verdict), "{verdict}: {require}");
    }
    assert!(!exclude.contains("**Current**"), "{exclude}");
    assert!(require.contains("**Latest**"), "{require}");
    assert!(!exclude.contains("**Latest**"), "{exclude}");
    assert!(!exclude.contains("flagged by OSV.dev"), "{exclude}");
    assert!(
        !exclude.contains("> ⏳ **Recently published**"),
        "{exclude}"
    );
    assert!(exclude.contains("**Requirement**"), "{exclude}");
}
