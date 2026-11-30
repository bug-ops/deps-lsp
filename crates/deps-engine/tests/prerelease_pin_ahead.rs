//! A pin on a pre-release ahead of the latest stable is not outdated: no surface may offer or
//! write the older release.

#![cfg(all(
    feature = "pypi",
    feature = "npm",
    feature = "cargo",
    feature = "go",
    feature = "lsp-responses"
))]
#![expect(clippy::unwrap_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::edit::collect_update_candidates;
use deps_core::lsp_helpers::{
    DependencyFormatter, DiagnosticSeverities, PackageVersions, generate_code_actions,
    generate_diagnostics_from_cache,
};
use deps_core::test_util::{MockRegistry, MockVersion, test_uri};
use deps_core::{
    ConcreteVersion, Dependency, FreshnessSettings, NormalizedName, PublishTime, RemovalStatus,
    TypedParseResult, VersionData,
};
use url::Url;

/// What the three writing and reporting surfaces say about one manifest.
#[derive(Debug)]
struct Findings {
    outdated: usize,
    bulk_edits: usize,
    actions: Vec<String>,
}

impl Findings {
    fn is_silent(&self) -> bool {
        self.outdated == 0 && self.bulk_edits == 0 && self.actions.is_empty()
    }
}

/// Findings for the one dependency of `parse`, whose registry lists `listed` newest-first with
/// `latest` as the latest stable release.
async fn findings<P, F>(
    parse: P,
    formatter: F,
    uri: &Url,
    content: &str,
    listed: &[&str],
    latest: &str,
) -> Findings
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    findings_with_yanked(parse, formatter, uri, content, listed, latest, &[]).await
}

/// [`findings`] for a registry that has yanked the `yanked` releases.
async fn findings_with_yanked<P, F>(
    parse: P,
    formatter: F,
    uri: &Url,
    content: &str,
    listed: &[&str],
    latest: &str,
    yanked: &[&str],
) -> Findings
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    let dep = parse.own_dependencies().first().unwrap();
    let name = dep.name().as_str().to_owned();
    let position = dep.version_range().unwrap().start;
    let available: Arc<[ConcreteVersion]> =
        listed.iter().map(|v| ConcreteVersion::new(*v)).collect();
    let cached = HashMap::from([(
        NormalizedName::for_test(&name),
        PackageVersions::new(ConcreteVersion::new(latest), available).with_yanked(
            yanked
                .iter()
                .map(|v| (ConcreteVersion::new(*v), RemovalStatus::Yanked))
                .collect(),
        ),
    )]);
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved);
    let registry =
        MockRegistry::new().with_versions(listed.iter().map(|v| MockVersion::new(*v)).collect());

    let diagnostics = generate_diagnostics_from_cache(
        &parse,
        versions,
        &formatter,
        uri,
        FreshnessSettings::Disabled,
        DiagnosticSeverities::default(),
        PublishTime::now(),
    );
    let candidates = collect_update_candidates(
        &parse,
        content,
        versions,
        FreshnessSettings::Disabled,
        &formatter,
    );
    let actions = generate_code_actions(
        &parse,
        position.into(),
        uri,
        versions,
        FreshnessSettings::Disabled,
        content,
        &registry,
        &formatter,
    )
    .await;

    Findings {
        outdated: diagnostics
            .iter()
            .filter(|d| d.message().contains("Newer version"))
            .count(),
        bulk_edits: candidates.len(),
        actions: actions.into_iter().map(|action| action.title).collect(),
    }
}

async fn pypi(pin: &str, listed: &[&str], latest: &str) -> Findings {
    let uri = Url::parse("file:///project/requirements.txt").unwrap();
    let content = format!("duckdb=={pin}\n");
    let parse = deps_pypi::PypiParser::new()
        .parse_requirements(&content, &uri, false)
        .unwrap();
    findings(
        parse,
        deps_pypi::PypiFormatter,
        &uri,
        &content,
        listed,
        latest,
    )
    .await
}

async fn npm(pin: &str, listed: &[&str], latest: &str) -> Findings {
    let uri = Url::parse("file:///project/package.json").unwrap();
    let content = format!("{{\"dependencies\": {{\"widget\": \"{pin}\"}}}}\n");
    let parse = deps_npm::parse_package_json(&content, &uri).unwrap();
    findings(
        parse,
        deps_npm::NpmFormatter,
        &uri,
        &content,
        listed,
        latest,
    )
    .await
}

async fn cargo(pin: &str, listed: &[&str], latest: &str) -> Findings {
    // The Cargo parser needs a file path, which on Windows takes a drive letter.
    let uri = test_uri("/project/Cargo.toml");
    let content = format!("[dependencies]\nwidget = \"{pin}\"\n");
    let parse = deps_cargo::parse_cargo_toml(&content, &uri).unwrap();
    findings(
        parse,
        deps_cargo::CargoFormatter,
        &uri,
        &content,
        listed,
        latest,
    )
    .await
}

#[tokio::test]
async fn a_pre_release_pin_ahead_of_the_latest_stable_is_left_alone() {
    let cases = [
        pypi("2.1.0.dev1", &["2.1.0.dev1", "2.0.1", "2.0.0"], "2.0.1").await,
        pypi("7.37.0rc3", &["7.37.0rc3", "2.0.1", "2.0.0"], "2.0.1").await,
        npm("2.0.0-beta.1", &["2.0.0-beta.1", "1.9.0", "1.8.0"], "1.9.0").await,
        cargo("=2.0.0-rc.1", &["2.0.0-rc.1", "1.9.0", "1.8.0"], "1.9.0").await,
    ];

    for findings in cases {
        assert!(findings.is_silent(), "{findings:?}");
    }
}

#[tokio::test]
async fn a_pin_ahead_is_offered_only_newer_releases() {
    let findings = pypi("7.37.0rc3", &["7.37.0rc4", "7.37.0rc3", "7.36.1"], "7.36.1").await;

    assert_eq!(findings.outdated, 0, "{findings:?}");
    assert_eq!(findings.bulk_edits, 0, "{findings:?}");
    assert!(
        findings
            .actions
            .iter()
            .any(|title| title.starts_with("7.37.0rc4")),
        "{findings:?}"
    );
    assert!(
        !findings
            .actions
            .iter()
            .any(|title| title.starts_with("7.36.1")),
        "{findings:?}"
    );
}

#[tokio::test]
async fn a_pin_behind_the_latest_stable_is_still_outdated() {
    let findings = pypi("2.0.0", &["2.1.0.dev1", "2.0.1", "2.0.0"], "2.0.1").await;

    assert_eq!(findings.outdated, 1, "{findings:?}");
    assert_eq!(findings.bulk_edits, 1, "{findings:?}");
    assert!(
        findings
            .actions
            .iter()
            .any(|title| title.starts_with("2.0.1")),
        "{findings:?}"
    );
}

async fn go(pin: &str) -> Findings {
    let uri = Url::parse("file:///project/go.mod").unwrap();
    let content = format!("module m\n\nrequire example.com/mod {pin}\n");
    let parse = deps_go::parse_go_mod(&content, &uri).unwrap();
    findings(
        parse,
        deps_go::GoFormatter,
        &uri,
        &content,
        &["v1.2.3", "v1.2.2"],
        "v1.2.3",
    )
    .await
}

/// `/@v/list` never lists pseudo-versions and Go compiles no matcher for them, so only the
/// version order shows which side of the latest tag one is on.
#[tokio::test]
async fn a_go_pseudo_version_is_left_alone_only_when_newer_than_the_latest_tag() {
    let ahead = go("v1.2.4-0.20260101000000-abcdefabcdef").await;
    assert!(ahead.is_silent(), "{ahead:?}");

    let behind = go("v1.2.3-0.20250101000000-abcdefabcdef").await;
    assert_eq!(behind.outdated, 1, "{behind:?}");
    assert_eq!(behind.bulk_edits, 1, "{behind:?}");
}

/// A yanked pin cannot be resolved, so the older latest release is offered and written again.
#[tokio::test]
async fn a_yanked_pin_ahead_is_offered_the_latest_release() {
    let uri = Url::parse("file:///project/requirements.txt").unwrap();
    let content = "duckdb==7.37.0rc3\n";
    let parse = deps_pypi::PypiParser::new()
        .parse_requirements(content, &uri, false)
        .unwrap();
    let matched = findings_with_yanked(
        parse,
        deps_pypi::PypiFormatter,
        &uri,
        content,
        &["7.37.0rc3", "7.36.1"],
        "7.36.1",
        &["7.37.0rc3"],
    )
    .await;

    let uri = Url::parse("file:///project/go.mod").unwrap();
    let pin = "v1.2.4-0.20260101000000-abcdefabcdef";
    let content = format!("module m\n\nrequire example.com/mod {pin}\n");
    let parse = deps_go::parse_go_mod(&content, &uri).unwrap();
    let ordered = findings_with_yanked(
        parse,
        deps_go::GoFormatter,
        &uri,
        &content,
        &["v1.2.3"],
        "v1.2.3",
        &[pin],
    )
    .await;

    // Diagnostics report the yanked pin itself, so only the writing surfaces are asserted.
    for (findings, latest) in [(matched, "7.36.1"), (ordered, "v1.2.3")] {
        assert_eq!(findings.bulk_edits, 1, "{findings:?}");
        assert!(
            findings
                .actions
                .iter()
                .any(|title| title.starts_with(latest)),
            "{findings:?}"
        );
    }
}
