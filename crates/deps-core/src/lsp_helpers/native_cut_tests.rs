//! A native window whose publish-date lookup was cut fails closed with freshness disabled, on
//! every surface that writes a version (spec 099, FR-005 note).

use std::assert_matches;
use std::collections::HashMap;
use std::sync::Arc;

use super::*;
use crate::native_cooldown::{
    NativeCooldown, NativeCooldownSource, NativeGate, NativeLimit, TimeSpanValue, parse_time_span,
};
use crate::position::{Position, Range};
use crate::test_util::{MockRegistry, MockVersion};
use crate::{
    ConcreteVersion, Dependency, FreshnessSettings, MissingPublishTime, NormalizedName, PackageKey,
    PackageName, ParseResult, PublishTime, TypedParseResult, VersionReq,
};

const CONTENT: &str = "pkg = \"1.0.0\"\n";

struct Dep {
    name: PackageName,
    requirement: VersionReq,
    window: NativeCooldown,
    window_applies: bool,
    restriction: Option<crate::RewriteRestriction>,
}

crate::impl_unprobed_dependency!(Dep);

impl Dep {
    fn new() -> Self {
        let Ok(TimeSpanValue::Span(span)) = parse_time_span("7 days") else {
            unreachable!("fixture span parses");
        };
        Self {
            name: PackageName::new("pkg"),
            requirement: VersionReq::new("1.0.0"),
            window: NativeCooldown::new(
                NativeLimit::MinAge(span),
                NativeCooldownSource::NpmMinReleaseAge,
            ),
            window_applies: true,
            restriction: None,
        }
    }
}

impl Dependency for Dep {
    fn name(&self) -> &PackageName {
        &self.name
    }
    fn name_range(&self) -> Range {
        Range::new(Position::new(0, 0), Position::new(0, 3))
    }
    fn version_requirement(&self) -> Option<&VersionReq> {
        Some(&self.requirement)
    }
    fn version_range(&self) -> Option<Range> {
        Some(Range::new(Position::new(0, 7), Position::new(0, 12)))
    }
    fn source(&self) -> crate::parser::DependencySource {
        crate::parser::DependencySource::Registry
    }
    fn native_cooldown(&self) -> Option<&NativeCooldown> {
        self.window_applies.then_some(&self.window)
    }
    fn rewrite_restriction(&self) -> Option<crate::RewriteRestriction> {
        self.restriction
    }
}

struct Parsed {
    deps: Vec<Dep>,
    uri: url::Url,
}

impl ParseResult for Parsed {
    fn dependencies(&self) -> Vec<&dyn Dependency> {
        self.deps.iter().map(|d| d as &dyn Dependency).collect()
    }
    fn workspace_root(&self) -> Option<&std::path::Path> {
        None
    }
    fn uri(&self) -> &url::Url {
        &self.uri
    }
}

impl TypedParseResult for Parsed {
    type Dep = Dep;
    fn own_dependencies(&self) -> &[Dep] {
        &self.deps
    }
}

struct Formatter;
impl PackageNaming for Formatter {}
impl PackageRendering for Formatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        version.to_string()
    }
    fn package_url(&self, name: &PackageName) -> String {
        name.as_str().to_string()
    }
}
impl RequirementResolution for Formatter {}
impl DiagnosticMessages for Formatter {}
impl DiagnosticPolicy for Formatter {}
impl SourcePolicy for Formatter {}
impl OsvNaming for Formatter {}
impl DependencyFormatter for Formatter {
    type Dep = Dep;
}

fn cached(missing: Option<MissingPublishTime>) -> HashMap<NormalizedName, PackageVersions> {
    let package = PackageVersions::new(
        "2.0.0".into(),
        Arc::from(vec!["2.0.0".into(), "1.0.0".into()]),
    );
    let package = match missing {
        Some(missing) => package.with_missing_publish_time(missing),
        None => package,
    };
    HashMap::from([(NormalizedName::for_test("pkg"), package)])
}

fn parsed() -> Parsed {
    Parsed {
        deps: vec![Dep::new()],
        uri: crate::test_util::test_uri("/test/package.json"),
    }
}

fn disposition_is_unknown(
    cached: &HashMap<NormalizedName, PackageVersions>,
    resolved: &HashMap<NormalizedName, ConcreteVersion>,
    freshness: FreshnessSettings,
) -> bool {
    let dep = Dep::new();
    let key = PackageKey::new(&dep.name, &Formatter);
    let versions = VersionData::new(cached, resolved);
    let gate = NativeGate::for_dependency(&dep, &key, &versions);
    matches!(
        cooldown_disposition(
            &cached[key.normalized()],
            key.normalized(),
            freshness,
            None,
            gate.as_ref(),
            PublishTime::now(),
        ),
        CooldownDisposition::Blocked {
            by: CooldownBlocker::PublishTimeUnknown,
            newest: NewestEligible::Undetermined,
        }
    )
}

#[test]
fn cut_lookup_holds_latest_with_freshness_enabled_or_disabled() {
    let cut = cached(Some(MissingPublishTime::LookupCut));
    let none = HashMap::new();
    let enabled = FreshnessSettings::Enabled {
        cooldown: crate::CooldownWindow::DEFAULT,
    };

    assert!(disposition_is_unknown(
        &cut,
        &none,
        FreshnessSettings::Disabled
    ));
    assert!(disposition_is_unknown(&cut, &none, enabled));
    // A registry that offers no date, and a locked version, are not held.
    assert!(!disposition_is_unknown(
        &cached(None),
        &none,
        FreshnessSettings::Disabled
    ));
    let locked = HashMap::from([(
        NormalizedName::for_test("pkg"),
        ConcreteVersion::new("2.0.0"),
    )]);
    assert!(!disposition_is_unknown(
        &cut,
        &locked,
        FreshnessSettings::Disabled
    ));
}

/// The lens and `deps-cli update` plan through `collect_update_candidates`.
#[test]
fn cut_lookup_is_never_planned() {
    let cut = cached(Some(MissingPublishTime::LookupCut));
    let resolved = HashMap::new();
    let candidates = crate::edit::collect_update_candidates(
        &parsed(),
        CONTENT,
        VersionData::new(&cut, &resolved),
        FreshnessSettings::Disabled,
        &Formatter,
    );
    assert_matches!(
        candidates[..],
        [crate::edit::UpdateCandidate::Held { .. }],
        "{candidates:?}"
    );
    let edits = collect_update_all_edits(
        &parsed(),
        CONTENT,
        VersionData::new(&cut, &resolved),
        FreshnessSettings::Disabled,
        &Formatter,
        &|_: &str| None,
        crate::edit::UpdateScope::All,
    );
    assert!(edits.is_empty(), "{edits:?}");
}

#[tokio::test]
async fn refactor_actions_skip_a_cut_lookup_under_a_native_window_alone() {
    let parsed = parsed();
    let empty = HashMap::new();
    let resolved = HashMap::new();
    let registry = MockRegistry::new().with_versions(vec![
        MockVersion::new("2.0.0").with_missing_publish_time(MissingPublishTime::LookupCut),
        MockVersion::new("1.5.0").with_published_at(PublishTime::from_unix_secs(1_000)),
    ]);

    let actions = generate_code_actions(
        &parsed,
        Position::new(0, 7).into(),
        &parsed.uri,
        VersionData::new(&empty, &resolved),
        FreshnessSettings::Disabled,
        CONTENT,
        &registry,
        &Formatter,
    )
    .await;

    let titles: Vec<&str> = actions.iter().map(|a| a.title.as_str()).collect();
    assert!(!titles.iter().any(|t| t.contains("2.0.0")), "{titles:?}");
    assert!(titles.iter().any(|t| t.contains("1.5.0")), "{titles:?}");
}

/// A version selector is not upgraded, so no window holds anything for it (#2234).
#[tokio::test]
async fn selector_hover_names_no_native_hold() {
    let empty = HashMap::new();
    let resolved = HashMap::new();
    let now = PublishTime::now();
    let registry = MockRegistry::new()
        .with_versions(vec![MockVersion::new("2.0.0").with_published_at(
            PublishTime::from_unix_secs(now.as_unix_secs() - 86_400),
        )]);

    for (restriction, held) in [
        (None, true),
        (Some(crate::RewriteRestriction::VersionSelector), false),
    ] {
        let mut parsed = parsed();
        parsed.deps[0].restriction = restriction;
        let hover = generate_hover(
            &parsed,
            Position::new(0, 8).into(),
            VersionData::new(&empty, &resolved),
            &registry,
            &Formatter,
            FreshnessSettings::Disabled,
            now,
        )
        .await;

        let hover = format!("{hover:?}");
        assert_eq!(hover.contains("**Held back**"), held, "{hover}");
    }
}

#[test]
fn an_exempt_version_needs_no_publish_time() {
    let exempt = Dep::new()
        .window
        .with_exempt_versions(Arc::from(vec![ConcreteVersion::new("2.0.0")]));
    let cut = cached(Some(MissingPublishTime::LookupCut));
    let resolved = HashMap::new();
    let versions = VersionData::new(&cut, &resolved);
    let name = NormalizedName::for_test("pkg");
    let gate = NativeGate::for_name(&exempt, &name, &versions);

    let disposition = cooldown_disposition(
        &cut[&name],
        &name,
        FreshnessSettings::Disabled,
        None,
        Some(&gate),
        PublishTime::now(),
    );

    assert_eq!(disposition, CooldownDisposition::NotEvaluated);
}

/// Asserts the title of the security quick fix to `target` after a cut lookup.
#[expect(clippy::expect_used, reason = "test fixture")]
async fn assert_fix_title_names_the_unchecked_time(target: &str) {
    use crate::osv::{
        Advisory, Capped, DependencyVulnerabilities, OsvVersion, ScanOutcome, UpgradeStatus,
        VulnSeverity,
    };

    let advisory = Advisory::new(
        "A1".to_string(),
        "2023-01-01T00:00:00Z".to_string(),
        VulnSeverity::High,
    )
    .expect("valid osv id")
    .with_fixed_versions(vec![OsvVersion::new(target)]);
    let vulnerabilities = HashMap::from([(
        crate::test_util::vuln_key("pkg"),
        ScanOutcome::Vulnerable(DependencyVulnerabilities {
            sibling_matches: None,
            advisories: Capped::new(vec![Arc::new(advisory)], 1),
            fix_target_status: UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new(target),
            },
        }),
    )]);
    let parsed = parsed();
    let cut = cached(Some(MissingPublishTime::LookupCut));
    let resolved = HashMap::new();
    let registry = MockRegistry::new().with_versions(vec![
        MockVersion::new(target).with_missing_publish_time(MissingPublishTime::LookupCut),
    ]);

    let actions = generate_code_actions(
        &parsed,
        Position::new(0, 7).into(),
        &parsed.uri,
        VersionData::new(&cut, &resolved).with_vulnerabilities(&vulnerabilities),
        FreshnessSettings::Disabled,
        CONTENT,
        &registry,
        &Formatter,
    )
    .await;

    let titles: Vec<&str> = actions.iter().map(|a| a.title.as_str()).collect();
    assert!(
        titles
            .iter()
            .any(|t| t.contains("fixes A1; publish time could not be checked")),
        "{titles:?}"
    );
}

#[tokio::test]
async fn security_fix_title_says_the_publish_time_could_not_be_checked() {
    assert_fix_title_names_the_unchecked_time("2.0.0").await;
}

/// `latest` is 2.0.0, so this target has no mark of its own.
#[tokio::test]
async fn security_fix_title_for_a_non_latest_target_says_the_same() {
    assert_fix_title_names_the_unchecked_time("1.5.0").await;
}

/// A cut lookup caches no per-version times, so a non-latest target is held too.
#[test]
fn a_cut_lookup_marks_every_version_only_when_no_version_is_dated() {
    let older = ConcreteVersion::new("1.0.0");
    let mark = |versions: &HashMap<NormalizedName, PackageVersions>| {
        versions[&NormalizedName::for_test("pkg")].missing_publish_time_of(&older)
    };
    assert_eq!(
        mark(&cached(Some(MissingPublishTime::LookupCut))),
        Some(MissingPublishTime::LookupCut)
    );
    assert_eq!(mark(&cached(None)), None);
}

#[tokio::test]
async fn hover_says_the_publish_time_could_not_be_checked() {
    let cut = cached(Some(MissingPublishTime::LookupCut));
    let resolved = HashMap::new();
    let registry = MockRegistry::new();

    let hover = generate_hover(
        &parsed(),
        Position::new(0, 8).into(),
        VersionData::new(&cut, &resolved),
        &registry,
        &Formatter,
        FreshnessSettings::Enabled {
            cooldown: crate::CooldownWindow::DEFAULT,
        },
        PublishTime::now(),
    )
    .await;

    let hover = format!("{hover:?}");
    assert!(
        hover.contains("Publish time could not be checked"),
        "{hover}"
    );
}

/// A lost publish time leaves no older version to name (`NewestEligible::Undetermined`), so the
/// hint keeps reporting `latest` and claims no hold, both under a native window and under the
/// freshness cooldown alone.
#[test]
fn inlay_hint_keeps_reporting_latest_when_the_publish_time_could_not_be_checked() {
    let cut = cached(Some(MissingPublishTime::LookupCut));
    let resolved = HashMap::new();
    let enabled = FreshnessSettings::Enabled {
        cooldown: crate::CooldownWindow::DEFAULT,
    };

    for (window_applies, freshness) in [(true, FreshnessSettings::Disabled), (false, enabled)] {
        let mut parsed = parsed();
        parsed.deps[0].window_applies = window_applies;

        let hints = generate_inlay_hints(
            &parsed,
            VersionData::new(&cut, &resolved),
            freshness,
            crate::LoadingState::Loaded,
            &crate::EcosystemConfig::default(),
            &Formatter,
        );

        let hints = format!("{hints:?}");
        assert!(hints.contains("2.0.0"), "{window_applies}: {hints}");
        assert!(!hints.contains("held"), "{window_applies}: {hints}");
    }
}
