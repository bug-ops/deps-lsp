//! #2228 acceptance: the age of every cached version is typed (dated, undated or lost), so a cut
//! publish-time lookup is honoured by per-version reads, deprecated-target steering and the
//! shared security-fix note.

#![cfg(feature = "test-util")]
#![expect(clippy::expect_used, reason = "test code")]

use std::assert_matches;
use std::collections::HashMap;
use std::sync::Arc;

use deps_core::edit::{FixTargetContext, resolve_recommended_fix};
use deps_core::lsp_helpers::{FixTargetAge, fix_target_age};
use deps_core::osv::{Advisory, Capped, DependencyVulnerabilities, OsvVersion, VulnSeverity};
use deps_core::test_util::{MockVersion, StubDependency, StubFormatter, package_key};
use deps_core::{
    ConcreteVersion, FreshnessSettings, MissingPublishTime, NormalizedName, PackageVersions,
    PublishTime, ReleaseAge, RemovalStatus, VersionData,
};

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const CUT: ReleaseAge = ReleaseAge::Missing(MissingPublishTime::LookupCut);

fn at(days_ago: i64) -> PublishTime {
    PublishTime::from_unix_secs(NOW - days_ago * DAY)
}

fn versions_of(list: &[&str]) -> Arc<[ConcreteVersion]> {
    list.iter().map(|v| ConcreteVersion::new(*v)).collect()
}

/// A package listing `list` (newest first) with one age per version.
fn aged(list: &[&str], ages: &[ReleaseAge]) -> PackageVersions {
    let latest = ConcreteVersion::new(*list.first().expect("a version"));
    PackageVersions::new(latest, versions_of(list)).with_release_ages(Arc::from(ages.to_vec()))
}

fn missing(versions: &PackageVersions, version: &str) -> Option<MissingPublishTime> {
    versions.missing_publish_time_of(&ConcreteVersion::new(version))
}

#[test]
fn release_age_of_prefers_the_date_then_the_mark() {
    assert_matches!(
        ReleaseAge::of(&MockVersion::new("1.0.0").with_published_at(at(1))),
        ReleaseAge::Dated(_)
    );
    assert_matches!(
        ReleaseAge::of(
            &MockVersion::new("1.0.0").with_missing_publish_time(MissingPublishTime::LookupCut)
        ),
        ReleaseAge::Missing(MissingPublishTime::LookupCut)
    );
    assert_matches!(
        ReleaseAge::of(&MockVersion::new("1.0.0")),
        ReleaseAge::Undated
    );
}

#[test]
fn partial_cut_is_remembered_per_version() {
    let versions = aged(
        &["3.0.0", "2.0.0", "1.0.0"],
        &[ReleaseAge::Dated(at(30)), CUT, ReleaseAge::Undated],
    );

    assert_eq!(missing(&versions, "3.0.0"), None);
    assert_eq!(
        missing(&versions, "2.0.0"),
        Some(MissingPublishTime::LookupCut)
    );
    assert_eq!(missing(&versions, "1.0.0"), None);
    assert_eq!(
        versions.published_at_of(&ConcreteVersion::new("3.0.0")),
        Some(at(30))
    );
    assert_eq!(
        versions.published_at_of(&ConcreteVersion::new("2.0.0")),
        None
    );
}

#[test]
fn latest_is_marked_when_either_source_marks_it() {
    let versions = aged(
        &["2.0.0", "1.0.0"],
        &[ReleaseAge::Undated, ReleaseAge::Dated(at(9))],
    )
    .with_missing_publish_time(MissingPublishTime::LookupCut);

    assert_eq!(
        missing(&versions, "2.0.0"),
        Some(MissingPublishTime::LookupCut)
    );
    assert_eq!(missing(&versions, "1.0.0"), None);
}

#[test]
fn without_per_version_ages_the_package_mark_answers_for_every_version() {
    let versions = PackageVersions::new(
        ConcreteVersion::new("2.0.0"),
        versions_of(&["2.0.0", "1.0.0"]),
    )
    .with_missing_publish_time(MissingPublishTime::LookupCut);

    for version in ["2.0.0", "1.0.0"] {
        assert_eq!(
            missing(&versions, version),
            Some(MissingPublishTime::LookupCut),
            "{version}"
        );
    }
}

/// The security fix `4.18.0`, resolved against `registry`.
fn fix_target(registry: &PackageVersions) -> String {
    let advisory = Arc::new(
        Advisory::new(
            "RUSTSEC-2024-0001".to_string(),
            "2024-01-01T00:00:00Z".to_string(),
            VulnSeverity::High,
        )
        .expect("valid osv id")
        .with_fixed_versions(vec![OsvVersion::new("4.18.0")]),
    );
    let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1));
    let ctx = FixTargetContext::default().with_registry(Some(registry));
    resolve_recommended_fix(&dv, ctx, &StubFormatter::new())
        .expect("fix resolves")
        .1
}

fn deprecated_4_18_0(registry: PackageVersions) -> PackageVersions {
    registry.with_yanked(Arc::from(vec![(
        ConcreteVersion::new("4.18.0"),
        RemovalStatus::AdvisoryDeprecated,
    )]))
}

#[test]
fn deprecated_target_is_not_steered_onto_a_latest_of_unknown_age() {
    let package_cut = PackageVersions::new(
        ConcreteVersion::new("4.18.1"),
        versions_of(&["4.18.1", "4.18.0"]),
    )
    .with_missing_publish_time(MissingPublishTime::LookupCut);
    let per_version_cut = aged(&["4.18.1", "4.18.0"], &[CUT, ReleaseAge::Dated(at(100))]);

    for registry in [package_cut, per_version_cut] {
        assert_eq!(fix_target(&deprecated_4_18_0(registry)), "4.18.0");
    }
}

/// The note for writing `2.0.0` of `pkg`, with a three-day freshness window.
fn note(registry: PackageVersions, freshness: FreshnessSettings) -> Option<FixTargetAge> {
    let cached = HashMap::from([(NormalizedName::for_test("pkg"), registry)]);
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved).with_now(PublishTime::from_unix_secs(NOW));
    fix_target_age(
        &StubDependency::new("pkg"),
        &package_key("pkg"),
        &versions,
        &ConcreteVersion::new("2.0.0"),
        freshness,
    )
}

#[test]
fn fix_target_note_reports_a_cut_age() {
    let registry = aged(&["3.0.0", "2.0.0"], &[ReleaseAge::Dated(at(30)), CUT]);

    assert_matches!(
        note(registry, FreshnessSettings::default()),
        Some(FixTargetAge::PublishTimeUnchecked)
    );
}

#[test]
fn fix_target_note_reports_a_dated_target_inside_the_cooldown() {
    let registry = aged(
        &["2.0.0", "1.0.0"],
        &[ReleaseAge::Dated(at(1)), ReleaseAge::Dated(at(100))],
    );

    assert_matches!(
        note(registry, FreshnessSettings::default()),
        Some(FixTargetAge::InsideCooldown {
            published_at: Some(published_at)
        }) if published_at == at(1)
    );
}

#[test]
fn fix_target_note_is_silent_for_an_old_or_undated_target() {
    for age in [ReleaseAge::Dated(at(100)), ReleaseAge::Undated] {
        let registry = aged(&["3.0.0", "2.0.0"], &[ReleaseAge::Dated(at(30)), age]);

        assert_matches!(note(registry, FreshnessSettings::default()), None);
    }
}
