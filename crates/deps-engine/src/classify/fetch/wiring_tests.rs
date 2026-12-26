//! Pins how the background fetch calls into its registry: each package's request is tagged with
//! its endpoint (so a hover that merely waits on it counts toward the endpoint breaker), and
//! latest selection receives the versions in use.

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::PackageGossipFindings;
use deps_core::deps_dev::{GossipCooldown, GossipRiskLevel};
use deps_core::policy_config::{FetchConcurrency, FetchTimeout};
use deps_core::test_util::{
    MockVersion, StalledCoalescingRegistry, package_key, stub_gossip_findings,
};
use deps_core::{
    ConcreteVersion, DependencySource, EcosystemId, FreshnessSettings, SelectionContext,
};

#[cfg(feature = "maven")]
use super::compute_cooldown_candidates;
use super::{FetchGossip, fetch_latest_versions_parallel};

#[tokio::test(start_paused = true)]
async fn the_background_fetch_tags_each_package_request_with_its_endpoint() {
    let registry = Arc::new(StalledCoalescingRegistry::new());
    let sources = vec![
        (package_key("bg-a"), DependencySource::Registry),
        (package_key("bg-b"), DependencySource::Registry),
    ];
    let background = async {
        let result = fetch_latest_versions_parallel(
            EcosystemId::Cargo,
            Arc::clone(&registry) as Arc<dyn deps_core::Registry>,
            sources,
            &HashMap::new(),
            None,
            FreshnessSettings::Disabled,
            deps_core::PublishTimeDemand::NotRequired,
            FetchTimeout::constant::<60>(),
            FetchConcurrency::constant::<4>(),
            &SelectionContext::none(),
            FetchGossip::default(),
        )
        .await;
        drop(result);
    };

    assert!(
        registry
            .waiters_open_the_breaker_while(EcosystemId::Cargo, background)
            .await
    );
}

/// Lists `2.0-jre`, `2.0-android`; only the in-use-aware selection takes the second.
struct BuildsRegistry;

struct Pick(usize);

impl deps_core::PreparedSelection for Pick {
    fn select(
        &self,
        _range: std::ops::Range<usize>,
        _req: &deps_core::VersionReq,
        _selection_context: &SelectionContext,
    ) -> Option<usize> {
        Some(self.0)
    }
}

impl deps_core::Registry for BuildsRegistry {
    fn get_versions<'a>(
        &'a self,
        _name: &'a deps_core::PackageName,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn deps_core::Version>>>>
    {
        Box::pin(async move {
            Ok(["2.0-jre", "2.0-android"]
                .map(|v| Box::new(MockVersion::new(v)) as Box<dyn deps_core::Version>)
                .into())
        })
    }

    fn get_latest_matching<'a>(
        &'a self,
        _name: &'a deps_core::PackageName,
        _req: &'a deps_core::VersionReq,
        _selection_context: &'a SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Option<Box<dyn deps_core::Version>>>>
    {
        Box::pin(async move { Ok(None) })
    }

    fn search_raw<'a>(
        &'a self,
        _query: &'a str,
        _limit: usize,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn deps_core::Metadata>>>>
    {
        Box::pin(async move { Ok(vec![]) })
    }

    fn prepare_selection_for<'a>(
        &'a self,
        _versions: &'a [Box<dyn deps_core::Version>],
        in_use: &[ConcreteVersion],
    ) -> Box<dyn deps_core::PreparedSelection + 'a> {
        Box::new(Pick(usize::from(!in_use.is_empty())))
    }
}

/// #2688
#[tokio::test]
async fn latest_is_selected_with_the_versions_in_use() {
    let key = package_key("guava");
    let in_use = HashMap::from([(
        key.normalized().clone(),
        vec![ConcreteVersion::new("1.0-android")],
    )]);

    let result = fetch_latest_versions_parallel(
        EcosystemId::Maven,
        Arc::new(BuildsRegistry),
        vec![(key.clone(), DependencySource::Registry)],
        &in_use,
        None,
        FreshnessSettings::Disabled,
        deps_core::PublishTimeDemand::NotRequired,
        FetchTimeout::constant::<60>(),
        FetchConcurrency::constant::<4>(),
        &SelectionContext::none(),
        FetchGossip::default(),
    )
    .await;

    assert_eq!(result.versions[key.normalized()].latest, "2.0-android");
}

/// Selection that takes the first release of the in-use build or naming none; unhinted, or with
/// disagreeing builds in use, the first release.
struct HintedRegistry(&'static [&'static str]);

struct FirstEndingWith {
    versions: Vec<String>,
    suffix: String,
}

impl deps_core::PreparedSelection for FirstEndingWith {
    fn select(
        &self,
        range: std::ops::Range<usize>,
        _req: &deps_core::VersionReq,
        _selection_context: &SelectionContext,
    ) -> Option<usize> {
        self.versions
            .get(range)?
            .iter()
            .position(|v| v.ends_with(&self.suffix) || !v.contains('-'))
    }
}

impl deps_core::Registry for HintedRegistry {
    fn get_versions<'a>(
        &'a self,
        _name: &'a deps_core::PackageName,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn deps_core::Version>>>>
    {
        Box::pin(async move {
            Ok(self
                .0
                .iter()
                .map(|v| {
                    let published = deps_core::PublishTime::from_unix_secs(1_000);
                    Box::new(MockVersion::new(*v).with_published_at(published))
                        as Box<dyn deps_core::Version>
                })
                .collect())
        })
    }

    fn get_latest_matching<'a>(
        &'a self,
        _name: &'a deps_core::PackageName,
        _req: &'a deps_core::VersionReq,
        _selection_context: &'a SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Option<Box<dyn deps_core::Version>>>>
    {
        Box::pin(async move { Ok(None) })
    }

    fn search_raw<'a>(
        &'a self,
        _query: &'a str,
        _limit: usize,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn deps_core::Metadata>>>>
    {
        Box::pin(async move { Ok(vec![]) })
    }

    fn select_latest_matching(
        &self,
        versions: &[Box<dyn deps_core::Version>],
        _req: &deps_core::VersionReq,
        _selection_context: &SelectionContext,
    ) -> Option<usize> {
        (!versions.is_empty()).then_some(0)
    }

    fn prepare_selection_for<'a>(
        &'a self,
        versions: &'a [Box<dyn deps_core::Version>],
        in_use: &[ConcreteVersion],
    ) -> Box<dyn deps_core::PreparedSelection + 'a> {
        let mut builds = in_use.iter().map(|v| self.build_variant(v));
        let shared = builds
            .next()
            .flatten()
            .filter(|first| builds.all(|other| other == Some(*first)));
        let suffix = shared.map_or_else(String::new, |build| format!("-{build}"));
        Box::new(FirstEndingWith {
            versions: versions
                .iter()
                .map(|v| v.version_string().to_string())
                .collect(),
            suffix,
        })
    }

    fn build_variant(&self, version: &ConcreteVersion) -> Option<deps_core::BuildVariant> {
        match version.as_str().split_once('-')?.1 {
            "jre" => Some(deps_core::BuildVariant::new("jre")),
            "android" => Some(deps_core::BuildVariant::new("android")),
            _ => None,
        }
    }
}

/// Fetches `guava`, in use at `1.0-android`, and returns what was resolved.
async fn fetch_android_guava(
    listed: &'static [&'static str],
    freshness: FreshnessSettings,
    gossip: Option<&deps_core::GossipFindingsMap>,
) -> deps_core::PackageVersions {
    fetch_guava(listed, &["1.0-android"], freshness, gossip).await
}

async fn fetch_guava(
    listed: &'static [&'static str],
    in_use: &[&str],
    freshness: FreshnessSettings,
    gossip: Option<&deps_core::GossipFindingsMap>,
) -> deps_core::PackageVersions {
    let key = package_key("guava");
    let in_use = HashMap::from([(
        key.normalized().clone(),
        in_use.iter().map(|v| ConcreteVersion::new(*v)).collect(),
    )]);

    let mut result = fetch_latest_versions_parallel(
        EcosystemId::Maven,
        Arc::new(HintedRegistry(listed)),
        vec![(key.clone(), DependencySource::Registry)],
        &in_use,
        None,
        freshness,
        deps_core::PublishTimeDemand::NotRequired,
        FetchTimeout::constant::<60>(),
        FetchConcurrency::constant::<4>(),
        &SelectionContext::none(),
        FetchGossip {
            known: gossip,
            lookup: None,
        },
    )
    .await;

    result
        .versions
        .remove(key.normalized())
        .expect("guava resolves")
}

/// #2688: the pick made after a GOSSIP cooldown drops the newest build keeps the build in use.
#[tokio::test]
async fn the_gossip_filtered_pick_uses_the_versions_in_use() {
    let mut guava = PackageGossipFindings::from(stub_gossip_findings(
        "3.0-android",
        Some(GossipCooldown::new(
            deps_core::PublishTime::from_unix_secs(i64::MAX / 2),
            GossipRiskLevel::High,
        )),
    ));
    // The package's default finding belongs to the other build.
    guava.record(stub_gossip_findings("3.0-jre", None));
    let gossip = HashMap::from([(package_key("guava").normalized().clone(), guava)]);

    let versions = fetch_android_guava(
        &[
            "3.0-jre",
            "3.0-android",
            "2.0-jre",
            "2.0-android",
            "1.0-android",
        ],
        FreshnessSettings::Disabled,
        Some(&gossip),
    )
    .await;

    assert_eq!(versions.latest, "2.0-android");
    assert_eq!(
        versions.gossip_excluded_version,
        Some(ConcreteVersion::new("3.0-android"))
    );
}

/// #2688: the releases offered while latest is held are of the build in use.
#[tokio::test]
async fn cooldown_candidates_use_the_versions_in_use() {
    let versions = fetch_android_guava(
        &["3.0-android", "2.0-jre", "2.0-android", "1.0-android"],
        FreshnessSettings::default(),
        None,
    )
    .await;

    let candidates: Vec<_> = versions
        .cooldown_candidates
        .entries()
        .iter()
        .map(|candidate| candidate.version.as_str())
        .collect();
    assert_eq!(candidates, ["2.0-android"]);
}

fn candidate_versions(versions: &deps_core::PackageVersions) -> Vec<&str> {
    versions
        .cooldown_candidates
        .entries()
        .iter()
        .map(|candidate| candidate.version.as_str())
        .collect()
}

/// #2729: each build in use bounds its own candidates, whichever of the pins is the newer one.
#[tokio::test]
async fn cooldown_candidates_are_bounded_per_build_in_use() {
    const LISTED: &[&str] = &[
        "3.0-jre",
        "3.0-android",
        "2.0-jre",
        "2.0-android",
        "1.0-jre",
        "1.0-android",
    ];
    for (in_use, expected) in [
        (
            ["1.0-android", "2.0-jre"],
            &["3.0-android", "2.0-android"][..],
        ),
        (["1.0-jre", "2.0-android"], &["3.0-android", "2.0-jre"]),
    ] {
        let versions = fetch_guava(LISTED, &in_use, FreshnessSettings::default(), None).await;

        assert_eq!(candidate_versions(&versions), expected, "{in_use:?}");
        assert_eq!(
            versions.cooldown_candidates.end(),
            deps_core::lsp_helpers::CandidatesEnd::Exhausted,
            "{in_use:?}"
        );
    }
}

/// #2729: a release naming no build is offered only above every pin, so it cannot undercut one.
#[tokio::test]
async fn a_buildless_release_below_a_pin_is_not_a_candidate() {
    let versions = fetch_guava(
        &["3.0-jre", "3.0-android", "2.0-jre", "1.5", "1.0-android"],
        &["1.0-android", "2.0-jre"],
        FreshnessSettings::default(),
        None,
    )
    .await;

    assert_eq!(candidate_versions(&versions), ["3.0-android"]);
    assert_eq!(
        versions.cooldown_candidates.end(),
        deps_core::lsp_helpers::CandidatesEnd::Truncated
    );
}

/// #2729: the reproduction with Maven's own selection, whose two pins disagree on the build.
#[cfg(feature = "maven")]
#[test]
fn maven_offers_each_pinned_build_its_older_release() {
    const LISTED: &[&str] = &[
        "33.8.0-jre",
        "33.8.0-android",
        "33.7.0-jre",
        "33.7.0-android",
        "31.1-jre",
        "31.1-android",
    ];
    let registry = deps_maven::MavenCentralRegistry::new(Arc::new(deps_core::HttpCache::new()));
    let versions: Vec<Box<dyn deps_core::Version>> = LISTED
        .iter()
        .map(|v| {
            let published = deps_core::PublishTime::from_unix_secs(1_000);
            Box::new(MockVersion::new(*v).with_published_at(published))
                as Box<dyn deps_core::Version>
        })
        .collect();

    for (in_use, expected) in [
        (
            ["31.1-android", "33.7.0-jre"],
            &["33.8.0-android", "33.7.0-android"][..],
        ),
        (
            ["31.1-jre", "33.7.0-android"],
            &["33.8.0-android", "33.7.0-jre"],
        ),
    ] {
        let found = compute_cooldown_candidates(
            &registry,
            &versions,
            &ConcreteVersion::new("33.8.0-jre"),
            &in_use.map(ConcreteVersion::new),
            &deps_core::VersionReq::new("*"),
            SelectionContext::none(),
        );

        let found: Vec<_> = found.entries().iter().map(|c| c.version.as_str()).collect();
        assert_eq!(found, expected, "{in_use:?}");
    }
}

/// What a release-age window leaves a Maven declaration of `declared`, with `pins` in use.
/// `listed` is newest first as (version, publish time); times past `HELD` are inside the window.
#[cfg(feature = "maven")]
fn maven_newest_eligible(
    listed: &[(String, Option<i64>)],
    pins: &[&str],
    declared: &str,
) -> String {
    use deps_core::lsp_helpers::{CooldownDisposition, NewestEligible, cooldown_disposition};

    let registry = deps_maven::MavenCentralRegistry::new(Arc::new(deps_core::HttpCache::new()));
    let versions: Vec<Box<dyn deps_core::Version>> = listed
        .iter()
        .map(|(version, published)| {
            let mock = MockVersion::new(version.as_str());
            let mock = match published {
                Some(at) => mock.with_published_at(deps_core::PublishTime::from_unix_secs(*at)),
                None => mock,
            };
            Box::new(mock) as Box<dyn deps_core::Version>
        })
        .collect();
    let latest = ConcreteVersion::new(listed[0].0.as_str());
    let pins: Vec<_> = pins.iter().map(|pin| ConcreteVersion::new(*pin)).collect();
    let candidates = compute_cooldown_candidates(
        &registry,
        &versions,
        &latest,
        &pins,
        &deps_core::VersionReq::new("*"),
        SelectionContext::none(),
    );
    let package = deps_core::PackageVersions::new(
        latest,
        versions
            .iter()
            .map(|v| v.version_string().clone())
            .collect(),
    )
    .with_published_at(deps_core::PublishTime::from_unix_secs(HELD))
    .with_release_ages(
        versions
            .iter()
            .map(|v| deps_core::ReleaseAge::of(v.as_ref()))
            .collect(),
    )
    .with_cooldown_candidates(candidates);
    let read = package.for_declaration(
        Some(&deps_core::VersionReq::new(declared)),
        &deps_maven::MavenFormatter,
    );
    let disposition = cooldown_disposition(
        &read,
        package_key("guava").normalized(),
        FreshnessSettings::Enabled {
            cooldown: deps_core::CooldownWindow::from_secs(1_000),
        },
        None,
        None,
        deps_core::PublishTime::from_unix_secs(HELD + 1),
    );
    match disposition {
        CooldownDisposition::Blocked { newest, .. } => match newest {
            NewestEligible::Eligible(candidate) => candidate.version.to_string(),
            NewestEligible::NoneEligible => "none".into(),
            NewestEligible::Undetermined => "undetermined".into(),
        },
        other => panic!("expected a held latest, got {other:?}"),
    }
}

#[cfg(feature = "maven")]
const OLD: i64 = 1_000;
#[cfg(feature = "maven")]
const HELD: i64 = 1_000_000;

/// #2729: what another build's search meets below this build's pin does not reach its verdict.
#[cfg(feature = "maven")]
#[test]
fn another_builds_older_releases_do_not_leave_a_pin_undetermined() {
    for (below_the_jre_pin, android) in [
        (("23.0", Some(OLD)), "23.0"),
        (("32.0-android", None), "undetermined"),
    ] {
        let listed: Vec<(String, Option<i64>)> = [
            ("33.8.0-jre", Some(HELD)),
            ("33.8.0-android", Some(HELD)),
            ("33.7.0-jre", Some(OLD)),
            ("33.7.0-android", Some(HELD)),
            below_the_jre_pin,
            ("22.0-android", Some(OLD)),
        ]
        .map(|(version, published)| (version.to_string(), published))
        .to_vec();
        let pins = ["22.0-android", "33.7.0-jre"];

        for (declared, expected) in [("33.7.0-jre", "none"), ("22.0-android", android)] {
            assert_eq!(
                maven_newest_eligible(&listed, &pins, declared),
                expected,
                "{declared}, {below_the_jre_pin:?}"
            );
        }
    }
}

/// #2729: each build has its own candidate cap, so many held releases of two builds hide neither.
#[cfg(feature = "maven")]
#[test]
fn the_candidate_cap_is_per_build() {
    let held = (1..=70)
        .rev()
        .flat_map(|n| ["jre", "android"].map(|build| (format!("34.{n}-{build}"), Some(HELD))));
    let old = ["32.0-jre", "32.0-android", "31.1-jre", "31.1-android"]
        .map(|version| (version.to_string(), Some(OLD)));
    let listed: Vec<_> = held.chain(old).collect();
    let pins = ["31.1-android", "31.1-jre"];

    for (declared, expected) in [("31.1-jre", "32.0-jre"), ("31.1-android", "32.0-android")] {
        assert_eq!(
            maven_newest_eligible(&listed, &pins, declared),
            expected,
            "{declared}"
        );
    }
}

/// #2729: a declaration naming no build has its own end and cap, apart from an older build's.
#[cfg(feature = "maven")]
#[test]
fn an_older_builds_search_does_not_leave_a_buildless_pin_undetermined() {
    let release = |version: &str, published| (version.to_string(), Some(published));
    let short = vec![
        release("3.0", HELD),
        release("2.0", OLD),
        release("1.5", OLD),
        release("1.0-android", OLD),
    ];
    // More held releases below the build-less pin than one list may hold.
    let past_the_cap: Vec<_> = [release("3.0", HELD), release("2.0", OLD)]
        .into_iter()
        .chain(
            (1..=130)
                .rev()
                .map(|n| release(&format!("1.{n}-android"), HELD)),
        )
        .chain([release("1.0-android", OLD)])
        .collect();

    for listed in [short, past_the_cap] {
        assert_eq!(
            maven_newest_eligible(&listed, &["2.0", "1.0-android"], "2.0"),
            "none",
            "{} releases",
            listed.len()
        );
    }
}

/// Spec 076 FR-018: one pin missing from the list leaves every build without candidates.
#[tokio::test]
async fn an_unlisted_pin_leaves_no_build_with_candidates() {
    let versions = fetch_guava(
        &[
            "3.0-jre",
            "3.0-android",
            "2.0-jre",
            "2.0-android",
            "1.0-android",
        ],
        &["1.0-android", "2.5-jre"],
        FreshnessSettings::default(),
        None,
    )
    .await;

    assert!(candidate_versions(&versions).is_empty());
}

/// #2729: a release naming no build and newer than every pin is offered, once.
#[tokio::test]
async fn a_buildless_release_above_every_pin_is_a_candidate_once() {
    let versions = fetch_guava(
        &["3.0-jre", "3.0-android", "2.5", "2.0-jre", "1.0-android"],
        &["1.0-android", "2.0-jre"],
        FreshnessSettings::default(),
        None,
    )
    .await;

    assert_eq!(candidate_versions(&versions), ["3.0-android", "2.5"]);
}

/// #2729: one build's search stopping early leaves the merged list incomplete, also when no
/// release naming no build was dropped.
#[cfg(feature = "maven")]
#[test]
fn one_truncated_build_search_leaves_the_merged_list_incomplete() {
    let listed = [
        ("3.0-jre", Some(HELD)),
        ("3.0-android", None),
        ("1.0-jre", Some(OLD)),
        ("1.0-android", Some(OLD)),
    ]
    .map(|(version, published)| (version.to_string(), published));

    assert_eq!(
        maven_newest_eligible(&listed, &["1.0-jre", "1.0-android"], "2.0"),
        "undetermined"
    );
}
