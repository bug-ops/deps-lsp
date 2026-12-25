//! Pins how the background fetch calls into its registry: each package's request is tagged with
//! its endpoint (so a hover that merely waits on it counts toward the endpoint breaker), and
//! latest selection receives the versions in use.

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::deps_dev::{GossipCooldown, GossipRiskLevel};
use deps_core::policy_config::{FetchConcurrency, FetchTimeout};
use deps_core::test_util::{
    MockVersion, StalledCoalescingRegistry, package_key, stub_gossip_findings,
};
use deps_core::{
    ConcreteVersion, DependencySource, EcosystemId, FreshnessSettings, NormalizedName,
    SelectionContext,
};

use super::fetch_latest_versions_parallel;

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
            None,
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
        None,
    )
    .await;

    assert_eq!(result.versions[key.normalized()].latest, "2.0-android");
}

/// Selection that takes the first release of the in-use build; unhinted, the first release.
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
            .position(|v| v.ends_with(&self.suffix))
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
        let suffix = in_use
            .first()
            .and_then(|v| v.as_str().split_once('-'))
            .map_or_else(String::new, |(_, build)| format!("-{build}"));
        Box::new(FirstEndingWith {
            versions: versions
                .iter()
                .map(|v| v.version_string().to_string())
                .collect(),
            suffix,
        })
    }
}

/// Fetches `guava`, in use at `1.0-android`, and returns what was resolved.
async fn fetch_android_guava(
    listed: &'static [&'static str],
    freshness: FreshnessSettings,
    gossip: Option<&HashMap<NormalizedName, deps_core::GossipFindings>>,
) -> deps_core::PackageVersions {
    let key = package_key("guava");
    let in_use = HashMap::from([(
        key.normalized().clone(),
        vec![ConcreteVersion::new("1.0-android")],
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
        gossip,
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
    let gossip = HashMap::from([(
        package_key("guava").normalized().clone(),
        stub_gossip_findings(
            "3.0-android",
            Some(GossipCooldown::new(
                deps_core::PublishTime::from_unix_secs(i64::MAX / 2),
                GossipRiskLevel::High,
            )),
        ),
    )]);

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
