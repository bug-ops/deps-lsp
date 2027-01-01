//! #2227 acceptance: publish times of large packuments are readable for public packages, one
//! download is shared by concurrent callers, and no caller waits longer than its budget.
//!
//! Needs the `test-util` feature, enabled by `--all-features`.

#![cfg(feature = "test-util")]
#![expect(clippy::unwrap_used, reason = "test code")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use deps_core::config_trust::{OperatorEnvName, OperatorEnvValue};
use deps_core::net_policy::{MapEnv, OperatorRegistries, RegistryAccessPolicy};
use deps_core::policy_config::FetchTimeout;
use deps_core::{
    DependencySource, FetchDeadline, FreshnessSettings, HttpCache, MissingPublishTime, PackageName,
    PublishTimeDemand, Registry, Version,
};
use deps_npm::NpmRegistry;
use deps_npm::config::NpmRegistryIndexKind;
use mockito::{Matcher, Mock, Server, ServerGuard};

const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";
const ABBREVIATED_BODY: &str = r#"{"versions": {"1.0.0": {}, "2.0.0": {}}}"#;
const TIMES: &str =
    r#"{"time": {"1.0.0": "2020-01-01T00:00:00Z", "2.0.0": "2021-01-01T00:00:00Z"}}"#;

/// Above the 32 MiB response limit and below the 96 MiB publish-time limit.
fn large_packument() -> String {
    format!(
        r#"{{"readme": "{}", "time": {{"1.0.0": "2020-01-01T00:00:00Z", "2.0.0": "2021-01-01T00:00:00Z"}}}}"#,
        "x".repeat(33 * 1024 * 1024)
    )
}

async fn abbreviated(server: &mut ServerGuard, body: &str) -> Mock {
    server
        .mock("GET", "/widget")
        .match_header("accept", ABBREVIATED)
        .with_status(200)
        .with_body(body)
        .expect_at_least(1)
        .create_async()
        .await
}

fn full(server: &mut ServerGuard) -> Mock {
    server
        .mock("GET", "/widget")
        .match_header("accept", Matcher::Exact("application/json".into()))
}

/// A full packument whose body is delivered only after `delay`.
async fn slow_full(server: &mut ServerGuard, delay: Duration, hits: usize) -> Mock {
    full(server)
        .with_status(200)
        .with_chunked_body(move |writer| {
            std::thread::sleep(delay);
            writer.write_all(TIMES.as_bytes())
        })
        .expect(hits)
        .create_async()
        .await
}

fn public(server: &ServerGuard) -> NpmRegistry {
    NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), server.url())
}

async fn fetch(registry: &NpmRegistry) -> Vec<Box<dyn Version>> {
    fetch_by(registry, None).await
}

async fn fetch_by(
    registry: &NpmRegistry,
    deadline: Option<FetchDeadline>,
) -> Vec<Box<dyn Version>> {
    Registry::fetch_versions(
        registry,
        deps_core::VersionQuery {
            name: &PackageName::new("widget"),
            source: &DependencySource::Registry,
            freshness: FreshnessSettings::default(),
            demand: PublishTimeDemand::NotRequired,
            deadline,
        },
    )
    .await
    .unwrap()
}

fn all_dated(versions: &[Box<dyn Version>]) -> bool {
    !versions.is_empty()
        && versions
            .iter()
            .all(|v| v.published_at().is_some() && v.missing_publish_time().is_none())
}

fn all_cut(versions: &[Box<dyn Version>]) -> bool {
    !versions.is_empty()
        && versions.iter().all(|v| {
            v.published_at().is_none()
                && v.missing_publish_time() == Some(MissingPublishTime::LookupCut)
        })
}

#[tokio::test]
async fn public_packument_above_32_mib_is_dated() {
    let mut server = Server::new_async().await;
    let _abbreviated = abbreviated(&mut server, ABBREVIATED_BODY).await;
    let packument = large_packument();
    let _full = full(&mut server)
        .with_status(200)
        .with_body(packument)
        .create_async()
        .await;
    // A loaded machine can take longer than the default wait to move 33 MiB.
    let deadline = FetchDeadline::starting_now(FetchTimeout::constant::<60>());

    assert!(all_dated(&fetch_by(&public(&server), Some(deadline)).await));
}

#[tokio::test]
async fn public_publish_time_lookup_does_not_follow_an_off_origin_redirect() {
    let mut elsewhere = Server::new_async().await;
    let stray = elsewhere
        .mock("GET", Matcher::Any)
        .with_status(200)
        .with_body(TIMES)
        .expect(0)
        .create_async()
        .await;
    let mut server = Server::new_async().await;
    let _abbreviated = abbreviated(&mut server, ABBREVIATED_BODY).await;
    let _full = full(&mut server)
        .with_status(302)
        .with_header("location", &format!("{}/widget", elsewhere.url()))
        .create_async()
        .await;

    assert!(all_cut(&fetch(&public(&server)).await));
    stray.assert_async().await;
}

/// Regression guard for #1856: passes before the change, and the Public pin must not extend
/// to a trusted declared registry.
#[tokio::test]
async fn trusted_declared_registry_still_follows_an_off_origin_redirect() {
    let mut elsewhere = Server::new_async().await;
    let _target = elsewhere
        .mock("GET", "/widget")
        .with_status(200)
        .with_body(TIMES)
        .create_async()
        .await;
    let mut server = Server::new_async().await;
    let _abbreviated = abbreviated(&mut server, ABBREVIATED_BODY).await;
    let _full = full(&mut server)
        .with_status(302)
        .with_header("location", &format!("{}/widget", elsewhere.url()))
        .create_async()
        .await;
    let url = server.url();
    let env = MapEnv::new().with_var("NPM_CONFIG_REGISTRY", &url);
    let value = OperatorEnvValue::read(&env, &OperatorEnvName::fixed("NPM_CONFIG_REGISTRY"));
    let operator = OperatorRegistries::declared_by_env(&value.unwrap(), |raw| vec![raw]);
    let index = operator
        .classify::<NpmRegistryIndexKind>(&url, &url, &RegistryAccessPolicy::default())
        .unwrap();
    let registry = NpmRegistry::with_base(Arc::new(HttpCache::new()), &index);

    let versions = Registry::fetch_versions(
        &registry,
        deps_core::VersionQuery {
            name: &PackageName::new("widget"),
            source: &DependencySource::Registry,
            freshness: FreshnessSettings::Disabled,
            demand: PublishTimeDemand::NativeWindow,
            deadline: None,
        },
    )
    .await
    .unwrap();

    assert!(all_dated(&versions));
}

#[tokio::test]
async fn concurrent_callers_share_one_download() {
    let mut server = Server::new_async().await;
    let _abbreviated = abbreviated(&mut server, ABBREVIATED_BODY).await;
    let full = slow_full(&mut server, Duration::from_millis(300), 1).await;
    let registry = public(&server);

    let results = tokio::join!(
        fetch(&registry),
        fetch(&registry),
        fetch(&registry),
        fetch(&registry),
        fetch(&registry),
        fetch(&registry),
        fetch(&registry),
        fetch(&registry),
    );
    let results = <[_; 8]>::from(results);

    assert!(results.iter().all(|versions| all_dated(versions)));
    full.assert_async().await;
}

#[tokio::test]
async fn caller_gives_up_after_its_budget_and_a_later_call_reuses_the_download() {
    let mut server = Server::new_async().await;
    let _abbreviated = abbreviated(&mut server, ABBREVIATED_BODY).await;
    let full = slow_full(&mut server, Duration::from_secs(7), 1).await;
    let registry = public(&server);

    let started = Instant::now();
    let first = fetch(&registry).await;
    let waited = started.elapsed();
    assert!(all_cut(&first), "the download is still running");
    assert!(
        waited < Duration::from_secs(6),
        "a caller waits at most 5 s, waited {waited:?}"
    );

    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(
        all_dated(&fetch(&registry).await),
        "the detached download landed and the caller's timeout was not cached"
    );
    full.assert_async().await;
}

#[tokio::test]
async fn get_versions_within_returns_the_versions_before_the_deadline() {
    let mut server = Server::new_async().await;
    let _abbreviated = abbreviated(&mut server, ABBREVIATED_BODY).await;
    let full = slow_full(&mut server, Duration::from_secs(2), 1).await;
    let registry = public(&server);
    let name = PackageName::new("widget");
    let timeout = FetchTimeout::try_from_secs(1).unwrap();

    let versions = tokio::time::timeout(
        timeout.as_duration(),
        Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &name,
                source: &DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: PublishTimeDemand::NotRequired,
                deadline: Some(FetchDeadline::starting_now(timeout)),
            },
        ),
    )
    .await
    .expect("the version list must beat the caller's own timeout")
    .unwrap();
    assert!(all_cut(&versions));

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(all_dated(&fetch(&registry).await));
    full.assert_async().await;
}

#[tokio::test]
async fn follower_with_a_longer_version_list_does_not_take_the_leaders_times() {
    let mut server = Server::new_async().await;
    let first_list = abbreviated(&mut server, ABBREVIATED_BODY).await;
    let _full = slow_full(&mut server, Duration::from_millis(700), 1).await;
    let registry = public(&server);

    let leader = fetch(&registry);
    let follower = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        first_list.remove_async().await;
        let _longer = abbreviated(
            &mut server,
            r#"{"versions": {"1.0.0": {}, "2.0.0": {}, "3.0.0": {}}}"#,
        )
        .await;
        fetch(&registry).await
    };
    let (leader, follower) = tokio::join!(leader, follower);

    assert!(all_dated(&leader));
    assert_eq!(follower.len(), 3, "the follower saw the new version list");
    assert!(
        all_cut(&follower),
        "times of another version set must not be reported as known"
    );
}

#[tokio::test]
async fn new_version_outside_the_newest_eight_refetches_the_times() {
    let versions: Vec<String> = (1..=10).map(|n| format!("{n}.0.0")).collect();
    let body = |extra: Option<&str>| {
        let entries: Vec<String> = versions
            .iter()
            .map(String::as_str)
            .chain(extra)
            .map(|v| format!(r#""{v}": {{}}"#))
            .collect();
        format!(r#"{{"versions": {{{}}}}}"#, entries.join(","))
    };
    let times = |extra: Option<&str>| {
        let entries: Vec<String> = versions
            .iter()
            .map(String::as_str)
            .chain(extra)
            .map(|v| format!(r#""{v}": "2020-01-01T00:00:00Z""#))
            .collect();
        format!(r#"{{"time": {{{}}}}}"#, entries.join(","))
    };
    let mut server = Server::new_async().await;
    let first_list = abbreviated(&mut server, &body(None)).await;
    let first_times = full(&mut server)
        .with_status(200)
        .with_body(times(None))
        .expect(1)
        .create_async()
        .await;
    let registry = public(&server);
    assert!(all_dated(&fetch(&registry).await));
    first_times.assert_async().await;
    first_list.remove_async().await;
    first_times.remove_async().await;

    let _backport_list = abbreviated(&mut server, &body(Some("1.5.0"))).await;
    let second_times = full(&mut server)
        .with_status(200)
        .with_body(times(Some("1.5.0")))
        .expect(1)
        .create_async()
        .await;
    let after = fetch(&registry).await;

    assert_eq!(after.len(), 11, "the backport is listed");
    assert!(all_dated(&after), "the backport has a publish time");
    second_times.assert_async().await;
}
