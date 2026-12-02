//! #2227 acceptance: a Deno `npm:` dependency follows the engine's fetch deadline exactly as an
//! npm dependency does, so a slow publish-time lookup never costs the version list.

use std::sync::Arc;
use std::time::Duration;

use deps_core::policy_config::FetchTimeout;
use deps_core::{
    DependencySource, FetchDeadline, FreshnessSettings, HttpCache, MissingPublishTime, PackageName,
    PublishTimeDemand, Registry,
};
use deps_deno::DenoRegistry;
use deps_npm::NpmRegistry;
use mockito::{Matcher, Server};

#[tokio::test]
async fn npm_specifier_returns_the_versions_before_the_deadline() {
    let mut server = Server::new_async().await;
    let _abbreviated = server
        .mock("GET", "/widget")
        .match_header("accept", "application/vnd.npm.install-v1+json")
        .with_status(200)
        .with_body(r#"{"versions": {"1.0.0": {}}}"#)
        .create_async()
        .await;
    let _full = server
        .mock("GET", "/widget")
        .match_header("accept", Matcher::Exact("application/json".into()))
        .with_status(200)
        .with_chunked_body(|writer| {
            std::thread::sleep(Duration::from_secs(2));
            writer.write_all(br#"{"time": {"1.0.0": "2020-01-01T00:00:00Z"}}"#)
        })
        .create_async()
        .await;
    let cache = Arc::new(HttpCache::new());
    let npm = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), server.url());
    let registry = DenoRegistry::with_npm(cache, npm);
    let name = PackageName::new("npm:widget");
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

    assert_eq!(versions.len(), 1);
    assert_eq!(
        versions[0].missing_publish_time(),
        Some(MissingPublishTime::LookupCut)
    );
}
