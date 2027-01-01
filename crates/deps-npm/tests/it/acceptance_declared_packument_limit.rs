//! #2240 acceptance: declared registries read full packuments up to the publish-time limit, like
//! the public one, instead of stopping at the 32 MiB default.
//!
//! Needs the `test-util` feature, enabled by `--all-features`.

#![cfg(feature = "test-util")]
#![expect(clippy::unwrap_used, reason = "test code")]

use std::sync::Arc;

use deps_core::config_trust::{OperatorEnvName, OperatorEnvValue};
use deps_core::net_policy::{
    MapEnv, OperatorRegistries, RegistryAccessPolicy, RegistryTrust, WorkspaceRegistryAccess,
};
use deps_core::policy_config::FetchTimeout;
use deps_core::{
    DependencySource, FetchDeadline, FreshnessSettings, HttpCache, PackageName, PublishTimeDemand,
    Registry,
};
use deps_npm::NpmRegistry;
use deps_npm::config::NpmRegistryIndexKind;
use mockito::{Matcher, Server};

const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";

/// Above the 32 MiB default response limit and below the 96 MiB publish-time limit.
fn large_packument() -> String {
    format!(
        r#"{{"readme": "{}", "time": {{"1.0.0": "2020-01-01T00:00:00Z", "2.0.0": "2021-01-01T00:00:00Z"}}}}"#,
        "x".repeat(33 * 1024 * 1024)
    )
}

/// Whether every version of `widget` is dated, read from a declared registry of `trust`.
async fn declared_packument_is_dated(trust: RegistryTrust) -> bool {
    let mut server = Server::new_async().await;
    let _abbreviated = server
        .mock("GET", "/widget")
        .match_header("accept", ABBREVIATED)
        .with_body(r#"{"versions": {"1.0.0": {}, "2.0.0": {}}}"#)
        .create_async()
        .await;
    let _full = server
        .mock("GET", "/widget")
        .match_header("accept", Matcher::Exact("application/json".into()))
        .with_body(large_packument())
        .create_async()
        .await;

    let url = server.url();
    let declared = match trust {
        RegistryTrust::Trusted => url.clone(),
        RegistryTrust::WorkspaceDeclared => "https://elsewhere.example/".to_string(),
    };
    let env = MapEnv::new().with_var("NPM_CONFIG_REGISTRY", &declared);
    let value = OperatorEnvValue::read(&env, &OperatorEnvName::fixed("NPM_CONFIG_REGISTRY"));
    let operator = OperatorRegistries::declared_by_env(&value.unwrap(), |raw| vec![raw]);
    let policy = Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::All));
    let index = operator
        .classify::<NpmRegistryIndexKind>(&url, &url, &policy)
        .unwrap();
    assert_eq!(index.trust(), trust);
    let registry = NpmRegistry::with_base(Arc::new(HttpCache::with_policy(policy)), &index);

    let versions = Registry::fetch_versions(
        &registry,
        deps_core::VersionQuery {
            name: &PackageName::new("widget"),
            source: &DependencySource::Registry,
            freshness: FreshnessSettings::Disabled,
            demand: PublishTimeDemand::NativeWindow,
            // A loaded machine can take longer than the default wait to move 33 MiB.
            deadline: Some(FetchDeadline::starting_now(FetchTimeout::constant::<60>())),
        },
    )
    .await
    .unwrap();

    assert_eq!(versions.len(), 2);
    versions
        .iter()
        .all(|v| v.published_at().is_some() && v.missing_publish_time().is_none())
}

#[tokio::test]
async fn trusted_declared_packument_above_32_mib_is_dated() {
    assert!(declared_packument_is_dated(RegistryTrust::Trusted).await);
}

#[tokio::test]
async fn workspace_declared_packument_above_32_mib_is_dated() {
    assert!(declared_packument_is_dated(RegistryTrust::WorkspaceDeclared).await);
}
