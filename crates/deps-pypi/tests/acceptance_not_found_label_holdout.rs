//! Holdout acceptance test (tester-owned) for #2646: a chain of private indexes only.

#![cfg(feature = "test-util")]

use std::sync::Arc;

use deps_core::HttpCache;
use deps_core::cache::LoopbackMirror;
use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};
use deps_pypi::{PypiIndexUrl, PypiRegistry};

#[tokio::test]
async fn get_versions_miss_on_a_chain_of_declared_indexes_names_no_registry_url_or_pypi() {
    let mut server = mockito::Server::new_async().await;
    server
        .mock("GET", mockito::Matcher::Any)
        .with_status(404)
        .create_async()
        .await;
    let cache = Arc::new(HttpCache::new());
    let base = url::Url::parse(&server.url()).expect("mock url");
    cache.mirror_requests_for_test(LoopbackMirror::new(base).expect("loopback"));

    let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::All);
    let url = |raw: &str| PypiIndexUrl::new(raw, &policy).expect("index url");
    let second = PypiRegistry::with_base(
        Arc::clone(&cache),
        &url("https://second.corp.invalid/simple"),
        Vec::new(),
    );
    let chain = PypiRegistry::with_base(
        Arc::clone(&cache),
        &url("https://first.corp.invalid/simple"),
        vec![Arc::new(second)],
    );

    let message = chain
        .get_versions("zzcorp")
        .await
        .expect_err("404")
        .to_string();

    assert!(message.contains("zzcorp"), "{message}");
    assert!(!message.contains("PyPI"), "{message}");
    assert!(!message.contains("corp.invalid"), "{message}");
}
