//! Acceptance tests (tester-owned) for #2646: a miss on an index other than pypi.org does not
//! name PyPI, and carries no URL.

#![cfg(feature = "test-util")]
#![expect(clippy::expect_used, reason = "test code")]

use std::sync::Arc;

use deps_core::HttpCache;
use deps_core::cache::LoopbackMirror;
use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};
use deps_pypi::{PypiIndexUrl, PypiRegistry};

const DECLARED: &str = "https://mirror.corp.invalid/simple";

/// Every request of the returned cache is answered 404.
async fn missing_everywhere() -> (mockito::ServerGuard, Arc<HttpCache>) {
    let mut server = mockito::Server::new_async().await;
    server
        .mock("GET", mockito::Matcher::Any)
        .with_status(404)
        .create_async()
        .await;
    let cache = Arc::new(HttpCache::new());
    let base = url::Url::parse(&server.url()).expect("mock url");
    cache.mirror_requests_for_test(LoopbackMirror::new(base).expect("loopback"));
    (server, cache)
}

fn declared_index(cache: &Arc<HttpCache>) -> PypiRegistry {
    let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::All);
    let url = PypiIndexUrl::new(DECLARED, &policy).expect("index url");
    PypiRegistry::with_base(Arc::clone(cache), &url, Vec::new())
}

#[tokio::test]
async fn get_versions_miss_on_a_declared_index_does_not_name_pypi_or_its_url() {
    let (_server, cache) = missing_everywhere().await;

    let message = declared_index(&cache)
        .get_versions("zzcorp")
        .await
        .expect_err("404")
        .to_string();

    assert!(message.contains("zzcorp"), "{message}");
    assert!(!message.contains("PyPI"), "{message}");
    assert!(!message.contains("corp.invalid"), "{message}");
}

#[tokio::test]
async fn get_versions_miss_on_the_public_index_names_pypi_but_not_behind_a_private_hop() {
    let (_server, cache) = missing_everywhere().await;

    let public = PypiRegistry::new(Arc::clone(&cache))
        .get_versions("zzcorp")
        .await
        .expect_err("404")
        .to_string();
    assert!(public.contains("PyPI"), "{public}");

    let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::All);
    let url = PypiIndexUrl::new(DECLARED, &policy).expect("index url");
    let chain = PypiRegistry::with_base(
        Arc::clone(&cache),
        &url,
        vec![Arc::new(PypiRegistry::new(Arc::clone(&cache)))],
    );
    let mixed = chain
        .get_versions("zzcorp")
        .await
        .expect_err("404")
        .to_string();
    assert!(!mixed.contains("PyPI"), "{mixed}");
}
