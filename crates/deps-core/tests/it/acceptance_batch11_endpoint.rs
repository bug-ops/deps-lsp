//! Acceptance tests (tester-owned) for the access to an operator's index: anonymous,
//! origin-confined, and never replaced by the public registry.

#![cfg(feature = "test-util")]
#![expect(clippy::expect_used, reason = "test code")]

use deps_core::cache::LoopbackMirror;
use deps_core::net_policy::MapEnv;
use deps_core::operator_routing::endpoint::{OperatorClients, OperatorEndpoint};
use deps_core::operator_routing::{IndexVariable, OperatorIndex, OperatorRoutes};
use deps_core::parser::DependencySource;
use deps_core::{DepsError, EcosystemId, HttpCache};

fn index() -> OperatorIndex {
    let env = MapEnv::new().with_var("PUB_HOSTED_URL", "https://index.corp.invalid/pub");
    OperatorIndex::from_env(&env, IndexVariable::PubHostedUrl).expect("index")
}

async fn mirrored() -> (mockito::ServerGuard, HttpCache) {
    let server = mockito::Server::new_async().await;
    let cache = HttpCache::new();
    let url = url::Url::parse(&server.url()).expect("mirror url");
    cache.mirror_requests_for_test(LoopbackMirror::new(url).expect("loopback"));
    (server, cache)
}

fn endpoint() -> OperatorEndpoint {
    let index = index();
    let reporter = OperatorRoutes::default().index_reporter(EcosystemId::Dart, &index);
    OperatorEndpoint::new(&index, reporter).expect("endpoint")
}

#[tokio::test]
async fn test_endpoint_get_same_origin_is_anonymous() {
    let (mut server, cache) = mirrored().await;
    let mock = server
        .mock("GET", "/index.corp.invalid/other/path")
        .match_header("authorization", mockito::Matcher::Missing)
        .with_body("ok")
        .create_async()
        .await;

    let body = endpoint()
        .get(&cache, "https://index.corp.invalid/other/path", None)
        .await
        .expect("fetch");

    assert_eq!(&body[..], b"ok");
    mock.assert_async().await;
}

#[tokio::test]
async fn test_endpoint_get_foreign_origin_sends_nothing() {
    let (mut server, cache) = mirrored().await;
    let mock = server
        .mock("GET", mockito::Matcher::Any)
        .expect(0)
        .create_async()
        .await;

    // Built, not written: CodeQL takes a plaintext URL literal for a request sent in the clear.
    let mut downgraded = url::Url::parse("https://index.corp.invalid/pub/zzcorp").expect("url");
    downgraded.set_scheme("http").expect("scheme");
    assert!(downgraded.as_str().starts_with("http:"), "{downgraded}");

    for url in [
        "https://pub.dev/api/packages/zzcorp",
        "https://index.corp.invalid.example/pub/zzcorp",
        "https://index.corp.invalid:8443/pub/zzcorp",
        downgraded.as_str(),
    ] {
        assert!(endpoint().get(&cache, url, None).await.is_err(), "{url}");
    }
    mock.assert_async().await;
}

#[test]
fn test_client_for_unregistered_index_is_not_found() {
    let clients = OperatorClients::<String>::default();
    let source = DependencySource::AlternateRegistry {
        index: "unregistered".to_owned(),
        mirrors_public_registry: false,
    };

    let missing = clients
        .client_for(&source, "zzcorp")
        .expect_err("no client");
    let DepsError::PackageNotFound { .. } = missing else {
        panic!("{missing}");
    };
    assert_eq!(
        clients
            .client_for(&DependencySource::Registry, "zzcorp")
            .expect("public source"),
        None
    );
}

#[test]
fn test_register_key_resolves_and_hides_the_url() {
    let clients = OperatorClients::<String>::default();
    let shared = clients.clone();
    let index = index();
    let reporter = OperatorRoutes::default().index_reporter(EcosystemId::Dart, &index);

    let key = clients
        .register(EcosystemId::Dart, &index, reporter, |url, _| url.to_owned())
        .expect("registered");

    assert!(!key.contains("corp"), "{key}");
    let source = DependencySource::AlternateRegistry {
        index: key,
        mirrors_public_registry: false,
    };
    let client = shared.client_for(&source, "zzcorp").expect("registered");
    assert_eq!(
        client.as_deref().map(String::as_str),
        Some("https://index.corp.invalid/pub")
    );
}
