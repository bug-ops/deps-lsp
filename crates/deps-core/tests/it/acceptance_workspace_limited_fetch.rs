//! #2240 acceptance: the workspace transport fetches up to a caller-chosen body limit and keeps
//! classifying every redirect hop against the live policy.
//!
//! Needs the `test-util` feature, enabled by `--all-features`.

#![cfg(feature = "test-util")]

use std::assert_matches;
use std::sync::Arc;

use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};
use deps_core::{BodyLimit, DepsError, HttpCache};
use mockito::Server;

const LIMIT: usize = 1024;

fn public_only_cache() -> HttpCache {
    HttpCache::with_policy(Arc::new(RegistryAccessPolicy::new(
        WorkspaceRegistryAccess::PublicOnly,
    )))
}

#[tokio::test]
async fn limited_workspace_fetch_enforces_the_given_limit() {
    let mut server = Server::new_async().await;
    let _within = server
        .mock("GET", "/within")
        .with_body("x".repeat(LIMIT))
        .create_async()
        .await;
    let _over = server
        .mock("GET", "/over")
        .with_body("x".repeat(LIMIT + 1))
        .create_async()
        .await;
    let cache = public_only_cache();

    let body = cache
        .get_transport_only_workspace_with_headers_limited(
            &format!("{}/within", server.url()),
            &[],
            BodyLimit::new(LIMIT),
        )
        .await
        .expect("a body at the limit is returned");
    assert_eq!(body.len(), LIMIT);

    let over = cache
        .get_transport_only_workspace_with_headers_limited(
            &format!("{}/over", server.url()),
            &[],
            BodyLimit::new(LIMIT),
        )
        .await;
    assert_matches!(over, Err(DepsError::ResponseTooLarge { .. }));
}

#[tokio::test]
async fn limited_workspace_fetch_stops_a_redirect_to_a_blocked_host() {
    let mut target = Server::new_async().await;
    let stray = target.mock("GET", "/target").expect(0).create_async().await;
    let mut server = Server::new_async().await;
    let _redirect = server
        .mock("GET", "/source")
        .with_status(302)
        .with_header("location", &format!("{}/target", target.url()))
        .create_async()
        .await;

    let result = public_only_cache()
        .get_transport_only_workspace_with_headers_limited(
            &format!("{}/source", server.url()),
            &[],
            BodyLimit::new(LIMIT),
        )
        .await;

    assert_matches!(result, Err(DepsError::HttpStatus { status: 302, .. }));
    stray.assert_async().await;
}
