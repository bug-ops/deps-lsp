//! #2233 acceptance: PEP 440 development releases are pre-releases on every path, and behave
//! exactly as a release candidate does.
//!
//! Needs the `test-util` feature (`PypiRegistry::with_public_base_for_test`).

#![cfg(feature = "test-util")]
#![expect(clippy::unwrap_used, reason = "test code")]

use std::sync::Arc;

use deps_core::{HttpCache, Registry, SelectionContext, Version, VersionReq};
use deps_pypi::{PypiRegistry, PypiVersion};

fn listed(versions: &[&str]) -> Vec<Box<dyn Version>> {
    versions
        .iter()
        .map(|v| Box::new(PypiVersion::available((*v).into())) as Box<dyn Version>)
        .collect()
}

/// The version string `select_latest_matching` picks for `req` out of `versions`.
fn selected(versions: &[&str], req: &str) -> Option<String> {
    let registry = PypiRegistry::new(Arc::new(HttpCache::new()));
    let versions = listed(versions);
    registry
        .select_latest_matching(&versions, &VersionReq::new(req), &SelectionContext::none())
        .and_then(|index| versions.get(index))
        .map(|v| v.version_string().as_str().to_owned())
}

/// The version `get_latest_matching` picks for `req` from a registry listing `versions`.
async fn fetched_latest(versions: &[&str], req: &str) -> Option<String> {
    let mut server = mockito::Server::new_async().await;
    let list: Vec<String> = versions.iter().map(|v| format!("\"{v}\"")).collect();
    let _mock = server
        .mock("GET", "/simple/flask/")
        .with_status(200)
        .with_body(format!(
            r#"{{"versions": [{}], "files": []}}"#,
            list.join(",")
        ))
        .create_async()
        .await;
    let registry = PypiRegistry::with_public_base_for_test(
        Arc::new(HttpCache::new()),
        format!("{}/simple", server.url()),
    );
    registry
        .get_latest_matching("flask", req)
        .await
        .unwrap()
        .map(|v| v.version.as_str().to_owned())
}

#[test]
fn development_release_is_a_prerelease() {
    for version in ["2.34.0.dev1", "2.34.0rc1.dev2", "2.34.0.post1.dev1"] {
        assert!(
            PypiVersion::available(version.into()).is_prerelease(),
            "{version}"
        );
    }
}

#[test]
fn stable_requirement_never_selects_a_development_release() {
    let versions = ["2.34.2", "2.34.0.dev1", "2.33.1"];
    assert_eq!(selected(&versions, "<2.34.2"), Some("2.33.1".into()));

    let newest_is_dev = ["2.35.0.dev1", "2.34.2", "2.33.1"];
    for req in ["", "*", ">=2.33"] {
        assert_eq!(
            selected(&newest_is_dev, req),
            Some("2.34.2".into()),
            "{req:?}"
        );
    }
}

#[tokio::test]
async fn latest_from_the_registry_skips_a_newer_development_release() {
    let versions = ["2.33.1", "2.34.2", "2.35.0.dev1"];
    for req in ["", ">=2.33"] {
        assert_eq!(
            fetched_latest(&versions, req).await,
            Some("2.34.2".into()),
            "{req:?}"
        );
    }
}

#[tokio::test]
async fn development_release_pin_behaves_like_a_release_candidate_pin() {
    for req_prefix in ["==2.34.0", ">=2.34.0"] {
        let (dev_req, rc_req) = (format!("{req_prefix}.dev1"), format!("{req_prefix}rc1"));

        let dev = selected(&["2.34.0.dev1", "2.33.1"], &dev_req);
        let rc = selected(&["2.34.0rc1", "2.33.1"], &rc_req);
        assert_eq!(
            dev.is_some(),
            rc.is_some(),
            "select {req_prefix}: {dev:?} {rc:?}"
        );

        let dev = fetched_latest(&["2.33.1", "2.34.0.dev1"], &dev_req).await;
        let rc = fetched_latest(&["2.33.1", "2.34.0rc1"], &rc_req).await;
        assert_eq!(
            dev.is_some(),
            rc.is_some(),
            "fetch {req_prefix}: {dev:?} {rc:?}"
        );
    }
}
