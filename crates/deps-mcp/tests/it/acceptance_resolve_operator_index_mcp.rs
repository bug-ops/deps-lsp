//! Acceptance tests (tester-owned) for #2575: `resolve_latest` asks the index the operator
//! configured, for the five ecosystems that have one, and nothing else.

#![cfg(all(
    feature = "test-util",
    feature = "pypi",
    feature = "dart",
    feature = "composer",
    feature = "bundler",
    feature = "maven",
    feature = "npm"
))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

#[path = "../index_mock/ecosystems.rs"]
mod ecosystems;
#[path = "harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;
#[expect(dead_code, reason = "shared mock, partly used here")]
#[path = "../index_mock/mod.rs"]
mod index_mock;

use ecosystems::{BUNDLER, COMPOSER, Case, DART, HOST, MAVEN, PYPI};
use index_mock::Mock;
use serde_json::json;

fn assert_queried(case: &Case) {
    let mut bare = case.session(&[], &[]);
    case.assert_answered(&mut bare, None);
    let mut declared = case.session(&[case.manifest], &[]);
    case.assert_answered(&mut declared, Some(case.manifest.0));
}

#[test]
fn resolve_latest_pypi_asks_the_operator_index() {
    assert_queried(&PYPI);
}

#[test]
fn resolve_latest_dart_asks_the_operator_index() {
    assert_queried(&DART);
}

#[test]
fn resolve_latest_composer_asks_the_operator_index() {
    assert_queried(&COMPOSER);
}

#[test]
fn resolve_latest_bundler_asks_the_operator_mirror() {
    assert_queried(&BUNDLER);
}

#[test]
fn resolve_latest_maven_asks_the_operator_mirror() {
    assert_queried(&MAVEN);
}

/// The failure of `resolve_latest` when the whole index answers `status`.
fn failure(case: &Case, status: u16, location: Option<String>) -> String {
    // Routes win over the fallback, so the failing index is a mock without routes.
    let (mock, root) = (Mock::new(), harness::Tree::new());
    mock.everything(status, location);
    let mut server = harness::Setup::new(&root.path)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .env("PIP_INDEX_URL", "https://mirror.corp.invalid/t0ken/simple")
        .start();
    let (kind, message) = server
        .call("resolve_latest", case.arguments(None))
        .failure();
    let paths = mock.paths();
    assert!(
        !paths.is_empty() && paths.iter().all(|p| p.starts_with(HOST)),
        "{status}: {paths:?}"
    );
    for leak in ["corp.invalid", "t0ken", "PIP_INDEX_URL", "http"] {
        assert!(!message.contains(leak), "{leak}: {message}");
    }
    kind
}

#[test]
fn resolve_latest_index_failures_never_fall_back_to_the_public_registry() {
    for (status, expected) in [
        (401, "registry_unavailable"),
        (403, "registry_unavailable"),
        (500, "registry_unavailable"),
        (404, "package_not_found"),
    ] {
        assert_eq!(failure(&PYPI, status, None), expected, "{status}");
    }
}

#[test]
fn resolve_latest_index_redirect_to_another_origin_is_not_followed() {
    let other = Mock::new();
    let location = format!("{}/elsewhere", other.url());

    assert_eq!(failure(&PYPI, 302, Some(location)), "registry_unavailable");
    assert!(other.paths().is_empty(), "{:?}", other.paths());
}

/// `case` answers, so the refusal is owed to `files` and `extra` alone.
fn assert_withheld(
    case: &Case,
    files: &[(&str, &str)],
    extra: &[(&'static str, &str)],
    path: Option<&str>,
) {
    let mut control = case.session(&[case.manifest], &[]);
    case.assert_answered(&mut control, Some(case.manifest.0));

    let mut session = case.session(files, extra);
    let kind = session
        .server
        .call("resolve_latest", case.arguments(path))
        .kind();
    assert_eq!(kind, "private_source", "{files:?} {extra:?}");
    let paths = session.mock.paths();
    assert!(paths.is_empty(), "{files:?} {extra:?}: {paths:?}");
}

#[test]
fn resolve_latest_index_url_with_credentials_is_not_queried() {
    assert_withheld(
        &PYPI,
        &[],
        &[("PIP_INDEX_URL", "https://u:p@mirror.corp.invalid/simple")],
        None,
    );
}

#[test]
fn resolve_latest_disagreeing_settings_are_not_queried() {
    assert_withheld(
        &PYPI,
        &[],
        &[("UV_INDEX_URL", "https://second.corp.invalid/simple")],
        None,
    );
}

#[test]
fn resolve_latest_manifest_with_its_own_index_stays_private() {
    assert_withheld(
        &PYPI,
        &[("requirements.txt", PYPI.own_source)],
        &[],
        Some("requirements.txt"),
    );
}

#[test]
fn resolve_latest_manifest_with_an_unread_include_stays_private() {
    assert_withheld(
        &PYPI,
        &[("requirements.txt", "-r ${BASE}/x.txt\nzzcorp==1.0.0\n")],
        &[],
        Some("requirements.txt"),
    );
}

/// Only `resolve_latest` reads the operator's index.
#[test]
fn other_tools_send_nothing_to_the_operator_index() {
    let mut session = PYPI.session(&[PYPI.manifest], &[]);

    session.server.check_path("requirements.txt").ok();
    session.server.call(
        "suggest_update",
        json!({"path": "requirements.txt", "package": "zzcorp"}),
    );
    session.server.call(
        "library_docs",
        json!({"ecosystem": "pypi", "package": "zzcorp", "version": "1.0.0"}),
    );
    let asked: Vec<_> = session
        .mock
        .paths()
        .into_iter()
        .filter(|path| path.starts_with(HOST))
        .collect();
    assert!(asked.is_empty(), "{asked:?}");

    session.mock.clear();
    PYPI.assert_answered(&mut session, None);
}

#[test]
fn resolve_latest_takes_no_address_from_the_caller() {
    let mut session = PYPI.session(&[], &[]);
    for key in ["registry", "url"] {
        let mut arguments = PYPI.arguments(None);
        arguments[key] = json!("https://caller.corp.invalid/simple");
        let reply = session.server.call("resolve_latest", arguments);
        assert!(
            !matches!(
                reply,
                harness::Reply::Tool {
                    is_error: false,
                    ..
                }
            ),
            "{key}: {reply:?}"
        );
    }
    assert!(
        session.mock.paths().is_empty(),
        "{:?}",
        session.mock.paths()
    );
    PYPI.assert_answered(&mut session, None);
}
