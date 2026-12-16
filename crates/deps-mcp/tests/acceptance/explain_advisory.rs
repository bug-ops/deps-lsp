use serde_json::json;

use crate::harness::{OFFLINE, Server, Setup, Tree};

const ADVISORY: &str = "GHSA-2222-2222-2222";

fn record() -> String {
    format!(
        r#"{{"id":"{ADVISORY}","modified":"2023-01-01T00:00:00Z","summary":"Token leak in checkout",
        "aliases":["CVE-2023-0001"],"database_specific":{{"severity":"HIGH"}},
        "affected":[{{"package":{{"name":"actions/checkout","ecosystem":"GitHub Actions"}},
        "ranges":[{{"type":"SEMVER","events":[{{"introduced":"4.0.0"}},{{"fixed":"4.2.0"}}]}}]}}]}}"#
    )
}

fn server_for(osv: &mockito::ServerGuard, root: &Tree) -> Server {
    Setup::new(&root.path)
        .env("DEPS_OSV_BASE_URL", osv.url())
        .start()
}

fn explain(server: &mut Server, id: &str) -> crate::harness::Reply {
    server.call("explain_advisory", json!({"id": id}))
}

#[test]
fn record_is_explained_and_fetched_once() {
    let mut osv = mockito::Server::new();
    let fetch = osv
        .mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
        .with_status(200)
        .with_body(record())
        .expect(1)
        .create();
    let root = Tree::new();
    let mut server = server_for(&osv, &root);

    let body = explain(&mut server, ADVISORY).ok();
    let again = explain(&mut server, ADVISORY).ok();

    assert_eq!(body, again);
    let text = body.to_string();
    for expected in [
        ADVISORY,
        "Token leak in checkout",
        "CVE-2023-0001",
        "actions/checkout",
        "4.2.0",
        &format!("osv.dev/vulnerability/{ADVISORY}"),
    ] {
        assert!(text.contains(expected), "{expected}: {body:#}");
    }
    assert!(text.to_lowercase().contains("high"), "{body:#}");
    fetch.assert();
}

#[test]
fn missing_and_failing_records_are_distinguished() {
    let mut osv = mockito::Server::new();
    let _missing = osv
        .mock("GET", "/v1/vulns/GHSA-gone")
        .with_status(404)
        .create();
    let _broken = osv
        .mock("GET", "/v1/vulns/GHSA-broken")
        .with_status(500)
        .expect_at_least(1)
        .create();
    let root = Tree::new();
    let mut server = server_for(&osv, &root);

    assert_eq!(
        explain(&mut server, "GHSA-gone").kind(),
        "advisory_not_found"
    );
    assert_eq!(
        explain(&mut server, "GHSA-broken").kind(),
        "advisory_unavailable"
    );
}

#[test]
fn malformed_id_is_refused_without_a_request() {
    let mut osv = mockito::Server::new();
    let never = osv.mock("GET", mockito::Matcher::Any).expect(0).create();
    let root = Tree::new();
    let mut server = server_for(&osv, &root);

    for id in ["", "..", "a/b", "GHSA 1", &"a".repeat(129)] {
        assert_eq!(explain(&mut server, id).kind(), "invalid_input", "{id:?}");
    }
    never.assert();
}

#[test]
fn offline_lookup_is_unavailable_without_a_request() {
    let mut osv = mockito::Server::new();
    let never = osv.mock("GET", mockito::Matcher::Any).expect(0).create();
    let root = Tree::new();
    let mut server = Setup::new(&root.path)
        .config(OFFLINE)
        .env("DEPS_OSV_BASE_URL", osv.url())
        .start();

    assert_eq!(
        explain(&mut server, ADVISORY).kind(),
        "advisory_unavailable"
    );
    never.assert();
}
