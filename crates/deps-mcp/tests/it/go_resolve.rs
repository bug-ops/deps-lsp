//! #2580 / #2588 acceptance: `resolve_latest` for Go modules, against `mockito` proxy and OSV.

#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

use serde_json::{Value, json};

use crate::harness::{Server, Setup, Tree};

const ADVISORY: &str = "GHSA-2588-lowr-0001";

struct Fixture {
    mirror: mockito::ServerGuard,
    _mocks: Vec<mockito::Mock>,
}

/// A mirror standing in for both hosts: a Go proxy listing `versions` for every module, and an
/// OSV.dev holding one advisory recorded under `vulnerable`.
fn fixture(versions: &str, vulnerable: &'static str) -> Fixture {
    let mut mirror = mockito::Server::new();
    let list = mirror
        .mock("GET", mockito::Matcher::Regex(r"/@v/list$".into()))
        .with_body(versions)
        .expect_at_least(0)
        .create();
    let info = mirror
        .mock("GET", mockito::Matcher::Regex(r"(\.info|/@latest)$".into()))
        .with_body(r#"{"Version":"v0.65.0","Time":"2020-01-01T00:00:00Z"}"#)
        .expect_at_least(0)
        .create();
    let batch = mirror
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(move |request| {
            let body: Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let results: Vec<Value> = body["queries"]
                .as_array()
                .expect("queries")
                .iter()
                .map(|query| {
                    if query["package"]["name"] == vulnerable {
                        json!({"vulns": [{"id": ADVISORY, "modified": "2026-01-01T00:00:00Z"}]})
                    } else {
                        json!({"vulns": []})
                    }
                })
                .collect();
            json!({ "results": results }).to_string().into_bytes()
        })
        .expect_at_least(0)
        .create();
    let detail = mirror
        .mock("GET", format!("/api.osv.dev/v1/vulns/{ADVISORY}").as_str())
        .with_body(
            json!({
                "id": ADVISORY,
                "modified": "2026-01-01T00:00:00Z",
                "summary": "s",
                "affected": [{
                    "package": {"name": vulnerable, "ecosystem": "Go"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                }],
            })
            .to_string(),
        )
        .expect_at_least(0)
        .create();
    Fixture {
        mirror,
        _mocks: vec![list, info, batch, detail],
    }
}

fn server(fixture: &Fixture, root: &Tree) -> Server {
    Setup::new(&root.path)
        .env("GOENV", "off")
        .env("DEPS_CLI_TEST_HTTP_MIRROR", fixture.mirror.url())
        .env("GOPRIVATE", "")
        .env("GONOPROXY", "")
        .env("GONOSUMDB", "")
        .start()
}

#[test]
fn resolve_latest_go_pseudo_version_requirement_has_no_latest_satisfying() {
    let fixture = fixture("v0.64.0\nv0.65.0", "example.com/unused");
    let root = Tree::new();
    let mut server = server(&fixture, &root);

    let body = server
        .call(
            "resolve_latest",
            json!({
                "ecosystem": "go",
                "package": "golang.org/x/net",
                "requirement": "v0.0.0-20220722155237-a158d28d115b",
            }),
        )
        .ok();

    assert!(body.to_string().contains("v0.65.0"), "{body:#}");
    assert!(
        body.get("latest_satisfying").is_none_or(Value::is_null),
        "{body:#}"
    );
}

#[test]
fn resolve_latest_go_wrong_case_module_reports_the_lowercase_advisory() {
    let fixture = fixture("v3.2.0+incompatible", "github.com/dgrijalva/jwt-go");
    let root = Tree::new();
    let mut server = server(&fixture, &root);

    let body = server
        .call(
            "resolve_latest",
            json!({"ecosystem": "go", "package": "github.com/Dgrijalva/jwt-go"}),
        )
        .ok();

    assert!(body.to_string().contains(ADVISORY), "{body:#}");
}

const INCOMPATIBLE_GO_MOD: &str =
    "module m\n\nrequire github.com/dgrijalva/jwt-go v3.2.0+incompatible\n";

/// Every tool that scans says the index was missing, on each call, and never for a module
/// `GOPRIVATE` keeps off OSV.dev.
#[test]
fn every_scanning_tool_reports_an_unavailable_go_module_index() {
    let calls = [
        (
            "resolve_latest",
            json!({"ecosystem": "go", "package": "github.com/dgrijalva/jwt-go"}),
        ),
        ("check_manifest", json!({"source": {"path": "go.mod"}})),
        (
            "suggest_update",
            json!({"path": "go.mod", "package": "github.com/dgrijalva/jwt-go"}),
        ),
        (
            "suggest_update",
            json!({"path": "go.mod", "package": "github.com/dgrijalva/jwt-go", "mode": "security"}),
        ),
    ];
    let mut fixture = fixture("v3.2.0+incompatible", "example.com/unused");
    // The mirror serves an operator's endpoint under its host; its modules index is not there.
    let _batch = fixture
        .mirror
        .mock("POST", "/osv.corp.invalid/v1/querybatch")
        .with_body_from_request(|request| {
            let body: Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let count = body["queries"].as_array().map_or(0, Vec::len);
            json!({"results": vec![json!({}); count]})
                .to_string()
                .into_bytes()
        })
        .expect_at_least(1)
        .create();
    let root = Tree::new();
    root.write("go.mod", INCOMPATIBLE_GO_MOD);
    let start = |private: &str| {
        Setup::new(&root.path)
            .env("GOENV", "off")
            .env("DEPS_CLI_TEST_HTTP_MIRROR", fixture.mirror.url())
            .env("DEPS_OSV_BASE_URL", "https://osv.corp.invalid")
            .env("GOPRIVATE", private)
            .env("GONOPROXY", "")
            .env("GONOSUMDB", "")
            .start()
    };
    let notice = json!([{"kind": "go_module_index_unavailable"}]);

    let mut server = start("");
    for (tool, arguments) in calls.iter().chain(&calls) {
        let body = server.call(tool, arguments.clone()).ok();

        assert_eq!(body["coverage_notices"], notice, "{tool}: {body:#}");
    }

    let body = start("github.com/dgrijalva").check_path("go.mod").ok();
    assert!(body.get("coverage_notices").is_none(), "{body:#}");
}
