//! Acceptance tests (tester-owned) for #2585, #2606 and #2633 through the MCP wire contract.

#![cfg_attr(
    feature = "swift",
    expect(clippy::indexing_slicing, reason = "test code indexes JSON values")
)]

#[cfg(any(feature = "npm", feature = "swift"))]
use serde_json::Value;
use serde_json::json;

#[cfg(any(feature = "npm", feature = "nuget"))]
use crate::harness::Reply;
use crate::harness::{Server, Setup, Tree};

fn mirrored(mirror: &mockito::ServerGuard) -> (Server, Tree) {
    let root = Tree::new();
    let server = Setup::new(&root.path)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mirror.url())
        .start();
    (server, root)
}

/// The advisory verdict of the newest `apple/swift-nio` asked as `package`, with OSV.dev holding
/// `advisories` under the repository's canonical casing.
#[cfg(feature = "swift")]
fn swift_verdict(package: &str, advisories: &'static [&'static str]) -> Value {
    let mut mirror = mockito::Server::new();
    let _tags = mirror
        .mock(
            "GET",
            mockito::Matcher::Regex(r"(?i)^/api\.github\.com/repos/apple/swift-nio/tags".into()),
        )
        .with_body(
            json!([{"name": "2.0.0", "commit": {
                "sha": "a".repeat(40),
                "url": "https://api.github.com/repos/apple/swift-nio/commits/x"
            }}])
            .to_string(),
        )
        .expect_at_least(1)
        .create();
    let _batch = mirror
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(move |request| {
            let body: Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let results: Vec<Value> = body["queries"]
                .as_array()
                .expect("queries")
                .iter()
                .map(|query| {
                    let canonical = query["package"]["name"] == "github.com/apple/swift-nio";
                    let vulns: Vec<Value> = advisories
                        .iter()
                        .filter(|_| canonical)
                        .map(|id| json!({"id": id, "modified": "2026-01-01T00:00:00Z"}))
                        .collect();
                    json!({ "vulns": vulns })
                })
                .collect();
            json!({ "results": results }).to_string().into_bytes()
        })
        .expect_at_least(0)
        .create();
    let _records: Vec<mockito::Mock> = advisories
        .iter()
        .map(|id| {
            mirror
                .mock("GET", format!("/api.osv.dev/v1/vulns/{id}").as_str())
                .with_body(
                    json!({"id": id, "modified": "2026-01-01T00:00:00Z", "summary": "s",
                    "affected": [{"package": {"name": "github.com/apple/swift-nio",
                        "ecosystem": "SwiftURL"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]})
                    .to_string(),
                )
                .expect_at_least(0)
                .create()
        })
        .collect();

    let (mut server, _root) = mirrored(&mirror);
    server
        .call(
            "resolve_latest",
            json!({"ecosystem": "swift", "package": package}),
        )
        .ok()["latest_advisories"]
        .clone()
}

#[cfg(feature = "swift")]
#[test]
fn resolve_latest_swift_gives_an_advisory_verdict_under_the_canonical_name() {
    let clean = swift_verdict("apple/swift-nio", &[]);
    assert_eq!(clean["status"], "clean", "{clean:#}");

    let vulnerable = swift_verdict("Apple/Swift-NIO", &["GHSA-batch-2585-0001"]);
    assert_eq!(vulnerable["status"], "vulnerable", "{vulnerable:#}");
    assert!(
        vulnerable.to_string().contains("GHSA-batch-2585-0001"),
        "{vulnerable:#}"
    );
}

/// #2606: a packument too large for the HTTP cache is served from its kept extract when the
/// revalidation is refused, with the time it was retrieved.
#[cfg(feature = "npm")]
#[test]
fn library_docs_oversized_npm_packument_survives_a_failed_revalidation() {
    let packument = json!({
        "name": "widget",
        "dist-tags": {"latest": "1.0.0"},
        "readme": "# W\n\nKEPTREADME",
        "padding": "x".repeat(9 * 1024 * 1024),
        "versions": {"1.0.0": {"name": "widget", "version": "1.0.0"}},
    })
    .to_string();
    let arguments = json!({"ecosystem": "npm", "package": "widget", "version": "1.0.0"});

    for status in [429, 500, 503] {
        let mut mirror = mockito::Server::new();
        let first = mirror
            .mock("GET", "/registry.npmjs.org/widget")
            .with_header("etag", "\"one\"")
            .with_body(&packument)
            .expect(1)
            .create();
        let (mut server, _root) = mirrored(&mirror);
        let initial = server.call("library_docs", arguments.clone()).ok();
        first.assert();
        first.remove();
        let refused = mirror
            .mock("GET", "/registry.npmjs.org/widget")
            .with_status(status)
            .expect_at_least(1)
            .create();

        let again = match server.call("library_docs", arguments.clone()) {
            Reply::Tool {
                is_error: false,
                body,
            } => body,
            reply => panic!("status {status}: {reply:?}"),
        };

        refused.assert();
        assert!(again.to_string().contains("KEPTREADME"), "{status}");
        assert_eq!(
            find(&again, "retrieved_at"),
            find(&initial, "retrieved_at"),
            "{status}"
        );
    }
}

#[cfg(feature = "npm")]
fn find<'v>(value: &'v Value, key: &str) -> Option<&'v Value> {
    match value {
        Value::Object(map) => map
            .get(key)
            .or_else(|| map.values().find_map(|next| find(next, key))),
        Value::Array(items) => items.iter().find_map(|next| find(next, key)),
        _ => None,
    }
}

/// #2633: `<clear/>` drops the fallback folders written above it in the same file.
#[cfg(feature = "nuget")]
#[test]
fn resolve_latest_fallback_folder_cleared_in_the_same_file_does_not_make_a_package_private() {
    let refused = |folders: &str| {
        let mut mirror = mockito::Server::new();
        let _any = mirror
            .mock("GET", mockito::Matcher::Any)
            .with_status(404)
            .expect_at_least(0)
            .create();
        let (mut server, root) = mirrored(&mirror);
        root.write(
            "NuGet.Config",
            &format!(
                "<configuration><packageSources><clear/><add key=\"nuget.org\" \
                 value=\"https://api.nuget.org/v3/index.json\"/></packageSources>\
                 <fallbackPackageFolders>{folders}</fallbackPackageFolders></configuration>"
            ),
        );
        match server.call(
            "resolve_latest",
            json!({"ecosystem": "nuget", "package": "Newtonsoft.Json"}),
        ) {
            Reply::Tool {
                is_error: true,
                body,
            } => body["kind"] == "private_source",
            _ => false,
        }
    };

    assert!(!refused("<add key=\"local\" value=\"/srv/feed\"/><clear/>"));
    assert!(refused("<clear/><add key=\"local\" value=\"/srv/feed\"/>"));
}
