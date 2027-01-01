//! Holdout acceptance tests (tester-owned) for #2658: mixed gaps print both notes.

#![cfg(all(feature = "test-util", feature = "github-actions"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, serve};

#[tokio::test]
async fn test_check_invalid_record_beside_a_failed_query_prints_both_notes() {
    let mut server = mockito::Server::new_async().await;
    let mut mocks = Vec::new();
    for action in ["checkout", "cache"] {
        let path = format!("/api.github.com/repos/actions/{action}/tags");
        let tags =
            r#"[{"name":"v4.0.0","commit":{"sha":"0123456789abcdef0123456789abcdef01234567"}}]"#;
        mocks.push(serve(&mut server, &path, tags).await);
    }
    let _batch = server
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(|request| {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch");
            let results: Vec<_> = body
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .expect("queries")
                .iter()
                .map(|query| {
                    if query.to_string().contains("checkout") {
                        serde_json::json!({"vulns": [{"id": "a/b", "modified": ""}]})
                    } else {
                        serde_json::json!({"vulns": [], "next_page_token": "more"})
                    }
                })
                .collect();
            serde_json::json!({ "results": results })
                .to_string()
                .into_bytes()
        })
        .create_async()
        .await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/.github/workflows/ci.yml",
        "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.0.0\n      - uses: actions/cache@v4.0.0\n",
    );

    assert!(!mocks.is_empty());
    let run = sandbox
        .run(
            &server.url(),
            &[
                "check",
                "--cache-persistence",
                "memory",
                ".github/workflows/ci.yml",
            ],
            &[],
        )
        .await;

    for note in [
        "the advisory source returned an invalid record",
        "vulnerability data unavailable for 1 dependency (OSV query failed)",
    ] {
        assert!(run.all().contains(note), "{note}: {}", run.all());
    }
}
