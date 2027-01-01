//! Acceptance tests (tester-owned) for #2658: an invalid advisory record has a summary note of
//! its own.

#![cfg(all(feature = "test-util", feature = "github-actions"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, serve};

#[tokio::test]
async fn test_check_invalid_record_names_the_advisory_source() {
    let mut server = mockito::Server::new_async().await;
    let _tags = serve(
        &mut server,
        "/api.github.com/repos/actions/checkout/tags",
        r#"[{"name":"v4.0.0","commit":{"sha":"0123456789abcdef0123456789abcdef01234567"}}]"#,
    )
    .await;
    let _batch = server
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body(r#"{"results":[{"vulns":[{"id":"a/b","modified":""}]}]}"#)
        .create_async()
        .await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/.github/workflows/ci.yml",
        "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.0.0\n",
    );

    let run = sandbox
        .run(
            &server.url(),
            &[
                "check",
                "--fail-on",
                "unchecked",
                "--cache-persistence",
                "memory",
                ".github/workflows/ci.yml",
            ],
            &[],
        )
        .await;

    assert_eq!(run.code, Some(1), "{}", run.all());
    assert!(
        run.all().contains(
            "vulnerability data incomplete for 1 dependency (the advisory source returned an \
             invalid record)"
        ),
        "{}",
        run.all()
    );
    assert!(!run.all().contains("GITHUB_TOKEN"), "{}", run.all());
}
