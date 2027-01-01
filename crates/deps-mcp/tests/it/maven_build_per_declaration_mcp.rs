//! Regression test for #2721: `suggest_update` judges each declaration against its own build.

#![cfg(all(feature = "test-util", feature = "maven"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "acceptance/harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;

use harness::{Setup, Tree};
use serde_json::{Value, json};

/// A Maven mirror listing two builds of Guava, and a `pom.xml` declaring `main` and, in a
/// profile, `profile`.
fn guava_project(main: &str, profile: &str) -> (mockito::ServerGuard, Tree) {
    let mut server = mockito::Server::new();
    server
        .mock(
            "GET",
            "/repo1.maven.org/maven2/com/google/guava/guava/maven-metadata.xml",
        )
        .with_body(
            "<metadata><versioning><release>33.8.0-jre</release><versions>\
             <version>31.1-android</version><version>31.1-jre</version>\
             <version>33.8.0-android</version><version>33.8.0-jre</version>\
             </versions></versioning></metadata>",
        )
        .create();
    server
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(|request| {
            let body = request.body().map_or(&[][..], Vec::as_slice);
            let queries = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|body| body.get("queries")?.as_array().map(Vec::len))
                .unwrap_or_default();
            json!({ "results": vec![json!({}); queries] })
                .to_string()
                .into_bytes()
        })
        .create();
    let dependency = |version: &str| {
        format!(
            "<dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId>\
             <version>{version}</version></dependency>"
        )
    };
    let root = Tree::new();
    root.write(
        "pom.xml",
        &format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId>\
             <artifactId>b</artifactId><version>1</version><dependencies>{}</dependencies>\
             <profiles><profile><id>p</id><dependencies>{}</dependencies></profile></profiles>\
             </project>",
            dependency(main),
            dependency(profile),
        ),
    );
    (server, root)
}

fn call(server: &mockito::ServerGuard, root: &Tree, tool: &str, arguments: Value) -> Value {
    Setup::new(&root.path)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", server.url())
        .start()
        .call(tool, arguments)
        .ok()
}

#[test]
fn test_suggest_update_reports_both_newest_builds_up_to_date() {
    let (server, root) = guava_project("33.8.0-android", "33.8.0-jre");

    let reply = call(
        &server,
        &root,
        "suggest_update",
        json!({"path": "pom.xml", "package": "com.google.guava:guava"}),
    );

    assert_eq!(reply["up_to_date"], json!(true), "{reply}");
}

#[test]
fn test_check_manifest_reports_the_latest_of_each_declared_build() {
    let (server, root) = guava_project("31.1-android", "31.1-jre");

    let source = json!({"source": {"path": "pom.xml"}});

    let reply = call(&server, &root, "check_manifest", source);

    let latest: Vec<_> = reply["dependencies"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|dependency| dependency["latest"].clone())
        .collect();
    assert_eq!(
        latest,
        [json!("33.8.0-android"), json!("33.8.0-jre")],
        "{reply}"
    );
}
