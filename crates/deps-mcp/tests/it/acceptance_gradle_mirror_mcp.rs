//! Acceptance tests (tester-owned) for #2669 in `deps-mcp` (A2.18): the Gradle mirror variable
//! reroutes the packages, and `deps-mcp` asks nobody about them.

#![cfg(all(feature = "test-util", feature = "gradle", feature = "maven"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;
#[expect(dead_code, reason = "shared mock, partly used here")]
#[path = "../index_mock/mod.rs"]
mod index_mock;

use index_mock::Mock;
use serde_json::json;

const VARIABLE: &str = "DEPS_LSP_GRADLE_MIRROR";
const BUILD: &str = "repositories {\n    mavenCentral()\n}\n\
    dependencies {\n    implementation 'com.corp:zzcorp:1.0.0'\n}\n";

fn session(mock: &Mock, root: &harness::Tree) -> harness::Server {
    mock.everything(404, None);
    harness::Setup::new(&root.path)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .env(VARIABLE, "https://mirror.corp.invalid/maven2")
        .start()
}

#[test]
fn resolve_latest_gradle_under_the_mirror_variable_is_private_and_sends_nothing() {
    let (mock, root) = (Mock::new(), harness::Tree::new());
    let mut server = session(&mock, &root);

    let kind = server
        .call(
            "resolve_latest",
            json!({"ecosystem": "gradle", "package": "com.corp:zzcorp"}),
        )
        .kind();

    assert_eq!(kind, "private_source");
    assert!(mock.paths().is_empty(), "{:?}", mock.paths());
}

#[test]
fn check_manifest_gradle_under_the_mirror_variable_names_it_and_sends_nothing() {
    let (mock, root) = (Mock::new(), harness::Tree::new());
    root.write("build.gradle", BUILD);
    let mut server = session(&mock, &root);

    let body = server.check_path("build.gradle").ok();

    let text = body.to_string();
    assert!(
        text.contains("operator_routing") && text.contains(VARIABLE),
        "{body:#}"
    );
    assert!(!text.contains("corp.invalid"), "{body:#}");
    assert!(mock.paths().is_empty(), "{:?}", mock.paths());
}
