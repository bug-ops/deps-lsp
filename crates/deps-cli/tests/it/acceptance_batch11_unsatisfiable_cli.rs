//! Acceptance tests (tester-owned) for #2656: requirement text an ecosystem does not recognise is
//! never called unsatisfiable, while a recognised requirement that matches nothing still is.

#![cfg(all(
    feature = "test-util",
    feature = "maven",
    feature = "gradle",
    feature = "dart",
    feature = "composer"
))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, metadata, serve};

/// Checks one manifest declaring `requirement` and returns its `unsatisfiable` findings.
async fn unsatisfiable(ecosystem: &str, requirement: &str) -> (Vec<String>, String) {
    let mut server = mockito::Server::new_async().await;
    let sandbox = Sandbox::new();
    match ecosystem {
        "maven" => {
            sandbox.write(
                "project/pom.xml",
                &format!(
                    "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId>\
                     <artifactId>b</artifactId><version>1</version><dependencies><dependency>\
                     <groupId>com.example</groupId><artifactId>lib</artifactId>\
                     <version>{requirement}</version></dependency></dependencies></project>"
                ),
            );
        }
        "gradle" => {
            sandbox
                .write(
                    "project/settings.gradle",
                    "dependencyResolutionManagement { repositories { mavenCentral() } }\n",
                )
                .write(
                    "project/gradle/libs.versions.toml",
                    &format!(
                        "[libraries]\nlib = {{ module = \"com.example:lib\", version = \"{requirement}\" }}\n"
                    ),
                );
        }
        "dart" => {
            sandbox.write(
                "project/pubspec.yaml",
                &format!("name: a\ndependencies:\n  lib: \"{requirement}\"\n"),
            );
        }
        _ => {
            sandbox.write(
                "project/composer.json",
                &format!("{{\"require\":{{\"example/lib\":\"{requirement}\"}}}}"),
            );
        }
    }
    serve(
        &mut server,
        "/repo1.maven.org/maven2/com/example/lib/maven-metadata.xml",
        &metadata(&["1.0.0"], "1.0.0"),
    )
    .await;
    serve(
        &mut server,
        "/pub.dev/api/packages/lib",
        r#"{"name":"lib","latest":{"version":"1.0.0"},"versions":[{"version":"1.0.0"}]}"#,
    )
    .await;
    serve(
        &mut server,
        "/repo.packagist.org/p2/example/lib.json",
        r#"{"packages":{"example/lib":[{"version":"1.0.0","version_normalized":"1.0.0.0"}]}}"#,
    )
    .await;
    let run = sandbox.check(&server.url(), &[]).await;
    (run.findings("unsatisfiable"), run.all())
}

async fn assert_gated(ecosystem: &str, recognised: &str) {
    let (found, log) = unsatisfiable(ecosystem, recognised).await;
    assert_eq!(found.len(), 1, "{ecosystem} control {recognised}: {log}");

    let (found, log) = unsatisfiable(ecosystem, "foo:1").await;
    assert!(found.is_empty(), "{ecosystem} foo:1: {log}");
}

#[tokio::test]
async fn test_check_maven_unrecognised_requirement_is_not_unsatisfiable() {
    assert_gated("maven", "[9.0,10.0)").await;
}

#[tokio::test]
async fn test_check_gradle_unrecognised_requirement_is_not_unsatisfiable() {
    assert_gated("gradle", "[9.0,10.0)").await;
}

#[tokio::test]
async fn test_check_dart_unrecognised_requirement_is_not_unsatisfiable() {
    assert_gated("dart", "^9.0.0").await;
}

#[tokio::test]
async fn test_check_composer_unrecognised_requirement_is_not_unsatisfiable() {
    assert_gated("composer", "^9.0").await;
}
