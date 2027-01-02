//! Holdout acceptance tests (tester-owned) for #2669.

#![cfg(all(feature = "test-util", feature = "gradle", feature = "maven"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, assert_all, forbid_public, metadata};

const LIBRARY: &str = "/mirror.corp.invalid/maven2/com/corp/zzcorp/maven-metadata.xml";

/// D5: a URL login of the mirror is sent, and the Kotlin DSL moves like the Groovy one.
#[tokio::test]
async fn test_check_gradle_mirror_url_login_is_sent_and_not_printed() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = server
        .mock("GET", LIBRARY)
        .match_header("authorization", "Basic dG9vbHVzZXI6dG9vbHBhc3M=")
        .with_body(metadata(&["1.0.0", "2.0.0"], "2.0.0"))
        .expect_at_least(1)
        .create_async()
        .await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/build.gradle.kts",
        "repositories {\n    mavenCentral()\n}\n\
         dependencies {\n    implementation(\"com.corp:zzcorp:1.0.0\")\n}\n",
    );
    sandbox.write(
        "home/.gradle/init.d/mirror.gradle.kts",
        "allprojects {\n    repositories {\n        mavenCentral()\n    }\n}\n",
    );

    let run = sandbox
        .check(
            &server.url(),
            &[(
                "DEPS_LSP_GRADLE_MIRROR",
                "https://tooluser:toolpass@mirror.corp.invalid/maven2",
            )],
        )
        .await;

    index.assert_async().await;
    assert_all(&public).await;
    assert_eq!(run.findings("outdated").len(), 1, "{}", run.all());
    assert!(!run.all().contains("toolpass"), "{}", run.all());
}
