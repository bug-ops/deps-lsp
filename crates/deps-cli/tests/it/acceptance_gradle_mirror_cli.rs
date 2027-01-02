//! Acceptance tests (tester-owned) for #2669 through `deps-cli check`: the operator names the
//! Gradle mirror in `DEPS_LSP_GRADLE_MIRROR`, and public repositories hear nothing.

#![cfg(all(feature = "test-util", feature = "gradle", feature = "maven"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, assert_all, forbid_public, metadata};
use mockito::{Matcher, ServerGuard};

const VARIABLE: &str = "DEPS_LSP_GRADLE_MIRROR";
const MIRROR: &str = "https://mirror.corp.invalid/maven2";
const BUILD: &str = "repositories {\n    mavenCentral()\n}\n\
    dependencies {\n    implementation 'com.corp:zzcorp:1.0.0'\n}\n";
const INIT: &str = "allprojects {\n    repositories {\n        \
    maven { url 'https://mirror.corp.invalid/maven2' }\n    }\n}\n";
const LIBRARY: &str = "/mirror.corp.invalid/maven2/com/corp/zzcorp/maven-metadata.xml";

fn project(build: &str) -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.write("project/build.gradle", build);
    sandbox.write("home/.gradle/init.d/mirror.gradle", INIT);
    sandbox
}

async fn library(server: &mut ServerGuard, path: &str) -> mockito::Mock {
    server
        .mock("GET", path)
        .match_query(Matcher::Any)
        .with_body(metadata(&["1.0.0", "2.0.0"], "2.0.0"))
        .expect_at_least(1)
        .create_async()
        .await
}

/// A2.1 and A2.4: versions come from the mirror past an init script, and no public repository is
/// asked, the licence lookup included.
#[tokio::test]
async fn test_check_gradle_mirror_serves_versions_past_an_init_script() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = library(&mut server, LIBRARY).await;
    let sandbox = project(BUILD);
    sandbox.write(
        "project/deps.toml",
        "[license_policy]\ndeny = [\"GPL-3.0-only\"]\n",
    );

    let run = sandbox.check(&server.url(), &[(VARIABLE, MIRROR)]).await;

    index.assert_async().await;
    assert_all(&public).await;
    let outdated = run.findings("outdated");
    assert!(
        outdated.len() == 1 && outdated[0].contains("2.0.0"),
        "{}",
        run.all()
    );
}

/// D5: Google and plugin coordinates go to the mirror too.
#[tokio::test]
async fn test_check_gradle_mirror_takes_google_and_plugin_coordinates() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let google = library(
        &mut server,
        "/mirror.corp.invalid/maven2/androidx/core/core-ktx/maven-metadata.xml",
    )
    .await;
    let plugin = library(
        &mut server,
        "/mirror.corp.invalid/maven2/com/corp/tool/com.corp.tool.gradle.plugin/maven-metadata.xml",
    )
    .await;
    let sandbox = project(
        "plugins {\n    id 'com.corp.tool' version '1.0.0'\n}\n\
         repositories {\n    google()\n}\n\
         dependencies {\n    implementation 'androidx.core:core-ktx:1.0.0'\n}\n",
    );

    let run = sandbox.check(&server.url(), &[(VARIABLE, MIRROR)]).await;

    assert_all(&[google, plugin]).await;
    assert_all(&public).await;
    assert_eq!(run.findings("outdated").len(), 2, "{}", run.all());
}

/// D3: the Gradle setting reads netrc.
#[tokio::test]
async fn test_check_gradle_mirror_gets_the_netrc_login() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = server
        .mock("GET", LIBRARY)
        .match_header("authorization", "Basic bmV0dXNlcjpuZXRwYXNz")
        .with_body(metadata(&["1.0.0", "2.0.0"], "2.0.0"))
        .expect_at_least(1)
        .create_async()
        .await;
    let sandbox = project(BUILD);
    for name in ["home/.netrc", "home/_netrc"] {
        sandbox.write(
            name,
            "machine mirror.corp.invalid login netuser password netpass\n",
        );
    }

    let run = sandbox.check(&server.url(), &[(VARIABLE, MIRROR)]).await;

    index.assert_async().await;
    assert_all(&public).await;
    assert_eq!(run.findings("outdated").len(), 1, "{}", run.all());
}

/// A2.2: an unusable value leaves the packages unresolved with a notice naming the variable.
#[tokio::test]
async fn test_check_unusable_gradle_mirror_asks_nobody() {
    for value in [
        "http://mirror.corp.invalid/maven2",
        "not a url",
        "https://127.0.0.1/maven2",
        "https://169.254.169.254/maven2",
    ] {
        let mut server = mockito::Server::new_async().await;
        let public = forbid_public(&mut server).await;
        let mirror = server
            .mock("GET", Matcher::Regex("maven-metadata".into()))
            .expect(0)
            .create_async()
            .await;
        let sandbox = Sandbox::new();
        sandbox.write("project/build.gradle", BUILD);

        let run = sandbox.check(&server.url(), &[(VARIABLE, value)]).await;

        mirror.assert_async().await;
        assert_all(&public).await;
        assert!(run.stderr.contains(VARIABLE), "{value}: {}", run.all());
        assert!(
            run.findings("outdated").is_empty(),
            "{value}: {}",
            run.all()
        );
    }
}

/// D5: the variable is Gradle's; a Maven manifest keeps asking Maven Central.
#[tokio::test]
async fn test_check_gradle_mirror_does_not_move_a_pom() {
    let mut server = mockito::Server::new_async().await;
    let public = library(&mut server, LIBRARY).await;
    let central = library(
        &mut server,
        "/repo1.maven.org/maven2/com/corp/other/maven-metadata.xml",
    )
    .await;
    let sandbox = project(BUILD);
    sandbox.write(
        "project/pom.xml",
        "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId>\
         <version>1</version><dependencies><dependency><groupId>com.corp</groupId>\
         <artifactId>other</artifactId><version>1.0.0</version></dependency></dependencies></project>",
    );

    sandbox.check(&server.url(), &[(VARIABLE, MIRROR)]).await;

    public.assert_async().await;
    central.assert_async().await;
}
