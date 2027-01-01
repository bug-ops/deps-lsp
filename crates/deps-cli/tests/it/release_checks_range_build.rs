//! A range that names a build reads an entry the fetch never judged; the version `check` and
//! `update` name for it is still asked about first.

#![cfg(all(feature = "test-util", feature = "maven"))]

#[path = "../common/batch11.rs"]
mod batch11;
#[path = "../common/release_mock.rs"]
#[expect(dead_code, reason = "only the Maven half of the mock is used")]
mod release_mock;

use batch11::Sandbox;
use release_mock::{VersionAnswers, cooling, deps_dev, maven, pom, settled};

const RANGE: &str = "[31.1-android,33.7.2-android]";

/// Only the newest `-android` release has an active finding; it is past the local window.
async fn android_cooling(server: &mut mockito::ServerGuard) -> release_mock::Package {
    let releases = [
        settled("31.1-jre", 900),
        settled("31.1-android", 900),
        settled("33.7.2-jre", 60),
        settled("33.7.2-android", 60),
        settled("33.8.0-jre", 30),
        cooling("33.8.0-android", 10),
    ];
    maven(server, "widget", &releases, "33.8.0-jre").await
}

/// What `check` says about a held release when the range has no version in use.
const HELD: &str = "Newer version available: 33.8.0-android (deps.dev/GOSSIP reports this release \
                    is still within its cooldown window)";

#[tokio::test]
async fn test_check_judges_the_latest_of_a_range_build_by_its_own_findings() {
    // Alone, the range also has older candidates of its build to ask about.
    for (declared, expected) in [
        (
            &[RANGE] as &[&str],
            &["33.8.0-android", "33.7.2-android"] as &[&str],
        ),
        (&["31.1-jre", RANGE], &["33.8.0-android"]),
    ] {
        let mut server = mockito::Server::new_async().await;
        let package = android_cooling(&mut server).await;
        let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
        let sandbox = Sandbox::new();
        sandbox.write("project/pom.xml", &pom(declared));
        sandbox.write("project/deps.toml", "[gossip]\nenabled = true\n");

        let run = sandbox
            .run(
                &server.url(),
                &[
                    "check",
                    "--format",
                    "json",
                    "--cache-persistence",
                    "memory",
                    "--config",
                    "deps.toml",
                    ".",
                ],
                &[],
            )
            .await;

        let asked = log.asked();
        for version in expected {
            assert!(
                asked.iter().any(|asked| asked == version),
                "{declared:?} asked {asked:?}\n{}",
                run.all()
            );
        }
        let outdated = run.findings("outdated").join("\n");
        assert!(outdated.contains(HELD), "{declared:?}: {outdated}");
    }
}
