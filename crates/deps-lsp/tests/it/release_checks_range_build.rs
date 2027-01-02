//! A range that names a build reads an entry the fetch never judged; the version the server
//! names for it is still asked about first.

#![cfg(feature = "maven")]

#[path = "../common/release_fixture.rs"]
#[expect(dead_code, reason = "only the diagnostics half of the fixture is used")]
mod release_fixture;
#[path = "../../../deps-cli/tests/common/release_mock.rs"]
#[expect(dead_code, reason = "only the Maven half of the mock is used")]
mod release_mock;

use release_fixture::{fixture, settings};
use release_mock::{VersionAnswers, cooling, deps_dev, maven, pom, settled};

#[tokio::test]
async fn test_diagnostics_judge_the_latest_of_a_range_build_by_its_own_findings() {
    let mut server = mockito::Server::new_async().await;
    let releases = [
        settled("31.1-jre", 900),
        settled("31.1-android", 900),
        settled("33.7.2-jre", 60),
        settled("33.7.2-android", 60),
        settled("33.8.0-jre", 30),
        cooling("33.8.0-android", 10),
    ];
    let package = maven(&mut server, "widget", &releases, "33.8.0-jre").await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let manifest = pom(&["31.1-jre", "[31.1-android,33.7.2-android]"]);
    let fx = fixture(server, log, "pom.xml", &manifest, settings(true, false)).await;

    fx.diagnostics_until("the cooldown of the android release", |m| {
        m.contains("33.8.0-android (deps.dev/GOSSIP reports")
    })
    .await;

    let asked = fx.log.asked();
    assert!(
        asked.iter().any(|version| version == "33.8.0-android"),
        "{asked:?}"
    );
}
