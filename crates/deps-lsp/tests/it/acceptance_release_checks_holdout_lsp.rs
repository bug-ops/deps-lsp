//! Holdout acceptance tests (tester-owned) for the release checks of the server.

#![cfg(all(feature = "maven", feature = "npm"))]

#[expect(dead_code, reason = "this file uses a part of the harness")]
#[path = "../common/release_fixture.rs"]
mod release_fixture;
#[expect(dead_code, reason = "this file uses a part of the harness")]
#[path = "../../../deps-cli/tests/common/release_mock.rs"]
mod release_mock;

use std::time::Duration;

use release_fixture::{fixture, offers, settings};
use release_mock::{VersionAnswers, cooling, deps_dev, pom, two_builds};

#[tokio::test]
async fn test_code_actions_offer_each_build_only_checked_versions() {
    let mut server = mockito::Server::new_async().await;
    let package = two_builds(&mut server, |v| cooling(v, 5)).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let content = pom(&["31.1-android"]);
    let fx = fixture(server, log, "pom.xml", &content, settings(true, false)).await;
    fx.diagnostics_until("loaded", |m| m.contains("33.")).await;
    let line = content.lines().nth(6).expect("declaration");
    let column = u32::try_from(line.find("31.1").expect("version") + 1).expect("column");

    let mut titles = Vec::new();
    for _ in 0..50 {
        titles = fx.action_titles(6, column).await;
        if offers(&titles, "33.7.2-android") && !offers(&titles, "33.8.0") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(offers(&titles, "33.7.2-android"), "{titles:?}");
    assert!(!offers(&titles, "33.8.0"), "{titles:?}");
}
