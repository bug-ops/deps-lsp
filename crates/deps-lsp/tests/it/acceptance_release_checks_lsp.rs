//! Acceptance tests (tester-owned): the server asks deps.dev about the versions it suggests and
//! offers, and suggests each Maven build within itself.

#![cfg(all(feature = "maven", feature = "npm"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/release_fixture.rs"]
mod release_fixture;
#[path = "../../../deps-cli/tests/common/release_mock.rs"]
mod release_mock;

use std::time::Duration;

use release_fixture::{Fixture, PACKAGE_JSON, fixture, npm_fixture, offers, settings};
use release_mock::{VersionAnswers, cooling, deps_dev, pom, settled, two_builds};
use serde_json::json;
use tower_lsp_server::LanguageServer;

#[tokio::test]
async fn test_diagnostics_suggest_a_checked_version() {
    let fx = npm_fixture(true, false).await;

    fx.diagnostics_until("the settled substitute", |m| m.contains("1.1.0"))
        .await;
}

#[tokio::test]
async fn test_code_actions_offer_only_checked_versions() {
    let fx = npm_fixture(true, false).await;
    fx.diagnostics_until("loaded", |m| m.contains("1.")).await;

    let mut titles = Vec::new();
    for _ in 0..50 {
        titles = fx.action_titles(2, 16).await;
        if offers(&titles, "1.1.0") && !offers(&titles, "1.2.0") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(offers(&titles, "1.1.0"), "{titles:?}");
    assert!(
        !offers(&titles, "1.2.0") && !offers(&titles, "1.3.0"),
        "{titles:?}"
    );
}

#[tokio::test]
async fn test_diagnostics_suggest_the_checked_version_that_the_advisory_scan_verified() {
    let fx = npm_fixture(true, true).await;

    fx.diagnostics_until("the settled substitute", |m| m.contains("1.1.0"))
        .await;
    let titles = fx.action_titles(2, 16).await;

    assert!(
        offers(&titles, "1.1.0") && !offers(&titles, "1.2.0"),
        "{titles:?}"
    );
}

async fn enabling_gossip_checks_open_documents(vulnerabilities: bool) {
    let fx = npm_fixture(false, vulnerabilities).await;
    fx.diagnostics_until("loaded", |m| m.contains("1.3.0"))
        .await;

    fx.service
        .inner()
        .did_change_configuration(
            serde_json::from_value(json!({"settings": settings(true, vulnerabilities)}))
                .expect("configuration params"),
        )
        .await;

    fx.diagnostics_until("the settled substitute", |m| m.contains("1.1.0"))
        .await;
}

#[tokio::test]
async fn test_enabling_gossip_checks_open_documents_with_the_advisory_scan_off() {
    enabling_gossip_checks_open_documents(false).await;
}

#[tokio::test]
async fn test_enabling_gossip_checks_open_documents_with_the_advisory_scan_on() {
    enabling_gossip_checks_open_documents(true).await;
}

#[tokio::test]
async fn test_an_edit_that_keeps_the_declarations_asks_nothing_again() {
    let fx = npm_fixture(true, false).await;
    fx.diagnostics_until("the settled substitute", |m| m.contains("1.1.0"))
        .await;
    let asked = fx.log.asked();
    assert!(!asked.is_empty(), "versions were asked about");

    fx.change(2, &format!("{PACKAGE_JSON}\n")).await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    assert_eq!(fx.log.asked(), asked);
}

/// The inlay hints of the two `pom.xml` declarations, once both name a 33.x version.
async fn build_hints(fx: &Fixture) -> [String; 2] {
    let mut hints = Vec::new();
    for _ in 0..80 {
        hints = fx.inlay_hints().await;
        if hints
            .iter()
            .filter(|(_, label)| label.contains("33."))
            .count()
            == 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    [6, 7].map(|line| {
        hints
            .iter()
            .find(|(at, _)| *at == line)
            .map(|(_, label)| label.clone())
            .unwrap_or_default()
    })
}

#[tokio::test]
async fn test_inlay_hints_with_both_builds_name_the_latest_of_each_build() {
    let mut server = mockito::Server::new_async().await;
    let package = two_builds(&mut server, |v| settled(v, 30)).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let content = pom(&["31.1-jre", "31.1-android"]);
    let fx = fixture(server, log, "pom.xml", &content, settings(false, false)).await;

    let [jre, android] = build_hints(&fx).await;

    assert!(jre.contains("33.8.0-jre"), "{jre}");
    assert!(android.contains("33.8.0-android"), "{android}");
}

#[tokio::test]
async fn test_diagnostics_with_both_builds_suggest_a_checked_version_of_each_build() {
    let mut server = mockito::Server::new_async().await;
    let package = two_builds(&mut server, |v| cooling(v, 5)).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let content = pom(&["31.1-jre", "31.1-android"]);
    let fx = fixture(server, log, "pom.xml", &content, settings(true, false)).await;

    fx.diagnostics_until("a checked version of each build", |m| {
        m.contains("33.7.2-jre") && m.contains("33.7.2-android")
    })
    .await;
}
