//! A release-age setting that changes while documents are open asks deps.dev about the versions
//! the new verdicts rest on.

#![cfg(feature = "npm")]

#[expect(dead_code, reason = "shared with the acceptance tests")]
#[path = "../common/release_fixture.rs"]
mod release_fixture;
#[expect(dead_code, reason = "shared with the acceptance tests")]
#[path = "../../../deps-cli/tests/common/release_mock.rs"]
mod release_mock;

use release_fixture::{PACKAGE_JSON, fixture, settings};
use release_mock::{VersionAnswers, cooling, deps_dev, npm, settled};
use serde_json::{Value, json};
use tower_lsp_server::LanguageServer;

#[expect(clippy::indexing_slicing, reason = "a JSON object literal")]
fn with_freshness(enabled: bool) -> Value {
    let mut settings = settings(true, false);
    settings["freshness"] = json!({"enabled": enabled});
    settings
}

#[tokio::test]
async fn enabling_freshness_asks_about_open_documents() {
    let mut server = mockito::Server::new_async().await;
    let releases = [
        settled("1.0.0", 200),
        settled("1.1.0", 60),
        cooling("1.2.0", 10),
        cooling("1.3.0", 5),
    ];
    let package = npm(&mut server, "widget", &releases).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let fx = fixture(
        server,
        log,
        "package.json",
        PACKAGE_JSON,
        with_freshness(false),
    )
    .await;
    fx.diagnostics_until("loaded", |m| m.contains("1.3.0"))
        .await;
    assert!(fx.log.asked().is_empty(), "{:?}", fx.log.asked());

    fx.service
        .inner()
        .did_change_configuration(
            serde_json::from_value(json!({"settings": with_freshness(true)}))
                .expect("configuration params"),
        )
        .await;

    // The earlier fetch kept no fallback releases, so only the hold on `latest` shows.
    fx.diagnostics_until("the hold on latest", |m| m.contains("cooldown window"))
        .await;
    assert_eq!(fx.log.asked(), ["1.3.0"]);
}

#[expect(clippy::indexing_slicing, reason = "a JSON object literal")]
fn with_cooldown_days(days: u64) -> Value {
    let mut settings = settings(true, false);
    settings["freshness"] = json!({"cooldown_secs": days * 86_400});
    settings
}

/// No release has a finding, so the local window decides, and a longer one holds `latest`.
#[tokio::test]
async fn a_longer_cooldown_asks_about_the_substitutes_of_open_documents() {
    let mut server = mockito::Server::new_async().await;
    let releases = [
        settled("1.0.0", 200),
        settled("1.1.0", 60),
        settled("1.2.0", 10),
        settled("1.3.0", 5),
    ];
    npm(&mut server, "widget", &releases).await;
    // deps.dev does not know the package, so no answer carries a `cooldownEnd`.
    let log = deps_dev(&mut server, Vec::new(), VersionAnswers::Findings).await;
    let fx = fixture(
        server,
        log,
        "package.json",
        PACKAGE_JSON,
        with_cooldown_days(1),
    )
    .await;
    fx.diagnostics_until("loaded", |m| m.contains("1.3.0"))
        .await;
    assert_eq!(fx.log.asked(), ["1.3.0"]);

    fx.service
        .inner()
        .did_change_configuration(
            serde_json::from_value(json!({"settings": with_cooldown_days(30)}))
                .expect("configuration params"),
        )
        .await;

    fx.diagnostics_until("the substitute outside the window", |m| m.contains("1.1.0"))
        .await;
    assert!(
        fx.log.asked().iter().any(|version| version == "1.1.0"),
        "{:?}",
        fx.log.asked()
    );
}
