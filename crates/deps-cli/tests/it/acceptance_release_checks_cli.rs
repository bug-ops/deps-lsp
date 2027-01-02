//! Acceptance tests (tester-owned): `update` and `check` ask deps.dev about every version they
//! select, and each Maven build is updated within itself.

#![cfg(all(feature = "test-util", feature = "maven", feature = "npm"))]

#[path = "../common/batch11.rs"]
mod batch11;
#[path = "../common/release_mock.rs"]
mod release_mock;

use batch11::{Run, Sandbox};
use release_mock::{Release, VersionAnswers, cooling, deps_dev, npm, pom, settled, two_builds};

const GOSSIP_ON: &str = "[gossip]\nenabled = true\n";

fn sandbox(manifest: &str, content: &str) -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.write(&format!("project/{manifest}"), content);
    sandbox.write("project/deps.toml", GOSSIP_ON);
    sandbox
}

async fn update(sandbox: &Sandbox, mirror: &str, manifest: &str) -> Run {
    sandbox
        .update(mirror, manifest, &["--config", "deps.toml"])
        .await
}

fn package_json(pin: &str) -> String {
    format!("{{\n  \"dependencies\": {{\n    \"widget\": \"{pin}\"\n  }}\n}}\n")
}

/// `widget` 1.0.0 (pinned), 1.1.0 settled, 1.2.0 and 1.3.0 with active findings.
fn two_cooling_releases() -> [Release; 4] {
    [
        settled("1.0.0", 200),
        settled("1.1.0", 60),
        cooling("1.2.0", 10),
        cooling("1.3.0", 5),
    ]
}

fn written_versions(pom: &str) -> Vec<&str> {
    pom.split("<artifactId>widget</artifactId><version>")
        .skip(1)
        .filter_map(|rest| rest.split('<').next())
        .collect()
}

#[tokio::test]
async fn test_update_checks_the_android_build_it_selects() {
    let mut server = mockito::Server::new_async().await;
    let package = two_builds(&mut server, |v| cooling(v, 5)).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let sandbox = sandbox("pom.xml", &pom(&["31.1-android"]));

    let run = update(&sandbox, &server.url(), "pom.xml").await;

    let after = sandbox.read("project/pom.xml");
    assert_eq!(
        written_versions(&after),
        ["33.7.2-android"],
        "{}\nasked: {:?}",
        run.all(),
        log.asked()
    );
}

#[tokio::test]
async fn test_update_with_both_builds_keeps_each_declaration_in_its_build() {
    let mut server = mockito::Server::new_async().await;
    let package = two_builds(&mut server, |v| settled(v, 30)).await;
    deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let sandbox = Sandbox::new();
    sandbox.write("project/pom.xml", &pom(&["31.1-jre", "31.1-android"]));

    let run = sandbox.update(&server.url(), "pom.xml", &[]).await;

    let after = sandbox.read("project/pom.xml");
    assert_eq!(
        written_versions(&after),
        ["33.8.0-jre", "33.8.0-android"],
        "{}",
        run.all()
    );
}

#[tokio::test]
async fn test_update_with_both_builds_checks_the_selection_of_each() {
    let mut server = mockito::Server::new_async().await;
    let package = two_builds(&mut server, |v| cooling(v, 5)).await;
    deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let sandbox = sandbox("pom.xml", &pom(&["31.1-jre", "31.1-android"]));

    let run = update(&sandbox, &server.url(), "pom.xml").await;

    let after = sandbox.read("project/pom.xml");
    assert_eq!(
        written_versions(&after),
        ["33.7.2-jre", "33.7.2-android"],
        "{}",
        run.all()
    );
}

#[tokio::test]
async fn test_check_with_both_builds_names_the_latest_of_each_build() {
    let mut server = mockito::Server::new_async().await;
    let package = two_builds(&mut server, |v| settled(v, 30)).await;
    deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let sandbox = Sandbox::new();
    sandbox.write("project/pom.xml", &pom(&["31.1-jre", "31.1-android"]));

    let run = sandbox.check(&server.url(), &[]).await;

    let outdated = run.findings("outdated").join("\n");
    assert!(
        outdated.contains("33.8.0-jre") && outdated.contains("33.8.0-android"),
        "{}",
        run.all()
    );
}

#[tokio::test]
async fn test_update_checks_the_version_picked_after_an_excluded_one() {
    let mut server = mockito::Server::new_async().await;
    let package = npm(&mut server, "widget", &two_cooling_releases()).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let sandbox = sandbox("package.json", &package_json("1.0.0"));

    let run = update(&sandbox, &server.url(), "package.json").await;

    let after = sandbox.read("project/package.json");
    assert!(
        after.contains("\"widget\": \"1.1.0\""),
        "{after}\n{}\nasked: {:?}",
        run.all(),
        log.asked()
    );
}

#[tokio::test]
async fn test_update_passes_a_long_run_of_excluded_versions() {
    let mut releases = vec![settled("1.0.0", 400), settled("1.1.0", 300)];
    releases.extend((2..=41).map(|minor| cooling(format!("1.{minor}.0"), 100 - minor)));
    let mut server = mockito::Server::new_async().await;
    let package = npm(&mut server, "widget", &releases).await;
    deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let sandbox = sandbox("package.json", &package_json("1.0.0"));

    let run = update(&sandbox, &server.url(), "package.json").await;

    let after = sandbox.read("project/package.json");
    assert!(
        after.contains("\"widget\": \"1.1.0\""),
        "{after}\n{}",
        run.all()
    );
}

#[tokio::test]
async fn test_update_stops_asking_after_the_lookahead_and_applies_the_local_window() {
    let mut releases = vec![settled("1.0.0", 900)];
    releases.extend((1..=160).map(|minor| cooling(format!("1.{minor}.0"), 400 - minor)));
    let mut server = mockito::Server::new_async().await;
    let package = npm(&mut server, "widget", &releases).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let sandbox = sandbox("package.json", &package_json("1.0.0"));

    let run = update(&sandbox, &server.url(), "package.json").await;

    let after = sandbox.read("project/package.json");
    let asked = log.asked();
    assert!(
        (101..=141).contains(&asked.len()),
        "asked {} versions\n{}",
        asked.len(),
        run.all()
    );
    let written = after
        .split("\"widget\": \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default();
    assert!(
        written != "1.0.0" && written != "1.160.0" && !asked.iter().any(|v| v == written),
        "the local window decides among unasked versions: {after}\n{}",
        run.all()
    );
}

#[tokio::test]
async fn test_update_applies_the_local_window_when_version_lookups_fail() {
    let mut server = mockito::Server::new_async().await;
    let releases = [
        settled("1.0.0", 200),
        settled("1.1.0", 60),
        settled("1.2.0", 10),
        cooling("1.3.0", 5),
    ];
    let package = npm(&mut server, "widget", &releases).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::ServerError).await;
    let sandbox = sandbox("package.json", &package_json("1.0.0"));

    let run = update(&sandbox, &server.url(), "package.json").await;

    let after = sandbox.read("project/package.json");
    assert!(
        after.contains("\"widget\": \"1.2.0\""),
        "{after}\n{}",
        run.all()
    );
    let requests = log.version_requests().len();
    assert!(
        (1..=2).contains(&requests),
        "a lookup is tried and given up after two failures: {requests}"
    );
}

#[tokio::test]
async fn test_update_asks_only_about_publicly_sourced_packages() {
    let mut server = mockito::Server::new_async().await;
    let public = npm(&mut server, "widget", &two_cooling_releases()).await;
    let mixed = npm(&mut server, "gadget", &two_cooling_releases()).await;
    let log = deps_dev(&mut server, vec![public, mixed], VersionAnswers::Findings).await;
    let sandbox = sandbox(
        "package.json",
        "{\n  \"dependencies\": {\n    \"widget\": \"1.0.0\",\n    \"gadget\": \"1.0.0\"\n  },\n  \
         \"devDependencies\": {\n    \"gadget\": \"git+https://example.com/gadget.git\"\n  }\n}\n",
    );

    let run = update(&sandbox, &server.url(), "package.json").await;

    let after = sandbox.read("project/package.json");
    assert!(
        after.contains("\"widget\": \"1.1.0\""),
        "{after}\n{}",
        run.all()
    );
    assert!(
        log.version_requests()
            .iter()
            .flatten()
            .all(|(name, _)| name == "widget"),
        "{:?}",
        log.bodies()
    );
}
