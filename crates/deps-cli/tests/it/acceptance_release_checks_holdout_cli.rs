//! Holdout acceptance tests (tester-owned) for the release checks of `update` and `check`.

#![cfg(all(
    feature = "test-util",
    feature = "maven",
    feature = "gradle",
    feature = "cargo",
    feature = "npm"
))]

#[path = "../common/batch11.rs"]
mod batch11;
#[expect(dead_code, reason = "this file uses a part of the harness")]
#[path = "../common/release_mock.rs"]
mod release_mock;

use batch11::{Sandbox, serve};
use release_mock::{
    Package, VersionAnswers, cooling, deps_dev, npm, pom, rfc3339, settled, two_builds,
};

const GOSSIP_ON: &str = "[gossip]\nenabled = true\n";
const WITH_GOSSIP: [&str; 2] = ["--config", "deps.toml"];

fn sandbox(manifest: &str, content: &str) -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.write(&format!("project/{manifest}"), content);
    sandbox.write("project/deps.toml", GOSSIP_ON);
    sandbox
}

#[tokio::test]
async fn test_update_cargo_checks_the_version_picked_after_an_excluded_one() {
    let mut server = mockito::Server::new_async().await;
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("fits");
    let releases = [("1.0.0", 200), ("1.1.0", 60), ("1.2.0", 10), ("1.3.0", 5)];
    let index: Vec<String> = releases
        .iter()
        .map(|(version, age)| {
            format!(
                r#"{{"name":"widget","vers":"{version}","yanked":false,"features":{{}},"deps":[],"cksum":"00","pubtime":"{}"}}"#,
                rfc3339(now - age * 86_400)
            )
        })
        .collect();
    let _index = serve(
        &mut server,
        "/index.crates.io/wi/dg/widget",
        &index.join("\n"),
    )
    .await;
    let package = Package {
        system: "CARGO",
        name: "widget".into(),
        default: "1.3.0".into(),
        releases: vec![
            settled("1.0.0", 200),
            settled("1.1.0", 60),
            cooling("1.2.0", 10),
            cooling("1.3.0", 5),
        ],
    };
    deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let sandbox = sandbox(
        "Cargo.toml",
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n[dependencies]\nwidget = \"=1.0.0\"\n",
    );

    let run = sandbox
        .update(&server.url(), "Cargo.toml", &WITH_GOSSIP)
        .await;

    let after = sandbox.read("project/Cargo.toml");
    assert!(after.contains("1.1.0"), "{after}\n{}", run.all());
}

#[tokio::test]
async fn test_update_checks_more_packages_than_one_request_holds() {
    let mut server = mockito::Server::new_async().await;
    let mut packages = Vec::new();
    let mut dependencies = Vec::new();
    for index in 0..120 {
        let name = format!("widget-{index}");
        let releases = [
            settled("1.0.0", 200),
            settled("1.1.0", 60),
            cooling("1.2.0", 10),
            cooling("1.3.0", 5),
        ];
        packages.push(npm(&mut server, &name, &releases).await);
        dependencies.push(format!("\"{name}\": \"1.0.0\""));
    }
    let log = deps_dev(&mut server, packages, VersionAnswers::Findings).await;
    let sandbox = sandbox(
        "package.json",
        &format!("{{\"dependencies\": {{{}}}}}\n", dependencies.join(",\n")),
    );

    let run = sandbox
        .update(&server.url(), "package.json", &WITH_GOSSIP)
        .await;

    let after = sandbox.read("project/package.json");
    assert_eq!(after.matches("\": \"1.1.0\"").count(), 120, "{}", run.all());
    assert!(
        log.version_requests().iter().all(|r| r.len() <= 100),
        "requests hold at most 100 versions"
    );
}

#[tokio::test]
async fn test_update_android_build_falls_back_to_the_local_window_on_failed_lookups() {
    let mut server = mockito::Server::new_async().await;
    let package = two_builds(&mut server, |v| cooling(v, 5)).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::ServerError).await;
    let sandbox = sandbox("pom.xml", &pom(&["31.1-android"]));

    let run = sandbox.update(&server.url(), "pom.xml", &WITH_GOSSIP).await;

    let after = sandbox.read("project/pom.xml");
    assert!(after.contains("33.8.0-android"), "{after}\n{}", run.all());
    assert!(
        !log.version_requests().is_empty(),
        "the selection was looked up"
    );
}

#[tokio::test]
async fn test_update_gradle_with_both_builds_keeps_each_declaration_in_its_build() {
    let mut server = mockito::Server::new_async().await;
    let package = two_builds(&mut server, |v| settled(v, 30)).await;
    deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/build.gradle",
        "dependencies {\n    implementation 'com.example:widget:31.1-android'\n    \
         testImplementation 'com.example:widget:31.1-jre'\n}\n",
    );

    let run = sandbox.update(&server.url(), "build.gradle", &[]).await;

    let after = sandbox.read("project/build.gradle");
    assert!(
        after.contains("widget:33.8.0-android") && after.contains("widget:33.8.0-jre"),
        "{after}\n{}",
        run.all()
    );
}
