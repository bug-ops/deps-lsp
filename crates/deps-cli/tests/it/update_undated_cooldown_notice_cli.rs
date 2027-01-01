//! `update` says so when an operator mirror gives no publish date to check the cooldown against.

#![cfg(all(feature = "test-util", feature = "bundler", feature = "maven"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Run, Sandbox, assert_all, forbid_public, metadata, serve};

const NOTICE: &str = "release cooldown not checked";

/// `update --dry-run` of `manifest` with `env` naming the mirror, which serves `index_body` at
/// `index_path`.
async fn update_behind_mirror(
    manifest: (&str, &str),
    env: (&str, &str),
    index_path: &str,
    index_body: &str,
    flags: &[&str],
) -> Run {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = serve(
        &mut server,
        &format!("/mirror.corp.invalid{index_path}"),
        index_body,
    )
    .await;
    let sandbox = Sandbox::new();
    sandbox.write(&format!("project/{}", manifest.0), manifest.1);
    let mut args = vec!["update", "--cache-persistence", "memory", "--dry-run"];
    args.extend_from_slice(flags);
    args.push(manifest.0);
    let run = sandbox.run(&server.url(), &args, &[env]).await;
    assert_all(&public).await;
    drop(index);
    run
}

async fn bundler(flags: &[&str]) -> Run {
    update_behind_mirror(
        (
            "Gemfile",
            "source \"https://rubygems.org\"\ngem \"zzcorp\", \"1.0.0\"\n",
        ),
        (
            "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
            "https://mirror.corp.invalid/",
        ),
        "/info/zzcorp",
        "---\n1.0.0 |checksum:aa\n2.0.0 |checksum:bb\n",
        flags,
    )
    .await
}

#[tokio::test]
async fn bundler_mirror_update_says_the_cooldown_was_not_checked() {
    let run = bundler(&["--cooldown", "7d"]).await;
    let line = run.lines_about("zzcorp");
    assert!(line.contains("[applied]"), "{}", run.all());
    assert!(line.contains(NOTICE), "{}", run.all());
}

#[tokio::test]
async fn maven_mirror_json_update_says_the_cooldown_was_not_checked() {
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId>\
               <version>1</version><dependencies><dependency><groupId>com.corp</groupId>\
               <artifactId>zzcorp</artifactId><version>1.0.0</version></dependency></dependencies></project>";
    let run = update_behind_mirror(
        ("pom.xml", pom),
        ("MAVEN_REPO_CENTRAL", "https://mirror.corp.invalid/maven2"),
        "/maven2/com/corp/zzcorp/maven-metadata.xml",
        &metadata(&["1.0.0", "2.0.0"], "2.0.0"),
        &["--cooldown", "7d", "--format", "json"],
    )
    .await;
    assert!(run.stdout.contains("\"applied\""), "{}", run.all());
    assert!(run.stdout.contains(NOTICE), "{}", run.all());
}

#[tokio::test]
async fn disabled_cooldown_gives_no_notice() {
    let run = bundler(&["--cooldown", "0"]).await;
    assert!(
        run.lines_about("zzcorp").contains("[applied]"),
        "{}",
        run.all()
    );
    assert!(!run.all().contains(NOTICE), "{}", run.all());
}
