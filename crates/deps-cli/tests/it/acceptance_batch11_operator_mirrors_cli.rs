//! Acceptance tests (tester-owned) for #2640 through `deps-cli check`: an operator setting that
//! replaces the public registry is queried anonymously, and no public service hears the names.

#![cfg(all(
    feature = "test-util",
    feature = "dart",
    feature = "composer",
    feature = "bundler",
    feature = "maven"
))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, assert_all, forbid_public, metadata};

const COMPOSER_CONFIG: &str =
    r#"{"repositories":{"packagist.org":{"type":"composer","url":"https://mirror.corp.invalid"}}}"#;
const MAVEN_SETTINGS: &str = "<settings><mirrors><mirror><id>corp</id><mirrorOf>central</mirrorOf>\
    <url>https://mirror.corp.invalid/maven2</url></mirror></mirrors></settings>";

struct Setup {
    manifest: (&'static str, String),
    home: Vec<(&'static str, &'static str)>,
    envs: Vec<(&'static str, &'static str)>,
    /// `(path below the mirror host, body)`; the last one lists the versions.
    index: Vec<(&'static str, String)>,
}

fn dart() -> Setup {
    Setup {
        manifest: (
            "project/pubspec.yaml",
            "name: a\ndependencies:\n  zzcorp: \"1.0.0\"\n".into(),
        ),
        home: vec![],
        envs: vec![("PUB_HOSTED_URL", "https://mirror.corp.invalid")],
        index: vec![(
            "/api/packages/zzcorp",
            r#"{"name":"zzcorp","latest":{"version":"2.0.0"},"versions":[{"version":"1.0.0"},{"version":"2.0.0"}]}"#.into(),
        )],
    }
}

fn composer() -> Setup {
    Setup {
        manifest: (
            "project/composer.json",
            r#"{"require":{"corp/zzcorp":"1.0.0"}}"#.into(),
        ),
        home: vec![("home/.composer/config.json", COMPOSER_CONFIG)],
        envs: vec![],
        index: vec![
            (
                "/packages.json",
                r#"{"metadata-url":"/p2/%package%.json"}"#.into(),
            ),
            (
                "/p2/corp/zzcorp.json",
                r#"{"packages":{"corp/zzcorp":[{"version":"2.0.0","version_normalized":"2.0.0.0"},{"version":"1.0.0","version_normalized":"1.0.0.0"}]}}"#.into(),
            ),
        ],
    }
}

fn bundler(env: bool) -> Setup {
    Setup {
        manifest: (
            "project/Gemfile",
            "source \"https://rubygems.org\"\ngem \"zzcorp\", \"1.0.0\"\n".into(),
        ),
        home: if env {
            vec![]
        } else {
            vec![(
                "home/.bundle/config",
                "---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"https://mirror.corp.invalid/\"\n",
            )]
        },
        envs: if env {
            vec![(
                "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
                "https://mirror.corp.invalid/",
            )]
        } else {
            vec![]
        },
        index: vec![(
            "/info/zzcorp",
            "---\n1.0.0 |checksum:aa\n2.0.0 |checksum:bb\n".into(),
        )],
    }
}

fn maven(env: bool) -> Setup {
    Setup {
        manifest: (
            "project/pom.xml",
            "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId>\
             <version>1</version><dependencies><dependency><groupId>com.corp</groupId>\
             <artifactId>zzcorp</artifactId><version>1.0.0</version></dependency></dependencies></project>"
                .into(),
        ),
        home: if env {
            vec![]
        } else {
            vec![("home/.m2/settings.xml", MAVEN_SETTINGS)]
        },
        envs: if env {
            vec![("MAVEN_REPO_CENTRAL", "https://mirror.corp.invalid/maven2")]
        } else {
            vec![]
        },
        index: vec![(
            "/maven2/com/corp/zzcorp/maven-metadata.xml",
            metadata(&["1.0.0", "2.0.0"], "2.0.0"),
        )],
    }
}

/// Checks the setup against an index answering `status`, with every public host forbidden and no
/// request to the index carrying a credential.
async fn check(setup: Setup, status: usize) -> batch11::Run {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let authorized = server
        .mock("GET", mockito::Matcher::Any)
        .match_header("authorization", mockito::Matcher::Regex(".+".into()))
        .expect(0)
        .create_async()
        .await;
    let mut index = Vec::new();
    for (path, body) in &setup.index {
        index.push(
            server
                .mock("GET", format!("/mirror.corp.invalid{path}").as_str())
                .match_query(mockito::Matcher::Any)
                .with_status(status)
                .with_body(body)
                .expect_at_least(usize::from(index.is_empty()))
                .create_async()
                .await,
        );
    }
    let sandbox = Sandbox::new();
    sandbox.write(setup.manifest.0, &setup.manifest.1);
    for (path, content) in &setup.home {
        sandbox.write(path, content);
    }
    let run = sandbox.check(&server.url(), &setup.envs).await;
    let asked = index.first().expect("index path");
    assert!(
        asked.matched_async().await,
        "index not asked: {}",
        run.all()
    );
    assert_all(&public).await;
    authorized.assert_async().await;
    run
}

async fn assert_newer_version(setup: Setup) {
    let run = check(setup, 200).await;
    let found = run.findings("outdated");
    assert!(
        found.len() == 1 && found.iter().all(|f| f.contains("2.0.0")),
        "{}",
        run.all()
    );
}

#[tokio::test]
async fn test_check_pub_hosted_url_is_the_only_source_asked() {
    assert_newer_version(dart()).await;
}

#[tokio::test]
async fn test_check_composer_global_repository_is_the_only_source_asked() {
    assert_newer_version(composer()).await;
}

#[tokio::test]
async fn test_check_bundler_mirror_is_the_only_source_asked() {
    assert_newer_version(bundler(true)).await;
    assert_newer_version(bundler(false)).await;
}

#[tokio::test]
async fn test_check_maven_mirror_is_the_only_source_asked() {
    assert_newer_version(maven(false)).await;
    assert_newer_version(maven(true)).await;
}

/// An index that refuses access is named as such, and nothing falls back to the public registry.
#[tokio::test]
async fn test_check_index_refusing_access_is_reported() {
    for setup in [dart(), bundler(true), maven(false)] {
        let run = check(setup, 401).await;
        assert!(run.findings("outdated").is_empty(), "{}", run.all());
        assert!(run.stderr.contains("refused"), "{}", run.all());
        assert!(
            !run.stderr.contains("mirror.corp.invalid/"),
            "{}",
            run.stderr
        );
    }
}
