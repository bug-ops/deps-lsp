//! Acceptance tests (tester-owned) for #2640: public name search follows the operator's registry
//! settings in Dart, Composer, Bundler, Maven and Gradle completion.

#![cfg(all(
    feature = "test-util",
    feature = "lsp-responses",
    feature = "dart",
    feature = "composer",
    feature = "bundler",
    feature = "maven",
    feature = "gradle"
))]
#![expect(clippy::expect_used, reason = "test code")]

use std::path::Path;
use std::sync::Arc;

use deps_core::cache::LoopbackMirror;
use deps_core::config_trust::OperatorPath;
use deps_core::net_policy::MapEnv;
use deps_core::net_policy::RegistryEnvironment;
use deps_core::operator_routing::OperatorRoutes;
use deps_core::policy_config::PolicyConfig;
use deps_core::tower_lsp_server::ls_types::Position;
use deps_core::{EcosystemId, EcosystemRegistry, FreshnessSettings, HttpCache};
use deps_engine::routing::{ManifestText, OperatorConfig, SearchSettings};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const PUBLIC: &str =
    r"^/(pub\.dev|packagist\.org|repo\.packagist\.org|rubygems\.org|search\.maven\.org)/";

struct Case {
    ecosystem: EcosystemId,
    manifest: &'static str,
    /// The manifest, with `|` where completion is asked.
    content: &'static str,
    env: Option<(&'static str, &'static str)>,
    home: Option<(&'static str, &'static str)>,
}

/// Completes at the marker and returns the labels and the number of requests made to search.
async fn complete(case: &Case, rerouted: bool) -> (Vec<String>, bool) {
    let mut server = mockito::Server::new_async().await;
    let search = server
        .mock("GET", mockito::Matcher::Regex(PUBLIC.to_string()))
        .with_body("{}")
        .expect_at_least(1)
        .create_async()
        .await;
    let dir = tempfile::tempdir().expect("temp dir");
    let (home, project) = (dir.path().join("home"), dir.path().join("project"));
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&project).expect("project");
    let mut env = MapEnv::new();
    if rerouted {
        if let Some((name, value)) = case.env {
            env = env.with_var(name, value);
        }
        if let Some((path, content)) = case.home {
            let path = home.join(path);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
            std::fs::write(path, content).expect("settings");
        }
    }

    let labels = labels(case, &server.url(), &home, &project, env, dir.path()).await;
    (labels, search.matched_async().await)
}

async fn labels(
    case: &Case,
    mirror: &str,
    home: &Path,
    project: &Path,
    env: MapEnv,
    root: &Path,
) -> Vec<String> {
    let config = OperatorConfig::new(
        Some(OperatorPath::for_test(home.to_path_buf())),
        Arc::new(env.clone()),
    )
    .with_system_root(root.join("system"));
    let routes = OperatorRoutes::new(Arc::new(config));
    let policy = PolicyConfig::default();
    let runtime = EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&env))
        .with_operator_routing(routes);
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let url = url::Url::parse(mirror).expect("mirror url");
    cache.mirror_requests_for_test(LoopbackMirror::new(url).expect("loopback"));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);

    let (before, _) = case.content.split_once('|').expect("marker");
    let line = u32::try_from(before.matches('\n').count()).expect("line");
    let column = before.rsplit('\n').next().expect("last line").len();
    let position = Position::new(line, u32::try_from(column).expect("column"));
    let content = case.content.replacen('|', "", 1);
    let path = project.join(case.manifest);
    std::fs::write(&path, &content).expect("manifest");
    let uri = url::Url::from_file_path(&path).expect("uri");
    let ecosystem = registry.get(case.ecosystem).expect("ecosystem");
    let parsed = ecosystem
        .parse_manifest(&content, &uri)
        .await
        .expect("parse");
    let dependencies = parsed.dependencies();
    let gate = SearchSettings::new(
        Some(OperatorPath::for_test(home.to_path_buf())),
        Arc::new(env),
    )
    .gate(
        project.to_path_buf(),
        case.ecosystem,
        path,
        ManifestText {
            content: &content,
            dependencies: &dependencies,
        },
        &[],
    );
    parsed
        .generate_completions(position, &content, FreshnessSettings::default(), &gate)
        .await
        .items
        .into_iter()
        .map(|item| item.label)
        .collect()
}

/// The control proves the marker reaches the name search; the setting stops it.
async fn assert_follows_setting(case: Case) {
    let (_, searched) = complete(&case, false).await;
    assert!(searched, "control: {:?} did not search", case.ecosystem);

    let (labels, searched) = complete(&case, true).await;
    assert!(
        !searched,
        "{:?}: the public search was asked",
        case.ecosystem
    );
    assert!(labels.is_empty(), "{:?}: {labels:?}", case.ecosystem);
}

#[tokio::test]
async fn test_completion_dart_name_search_follows_operator_settings() {
    assert_follows_setting(Case {
        ecosystem: EcosystemId::Dart,
        manifest: "pubspec.yaml",
        content: "name: a\ndependencies:\n  zzcorp|: \"1.0.0\"\n",
        env: Some(("PUB_HOSTED_URL", "https://mirror.corp.invalid")),
        home: None,
    })
    .await;
}

#[tokio::test]
async fn test_completion_composer_name_search_follows_operator_settings() {
    assert_follows_setting(Case {
        ecosystem: EcosystemId::Composer,
        manifest: "composer.json",
        content: "{\n  \"require\": {\n    \"corp/zzcorp|\": \"1.0.0\"\n  }\n}\n",
        env: None,
        home: Some((
            ".composer/config.json",
            r#"{"repositories":{"packagist.org":false,"corp":{"type":"composer","url":"https://mirror.corp.invalid"}}}"#,
        )),
    })
    .await;
}

#[tokio::test]
async fn test_completion_bundler_name_search_follows_operator_settings() {
    assert_follows_setting(Case {
        ecosystem: EcosystemId::Bundler,
        manifest: "Gemfile",
        content: "source \"https://rubygems.org\"\ngem \"zzcorp|\", \"1.0.0\"\n",
        env: Some((
            "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
            "https://mirror.corp.invalid/",
        )),
        home: None,
    })
    .await;
}

#[tokio::test]
async fn test_completion_maven_name_search_follows_operator_settings() {
    assert_follows_setting(Case {
        ecosystem: EcosystemId::Maven,
        manifest: "pom.xml",
        content: "<project>\n<dependencies>\n<dependency>\n<groupId>com.corp</groupId>\n\
            <artifactId>zzcorp|</artifactId>\n<version>1.0.0</version>\n</dependency>\n\
            </dependencies>\n</project>\n",
        env: Some(("MAVEN_REPO_CENTRAL", "https://mirror.corp.invalid/maven2")),
        home: None,
    })
    .await;
}

#[tokio::test]
async fn test_completion_gradle_name_search_follows_operator_settings() {
    assert_follows_setting(Case {
        ecosystem: EcosystemId::Gradle,
        manifest: "build.gradle",
        content: "repositories {\n    mavenCentral()\n}\ndependencies {\n    \
            implementation 'com.corp:zzcorp|:1.0.0'\n}\n",
        env: None,
        home: Some((
            ".gradle/init.d/mirror.gradle",
            "allprojects { repositories { maven { url 'https://mirror.corp.invalid/maven2' } } }\n",
        )),
    })
    .await;
}
