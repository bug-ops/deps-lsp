//! Acceptance tests (tester-owned): hovering a package behind an operator index names it to no
//! public host.

#![cfg(all(
    feature = "test-util",
    feature = "lsp-responses",
    feature = "dart",
    feature = "composer",
    feature = "bundler",
    feature = "maven",
    feature = "gradle",
    feature = "pypi"
))]
#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use deps_core::cache::LoopbackMirror;
use deps_core::config_trust::OperatorPath;
use deps_core::lsp_helpers::VersionData;
use deps_core::net_policy::MapEnv;
use deps_core::net_policy::RegistryEnvironment;
use deps_core::operator_routing::OperatorRoutes;
use deps_core::policy_config::PolicyConfig;
use deps_core::tower_lsp_server::ls_types::Position;
use deps_core::{EcosystemId, EcosystemRegistry, FreshnessSettings, HttpCache};
use deps_engine::routing::OperatorConfig;
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const PRIVATE: &str = "/mirror.corp.invalid/";

struct Case {
    ecosystem: EcosystemId,
    manifest: &'static str,
    /// The manifest, with `|` inside the package name.
    content: &'static str,
    env: Option<(&'static str, &'static str)>,
    home: Option<(&'static str, &'static str)>,
}

/// Hovers at the marker and returns every request naming the package.
async fn requests_naming(case: &Case, rerouted: bool) -> Vec<String> {
    let mut server = mockito::Server::new_async().await;
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let record = Arc::clone(&seen);
    let _get = server
        .mock("GET", mockito::Matcher::Any)
        .with_status(404)
        .with_body_from_request(move |request| {
            record
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.path_and_query().to_owned());
            Vec::new()
        })
        .expect_at_least(0)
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
    let config = OperatorConfig::new(Some(OperatorPath::for_test(home)), Arc::new(env.clone()))
        .with_system_root(dir.path().join("system"));
    let runtime =
        EcosystemRuntime::from_policy(&PolicyConfig::default(), &RegistryEnvironment::read(&env))
            .with_operator_routing(OperatorRoutes::new(Arc::new(config)));
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let url = url::Url::parse(&server.url()).expect("mirror url");
    cache.mirror_requests_for_test(LoopbackMirror::new(url).expect("loopback"));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);

    let (before, _) = case.content.split_once('|').expect("marker");
    let line = u32::try_from(before.matches('\n').count()).expect("line");
    let column = before.rsplit('\n').next().expect("last line").len();
    let content = case.content.replacen('|', "", 1);
    let path = project.join(case.manifest);
    std::fs::write(&path, &content).expect("manifest");
    let uri = url::Url::from_file_path(&path).expect("uri");
    let ecosystem = registry.get(case.ecosystem).expect("ecosystem");
    let parsed = ecosystem
        .parse_manifest(&content, &uri)
        .await
        .expect("parse");
    let (cached, resolved) = (HashMap::new(), HashMap::new());
    let _ = parsed
        .generate_hover(
            Position::new(line, u32::try_from(column).expect("column")),
            VersionData::new(&cached, &resolved),
            FreshnessSettings::default(),
        )
        .await;
    let requests = seen.lock().unwrap_or_else(PoisonError::into_inner);
    requests
        .iter()
        .filter(|path| path.contains("zzcorp"))
        .cloned()
        .collect()
}

/// The control proves hovering here names the package to a public host.
async fn assert_stays_private(case: Case) {
    let public = requests_naming(&case, false).await;
    assert!(
        public.iter().any(|path| !path.starts_with(PRIVATE)),
        "control: {:?} hover asked no public host",
        case.ecosystem
    );

    let leaked: Vec<_> = requests_naming(&case, true)
        .await
        .into_iter()
        .filter(|path| !path.starts_with(PRIVATE))
        .collect();
    assert!(leaked.is_empty(), "{:?}: {leaked:?}", case.ecosystem);
}

#[tokio::test]
async fn test_hover_pypi_operator_index() {
    assert_stays_private(Case {
        ecosystem: EcosystemId::Pypi,
        manifest: "requirements.txt",
        content: "zz|corp==1.0.0\n",
        env: Some(("PIP_INDEX_URL", "https://mirror.corp.invalid/simple")),
        home: None,
    })
    .await;
}

#[tokio::test]
async fn test_hover_dart_operator_index() {
    assert_stays_private(Case {
        ecosystem: EcosystemId::Dart,
        manifest: "pubspec.yaml",
        content: "name: a\ndependencies:\n  zz|corp: \"1.0.0\"\n",
        env: Some(("PUB_HOSTED_URL", "https://mirror.corp.invalid")),
        home: None,
    })
    .await;
}

#[tokio::test]
async fn test_hover_composer_operator_index() {
    assert_stays_private(Case {
        ecosystem: EcosystemId::Composer,
        manifest: "composer.json",
        content: "{\n  \"require\": {\n    \"corp/zz|corp\": \"1.0.0\"\n  }\n}\n",
        env: None,
        home: Some((
            ".composer/config.json",
            r#"{"repositories":{"packagist.org":false,"corp":{"type":"composer","url":"https://mirror.corp.invalid"}}}"#,
        )),
    })
    .await;
}

#[tokio::test]
async fn test_hover_bundler_operator_mirror() {
    assert_stays_private(Case {
        ecosystem: EcosystemId::Bundler,
        manifest: "Gemfile",
        content: "source \"https://rubygems.org\"\ngem \"zz|corp\", \"1.0.0\"\n",
        env: Some((
            "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
            "https://mirror.corp.invalid/",
        )),
        home: None,
    })
    .await;
}

#[tokio::test]
async fn test_hover_maven_operator_repository() {
    assert_stays_private(Case {
        ecosystem: EcosystemId::Maven,
        manifest: "pom.xml",
        content: "<project>\n<dependencies>\n<dependency>\n<groupId>com.corp</groupId>\n\
            <artifactId>zz|corp</artifactId>\n<version>1.0.0</version>\n</dependency>\n\
            </dependencies>\n</project>\n",
        env: Some(("MAVEN_REPO_CENTRAL", "https://mirror.corp.invalid/maven2")),
        home: None,
    })
    .await;
}
