//! Holdout acceptance test (tester-owned) for #2640: the Maven `settings.xml` mirror also stops
//! the public name search.

#![cfg(all(feature = "test-util", feature = "lsp-responses", feature = "maven"))]

use std::sync::Arc;

use deps_core::cache::LoopbackMirror;
use deps_core::config_trust::OperatorPath;
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::operator_routing::OperatorRoutes;
use deps_core::policy_config::PolicyConfig;
use deps_core::tower_lsp_server::ls_types::Position;
use deps_core::{EcosystemId, EcosystemRegistry, FreshnessSettings, HttpCache};
use deps_engine::routing::{ManifestText, OperatorConfig, SearchSettings};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

#[tokio::test]
async fn test_completion_maven_settings_mirror_stops_the_public_name_search() {
    let mut server = mockito::Server::new_async().await;
    let search = server
        .mock(
            "GET",
            mockito::Matcher::Regex("^/search\\.maven\\.org/".into()),
        )
        .expect(0)
        .create_async()
        .await;
    let dir = tempfile::tempdir().expect("temp dir");
    let (home, project) = (dir.path().join("home"), dir.path().join("project"));
    std::fs::create_dir_all(home.join(".m2")).expect("home");
    std::fs::create_dir_all(&project).expect("project");
    std::fs::write(
        home.join(".m2/settings.xml"),
        "<settings><mirrors><mirror><id>c</id><mirrorOf>*</mirrorOf>\
         <url>https://mirror.corp.invalid/maven2</url></mirror></mirrors></settings>",
    )
    .expect("settings");
    let env = MapEnv::new();
    let config = OperatorConfig::new(
        Some(OperatorPath::for_test(home.clone())),
        Arc::new(env.clone()),
    )
    .with_system_root(dir.path().join("system"));
    let runtime =
        EcosystemRuntime::from_policy(&PolicyConfig::default(), &RegistryEnvironment::read(&env))
            .with_operator_routing(OperatorRoutes::new(Arc::new(config)));
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let url = url::Url::parse(&server.url()).expect("mirror url");
    cache.mirror_requests_for_test(LoopbackMirror::new(url).expect("loopback"));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);

    let content = "<project>\n<dependencies>\n<dependency>\n<groupId>com.corp</groupId>\n\
        <artifactId>zzcorp</artifactId>\n<version>1.0.0</version>\n</dependency>\n\
        </dependencies>\n</project>\n";
    let path = project.join("pom.xml");
    std::fs::write(&path, content).expect("manifest");
    let uri = url::Url::from_file_path(&path).expect("uri");
    let parsed = registry
        .get(EcosystemId::Maven)
        .expect("maven")
        .parse_manifest(content, &uri)
        .await
        .expect("parse");
    let dependencies = parsed.dependencies();
    let gate = SearchSettings::new(Some(OperatorPath::for_test(home)), Arc::new(env)).gate(
        project,
        EcosystemId::Maven,
        path,
        ManifestText {
            content,
            dependencies: &dependencies,
        },
        &[],
    );
    let items = parsed
        .generate_completions(
            Position::new(4, 18),
            content,
            FreshnessSettings::default(),
            &gate,
        )
        .await
        .items;

    search.assert_async().await;
    assert!(items.is_empty());
}
