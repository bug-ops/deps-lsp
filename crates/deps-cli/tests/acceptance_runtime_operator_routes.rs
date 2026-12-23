//! Acceptance tests (tester-owned) for #2632: `build_runtime_handles` judges operator routing by
//! the routes it is given and by nothing else.

#![cfg(all(feature = "test-util", feature = "maven"))]

use std::path::Path;
use std::sync::Arc;

use deps_cli::runtime::{RuntimeHandles, build_runtime_handles};
use deps_core::EcosystemId;
use deps_core::config_trust::OperatorPath;
use deps_core::net_policy::MapEnv;
use deps_core::operator_routing::{OperatorRoute, OperatorRoutes, OperatorSetting};
use deps_core::osv::OsvEndpoint;
use deps_core::policy_config::{CachePersistence, PolicyConfig};
use deps_engine::routing::OperatorConfig;

const CENTRAL_MIRROR: &str = "<settings><mirrors><mirror><id>corp</id><mirrorOf>central</mirrorOf>\
    <url>https://maven.corp.invalid/repo</url></mirror></mirrors></settings>";

fn handles(routes: OperatorRoutes) -> RuntimeHandles {
    let mut policy = PolicyConfig::default();
    policy.cache.persistence = CachePersistence::Memory;
    build_runtime_handles(&policy, &MapEnv::new(), routes, &OsvEndpoint::Public).0
}

fn routes_of(dir: &Path) -> OperatorRoutes {
    let home = OperatorPath::for_test(dir.join("home"));
    let config = OperatorConfig::new(Some(home), Arc::new(MapEnv::new()))
        .with_system_root(dir.join("system"));
    OperatorRoutes::new(Arc::new(config))
}

#[tokio::test]
async fn test_build_runtime_handles_fixture_mirror_applies_only_to_its_handles() {
    let dir = tempfile::tempdir().expect("temp dir");
    let project = dir.path().join("project");
    std::fs::create_dir_all(dir.path().join("home/.m2")).expect("m2 dir");
    std::fs::create_dir_all(&project).expect("project dir");
    std::fs::write(dir.path().join("home/.m2/settings.xml"), CENTRAL_MIRROR).expect("settings");

    let judged = handles(routes_of(dir.path()));
    let unjudged = handles(OperatorRoutes::default());

    assert_eq!(
        judged
            .operator_routes()
            .judge(EcosystemId::Maven, Some(&project)),
        OperatorRoute::NotPublic(OperatorSetting::MavenSettings)
    );
    assert_eq!(
        unjudged
            .operator_routes()
            .judge(EcosystemId::Maven, Some(&project)),
        OperatorRoute::Default
    );
}
