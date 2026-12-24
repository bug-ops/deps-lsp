//! #2656: the unsatisfiable rule asks the same recognition gate as the status classification,
//! checked against every registered formatter that has a matcher of its own.

#![cfg(all(
    feature = "npm",
    feature = "maven",
    feature = "gradle",
    feature = "dart",
    feature = "composer"
))]
#![expect(clippy::expect_used, reason = "test code")]

use std::sync::Arc;

use deps_core::lsp_helpers::requirement_is_unsatisfiable;
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::policy_config::PolicyConfig;
use deps_core::{ConcreteVersion, EcosystemId, EcosystemRegistry, HttpCache, VersionReq};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

fn registry() -> EcosystemRegistry {
    let registry = EcosystemRegistry::new();
    let runtime = EcosystemRuntime::from_policy(
        &PolicyConfig::default(),
        &RegistryEnvironment::read(&MapEnv::new()),
    );
    register_ecosystems(&registry, Arc::new(HttpCache::new()), &runtime);
    registry
}

/// Whether `requirement` is called unsatisfiable when `1.0.0` is the only published version.
fn unsatisfiable(registry: &EcosystemRegistry, id: EcosystemId, requirement: &str) -> bool {
    let ecosystem = registry.get(id).expect("registered ecosystem");
    requirement_is_unsatisfiable(
        ecosystem.formatter(),
        &VersionReq::new(requirement),
        &[ConcreteVersion::new("1.0.0")],
    )
}

#[test]
fn test_unrecognised_requirement_is_not_unsatisfiable() {
    let registry = registry();
    for id in [
        EcosystemId::Maven,
        EcosystemId::Gradle,
        EcosystemId::Dart,
        EcosystemId::Composer,
    ] {
        assert!(!unsatisfiable(&registry, id, "foo:1"), "{id:?}");
    }
}

#[test]
fn test_recognised_requirement_matching_nothing_stays_unsatisfiable() {
    let registry = registry();
    for (id, requirement) in [
        (EcosystemId::Maven, "[9.0,10.0)"),
        (EcosystemId::Maven, "[9.0,10.0),[11.0,12.0)"),
        (EcosystemId::Gradle, "[9.0,10.0)"),
        (EcosystemId::Gradle, "9.+"),
        (EcosystemId::Dart, "^9.0.0"),
        (EcosystemId::Dart, ">=9.0.0 <10.0.0"),
        (EcosystemId::Composer, "^9.0"),
        (EcosystemId::Composer, "^9.0 || ^10.0"),
        (EcosystemId::Composer, "!=1.0.0"),
        (EcosystemId::Npm, "^9.0.0 || ^10.0.0"),
    ] {
        assert!(
            unsatisfiable(&registry, id, requirement),
            "{id:?} {requirement}"
        );
    }
}
