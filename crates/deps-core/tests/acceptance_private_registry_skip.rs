//! #2423 acceptance: a dependency bound to a known private registry is a coverage gap.

#![cfg(feature = "test-util")]

use deps_core::PackageName;
use deps_core::lsp_helpers::ProbeDependency;
use deps_core::osv::{
    CoverageGap, LockPresence, SkipReason, StructuralSkipReason, non_public_skip_reason,
};
use deps_core::parser::DependencySource;
use deps_core::test_util::{StubDependency, StubFormatter};

fn reason_for(source: DependencySource) -> StructuralSkipReason {
    let dep = StubDependency::probe(PackageName::new("lib"), source);
    non_public_skip_reason(&dep, &StubFormatter::DEFAULT)
}

#[test]
fn non_public_skip_reason_custom_registry_is_private_registry_source() {
    assert_eq!(
        reason_for(DependencySource::CustomRegistry {
            url: "https://p.example/m2".into()
        }),
        StructuralSkipReason::PrivateRegistrySource
    );
}

#[test]
fn non_public_skip_reason_path_source_stays_silent() {
    assert_eq!(
        reason_for(DependencySource::Path {
            path: "../lib".into()
        }),
        StructuralSkipReason::NonRegistrySource
    );
}

#[test]
fn private_registry_source_is_a_surfaced_structural_gap() {
    let reason = SkipReason::from(StructuralSkipReason::PrivateRegistrySource);
    assert_eq!(reason, SkipReason::PrivateRegistrySource);
    for lock in [LockPresence::Found, LockPresence::Absent] {
        assert_eq!(
            reason.coverage_gap(lock),
            Some(CoverageGap::PrivateRegistry)
        );
    }
    assert!(reason.unchecked_reason().is_some());
    assert!(reason.is_structural());
    assert!(StructuralSkipReason::PrivateRegistrySource.depends_on_source());
}
