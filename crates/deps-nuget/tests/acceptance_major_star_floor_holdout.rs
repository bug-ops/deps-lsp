//! Holdout acceptance test (tester-owned) for #2621: every `N*` shape is the floor `>= N0`.

use deps_core::lsp_helpers::RequirementGate;
use deps_core::{ConcreteVersion, VersionReq};
use deps_nuget::NuGetFormatter;

#[test]
fn version_satisfies_requirement_longer_major_star_is_a_floor() {
    let satisfies = |requirement: &str, version: &str| {
        NuGetFormatter.version_satisfies_requirement(
            &ConcreteVersion::new(version),
            &VersionReq::new(requirement),
        )
    };

    assert!(satisfies("12*", "120.0.0"));
    assert!(satisfies("12*", "121.4.0"));
    assert!(!satisfies("12*", "119.9.9"));
    assert!(!satisfies("12*", "12.5.0"));
}
