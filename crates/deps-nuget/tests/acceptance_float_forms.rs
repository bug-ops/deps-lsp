//! #2581 acceptance: floating versions whose wildcard does not follow a dot.

use deps_core::lsp_helpers::RequirementGate;
use deps_core::{ConcreteVersion, VersionReq};
use deps_nuget::NuGetFormatter;
use deps_nuget::version::resolve_float;

fn satisfies(requirement: &str, version: &str) -> bool {
    NuGetFormatter.version_satisfies_requirement(
        &ConcreteVersion::new(version),
        &VersionReq::new(requirement),
    )
}

#[test]
fn resolve_float_label_prefix_without_dot_picks_the_newest_prerelease() {
    let versions = ["13.0.4", "14.0.1-alpha1", "14.0.1-beta1", "14.0.1-beta2"];

    assert_eq!(
        resolve_float(&versions, "14.0.1-beta*"),
        Some("14.0.1-beta2")
    );
}

#[test]
fn resolve_float_bare_prerelease_wildcard_picks_a_prerelease_of_that_version_only() {
    let versions = ["13.0.4", "13.0.5-beta1", "13.0.5-rc1", "13.0.6-beta1"];

    assert_eq!(resolve_float(&versions, "13.0.5-*"), Some("13.0.5-rc1"));
}

/// The stable release of the floated version outranks its prereleases.
#[test]
fn resolve_float_bare_prerelease_wildcard_prefers_the_stable_release() {
    let versions = ["13.0.5-rc1", "13.0.5"];

    assert_eq!(resolve_float(&versions, "13.0.5-*"), Some("13.0.5"));
}

/// `1*-*` has the lower bound `10.0.0-0` in NuGet.Versioning.
#[test]
fn resolve_float_major_wildcard_with_prereleases_is_recognised() {
    let versions = ["9.0.0", "10.2.0-beta"];

    assert_eq!(resolve_float(&versions, "1*-*"), Some("10.2.0-beta"));
}

#[test]
fn version_satisfies_requirement_bare_prerelease_wildcard_matches_like_the_float() {
    assert!(satisfies("13.0.5-*", "13.0.5-beta1"));
    assert!(satisfies("14.0.1-beta*", "14.0.1-beta2"));
    assert!(!satisfies("13.0.5-*", "13.0.4"));
    assert!(!satisfies("14.0.1-beta*", "14.0.1-alpha1"));
}
