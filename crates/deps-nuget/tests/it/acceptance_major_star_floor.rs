//! Acceptance test (tester-owned) for #2621: `1*` is the inclusive floor `>= 10`, as in
//! `NuGet.Client`, not a floating version.

use deps_core::lsp_helpers::RequirementGate;
use deps_core::{ConcreteVersion, VersionReq};
use deps_nuget::NuGetFormatter;
use deps_nuget::version::resolve_float;

#[test]
fn version_satisfies_requirement_major_star_is_an_inclusive_floor() {
    let wrong: Vec<(&str, &str)> = [
        ("1*", "10.0.0", true),
        ("1*", "13.0.3", true),
        ("1*", "200.0.0", true),
        ("1*", "9.9.9", false),
        ("1*", "1.0.0", false),
        ("2*", "20.0.0", true),
        ("2*", "19.0.0", false),
    ]
    .into_iter()
    .filter(|(requirement, version, expected)| {
        NuGetFormatter.version_satisfies_requirement(
            &ConcreteVersion::new(*version),
            &VersionReq::new(*requirement),
        ) != *expected
    })
    .map(|(requirement, version, _)| (requirement, version))
    .collect();

    assert!(wrong.is_empty(), "wrong verdict for {wrong:?}");
    // It is not a float: nothing is "resolved" from it.
    assert_eq!(resolve_float(&["10.0.0", "13.0.3"], "1*"), None);
}
