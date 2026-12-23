//! Acceptance tests (tester-owned) for #2506: the refusal of unrecognised requirement text is a
//! reported reason of its own.

#![cfg(feature = "test-util")]

use deps_core::edit::{UnplannableReason, VulnFixSkip, plan_verified_fix};
use deps_core::position::Range;
use deps_core::test_util::{StubDependency, StubFormatter};

/// Span defects come first; this refusal is still reported ahead of a release-age hold.
#[test]
fn test_outranks_release_age_hold_unrecognised_requirement() {
    assert!(UnplannableReason::UnrecognisedRequirement.outranks_release_age_hold());
}

#[test]
fn test_plan_verified_fix_unrecognised_requirement_is_skipped_with_its_reason() {
    for declared in ["foo:^1.0.0", "=>1.0", "!!! x"] {
        let planned = plan_verified_fix(
            &StubDependency::new("widget"),
            Range::default(),
            declared,
            "2.0.0",
            &StubFormatter::DEFAULT,
        );

        assert_eq!(
            planned.err(),
            Some(VulnFixSkip::UnrecognisedRequirement),
            "{declared}"
        );
    }
}
