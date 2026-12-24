//! #2242 acceptance: what each `RewriteRestriction` still allows.

use deps_core::RewriteRestriction;

#[test]
fn rewrite_restriction_predicates_for_every_variant() {
    // (forbids_picked_rewrite, checks_declared_version, is_bulk_candidate)
    for (restriction, expected) in [
        (
            RewriteRestriction::OneOfMultipleConstraints,
            (false, true, true),
        ),
        (RewriteRestriction::VersionSelector, (true, false, false)),
        (RewriteRestriction::ReplacementPin, (false, true, false)),
        (
            RewriteRestriction::WorkspaceReplacement,
            (true, true, false),
        ),
        (RewriteRestriction::PeerRange, (false, true, true)),
        (RewriteRestriction::HashPinned, (true, true, true)),
        (RewriteRestriction::InlineAlias, (true, true, true)),
        (RewriteRestriction::VersionElsewhere, (true, true, true)),
        (RewriteRestriction::CentralVersion, (true, true, false)),
    ] {
        assert_eq!(
            (
                restriction.forbids_picked_rewrite(),
                restriction.checks_declared_version(),
                restriction.is_bulk_candidate(),
            ),
            expected,
            "{restriction:?}"
        );
    }
}
