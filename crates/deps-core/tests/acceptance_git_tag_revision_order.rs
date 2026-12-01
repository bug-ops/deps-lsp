//! Acceptance tests (tester-owned) for #2247: a pre-release identifier `<n>-<m>` orders as
//! revision `m` of `n`, between `n` and `n + 1`.

use std::cmp::Ordering;

use deps_core::lsp_helpers::compare_tags;

#[test]
fn revision_of_a_prerelease_number_ranks_below_the_next_number() {
    assert_eq!(
        compare_tags("v4.0.0-alpha.3-1", "v4.0.0-alpha.5"),
        Some(Ordering::Less)
    );
    assert_eq!(
        compare_tags("v4.0.0-alpha.5", "v4.0.0-alpha.3-1"),
        Some(Ordering::Greater)
    );
}

#[test]
fn revisions_of_one_number_order_numerically_and_above_the_bare_number() {
    assert_eq!(
        compare_tags("v4.0.0-alpha.3-1", "v4.0.0-alpha.3"),
        Some(Ordering::Greater)
    );
    assert_eq!(
        compare_tags("v4.0.0-alpha.3-2", "v4.0.0-alpha.3-10"),
        Some(Ordering::Less)
    );
}

#[test]
fn revision_ranks_below_a_following_number_and_above_an_earlier_one() {
    assert_eq!(
        compare_tags("v4.0.0-alpha.3-1", "v4.0.0-alpha.8"),
        Some(Ordering::Less)
    );
    assert_eq!(
        compare_tags("v4.0.0-alpha.3-1", "v4.0.0-alpha.2"),
        Some(Ordering::Greater)
    );
}
