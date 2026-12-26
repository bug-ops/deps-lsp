//! Composer (VORD-006).

use proptest::prelude::*;
use proptest::sample::select;
use serde_json::{Value, json};

use deps_core::lsp_helpers::RequirementGate;
use deps_core::{ConcreteVersion, VersionReq};

use crate::{
    Catalog, Ecosystem, agree, caret, latest_inputs, long_requirement, noise, owned, release,
    requirement_input, space, version_pool,
};

pub(crate) const REGRESSIONS: &[(&str, &str)] = &[
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "<2.0", "version": "2.0.0-beta"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": ">=1.0 <2.0", "version": "2.0.0-beta"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "2.0@dev", "version": "2.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "@dev", "version": "2.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^1.0@dev", "version": "1.5"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "!=1.5.0 || >=1.0.0", "version": "1.5.0"}"#,
    ),
    (
        "explicitly_excluded",
        r#"{"ecosystem": "composer", "requirement": "!=1.5.0 || >=1.0.0", "version": "1.5.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.2", "version": "1.2.5"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.2.*", "version": "1.2"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.0.*", "version": "1.0-beta"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "~1.2", "version": "2.0.0-beta"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.0 - 2.0", "version": "2.0.5"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.0.0 - 2.1.0", "version": "2.1.0.1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.0.2", "version": "v1.0.2"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^0.3", "version": "0.4.0-beta"}"#,
    ),
    (
        "compare",
        r#"{"ecosystem": "composer", "a": "v1.2.0", "b": "1.2.0"}"#,
    ),
    (
        "compare",
        r#"{"ecosystem": "composer", "a": "v1.2.0", "b": "v1.1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^1.0 || @dev", "version": "1.5.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^1.0 || @dev", "version": "2.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "@dev || ^1.0", "version": "1.5.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "@dev || ^1.0", "version": "2.0.0"}"#,
    ),
    // #2683
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^8.0", "version": "v8.2.2"}"#,
    ),
    // #2694
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "<2.0", "version": "2.0.0-dev"}"#,
    ),
    // #2694
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": ">=2.0", "version": "2.0.0-beta"}"#,
    ),
    // #2694
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.0 - 2.0", "version": "1.0.0-beta"}"#,
    ),
    // #2704
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.2", "version": "1.2.0"}"#,
    ),
    // #2700
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "~1.02", "version": "1.3.0"}"#,
    ),
    // #2700
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "~1", "version": "1.5.0"}"#,
    ),
    // #2684
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^8@beta", "version": "8.2.0"}"#,
    ),
    // #2708
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "v1.0@beta || ^2.0", "version": "1.0.0"}"#,
    ),
    // #2694: a flag moves a comparator bound; `patch` sorts above the release
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "<2.0@beta", "version": "2.0.0-alpha"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": ">=2.0@RC", "version": "2.0.0-beta"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "<=2.0@beta", "version": "2.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "!=2.0@beta", "version": "2.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.0 - 2.0 <1.5@beta", "version": "1.5.0-alpha"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.0.0", "version": "1.0.0-patch"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "0.*", "version": "dev-master"}"#,
    ),
    // #2714: a comparator orders no named branch
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": ">=1.0", "version": "dev-master"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "<=2.0", "version": "dev-master"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "<2.0", "version": "dev-master"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "!=2.0", "version": "dev-master"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "1.x-dev", "version": "1.x-dev"}"#,
    ),
    // #2725: only a bare wildcard matches a named branch
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "v*", "version": "dev-master"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "*.*", "version": "dev-master"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "x.x", "version": "dev-master"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "*", "version": "dev-master"}"#,
    ),
    // #2710: components of any width
    (
        "compare",
        r#"{"ecosystem": "composer", "a": "18446744073709551616", "b": "18446744073709551615"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^1.0", "version": "1.99999999999999999999"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "<18446744073709551616", "version": "18446744073709551615"}"#,
    ),
    // #2705: an exclusion needs an unsatisfied requirement
    (
        "explicitly_excluded",
        r#"{"ecosystem": "composer", "requirement": "!=1.5.0 || >=1.0.0", "version": "1.5.0"}"#,
    ),
    (
        "explicitly_excluded",
        r#"{"ecosystem": "composer", "requirement": "<1.0 || >2.0", "version": "dev-master"}"#,
    ),
    // #2716: a flag behind a spaced operator is dropped
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": ">= 2.0@beta", "version": "2.0.0-beta"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "< 2.0@beta", "version": "2.0.0-alpha"}"#,
    ),
    // #2719: a spaced caret
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^ 1.5", "version": "1.6.0"}"#,
    ),
    // numeric branches, patch bounds and build metadata
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^2.0.x-dev", "version": "2.1.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "<2.0", "version": "1.9999999.x-dev"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": ">=1.0", "version": "1.x-dev"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "<2.0@patch", "version": "2.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^1.2.3+b", "version": "1.2.3-beta"}"#,
    ),
    // #2715: numeric branches as operand and candidate
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "~2.0.x-dev", "version": "2.0.x-dev"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "~1.2.3-beta", "version": "1.2.x-dev"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "composer", "requirement": "^1.2.3", "version": "1.2.x-dev"}"#,
    ),
];

/// Composer's `compare_versions` is private; `<=b` and `!=b` show it, after both sides lose one
/// leading `v`. `>=b` cannot: it bounds at the `-dev` release of `b`. Neither orders a named
/// branch, so both sides must be releases or numeric branches ([`ordered`]).
pub(crate) fn compare(a: &str, b: &str) -> Value {
    let satisfies = |requirement: String| {
        Ecosystem::Composer
            .formatter()
            .version_satisfies_requirement(&ConcreteVersion::new(a), &VersionReq::new(requirement))
    };
    match (satisfies(format!("<={b}")), satisfies(format!("!={b}"))) {
        (true, false) => json!("eq"),
        (true, true) => json!("lt"),
        (false, true) => json!("gt"),
        (false, false) => json!({ "le": false, "ne": false }),
    }
}

const SUFFIXES: &[&str] = &[
    "-alpha", "-alpha2", "-beta", "-beta.10", "-beta2", "-RC1", "-rc", "-dev", "-patch", "-p1",
    "-pl2", "-stable", "beta1", "RC2", "-a1", "-b", "+build", ".x-dev", "-foo",
];

fn version() -> BoxedStrategy<String> {
    prop_oneof![
        12 => (select(&["", "", "", "v", "V"][..]), release(1..5), prop::option::weighted(0.3, select(SUFFIXES)))
            .prop_map(|(v, release, suffix)| format!("{v}{release}{}", suffix.unwrap_or_default())),
        1 => select(
            &[
                "dev-master", "1.x-dev", "2.0.x-dev", "dev-feature/x", "v", "", "1.0.0.0", "1..2",
                "1.99999999999999999999", "18446744073709551616.0",
            ][..],
        )
        .prop_map(str::to_owned),
        1 => noise(0..10),
    ]
    .boxed()
}

fn pool() -> impl Strategy<Value = Vec<String>> {
    let extension = prop_oneof![
        3 => Just(String::new()),
        2 => Just(".0".to_owned()),
        2 => (0u64..3).prop_map(|n| format!(".{n}")),
        2 => select(SUFFIXES).prop_map(str::to_owned),
    ]
    .boxed();
    version_pool(version(), extension)
}

/// Whether a comparator orders `version`: it starts with a digit after one `v`.
fn ordered(version: &str) -> bool {
    version
        .strip_prefix(['v', 'V'])
        .unwrap_or(version)
        .starts_with(|c: char| c.is_ascii_digit())
}

/// A `b` that survives as one comparator operand in `>=b`.
fn operand(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 200
        && !b.starts_with("vv")
        && !b.contains(|c: char| c.is_whitespace() || matches!(c, ',' | '|' | '@' | '#'))
}

fn clause(bounds: Vec<String>) -> impl Strategy<Value = String> {
    (
        select(
            &[
                "", "", "^", "~", ">=", "<=", ">", "<", "!=", "<>", "=", "==", "=>",
            ][..],
        ),
        space(),
        select(bounds),
        select(
            &[
                "", "", "", "", ".*", ".x", "*", "@dev", "@beta", "@stable", "@RC", "#abc123",
            ][..],
        ),
    )
        .prop_map(|(operator, gap, bound, tail)| format!("{operator}{gap}{bound}{tail}"))
}

fn conjunction(bounds: Vec<String>) -> impl Strategy<Value = String> {
    prop_oneof![
        6 => (
            prop::collection::vec(clause(bounds.clone()), 1..4),
            select(&[" ", ",", ", ", " , ", "  "][..]),
        )
            .prop_map(|(clauses, joint)| clauses.join(joint)),
        2 => (select(bounds.clone()), select(bounds), select(&[" - ", " - ", "  -  ", " -", "- "][..]))
            .prop_map(|(low, high, dash)| format!("{low}{dash}{high}")),
    ]
}

fn requirement(bounds: Vec<String>) -> BoxedStrategy<String> {
    prop_oneof![
        10 => (
            prop::collection::vec(conjunction(bounds.clone()), 1..4),
            select(&[" || ", "||", " | ", "|", " ||| "][..]),
        )
            .prop_map(|(branches, or)| branches.join(or)),
        3 => caret(bounds.clone()),
        1 => (select(bounds.clone()), select(bounds)).prop_map(|(a, b)| format!("{a} as {b}")),
        1 => select(&["*", "", "@dev", "self.version", "$V", "${V}", "dev-master", "1.0.x-dev", "|| 1.0", "v", ">="][..])
            .prop_map(str::to_owned),
        2 => noise(0..14),
        1 => long_requirement(),
    ]
    .boxed()
}

const CATALOG: Catalog = Catalog {
    releases: &[
        "0.9", "1.0", "1.0.0", "v1.1", "1.2.0", "1.2.3", "1.10.0", "2.0", "v2.1.0", "10.0",
    ],
    prereleases: &[
        "1.0.0-alpha",
        "1.1-RC1",
        "1.2.0-beta.1",
        "1.2.3-rc.2",
        "2.0-dev",
        "2.1.0-beta",
        "3.0.0-RC1",
    ],
};

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn composer_compare_agrees_with_the_model() {
    agree(
        "compare",
        (pool().prop_flat_map(|pool| (select(pool.clone()), select(pool))))
            .prop_filter("comparable and b is one operand", |(a, b)| {
                ordered(a) && ordered(b) && operand(b)
            })
            .prop_map(|(a, b)| json!({ "ecosystem": "composer", "a": a, "b": b })),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn composer_requirement_agrees_with_the_model() {
    agree(
        "requirement",
        requirement_input(Ecosystem::Composer, pool(), requirement),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn composer_explicitly_excluded_agrees_with_the_model() {
    agree(
        "explicitly_excluded",
        requirement_input(Ecosystem::Composer, pool(), requirement),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn composer_latest_satisfying_agrees_with_the_model() {
    agree(
        "latest_satisfying",
        latest_inputs(
            Ecosystem::Composer,
            CATALOG,
            requirement(owned(CATALOG.releases)),
            requirement(CATALOG.all()),
        ),
    );
}
