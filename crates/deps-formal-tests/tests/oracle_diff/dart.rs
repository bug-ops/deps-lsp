//! Dart (VORD-009).

use proptest::prelude::*;
use proptest::sample::select;

use crate::{
    Catalog, Ecosystem, agree, caret, latest_inputs, long_requirement, noise, owned, pair_input,
    release, requirement_input, space, version_pool,
};

pub(crate) const REGRESSIONS: &[(&str, &str)] = &[
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": ">=1.0.0 <2.0.0", "version": "2.0.0-alpha"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "<2.0.0", "version": "2.0.0-alpha"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "^0.0.3", "version": "0.0.9"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": ">=1.0.0\t<2.0.0", "version": "3.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "^1.2.3", "version": "1.2.3-dev"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "^0.2.3", "version": "0.3.0-beta"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "1.2.3", "version": "1.2.3+1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": ">1.2.3", "version": "1.2.3+1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "<1.2.3+2", "version": "1.2.3+1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "any", "version": "1.0.0-beta"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "^ 1.0.0", "version": "1.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "^ 1.0.0", "version": "1.5.0"}"#,
    ),
    // #2693
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": ">=2.0.0-alpha <2.0.0", "version": "2.0.0-beta"}"#,
    ),
    // #2693
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "<2.0.0+1", "version": "2.0.0-beta"}"#,
    ),
    // #2709
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "^ 0.5.0", "version": "1.0.0"}"#,
    ),
    // #2717: joined clauses
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": ">=1.0.0<2.0.0", "version": "3.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": ">=1.0.0<2.0.0", "version": "1.5.0"}"#,
    ),
    // #2718: a caret combined with another clause admits nothing
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "^1.0.0 <2.0.0", "version": "1.5.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "<2.0.0^1.0.0", "version": "1.5.0"}"#,
    ),
    // #2720: a tighter maximum lifts the pre-release exclusion
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "<=2.0.0-b <2.0.0", "version": "2.0.0-a"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "dart", "requirement": "<2.0.0 <=1.5.0", "version": "2.0.0-a"}"#,
    ),
];

const SUFFIXES: &[&str] = &[
    "-alpha",
    "-alpha.1",
    "-beta",
    "-beta.10",
    "-beta.2",
    "-dev",
    "-nullsafety.0",
    "-0",
    "-01",
    "+1",
    "+2",
    "+10",
    "+hotfix",
    "-dev+1",
    "-",
    "+",
];

fn version() -> BoxedStrategy<String> {
    prop_oneof![
        12 => (select(&["", "", "", "", "v"][..]), release(1..5), prop::option::weighted(0.35, select(SUFFIXES)))
            .prop_map(|(v, release, suffix)| format!("{v}{release}{}", suffix.unwrap_or_default())),
        1 => select(&["any", "", "1.x", "1..2"][..]).prop_map(str::to_owned),
        1 => noise(0..10),
    ]
    .boxed()
}

fn pool() -> impl Strategy<Value = Vec<String>> {
    let extension = prop_oneof![
        3 => Just(String::new()),
        1 => Just(".0".to_owned()),
        1 => (0u64..3).prop_map(|n| format!(".{n}")),
        4 => select(SUFFIXES).prop_map(str::to_owned),
    ]
    .boxed();
    version_pool(version(), extension)
}

fn requirement(bounds: Vec<String>) -> BoxedStrategy<String> {
    let clause = (
        select(&["", "^", ">=", "<=", ">", "<", "=", "~", "!="][..]),
        space(),
        select(bounds.clone()),
    )
        .prop_map(|(operator, gap, bound)| format!("{operator}{gap}{bound}"));
    prop_oneof![
        10 => (space(), prop::collection::vec(clause, 1..4), select(&[" ", " ", "  ", "\t", ",", ""][..]))
            .prop_map(|(edge, clauses, joint)| format!("{edge}{}{edge}", clauses.join(joint))),
        3 => caret(bounds),
        1 => select(&["any", " any ", "", "^", ">=", "${V}", "1.0.0 - 2.0.0"][..]).prop_map(str::to_owned),
        2 => noise(0..14),
        1 => long_requirement(),
    ]
    .boxed()
}

const CATALOG: Catalog = Catalog {
    releases: &[
        "0.0.3", "0.9.0", "1.0.0", "1.1.0", "1.2.0", "1.2.3", "1.2.3+1", "1.10.0", "2.0.0",
        "2.1.0", "10.0.0",
    ],
    prereleases: &[
        "1.0.0-alpha",
        "1.1.0-rc1",
        "1.2.0-beta.1",
        "1.2.3-rc.2",
        "2.0.0-dev",
        "2.1.0-nullsafety.0",
        "3.0.0-rc.1",
    ],
};

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn dart_compare_agrees_with_the_model() {
    agree("compare", pair_input(Ecosystem::Dart, pool()));
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn dart_requirement_agrees_with_the_model() {
    agree(
        "requirement",
        requirement_input(Ecosystem::Dart, pool(), requirement),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn dart_latest_satisfying_agrees_with_the_model() {
    agree(
        "latest_satisfying",
        latest_inputs(
            Ecosystem::Dart,
            CATALOG,
            requirement(owned(CATALOG.releases)),
            requirement(CATALOG.all()),
        ),
    );
}
