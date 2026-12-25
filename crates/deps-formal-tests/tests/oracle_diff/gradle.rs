//! Gradle (VORD-008).

use proptest::prelude::*;
use proptest::sample::select;

use crate::{
    Catalog, Ecosystem, agree, caret, latest_inputs, long_requirement, noise, number, owned,
    pair_input, requirement_input, space, version_pool,
};

pub(crate) const REGRESSIONS: &[(&str, &str)] = &[
    (
        "try_compare",
        r#"{"ecosystem": "gradle", "a": "1.0", "b": "1.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "7.0.0-SNAPSHOT", "version": "1.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "7.0.0-SNAPSHOT!!", "version": "1.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "1.0.+", "version": "1.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "1.+", "version": "10.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "1+", "version": "10.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "1.0!!", "version": "1.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "!!1.7", "version": "9.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "1.0", "version": "1.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "[1.0,2.0)", "version": "2.0-rc1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "gradle", "requirement": "[1.0,2.0)", "version": "2.0-alpha1"}"#,
    ),
];

const SUFFIXES: &[&str] = &[
    "-alpha",
    "-alpha1",
    "-beta",
    "-rc1",
    "-RC2",
    "-SNAPSHOT",
    "-snapshot",
    "-m1",
    "-dev",
    "-final",
    "-ga",
    "-sp1",
    "-release",
    ".RELEASE",
    ".Final",
    "-jre",
    "rc",
    "+build",
    "_1",
    "..1",
];

fn version() -> BoxedStrategy<String> {
    prop_oneof![
        12 => (select(&["", "", "", "", "v"][..]), prop::collection::vec(number(), 1..4), prop::option::weighted(0.3, select(SUFFIXES)))
            .prop_map(|(v, parts, suffix)| format!("{v}{}{}", parts.join("."), suffix.unwrap_or_default())),
        1 => select(&["latest", "latest.release", "", "1.x", "alpha", "1-1"][..]).prop_map(str::to_owned),
        1 => noise(0..10),
    ]
    .boxed()
}

fn pool() -> impl Strategy<Value = Vec<String>> {
    let extension = prop_oneof![
        3 => Just(String::new()),
        3 => Just(".0".to_owned()),
        1 => Just("-0".to_owned()),
        2 => (0u64..3).prop_map(|n| format!(".{n}")),
        4 => select(SUFFIXES).prop_map(str::to_owned),
    ]
    .boxed();
    version_pool(version(), extension)
}

fn interval(bounds: Vec<String>) -> impl Strategy<Value = String> {
    let bound = prop_oneof![5 => select(bounds), 2 => Just(String::new())];
    (
        select(&['[', '(', ']'][..]),
        bound.clone(),
        prop::option::weighted(0.8, bound),
        select(&[']', ')', '['][..]),
        space(),
    )
        .prop_map(|(open, lower, upper, close, space)| match upper {
            Some(upper) => format!("{open}{space}{lower}{space},{space}{upper}{space}{close}"),
            None => format!("{open}{space}{lower}{space}{close}"),
        })
}

fn union(bounds: Vec<String>, intervals: std::ops::Range<usize>) -> impl Strategy<Value = String> {
    (prop::collection::vec(interval(bounds), intervals), space())
        .prop_map(|(intervals, space)| format!("{space}{}{space}", intervals.join(",")))
}

fn requirement(bounds: Vec<String>) -> BoxedStrategy<String> {
    let marker = || select(&["", "", "", "!!", " !!", "!!1.0", " !! 1.0 "][..]);
    prop_oneof![
        4 => (select(bounds.clone()), marker()).prop_map(|(b, m)| format!("{b}{m}")),
        6 => (union(bounds.clone(), 1..2), marker()).prop_map(|(u, m)| format!("{u}{m}")),
        2 => union(bounds.clone(), 2..4),
        3 => (select(bounds.clone()), select(&["+", ".+", "-+", "++"][..]), marker())
            .prop_map(|(b, plus, m)| format!("{b}{plus}{m}")),
        1 => select(&["+", "latest", "latest.release", "latest.integration", "latest.", "", "!!", "$v", "${v}", "1.$v", "[", "[1.0"][..])
            .prop_map(str::to_owned),
        2 => caret(bounds),
        2 => noise(0..14),
        1 => long_requirement(),
    ]
    .boxed()
}

const CATALOG: Catalog = Catalog {
    releases: &[
        "0.9", "1.0", "1.0.0", "1.1", "1.2.0", "1.2.3", "1.10.0", "2.0", "2.1.0", "10.0",
    ],
    prereleases: &[
        "1.0.0-alpha",
        "1.1-rc1",
        "1.2.0-beta.1",
        "1.2.3-rc.2",
        "2.0-SNAPSHOT",
        "2.1.0-M1",
        "3.0.0-rc.1",
    ],
};

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn gradle_try_compare_agrees_with_the_model() {
    agree("try_compare", pair_input(Ecosystem::Gradle, pool()));
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn gradle_requirement_agrees_with_the_model() {
    agree(
        "requirement",
        requirement_input(Ecosystem::Gradle, pool(), requirement),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn gradle_latest_satisfying_agrees_with_the_model() {
    agree(
        "latest_satisfying",
        latest_inputs(
            Ecosystem::Gradle,
            CATALOG,
            requirement(owned(CATALOG.releases)),
            requirement(CATALOG.all()),
        ),
    );
}
