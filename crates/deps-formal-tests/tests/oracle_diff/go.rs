//! Go (VORD-007).

use proptest::prelude::*;
use proptest::sample::select;

use crate::{
    Catalog, Ecosystem, agree, caret, latest_inputs, long_requirement, noise, number, owned,
    pair_input, requirement_input, version_pool,
};

pub(crate) const REGRESSIONS: &[(&str, &str)] = &[
    // #2702: an unparsed version sorts below a parsed one.
    (
        "compare",
        r#"{"ecosystem": "go", "a": "v15", "b": "v2.0.0"}"#,
    ),
    (
        "compare",
        r#"{"ecosystem": "go", "a": "v1.0.0-rc.1", "b": "v1.0.0"}"#,
    ),
    (
        "try_compare",
        r#"{"ecosystem": "go", "a": "v1.0.0-rc.1", "b": "v1.0.0"}"#,
    ),
    (
        "try_compare",
        r#"{"ecosystem": "go", "a": "v1.2.3", "b": "v1.2.3+incompatible"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "go", "requirement": "v1.2.3", "version": "v1.2.3-rc.1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "go", "requirement": "v1.2.3", "version": "v1.2.3+incompatible"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "go", "requirement": "v1.2.3", "version": "v1.2.30"}"#,
    ),
];

const SUFFIXES: &[&str] = &[
    "-alpha",
    "-alpha.1",
    "-beta",
    "-rc.1",
    "-rc.10",
    "-0",
    "-01",
    "+incompatible",
    "+meta",
    "-pre+incompatible",
    "-0.20191109021931-daa7c04131f5",
    "-20191109021931-daa7c04131f5",
    "-pre.0.20191109021931-daa7c04131f5",
    "-rc.0.20191109021931-daa7c04131f5+incompatible",
    "-\u{663}",
];

fn version() -> BoxedStrategy<String> {
    prop_oneof![
        12 => (
            select(&["v", "v", "v", "v", "v", "", "V"][..]),
            prop_oneof![6 => (number(), number(), number()).prop_map(|(a, b, c)| format!("{a}.{b}.{c}")),
                1 => (number(), number()).prop_map(|(a, b)| format!("{a}.{b}")),
                1 => number()],
            prop::option::weighted(0.4, select(SUFFIXES)),
        )
            .prop_map(|(v, release, suffix)| format!("{v}{release}{}", suffix.unwrap_or_default())),
        1 => select(&["master", "latest", "daa7c04", "v0.0.0-20191109021931-daa7c04131f5", "", "v"][..])
            .prop_map(str::to_owned),
        1 => noise(0..10),
    ]
    .boxed()
}

fn pool() -> impl Strategy<Value = Vec<String>> {
    let extension = prop_oneof![
        3 => Just(String::new()),
        1 => Just("0".to_owned()),
        1 => Just(".1".to_owned()),
        4 => select(SUFFIXES).prop_map(str::to_owned),
    ]
    .boxed();
    version_pool(version(), extension)
}

fn requirement(bounds: Vec<String>) -> BoxedStrategy<String> {
    prop_oneof![
        10 => select(bounds.clone()),
        2 => (select(bounds.clone()), select(&[" ", "\t"][..])).prop_map(|(b, s)| format!("{s}{b}{s}")),
        2 => (select(&[">=", "<", "=", ">", "<="][..]), select(bounds.clone()))
            .prop_map(|(op, b)| format!("{op}{b}")),
        2 => caret(bounds),
        1 => noise(0..14),
        1 => long_requirement(),
    ]
    .boxed()
}

const CATALOG: Catalog = Catalog {
    releases: &[
        "v0.9.0",
        "v1.0.0",
        "v1.1.0",
        "v1.2.0",
        "v1.2.3",
        "v1.10.0",
        "v2.0.0+incompatible",
        "v2.1.0",
        "v10.0.0",
    ],
    prereleases: &[
        "v1.0.0-alpha",
        "v1.1.0-rc1",
        "v1.2.0-beta.1",
        "v1.2.3-rc.2",
        "v2.0.0-pre",
        "v1.2.4-0.20191109021931-daa7c04131f5",
    ],
};

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn go_compare_agrees_with_the_model() {
    agree("compare", pair_input(Ecosystem::Go, pool()));
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn go_try_compare_agrees_with_the_model() {
    agree("try_compare", pair_input(Ecosystem::Go, pool()));
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn go_requirement_agrees_with_the_model() {
    agree(
        "requirement",
        requirement_input(Ecosystem::Go, pool(), requirement),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn go_latest_satisfying_agrees_with_the_model() {
    agree(
        "latest_satisfying",
        latest_inputs(
            Ecosystem::Go,
            CATALOG,
            requirement(owned(CATALOG.releases)),
            requirement(CATALOG.all()),
        ),
    );
}
