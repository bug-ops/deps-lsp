//! Swift (VORD-010 and VORD-012).

use std::cmp::Ordering;

use proptest::prelude::*;
use proptest::sample::select;
use serde_json::{Value, json};
use url::Url;

use deps_core::ConcreteVersion;

use crate::{
    Catalog, Ecosystem, agree, caret, dense_release, dotted, field, latest_inputs,
    long_requirement, near, noise, number, owned, pair_input, requirement_input, space,
    version_pool,
};

pub(crate) const REGRESSIONS: &[(&str, &str)] = &[
    (
        "requirement",
        r#"{"ecosystem": "swift", "requirement": "=1.2.3", "version": "1.2.3+b"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "swift", "requirement": ">=1.0.0, <2.0.0", "version": "1.9.0-rc.1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "swift", "requirement": ">=1.0.0", "version": "v1.2.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "swift", "requirement": ">1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1", "version": "2.0.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "swift", "requirement": ">1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1, >1", "version": "2.0.0"}"#,
    ),
    (
        "swift_bound",
        r#"{"form": "upToNextMinor", "lower": "18446744073709551616.1.0", "upper": "2.0.0"}"#,
    ),
    (
        "swift_bound",
        r#"{"form": "upToNextMinor", "lower": "2.18446744073709551615.0", "upper": "3.0.0"}"#,
    ),
    (
        "swift_bound",
        r#"{"form": "from", "lower": "18446744073709551615.0.0", "upper": "1"}"#,
    ),
    (
        "swift_bound",
        r#"{"form": "upToNextMajor", "lower": "+1.2.3", "upper": "1"}"#,
    ),
];

pub(crate) fn try_compare(a: &str, b: &str) -> Option<Ordering> {
    Ecosystem::Swift
        .formatter()
        .compare_versions(&ConcreteVersion::new(a), &ConcreteVersion::new(b))
}

/// The requirement the `Package.swift` parser builds for one form; `null` when it declares none.
pub(crate) fn bound(input: &Value) -> Value {
    let lower = field(input, "lower");
    let upper = field(input, "upper");
    let spec = match field(input, "form") {
        "from" => format!(r#"from: "{lower}""#),
        "upToNextMajor" => format!(r#".upToNextMajor(from: "{lower}")"#),
        "upToNextMinor" => format!(r#".upToNextMinor(from: "{lower}")"#),
        "exact" => format!(r#"exact: "{lower}""#),
        "halfOpen" => format!(r#""{lower}"..<"{upper}""#),
        "closed" => format!(r#""{lower}"..."{upper}""#),
        other => panic!("unknown form {other}"),
    };
    let manifest = format!(r#".package(url: "https://github.com/owner/repo", {spec})"#);
    let uri = Url::parse("file:///tmp/Package.swift").expect("a valid URL");
    let parsed = deps_swift::parse_package_swift(&manifest, &uri);
    json!(
        parsed
            .dependencies
            .first()
            .and_then(|dependency| dependency.version_req.as_ref())
            .map(deps_core::VersionReq::as_str)
    )
}

const SUFFIXES: &[&str] = &[
    "-alpha", "-alpha.1", "-beta", "-beta.10", "-beta.2", "-rc.1", "-0", "-01", "-a-b", "+b",
    "+build.1", "-rc.1+b", "-", "+",
];

fn version() -> BoxedStrategy<String> {
    prop_oneof![
        12 => (
            select(&["", "", "", "", "", "v", "vv", "V"][..]),
            prop_oneof![8 => (number(), number(), number()).prop_map(|(a, b, c)| format!("{a}.{b}.{c}")),
                1 => (number(), number()).prop_map(|(a, b)| format!("{a}.{b}")),
                1 => number()],
            prop::option::weighted(0.35, select(SUFFIXES)),
        )
            .prop_map(|(v, release, suffix)| format!("{v}{release}{}", suffix.unwrap_or_default())),
        1 => noise(0..10),
    ]
    .boxed()
}

fn pool() -> impl Strategy<Value = Vec<String>> {
    let extension = prop_oneof![
        4 => Just(String::new()),
        1 => Just("0".to_owned()),
        5 => select(SUFFIXES).prop_map(str::to_owned),
    ]
    .boxed();
    version_pool(version(), extension)
}

fn requirement(bounds: Vec<String>) -> BoxedStrategy<String> {
    let comparator = || {
        (
            select(&["", "=", ">", ">=", "<", "<=", "~", "^", "=="][..]),
            space(),
            select(bounds.clone()),
            select(&["", "", "", "", ".*", ".x", ".X", ".*.*"][..]),
        )
            .prop_map(|(operator, gap, bound, tail)| format!("{operator}{gap}{bound}{tail}"))
    };
    prop_oneof![
        10 => (prop::collection::vec(comparator(), 1..4), select(&[", ", ",", " , ", " ", ",,"][..]), space())
            .prop_map(|(comparators, comma, end)| format!("{}{end}", comparators.join(comma))),
        1 => (comparator(), 30usize..36).prop_map(|(one, count)| vec![one; count].join(",")),
        1 => (31usize..35).prop_map(|count| vec![">0"; count].join(",")),
        3 => caret(bounds.clone()),
        1 => select(&["*", "x", "X", "", "*.*", "1.*", "1.2.*", "\\(v)", ">=\\(v)", "$V"][..])
            .prop_map(str::to_owned),
        2 => noise(0..14),
        1 => long_requirement(),
    ]
    .boxed()
}

/// One comparator the `semver` crate accepts, with the release it names.
fn dense_comparator(base: Vec<u64>) -> impl Strategy<Value = (String, Vec<u64>)> {
    (
        select(&["", "=", ">", ">=", "<", "<=", "~", "^"][..]),
        select(&["", "", "", " "][..]),
        near(base),
        prop_oneof![1 => Just(1usize), 3 => Just(2usize), 5 => Just(3usize)],
        prop::option::weighted(
            0.15,
            select(&["-alpha", "-alpha.1", "-beta", "-rc.1", "-0"][..]),
        ),
        prop::bool::weighted(0.1),
    )
        .prop_map(|(operator, gap, mut release, length, pre, wildcard)| {
            release.resize(length, 0);
            let tail = match pre {
                Some(pre) if length == 3 => pre,
                _ if wildcard && length < 3 && matches!(operator, "" | "=" | "~" | "^") => ".*",
                _ => "",
            };
            (
                format!("{operator}{gap}{}{tail}", dotted(&release)),
                release,
            )
        })
}

/// A recognised requirement and a version on or next to one of its bounds.
fn dense_input() -> impl Strategy<Value = Value> {
    dense_release(3..=3)
        .prop_flat_map(|base| {
            prop_oneof![
                6 => prop::collection::vec(dense_comparator(base.clone()), 1),
                3 => prop::collection::vec(dense_comparator(base.clone()), 2),
                1 => prop::collection::vec(dense_comparator(base), 3),
            ]
        })
        .prop_flat_map(|comparators| {
            let bounds: Vec<Vec<u64>> =
                comparators.iter().map(|(_, bound)| bound.clone()).collect();
            let requirement: Vec<String> = comparators.into_iter().map(|(text, _)| text).collect();
            (
                Just(requirement.join(", ")),
                select(bounds).prop_flat_map(near),
                prop_oneof![5 => Just(0u64), 3 => 1u64..6],
                prop::option::weighted(
                    0.2,
                    select(&["-alpha", "-alpha.1", "-beta", "-rc.1", "-rc.2", "-0", "+b"][..]),
                ),
            )
        })
        .prop_map(|(requirement, mut release, fill, suffix)| {
            while release.len() < 3 {
                release.push(fill);
            }
            release.truncate(3);
            let version = format!("{}{}", dotted(&release), suffix.unwrap_or_default());
            json!({ "ecosystem": "swift", "requirement": requirement, "version": version })
        })
}

fn input() -> impl Strategy<Value = Value> {
    prop_oneof![
        3 => dense_input(),
        1 => requirement_input(Ecosystem::Swift, pool(), requirement),
    ]
}

/// A version text as it can stand inside a Swift string literal in the manifest.
fn literal() -> impl Strategy<Value = String> {
    prop_oneof![
        8 => (
            prop_oneof![5 => (number(), number(), number()).prop_map(|(a, b, c)| format!("{a}.{b}.{c}")),
                2 => (number(), number()).prop_map(|(a, b)| format!("{a}.{b}")),
                1 => number()],
            prop::option::weighted(0.3, select(SUFFIXES)),
        )
            .prop_map(|(release, suffix)| format!("{release}{}", suffix.unwrap_or_default())),
        2 => "[0-9a-zv.+ -]{1,12}",
    ]
}

const CATALOG: Catalog = Catalog {
    releases: &[
        "0.9.0", "1.0.0", "1.1.0", "1.2.0", "1.2.3", "1.10.0", "2.0.0", "2.1.0", "10.0.0", "v1.3.0",
    ],
    prereleases: &[
        "1.0.0-alpha",
        "1.1.0-rc.1",
        "1.2.0-beta.1",
        "1.2.3-rc.2",
        "2.0.0-pre",
        "v2.2.0-beta",
    ],
};

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn swift_try_compare_agrees_with_the_model() {
    agree("try_compare", pair_input(Ecosystem::Swift, pool()));
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn swift_requirement_agrees_with_the_model() {
    agree("requirement", input());
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn swift_bound_agrees_with_the_model() {
    agree(
        "swift_bound",
        (
            select(
                &[
                    "from",
                    "upToNextMajor",
                    "upToNextMinor",
                    "exact",
                    "halfOpen",
                    "closed",
                ][..],
            ),
            literal(),
            literal(),
        )
            .prop_map(
                |(form, lower, upper)| json!({ "form": form, "lower": lower, "upper": upper }),
            ),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn swift_latest_satisfying_agrees_with_the_model() {
    agree(
        "latest_satisfying",
        latest_inputs(
            Ecosystem::Swift,
            CATALOG,
            requirement(owned(CATALOG.releases)),
            requirement(CATALOG.all()),
        ),
    );
}
