//! PEP 440 (VORD-011).

use std::cmp::Ordering;
use std::str::FromStr;

use proptest::prelude::*;
use proptest::sample::select;
use serde_json::{Value, json};

use pep440_rs::Version;

use crate::{
    Catalog, Ecosystem, agree, caret, dense_release, dotted, latest_inputs, long_requirement, near,
    noise, number, owned, pair_input, requirement_input, space, version_pool,
};

pub(crate) const REGRESSIONS: &[(&str, &str)] = &[
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "<1.0rc1", "version": "1.0b1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "<1.0", "version": "1.0rc1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "^1.5", "version": "1.4.9"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "<=1.0", "version": "1.0+local"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": ">=1.0", "version": "1.0+local"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "==1.0", "version": "1.0+local"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "!=1.0", "version": "1.0+local"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": ">1.0", "version": "1.0+local"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": ">1.7", "version": "1.7.0.post1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": ">1.7", "version": "1.7.1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "==1.2.*", "version": "1rc1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "==1.2.*", "version": "1.2rc1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "==1.2.*", "version": "1.2.dev1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "==0!1.2.*", "version": "1!1.2"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "~=1.4.5", "version": "1.4.9"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "~=1.4", "version": "1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "~=2.2.post3", "version": "2.3"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "~1.2", "version": "1.3.0rc1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "^1.2", "version": "2.0.0rc1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "==1.2.0", "version": "1.2"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "==1.2.*", "version": "1.2.post1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "<=1.0", "version": "1.0.post1"}"#,
    ),
    (
        "explicitly_excluded",
        r#"{"ecosystem": "pep440", "requirement": "!=1.5.0 || >=1.0.0", "version": "1.5.0"}"#,
    ),
    (
        "explicitly_excluded",
        r#"{"ecosystem": "pep440", "requirement": "!=1.2.*", "version": "1"}"#,
    ),
    (
        "latest_satisfying",
        r#"{"ecosystem": "pep440", "requirement": "", "available": ["1.10.0"], "latest": "1.10.0", "yanked": [], "deprecated": [], "prereleases": [], "stableOnly": true}"#,
    ),
    // Not recognised, so outside `latest_satisfying`, where `namesNoVersion` reads ASCII only.
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "é", "version": "1.0"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": ">1.0.post1", "version": "1.0.post2"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "===1.0", "version": "1.0+local"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "^0.0.3", "version": "0.0.9"}"#,
    ),
    // #2696: exclusive comparators
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "<1.0rc1", "version": "1.0b1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "<1!1.0", "version": "1.0a1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": ">1.0a1", "version": "1.0.post1"}"#,
    ),
    (
        "requirement",
        r#"{"ecosystem": "pep440", "requirement": "<1.0.post1", "version": "1.0rc1"}"#,
    ),
];

pub(crate) fn try_compare(a: &str, b: &str) -> Option<Ordering> {
    let parse = |text| Version::from_str(text).ok();
    Some(parse(a)?.cmp(&parse(b)?))
}

const PRE: &[&str] = &[
    "a1", "b1", "rc1", "rc2", "c1", "alpha", "beta.2", "preview1", "pre", "-rc.1", "_a_1", "RC1",
    "a",
];
const POST: &[&str] = &[".post1", ".post", "-1", "post2", ".rev1", ".r2", "_post_1"];
const DEV: &[&str] = &[".dev1", ".dev", "dev2", "-dev0", "_DEV3"];
const LOCAL: &[&str] = &["+local", "+cu118", "+1", "+1.2", "+abc.5", "+a-b_c"];

fn optional(parts: &'static [&'static str], weight: f64) -> impl Strategy<Value = &'static str> {
    prop::option::weighted(weight, select(parts)).prop_map(Option::unwrap_or_default)
}

fn suffix() -> impl Strategy<Value = String> {
    (
        optional(PRE, 0.2),
        optional(POST, 0.12),
        optional(DEV, 0.12),
        optional(LOCAL, 0.08),
    )
        .prop_map(|(pre, post, dev, local)| format!("{pre}{post}{dev}{local}"))
}

fn version() -> BoxedStrategy<String> {
    prop_oneof![
        14 => (
            select(&["", "", "", "", "", "", "v", "V"][..]),
            select(&["", "", "", "", "", "", "0!", "1!"][..]),
            prop::collection::vec(number(), 1..5),
            suffix(),
        )
            .prop_map(|(v, epoch, release, suffix)| format!("{v}{epoch}{}{suffix}", release.join("."))),
        1 => select(&["", "1..2", "1.0.x", "abc", " 1.0 "][..]).prop_map(str::to_owned),
        1 => noise(0..10),
    ]
    .boxed()
}

fn pool() -> impl Strategy<Value = Vec<String>> {
    let extension = prop_oneof![
        3 => Just(String::new()),
        3 => Just(".0".to_owned()),
        2 => (0u64..3).prop_map(|n| format!(".{n}")),
        4 => suffix(),
    ]
    .boxed();
    version_pool(version(), extension)
}

fn clause(bounds: Vec<String>) -> impl Strategy<Value = String> {
    (
        select(
            &[
                "==", "!=", "<=", ">=", "<", ">", "~=", "===", "^", "~", "", "=", "=>",
            ][..],
        ),
        space(),
        select(bounds),
        select(&["", "", "", "", "", ".*", "*", "+local"][..]),
    )
        .prop_map(|(operator, gap, bound, tail)| format!("{operator}{gap}{bound}{tail}"))
}

/// One specifier `pep440_rs` or the Poetry shapes accept, with the epoch and release it names.
fn dense_specifier(base: Vec<u64>) -> impl Strategy<Value = (String, &'static str, Vec<u64>)> {
    (
        select(
            &[
                "==", "==", "!=", "!=", "<=", ">=", "<", ">", "~=", "~=", "===", "^", "~",
            ][..],
        ),
        select(&["", "", "", " "][..]),
        prop_oneof![3 => Just(""), 2 => Just("1!")],
        near(base),
        1usize..=4,
        prop_oneof![
            12 => Just(""),
            2 => select(&["a1", "b1", "rc1", "rc2"][..]),
            1 => select(POST),
            1 => select(DEV),
        ],
        prop::bool::weighted(0.4),
    )
        .prop_map(
            |(operator, gap, epoch, mut release, length, suffix, wildcard)| {
                let shortest = if operator == "~=" { 2 } else { 1 };
                release.resize(length.max(shortest), 0);
                let tail = if wildcard && suffix.is_empty() && matches!(operator, "==" | "!=") {
                    ".*"
                } else {
                    suffix
                };
                (
                    format!("{operator}{gap}{epoch}{}{tail}", dotted(&release)),
                    epoch,
                    release,
                )
            },
        )
}

/// A mostly recognised requirement and a version on or next to one of its bounds, now and then
/// in the other epoch.
fn dense_input() -> impl Strategy<Value = Value> {
    let sets = dense_release(3..=3).prop_flat_map(|base| {
        let set = |length| prop::collection::vec(dense_specifier(base.clone()), length);
        prop_oneof![
            6 => set(1).prop_map(|one| vec![one]),
            3 => set(2).prop_map(|two| vec![two]),
            1 => (set(1), set(1)).prop_map(|(one, other)| vec![one, other]),
        ]
    });
    sets.prop_flat_map(|sets| {
        let bounds: Vec<(&str, Vec<u64>)> = sets
            .iter()
            .flatten()
            .map(|(_, epoch, release)| (*epoch, release.clone()))
            .collect();
        let requirement: Vec<String> = sets
            .into_iter()
            .map(|set| {
                let clauses: Vec<String> = set.into_iter().map(|(text, ..)| text).collect();
                clauses.join(",")
            })
            .collect();
        (
            Just(requirement.join(" || ")),
            select(bounds).prop_flat_map(|(epoch, release)| (Just(epoch), near(release))),
            prop::bool::weighted(0.35),
            prop_oneof![3 => Just(String::new()), 1 => suffix()],
        )
    })
    .prop_map(|(requirement, (epoch, release), other_epoch, suffix)| {
        let epoch = match (other_epoch, epoch) {
            (false, epoch) => epoch,
            (true, "") => "1!",
            (true, _) => "",
        };
        let version = format!("{epoch}{}{suffix}", dotted(&release));
        json!({ "ecosystem": "pep440", "requirement": requirement, "version": version })
    })
}

fn input() -> impl Strategy<Value = Value> {
    prop_oneof![
        3 => dense_input(),
        1 => requirement_input(Ecosystem::Pep440, pool(), requirement),
    ]
}

fn exclusion_input() -> impl Strategy<Value = Value> {
    prop_oneof![
        3 => dense_input(),
        1 => requirement_input(Ecosystem::Pep440, pool(), requirement),
    ]
}

fn requirement(bounds: Vec<String>) -> BoxedStrategy<String> {
    let set = prop::collection::vec(clause(bounds.clone()), 1..4).prop_flat_map(|clauses| {
        select(&[",", ", ", " , ", " ", ",,"][..]).prop_map(move |comma| clauses.join(comma))
    });
    prop_oneof![
        12 => (prop::collection::vec(set, 1..4), select(&[" || ", "||", " | ", "|"][..]), 0..5u8)
            .prop_map(|(sets, or, shape)| if shape == 0 {
                sets.join(or)
            } else {
                sets.into_iter().next().unwrap_or_default()
            }),
        3 => caret(bounds),
        1 => select(&["*", "", " ", "==*", "!=*", "${V}", "{{ v }}", "||"][..]).prop_map(str::to_owned),
        2 => noise(0..14),
        1 => long_requirement(),
    ]
    .boxed()
}

const CATALOG: Catalog = Catalog {
    releases: &[
        "0.9",
        "1.0",
        "1.0.0",
        "1.1",
        "1.2.0",
        "1.2.3",
        "1.10.0",
        "2.0",
        "2.1.0",
        "10.0",
        "1.0.post1",
    ],
    prereleases: &[
        "1.0.0a1", "1.1rc1", "1.2.0b1", "1.2.3rc2", "2.0.dev1", "2.1.0rc1", "3.0.0rc1",
    ],
};

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn pep440_try_compare_agrees_with_the_model() {
    agree("try_compare", pair_input(Ecosystem::Pep440, pool()));
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn pep440_requirement_agrees_with_the_model() {
    agree("requirement", input());
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn pep440_explicitly_excluded_agrees_with_the_model() {
    agree("explicitly_excluded", exclusion_input());
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn pep440_latest_satisfying_agrees_with_the_model() {
    agree(
        "latest_satisfying",
        latest_inputs(
            Ecosystem::Pep440,
            CATALOG,
            requirement(owned(CATALOG.releases)),
            requirement(CATALOG.all()),
        ),
    );
}
