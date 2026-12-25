//! Maven, NuGet, RubyGems and Git tag ordering (spec 111).

use proptest::prelude::*;
use proptest::sample::select;
use serde_json::{Value, json};

use crate::{Catalog, Ecosystem, agree, latest_inputs, long_requirement, noise, owned, space};

/// Maven's range comparator is private; a pin, a floor and a ceiling on a plain `b` show it.
pub(crate) fn range_compare(a: &str, b: &str) -> Value {
    let satisfies = |requirement: String| deps_maven::range::satisfies(a, &requirement);
    let pin = satisfies(format!("[{b}]"));
    let floor = satisfies(format!("[{b},)"));
    let ceiling = satisfies(format!("(,{b}]"));
    match (pin, floor, ceiling) {
        (true, true, true) => json!("eq"),
        (false, true, false) => json!("gt"),
        (false, false, true) => json!("lt"),
        _ => json!({ "pin": pin, "floor": floor, "ceiling": ceiling }),
    }
}

/// Qualifiers the three orderings treat specially.
const QUALIFIERS: &[&str] = &[
    "alpha",
    "beta",
    "milestone",
    "rc",
    "cr",
    "SNAPSHOT",
    "sp",
    "ga",
    "final",
    "release",
    "a",
    "b",
    "m",
    "pre",
    "preview",
    "x",
    "RC",
    "Alpha",
    "latest",
];

/// Releases for `latest_satisfying`: none of them is listed as a pre-release in the
/// stable-only mode.
const RELEASES: &[&str] = &[
    "0.9", "1.0", "1.0.0", "1.1", "1.2.0", "1.2.3", "1.10.0", "2.0", "2.1.0", "10.0",
];

/// Pre-releases for `latest_satisfying`.
const PRERELEASES: &[&str] = &[
    "1.0.0-alpha",
    "1.1-rc1",
    "1.2.0-beta.1",
    "1.2.3-rc.2",
    "2.0-SNAPSHOT",
    "2.1.0-preview",
    "3.0.0-rc.1",
    "1.0.0.pre1",
];

/// One version segment.
fn segment() -> impl Strategy<Value = String> {
    prop_oneof![
        8 => (0u64..25).prop_map(|n| n.to_string()),
        2 => Just("0".to_owned()),
        1 => "0[0-9]{1,2}",
        4 => select(QUALIFIERS).prop_map(str::to_owned),
        1 => select(&["18446744073709551615", "18446744073709551616", "99999999999999999999999"][..])
            .prop_map(str::to_owned),
        1 => "[a-zA-Z]{1,3}[0-9]{0,2}",
    ]
}

fn separator() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        8 => Just("."),
        4 => Just("-"),
        1 => Just(""),
        1 => Just("+"),
        1 => Just("_"),
        1 => Just(".."),
    ]
}

/// Segments appended to a version, to reach padding and pre-release cases.
fn suffix() -> impl Strategy<Value = String> {
    prop::collection::vec((separator(), segment()), 0..3).prop_map(append)
}

/// `parts` joined, each after its separator.
fn append(parts: Vec<(&str, String)>) -> String {
    parts
        .into_iter()
        .flat_map(|(separator, segment)| [separator.to_owned(), segment])
        .collect()
}

fn structured_version() -> impl Strategy<Value = String> {
    (
        prop_oneof![8 => Just(""), 1 => Just("v")],
        prop_oneof![6 => (0u64..4).prop_map(|n| n.to_string()), 1 => segment()],
        prop::collection::vec((separator(), segment()), 0..5),
    )
        .prop_map(|(prefix, first, rest)| format!("{prefix}{first}{}", append(rest)))
}

fn version_text() -> impl Strategy<Value = String> {
    prop_oneof![
        10 => structured_version(),
        2 => noise(0..12),
        1 => structured_version().prop_map(|version| format!(" {version}\t")),
    ]
}

/// A version in the shape every ecosystem accepts in a requirement.
fn release_like() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(0u64..4, 1..4),
        prop::option::weighted(0.3, select(&["-alpha", "-beta.1", "-rc1", ".pre"][..])),
    )
        .prop_map(|(parts, qualifier)| {
            let release: Vec<String> = parts.iter().map(u64::to_string).collect();
            format!("{}{}", release.join("."), qualifier.unwrap_or_default())
        })
}

/// A version, one that extends it, and an unrelated one, so that comparisons often tie.
fn related_versions() -> impl Strategy<Value = Vec<String>> {
    let base = || prop_oneof![3 => version_text(), 2 => release_like()];
    (base(), suffix(), base(), suffix()).prop_map(|(first, extension, other, second_extension)| {
        vec![
            format!("{first}{extension}"),
            format!("{first}{second_extension}"),
            first,
            other,
        ]
    })
}

fn version_pair() -> impl Strategy<Value = (String, String)> {
    related_versions().prop_flat_map(|pool| (select(pool.clone()), select(pool)))
}

/// One bracket interval whose bounds come from `bounds`.
fn interval(bounds: Vec<String>) -> impl Strategy<Value = String> {
    let bound = prop_oneof![5 => select(bounds), 2 => Just(String::new())];
    (
        select(&['[', '('][..]),
        bound.clone(),
        prop::option::weighted(0.8, bound),
        select(&[']', ')'][..]),
        space(),
    )
        .prop_map(|(open, lower, upper, close, space)| match upper {
            Some(upper) => format!("{open}{space}{lower}{space},{space}{upper}{space}{close}"),
            None => format!("{open}{space}{lower}{space}{close}"),
        })
}

fn union(bounds: Vec<String>) -> impl Strategy<Value = String> {
    (prop::collection::vec(interval(bounds), 1..4), space()).prop_map(|(intervals, space)| {
        format!(
            "{space}{}{space}",
            intervals.join(&format!("{space},{space}"))
        )
    })
}

fn float_pattern() -> impl Strategy<Value = String> {
    let number = (0u64..3).prop_map(|n| n.to_string());
    let numeric = prop::collection::vec(number, 0..5).prop_map(|parts| parts.join("."));
    let tail = prop_oneof![
        4 => Just(".*"),
        3 => Just("*"),
        2 => Just("-*"),
        2 => Just(".*-*"),
        1 => Just("*-*"),
        1 => Just("-rc.*"),
        1 => Just("-Beta*"),
        1 => Just(".*-rc.*"),
        1 => Just("-*+build"),
        1 => Just(".**"),
    ];
    prop_oneof![
        8 => (numeric, tail, space()).prop_map(|(numeric, tail, space)| {
            format!("{space}{numeric}{tail}{space}")
        }),
        1 => Just("*".to_owned()),
        1 => Just("*-*".to_owned()),
        1 => noise(1..10),
    ]
}

/// One `Gem::Requirement` constraint on a version from `bounds`.
fn constraint(bounds: Vec<String>) -> impl Strategy<Value = String> {
    (
        select(
            &[
                "", "=", "!=", ">", "<", ">=", "<=", "~>", "~>", "==", "=>", "^",
            ][..],
        ),
        space(),
        select(bounds),
        space(),
    )
        .prop_map(|(operator, gap, bound, end)| format!("{operator}{gap}{bound}{end}"))
}

fn constraints(bounds: Vec<String>) -> impl Strategy<Value = String> {
    (
        prop::collection::vec(constraint(bounds), 1..4),
        select(&[",", ", ", " , ", ",,"][..]),
    )
        .prop_map(|(constraints, comma)| constraints.join(comma))
}

/// A requirement of `ecosystem` over `bounds`, or text that only resembles one.
fn requirement_text(ecosystem: Ecosystem, bounds: Vec<String>) -> BoxedStrategy<String> {
    match ecosystem {
        Ecosystem::Maven => prop_oneof![
            4 => select(bounds.clone()),
            8 => union(bounds),
            2 => noise(0..14),
            1 => long_requirement(),
        ]
        .boxed(),
        Ecosystem::NuGet => prop_oneof![
            4 => select(bounds.clone()),
            4 => float_pattern(),
            7 => union(bounds),
            1 => (0u64..30).prop_map(|major| format!("{major}*")),
            2 => noise(0..14),
            1 => long_requirement(),
        ]
        .boxed(),
        Ecosystem::RubyGems => prop_oneof![
            10 => constraints(bounds),
            2 => noise(0..14),
            1 => long_requirement(),
        ]
        .boxed(),
        Ecosystem::Composer
        | Ecosystem::Go
        | Ecosystem::Gradle
        | Ecosystem::Dart
        | Ecosystem::Swift
        | Ecosystem::Pep440 => panic!("{} is not a Phase 1 ecosystem", ecosystem.name()),
    }
}

fn requirement_input(ecosystem: Ecosystem) -> impl Strategy<Value = Value> {
    related_versions().prop_flat_map(move |pool| {
        (requirement_text(ecosystem, pool.clone()), select(pool)).prop_map(
            move |(requirement, version)| {
                json!({
                    "ecosystem": ecosystem.name(),
                    "requirement": requirement,
                    "version": version,
                })
            },
        )
    })
}

/// A requirement over `bounds` for `latest_satisfying`.
fn listed_requirement(ecosystem: Ecosystem, bounds: Vec<String>) -> BoxedStrategy<String> {
    match ecosystem {
        Ecosystem::NuGet => prop_oneof![
            3 => select(bounds.clone()),
            3 => union(bounds),
            2 => select(&["*", "1.*", "1.2.*", "2.*", "1*"][..]).prop_map(str::to_owned),
        ]
        .boxed(),
        Ecosystem::RubyGems => constraints(bounds).boxed(),
        Ecosystem::Maven => prop_oneof![select(bounds.clone()), union(bounds)].boxed(),
        Ecosystem::Composer
        | Ecosystem::Go
        | Ecosystem::Gradle
        | Ecosystem::Dart
        | Ecosystem::Swift
        | Ecosystem::Pep440 => panic!("{} is not a Phase 1 ecosystem", ecosystem.name()),
    }
}

/// Floating patterns included, for the mode that admits pre-releases.
fn any_listed_requirement(ecosystem: Ecosystem, bounds: Vec<String>) -> BoxedStrategy<String> {
    let listed = listed_requirement(ecosystem, bounds);
    match ecosystem {
        Ecosystem::NuGet => prop_oneof![4 => listed, 1 => float_pattern()].boxed(),
        Ecosystem::Maven | Ecosystem::RubyGems => listed,
        Ecosystem::Composer
        | Ecosystem::Go
        | Ecosystem::Gradle
        | Ecosystem::Dart
        | Ecosystem::Swift
        | Ecosystem::Pep440 => panic!("{} is not a Phase 1 ecosystem", ecosystem.name()),
    }
}

/// A strict tag component or numeric identifier.
fn tag_number() -> impl Strategy<Value = String> {
    prop_oneof![
        8 => (0u64..12).prop_map(|n| n.to_string()),
        1 => Just(u64::MAX.to_string()),
    ]
}

fn tag_identifier() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => tag_number(),
        3 => select(&["alpha", "beta", "rc", "Rc", "pre", "-", "a-b", "0a"][..])
            .prop_map(str::to_owned),
        2 => (tag_number(), tag_number()).prop_map(|(n, m)| format!("{n}-{m}")),
        1 => Just("99999999999999999999".to_owned()),
        1 => "[0-9A-Za-z-]{1,5}".prop_filter("no leading zero in a number", |id| {
            !(id.len() > 1 && id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit()))
        }),
    ]
}

/// A strict `vX.Y.Z[-pre]` tag; the few shapes it shares its core with make ties likely.
fn strict_tag() -> impl Strategy<Value = String> {
    (
        prop_oneof![4 => Just("v"), 2 => Just(""), 1 => Just("V")],
        prop_oneof![6 => Just("1.2.3".to_owned()), 4 => (tag_number(), tag_number(), tag_number())
            .prop_map(|(major, minor, patch)| format!("{major}.{minor}.{patch}"))],
        prop::option::weighted(0.7, prop::collection::vec(tag_identifier(), 1..4)),
    )
        .prop_map(|(prefix, core, pre)| match pre {
            Some(pre) => format!("{prefix}{core}-{}", pre.join(".")),
            None => format!("{prefix}{core}"),
        })
}

const ALL: [Ecosystem; 3] = [Ecosystem::Maven, Ecosystem::NuGet, Ecosystem::RubyGems];

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn compare_agrees_with_the_model() {
    agree(
        "compare",
        (select(&ALL[..]), version_pair()).prop_map(
            |(ecosystem, (a, b))| json!({ "ecosystem": ecosystem.name(), "a": a, "b": b }),
        ),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn try_compare_agrees_with_the_model() {
    agree(
        "try_compare",
        (
            select(&[Ecosystem::Maven, Ecosystem::NuGet][..]),
            version_pair(),
        )
            .prop_map(
                |(ecosystem, (a, b))| json!({ "ecosystem": ecosystem.name(), "a": a, "b": b }),
            ),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn range_compare_agrees_with_the_model() {
    let plain = "[0-9a-zA-Z.-]{1,10}";
    let pair = prop_oneof![
        3 => (version_pair()).prop_filter("plain bound", |(_, b)| {
            !b.is_empty() && b.bytes().all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
        }),
        1 => (version_text(), plain),
    ];
    agree(
        "range_compare",
        pair.prop_map(|(a, b)| json!({ "a": a, "b": b })),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn tag_compare_agrees_with_the_model() {
    agree(
        "tag_compare",
        (strict_tag(), strict_tag()).prop_map(|(a, b)| json!({ "a": a, "b": b })),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn maven_requirement_agrees_with_the_model() {
    agree("requirement", requirement_input(Ecosystem::Maven));
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn nuget_requirement_agrees_with_the_model() {
    agree("requirement", requirement_input(Ecosystem::NuGet));
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn rubygems_requirement_agrees_with_the_model() {
    agree("requirement", requirement_input(Ecosystem::RubyGems));
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn explicitly_excluded_agrees_with_the_model() {
    let input = related_versions().prop_flat_map(|pool| {
        (
            prop_oneof![
                6 => constraints(pool.clone()),
                2 => noise(0..16),
                1 => long_requirement(),
            ],
            select(pool),
        )
    });
    agree(
        "explicitly_excluded",
        input.prop_map(|(requirement, version)| {
            json!({ "ecosystem": "rubygems", "requirement": requirement, "version": version })
        }),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn latest_satisfying_agrees_with_the_model() {
    let catalog = Catalog {
        releases: RELEASES,
        prereleases: PRERELEASES,
    };
    agree(
        "latest_satisfying",
        select(&ALL[..]).prop_flat_map(move |ecosystem| {
            latest_inputs(
                ecosystem,
                catalog,
                listed_requirement(ecosystem, owned(RELEASES)),
                any_listed_requirement(ecosystem, catalog.all()),
            )
        }),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn resolve_float_agrees_with_the_model() {
    let listed = prop_oneof![
        4 => (0u64..3, 0u64..3, 0u64..3).prop_map(|(a, b, c)| format!("{a}.{b}.{c}")),
        3 => (0u64..3, 0u64..3, select(&["alpha", "Beta", "rc.1", "rc.2", "0"][..]))
            .prop_map(|(a, b, label)| format!("{a}.{b}.0-{label}")),
        2 => version_text(),
    ];
    agree(
        "resolve_float",
        (prop::collection::vec(listed, 0..8), float_pattern())
            .prop_map(|(versions, pattern)| json!({ "versions": versions, "pattern": pattern })),
    );
}
