//! Differential tests: the Maven, NuGet, RubyGems and tag ordering code against the Lean model.
//!
//! The Lean oracle (`formal/.lake/build/bin/oracle`, built by `lake build` in `formal/`) reads
//! one JSON request per line and answers `{"ok": <output>}` or `{"error": "<message>"}`; the
//! protocol is described in `formal/Oracle.lean`. The tests are ignored by default, so
//! `cargo test` needs no Lean toolchain; `mise run formal:diff` and the `formal-diff` CI job run
//! them with `--ignored`, `FORMAL_ORACLE` and `PROPTEST_CASES`.
//!
//! The model lowercases ASCII only (`formal/Deps/Model/NuGet.lean`), so the generators hold no
//! non-ASCII upper-case letters.

#![expect(
    clippy::expect_used,
    reason = "a test harness: a broken oracle or a malformed input must fail the test"
)]

use std::cell::RefCell;
use std::cmp::Ordering;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use deps_bundler::BundlerFormatter;
use deps_core::lsp_helpers::{
    EcosystemFormatter, LatestSatisfying, PackageVersions, RequirementGate, compare_tags,
    latest_satisfying,
};
use deps_core::{ConcreteVersion, RemovalStatus, VersionReq};
use deps_maven::MavenFormatter;
use deps_nuget::NuGetFormatter;
use proptest::prelude::*;
use proptest::sample::{select, subsequence};
use proptest::test_runner::{Config, TestRunner};
use serde_json::{Value, json};

/// Inputs on which Rust and the model once disagreed: `(op, JSON input)`, kept forever.
const REGRESSIONS: &[(&str, &str)] = &[];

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

/// Characters for free-form text, including whitespace and non-ASCII that is not upper-case.
const NOISE: &[char] = &[
    '0', '1', '2', '9', 'a', 'b', 'r', 'v', 'x', 'S', '.', '.', '.', '-', '-', '+', '_', '*', ',',
    ' ', '\t', '\u{a0}', '[', ']', '(', ')', '<', '>', '=', '~', '!', '^', '$', '{', '}', '%', '@',
    '|', 'é', '·', '٣',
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

/// An ecosystem the oracle models.
#[derive(Debug, Clone, Copy)]
enum Ecosystem {
    Maven,
    NuGet,
    RubyGems,
}

impl Ecosystem {
    const fn name(self) -> &'static str {
        match self {
            Self::Maven => "maven",
            Self::NuGet => "nuget",
            Self::RubyGems => "rubygems",
        }
    }

    fn of(input: &Value) -> Self {
        match field(input, "ecosystem") {
            "maven" => Self::Maven,
            "nuget" => Self::NuGet,
            "rubygems" => Self::RubyGems,
            other => panic!("unknown ecosystem {other}"),
        }
    }

    fn formatter(self) -> &'static dyn EcosystemFormatter {
        match self {
            Self::Maven => &MavenFormatter,
            Self::NuGet => &NuGetFormatter,
            Self::RubyGems => &BundlerFormatter,
        }
    }

    fn compare(self, a: &str, b: &str) -> Ordering {
        match self {
            Self::Maven => deps_maven::version::compare_versions(a, b),
            Self::NuGet => deps_nuget::version::compare_versions(a, b),
            Self::RubyGems => deps_bundler::version::compare_versions(a, b),
        }
    }

    fn try_compare(self, a: &str, b: &str) -> Option<Ordering> {
        match self {
            Self::Maven => deps_maven::version::try_compare_versions(a, b),
            Self::NuGet => deps_nuget::version::try_compare_versions(a, b),
            Self::RubyGems => panic!("RubyGems has no try_compare_versions"),
        }
    }
}

/// A running oracle process, killed when dropped.
struct Oracle {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn spawn() -> Self {
        let path = std::env::var_os("FORMAL_ORACLE").map_or_else(
            || {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../formal/.lake/build/bin/oracle")
            },
            PathBuf::from,
        );
        let mut child = Command::new(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| {
                panic!(
                    "cannot start the Lean oracle at {}: {err}; run `lake build` in formal/",
                    path.display()
                )
            });
        let stdin = child.stdin.take().expect("oracle stdin is piped");
        let stdout = BufReader::new(child.stdout.take().expect("oracle stdout is piped"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    /// Runs `op` on the model; an oracle error fails the test.
    fn call(&mut self, op: &str, input: &Value) -> Value {
        let request = json!({ "op": op, "input": input });
        writeln!(self.stdin, "{request}").expect("write to the oracle");
        self.stdin.flush().expect("flush the oracle's stdin");
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .expect("read from the oracle");
        let mut reply: Value = serde_json::from_str(&line).expect("the oracle replies with JSON");
        match reply.get_mut("ok") {
            Some(output) => output.take(),
            None => panic!("oracle rejected {request}: {reply}"),
        }
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn field<'a>(input: &'a Value, key: &str) -> &'a str {
    input[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not a string in {input}"))
}

fn strings<'a>(input: &'a Value, key: &str) -> Vec<&'a str> {
    input[key].as_array().map_or_else(Vec::new, |values| {
        values
            .iter()
            .map(|value| value.as_str().expect("list of strings"))
            .collect()
    })
}

fn versions(input: &Value, key: &str) -> Vec<ConcreteVersion> {
    strings(input, key)
        .into_iter()
        .map(ConcreteVersion::new)
        .collect()
}

fn ordering_json(ordering: Ordering) -> Value {
    json!(match ordering {
        Ordering::Less => "lt",
        Ordering::Equal => "eq",
        Ordering::Greater => "gt",
    })
}

/// Maven's range comparator is private; a pin, a floor and a ceiling on a plain `b` show it.
fn range_compare(a: &str, b: &str) -> Value {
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

fn requirement_answers(input: &Value) -> Value {
    let formatter = Ecosystem::of(input).formatter();
    let text = field(input, "requirement");
    if formatter.recognise_requirement(text).is_none() {
        return json!({ "recognised": false });
    }
    let requirement = VersionReq::new(text);
    let version = ConcreteVersion::new(field(input, "version"));
    json!({
        "recognised": true,
        "satisfies": formatter.version_satisfies_requirement(&version, &requirement),
        "matches": formatter
            .compile_requirement(&requirement)
            .and_then(|matcher| matcher.matches(&version)),
        "resolves": formatter.requirement_already_resolves_to(&requirement, &version),
        "upToDate": formatter.is_requirement_up_to_date(&requirement, &version),
    })
}

fn latest_answer(input: &Value) -> Value {
    let formatter = Ecosystem::of(input).formatter();
    let yanked: Vec<_> = versions(input, "yanked")
        .into_iter()
        .map(|version| (version, RemovalStatus::Yanked))
        .chain(
            versions(input, "deprecated")
                .into_iter()
                .map(|version| (version, RemovalStatus::AdvisoryDeprecated)),
        )
        .collect();
    let listed = PackageVersions::new(
        ConcreteVersion::new(field(input, "latest")),
        versions(input, "available").into(),
    )
    .with_yanked(yanked.into())
    .with_prereleases(versions(input, "prereleases").into());
    let in_use = input["inUse"].as_str().map(ConcreteVersion::new);
    let requirement = VersionReq::new(field(input, "requirement"));
    match latest_satisfying(formatter, &requirement, &listed, in_use.as_ref()) {
        LatestSatisfying::Listed(version) => json!({ "listed": version.as_str() }),
        LatestSatisfying::NoneListed => json!("none_listed"),
        LatestSatisfying::Unmodellable => json!("unmodellable"),
    }
}

/// Runs `op` on the Rust implementation, with the oracle's JSON input and output shapes.
fn rust(op: &str, input: &Value) -> Value {
    match op {
        "compare" => {
            ordering_json(Ecosystem::of(input).compare(field(input, "a"), field(input, "b")))
        }
        "try_compare" => Ecosystem::of(input)
            .try_compare(field(input, "a"), field(input, "b"))
            .map_or(Value::Null, ordering_json),
        "range_compare" => range_compare(field(input, "a"), field(input, "b")),
        "tag_compare" => {
            compare_tags(field(input, "a"), field(input, "b")).map_or(Value::Null, ordering_json)
        }
        "requirement" => requirement_answers(input),
        "explicitly_excluded" => json!(
            deps_bundler::version::version_explicitly_excluded_by_requirement(
                field(input, "version"),
                field(input, "requirement"),
            )
        ),
        "latest_satisfying" => latest_answer(input),
        "resolve_float" => json!(deps_nuget::version::resolve_float(
            &strings(input, "versions"),
            field(input, "pattern"),
        )),
        _ => panic!("no Rust counterpart for op {op}"),
    }
}

/// Fails with the shrunk counterexample when Rust and the model disagree on a generated input.
fn agree(op: &str, inputs: impl Strategy<Value = Value>) {
    let oracle = RefCell::new(Oracle::spawn());
    let mut runner = TestRunner::new(Config {
        failure_persistence: None,
        max_global_rejects: 1 << 20,
        ..Config::default()
    });
    let result = runner.run(&inputs, |input| {
        let expected = oracle.borrow_mut().call(op, &input);
        prop_assert_eq!(rust(op, &input), expected, "op {} on input {}", op, input);
        Ok(())
    });
    if let Err(failure) = result {
        panic!("{op}: Rust and the Lean model disagree: {failure}");
    }
}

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

fn noise(length: std::ops::Range<usize>) -> impl Strategy<Value = String> {
    prop::collection::vec(select(NOISE), length).prop_map(String::from_iter)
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

fn space() -> impl Strategy<Value = &'static str> {
    prop_oneof![8 => Just(""), 2 => Just(" "), 1 => Just("\t "), 1 => Just("\u{a0}")]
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

/// Text near the requirement length cap.
fn long_requirement() -> impl Strategy<Value = String> {
    (245usize..265, select(&["1.", "[1.", "> 1."][..]))
        .prop_map(|(length, head)| format!("{head}{}", "0".repeat(length)))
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

fn owned(versions: &[&str]) -> Vec<String> {
    versions.iter().map(|&version| version.to_owned()).collect()
}

/// A recognised requirement over `bounds` for `latest_satisfying`.
fn listed_requirement(ecosystem: Ecosystem, bounds: Vec<String>) -> impl Strategy<Value = String> {
    let shaped = match ecosystem {
        Ecosystem::Maven => prop_oneof![select(bounds.clone()), union(bounds)].boxed(),
        Ecosystem::NuGet => prop_oneof![
            3 => select(bounds.clone()),
            3 => union(bounds),
            2 => select(&["*", "1.*", "1.2.*", "2.*", "1*"][..]).prop_map(str::to_owned),
        ]
        .boxed(),
        Ecosystem::RubyGems => constraints(bounds).boxed(),
    };
    shaped.prop_filter("recognised", move |requirement| {
        ecosystem
            .formatter()
            .recognise_requirement(requirement)
            .is_some()
    })
}

/// Listed versions, newest-first order not assumed, with a non-empty yanked subset.
fn listing() -> impl Strategy<Value = (Vec<String>, Vec<String>, Vec<String>)> {
    let all: Vec<String> = owned(RELEASES)
        .into_iter()
        .chain(owned(PRERELEASES))
        .collect();
    subsequence(all, 2..9)
        .prop_shuffle()
        .prop_flat_map(|available| {
            let count = available.len();
            (
                Just(available.clone()),
                subsequence(available.clone(), 1..=count.min(3)),
                subsequence(available, 0..=1),
            )
        })
}

fn latest_from(pool: Vec<String>) -> impl Strategy<Value = String> {
    prop_oneof![8 => select(pool), 1 => select(owned(RELEASES))]
}

/// Stable-only selection: a release-only requirement, no in-use version and a stable `latest`.
fn stable_only_input(ecosystem: Ecosystem) -> impl Strategy<Value = Value> {
    let releases = owned(RELEASES);
    (
        listing(),
        listed_requirement(ecosystem, releases.clone()),
        subsequence(owned(PRERELEASES), 1..=PRERELEASES.len()),
    )
        .prop_flat_map(
            move |((available, yanked, deprecated), requirement, prereleases)| {
                let stable: Vec<String> = available
                    .iter()
                    .filter(|version| !PRERELEASES.contains(&version.as_str()))
                    .cloned()
                    .collect();
                let latest = if stable.is_empty() {
                    select(releases.clone()).boxed()
                } else {
                    latest_from(stable).boxed()
                };
                latest.prop_map(move |latest| {
                    json!({
                        "ecosystem": ecosystem.name(),
                        "requirement": requirement,
                        "available": available,
                        "latest": latest,
                        "yanked": yanked,
                        "deprecated": deprecated,
                        "prereleases": prereleases,
                        "stableOnly": true,
                    })
                })
            },
        )
}

/// A recognised requirement in any shape, floating patterns included, for the mode that admits
/// pre-releases whatever the requirement says.
fn any_listed_requirement(ecosystem: Ecosystem, bounds: Vec<String>) -> BoxedStrategy<String> {
    let listed = listed_requirement(ecosystem, bounds);
    match ecosystem {
        Ecosystem::NuGet => {
            let floating = float_pattern().prop_filter("recognised", move |requirement| {
                ecosystem
                    .formatter()
                    .recognise_requirement(requirement)
                    .is_some()
            });
            prop_oneof![4 => listed, 1 => floating].boxed()
        }
        Ecosystem::Maven | Ecosystem::RubyGems => listed.boxed(),
    }
}

/// Pre-releases admitted: the in-use version is listed as a pre-release.
fn prerelease_line_input(ecosystem: Ecosystem) -> impl Strategy<Value = Value> {
    let all: Vec<String> = owned(RELEASES)
        .into_iter()
        .chain(owned(PRERELEASES))
        .collect();
    let classified = subsequence(all.clone(), 1..=6);
    (
        listing(),
        any_listed_requirement(ecosystem, all),
        classified,
    )
        .prop_flat_map(
            move |((available, yanked, deprecated), requirement, prereleases)| {
                (latest_from(available.clone()), select(prereleases.clone())).prop_map(
                    move |(latest, in_use)| {
                        json!({
                            "ecosystem": ecosystem.name(),
                            "requirement": requirement,
                            "available": available,
                            "latest": latest,
                            "yanked": yanked,
                            "deprecated": deprecated,
                            "prereleases": prereleases,
                            "inUse": in_use,
                            "stableOnly": false,
                        })
                    },
                )
            },
        )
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
        input.prop_map(
            |(requirement, version)| json!({ "requirement": requirement, "version": version }),
        ),
    );
}

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn latest_satisfying_agrees_with_the_model() {
    agree(
        "latest_satisfying",
        select(&ALL[..]).prop_flat_map(|ecosystem| {
            prop_oneof![
                stable_only_input(ecosystem),
                prerelease_line_input(ecosystem),
            ]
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

#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn regressions_agree_with_the_model() {
    let mut oracle = Oracle::spawn();
    for (op, input) in REGRESSIONS {
        let input: Value = serde_json::from_str(input).expect("regression input is JSON");
        assert_eq!(
            rust(op, &input),
            oracle.call(op, &input),
            "op {op} on input {input}"
        );
    }
}
