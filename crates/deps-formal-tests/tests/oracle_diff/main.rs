//! Differential tests: the version-order and requirement code against the Lean model (specs 111, 112).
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

mod composer;
mod dart;
mod go;
mod gradle;
mod pep440;
mod phase1;
mod swift;

use std::cell::RefCell;
use std::cmp::Ordering;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::LazyLock;

use deps_bundler::BundlerFormatter;
use deps_composer::ComposerFormatter;
use deps_core::lsp_helpers::{
    BoundedVersionReq, EcosystemFormatter, LatestSatisfying, PackageVersions, RequirementGate,
    compare_tags, latest_satisfying,
};
use deps_core::{ConcreteVersion, RemovalStatus, VersionReq};
use deps_dart::DartFormatter;
use deps_go::GoFormatter;
use deps_gradle::GradleFormatter;
use deps_maven::MavenFormatter;
use deps_nuget::NuGetFormatter;
use deps_pypi::PypiFormatter;
use deps_swift::SwiftFormatter;
use proptest::prelude::*;
use proptest::sample::{select, subsequence};
use proptest::test_runner::{Config, TestRunner};
use serde_json::{Value, json};

/// Regressions of the shared heuristic are listed with the ecosystem that shows them.
const REGRESSIONS: &[&[(&str, &str)]] = &[
    composer::REGRESSIONS,
    go::REGRESSIONS,
    gradle::REGRESSIONS,
    dart::REGRESSIONS,
    swift::REGRESSIONS,
    pep440::REGRESSIONS,
];

static SWIFT: LazyLock<SwiftFormatter> = LazyLock::new(SwiftFormatter::default);

/// An ecosystem the oracle models.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Ecosystem {
    Maven,
    NuGet,
    RubyGems,
    Composer,
    Go,
    Gradle,
    Dart,
    Swift,
    Pep440,
}

impl Ecosystem {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Maven => "maven",
            Self::NuGet => "nuget",
            Self::RubyGems => "rubygems",
            Self::Composer => "composer",
            Self::Go => "go",
            Self::Gradle => "gradle",
            Self::Dart => "dart",
            Self::Swift => "swift",
            Self::Pep440 => "pep440",
        }
    }

    fn of(input: &Value) -> Self {
        match field(input, "ecosystem") {
            "maven" => Self::Maven,
            "nuget" => Self::NuGet,
            "rubygems" => Self::RubyGems,
            "composer" => Self::Composer,
            "go" => Self::Go,
            "gradle" => Self::Gradle,
            "dart" => Self::Dart,
            "swift" => Self::Swift,
            "pep440" => Self::Pep440,
            other => panic!("unknown ecosystem {other}"),
        }
    }

    pub(crate) fn formatter(self) -> &'static dyn EcosystemFormatter {
        match self {
            Self::Maven => &MavenFormatter,
            Self::NuGet => &NuGetFormatter,
            Self::RubyGems => &BundlerFormatter,
            Self::Composer => &ComposerFormatter,
            Self::Go => &GoFormatter,
            Self::Gradle => &GradleFormatter,
            Self::Dart => &DartFormatter,
            Self::Swift => &*SWIFT,
            Self::Pep440 => &PypiFormatter,
        }
    }

    fn compare(self, a: &str, b: &str) -> Value {
        ordering_json(match self {
            Self::Maven => deps_maven::version::compare_versions(a, b),
            Self::NuGet => deps_nuget::version::compare_versions(a, b),
            Self::RubyGems => deps_bundler::version::compare_versions(a, b),
            Self::Go => deps_go::version::compare_versions(a, b),
            Self::Dart => deps_dart::version::compare_versions(a, b),
            Self::Composer => return composer::compare(a, b),
            Self::Gradle | Self::Swift | Self::Pep440 => {
                panic!("{} has no total compare_versions", self.name())
            }
        })
    }

    fn try_compare(self, a: &str, b: &str) -> Value {
        let ordering = match self {
            Self::Maven => deps_maven::version::try_compare_versions(a, b),
            Self::NuGet => deps_nuget::version::try_compare_versions(a, b),
            Self::Go => deps_go::version::try_compare_versions(a, b),
            Self::Gradle => deps_gradle::version::try_compare_versions(a, b),
            Self::Swift => swift::try_compare(a, b),
            Self::Pep440 => pep440::try_compare(a, b),
            Self::RubyGems | Self::Composer | Self::Dart => {
                panic!("{} has no try_compare_versions", self.name())
            }
        };
        ordering.map_or(Value::Null, ordering_json)
    }

    fn explicitly_excluded(self, version: &str, requirement: &str) -> bool {
        match self {
            Self::RubyGems => deps_bundler::version::version_explicitly_excluded_by_requirement(
                version,
                requirement,
            ),
            Self::Composer | Self::Pep440 => self
                .formatter()
                .compile_requirement(&VersionReq::new(requirement))
                .is_some_and(|matcher| matcher.explicitly_excludes(&ConcreteVersion::new(version))),
            Self::Maven | Self::NuGet | Self::Go | Self::Gradle | Self::Dart | Self::Swift => {
                panic!("{} has no explicit exclusion", self.name())
            }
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

pub(crate) fn field<'a>(input: &'a Value, key: &str) -> &'a str {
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

pub(crate) fn ordering_json(ordering: Ordering) -> Value {
    json!(match ordering {
        Ordering::Less => "lt",
        Ordering::Equal => "eq",
        Ordering::Greater => "gt",
    })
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
        "compare" => Ecosystem::of(input).compare(field(input, "a"), field(input, "b")),
        "try_compare" => Ecosystem::of(input).try_compare(field(input, "a"), field(input, "b")),
        "range_compare" => phase1::range_compare(field(input, "a"), field(input, "b")),
        "tag_compare" => {
            compare_tags(field(input, "a"), field(input, "b")).map_or(Value::Null, ordering_json)
        }
        "requirement" => requirement_answers(input),
        "explicitly_excluded" => json!(
            Ecosystem::of(input)
                .explicitly_excluded(field(input, "version"), field(input, "requirement"))
        ),
        "latest_satisfying" => latest_answer(input),
        "swift_bound" => swift::bound(input),
        "resolve_float" => json!(deps_nuget::version::resolve_float(
            &strings(input, "versions"),
            field(input, "pattern"),
        )),
        _ => panic!("no Rust counterpart for op {op}"),
    }
}

/// Fails with the shrunk counterexample when Rust and the model disagree on a generated input.
pub(crate) fn agree(op: &str, inputs: impl Strategy<Value = Value>) {
    let oracle = RefCell::new(Oracle::spawn());
    let mut runner = TestRunner::new(Config {
        failure_persistence: None,
        max_global_rejects: 1 << 20,
        max_local_rejects: 1 << 22,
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

pub(crate) fn space() -> impl Strategy<Value = &'static str> {
    prop_oneof![8 => Just(""), 2 => Just(" "), 1 => Just("\t "), 1 => Just("\u{a0}")]
}

/// Characters for free-form text, including whitespace and non-ASCII that is not upper-case.
const NOISE: &[char] = &[
    '0', '1', '2', '9', 'a', 'b', 'r', 'v', 'x', 'S', '.', '.', '.', '-', '-', '+', '_', '*', ',',
    ' ', '\t', '\u{a0}', '[', ']', '(', ')', '<', '>', '=', '~', '!', '^', '$', '{', '}', '%', '@',
    '|', 'é', '·', '٣',
];

pub(crate) fn noise(length: std::ops::Range<usize>) -> impl Strategy<Value = String> {
    prop::collection::vec(select(NOISE), length).prop_map(String::from_iter)
}

/// Text near the requirement length cap.
pub(crate) fn long_requirement() -> impl Strategy<Value = String> {
    (245usize..265, select(&["1.", "[1.", "> 1."][..]))
        .prop_map(|(length, head)| format!("{head}{}", "0".repeat(length)))
}

/// A base version, two that extend it, and an unrelated one, so that comparisons often tie.
pub(crate) fn version_pool(
    base: BoxedStrategy<String>,
    extension: BoxedStrategy<String>,
) -> impl Strategy<Value = Vec<String>> {
    (base.clone(), extension.clone(), base, extension).prop_map(|(first, one, other, two)| {
        vec![
            format!("{first}{one}"),
            format!("{first}{two}"),
            first,
            other,
        ]
    })
}

/// `compare` or `try_compare` inputs over one pool.
pub(crate) fn pair_input(
    ecosystem: Ecosystem,
    pool: impl Strategy<Value = Vec<String>>,
) -> impl Strategy<Value = Value> {
    pool.prop_flat_map(|pool| (select(pool.clone()), select(pool)))
        .prop_map(move |(a, b)| json!({ "ecosystem": ecosystem.name(), "a": a, "b": b }))
}

/// `requirement` inputs: the requirement is built over the pool the version is drawn from.
pub(crate) fn requirement_input(
    ecosystem: Ecosystem,
    pool: impl Strategy<Value = Vec<String>>,
    requirement: fn(Vec<String>) -> BoxedStrategy<String>,
) -> impl Strategy<Value = Value> {
    pool.prop_flat_map(move |pool| (requirement(pool.clone()), select(pool)))
        .prop_map(move |(requirement, version)| {
            json!({
                "ecosystem": ecosystem.name(),
                "requirement": requirement,
                "version": version,
            })
        })
}

/// The `^` shapes the shared up-to-date heuristic reads.
pub(crate) fn caret(bounds: Vec<String>) -> impl Strategy<Value = String> {
    (
        select(bounds.clone()),
        select(bounds),
        select(&["", "", "", ".x", ".*", ".X"][..]),
        select(&[" ", ", ", " || ", "|", ",", " >= "][..]),
        0..6u8,
    )
        .prop_map(|(first, second, wildcard, joint, shape)| match shape {
            0..=2 => format!("^{first}{wildcard}"),
            3 => format!("^ {first}{wildcard}"),
            4 => format!("^{first}{joint}^{second}"),
            _ => format!("{first}{joint}^{second}{wildcard}"),
        })
}

/// A numeric component, the `u64` limits and a signed spelling included.
pub(crate) fn number() -> impl Strategy<Value = String> {
    prop_oneof![
        12 => (0u64..4).prop_map(|n| n.to_string()),
        3 => (4u64..25).prop_map(|n| n.to_string()),
        1 => "0[0-9]{1,2}",
        1 => (0u64..4).prop_map(|n| format!("+{n}")),
        1 => select(&["18446744073709551615", "18446744073709551616", "99999999999999999999999"][..])
            .prop_map(str::to_owned),
    ]
}

/// `lengths` numeric components joined by dots.
pub(crate) fn release(lengths: std::ops::Range<usize>) -> impl Strategy<Value = String> {
    prop::collection::vec(number(), lengths).prop_map(|parts| parts.join("."))
}

pub(crate) fn owned(versions: &[&str]) -> Vec<String> {
    versions.iter().map(|&version| version.to_owned()).collect()
}

/// The versions one ecosystem's `latest_satisfying` inputs are drawn from. No release is ever
/// listed as a pre-release in the stable-only mode.
#[derive(Clone, Copy)]
pub(crate) struct Catalog {
    pub releases: &'static [&'static str],
    pub prereleases: &'static [&'static str],
}

impl Catalog {
    pub(crate) fn all(self) -> Vec<String> {
        owned(self.releases)
            .into_iter()
            .chain(owned(self.prereleases))
            .collect()
    }
}

/// Listed versions, newest-first order not assumed, with a non-empty yanked subset.
fn listing(catalog: Catalog) -> impl Strategy<Value = (Vec<String>, Vec<String>, Vec<String>)> {
    let all = catalog.all();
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

fn latest_from(pool: Vec<String>, catalog: Catalog) -> impl Strategy<Value = String> {
    prop_oneof![8 => select(pool), 1 => select(owned(catalog.releases))]
}

/// Small, zero-heavy release components, so that bound and caret edges collide.
pub(crate) fn dense_release(
    lengths: std::ops::RangeInclusive<usize>,
) -> impl Strategy<Value = Vec<u64>> {
    prop::collection::vec(
        prop_oneof![4 => Just(0u64), 3 => Just(1u64), 3 => Just(2u64), 1 => 3u64..6],
        lengths,
    )
}

/// `release` itself or a neighbour of it: a component bumped or lowered, one added or cut.
pub(crate) fn near(release: Vec<u64>) -> impl Strategy<Value = Vec<u64>> {
    (any::<prop::sample::Index>(), 0..10u8, 1u64..6).prop_map(move |(at, change, extra)| {
        let mut near = release.clone();
        let at = at.index(near.len());
        let bump = |near: &mut Vec<u64>| {
            if let Some(part) = near.get_mut(at) {
                *part += 1;
            }
        };
        match change {
            0..=2 => {}
            3 => {
                bump(&mut near);
                near.truncate(at + 1);
            }
            4 => bump(&mut near),
            5 => {
                if let Some(part) = near.get_mut(at) {
                    *part = part.saturating_sub(1);
                }
            }
            6 => near.push(0),
            7 | 8 => near.push(extra),
            _ => near.truncate(at.max(1)),
        }
        near
    })
}

pub(crate) fn dotted(release: &[u64]) -> String {
    let parts: Vec<String> = release.iter().map(u64::to_string).collect();
    parts.join(".")
}

/// No in-use version, release bounds and a stable `latest`: stable-only unless the requirement opts in.
fn stable_only_input(
    ecosystem: Ecosystem,
    catalog: Catalog,
    requirement: BoxedStrategy<String>,
) -> impl Strategy<Value = Value> {
    let releases = owned(catalog.releases);
    (
        listing(catalog),
        requirement,
        subsequence(owned(catalog.prereleases), 1..=catalog.prereleases.len()),
    )
        .prop_flat_map(
            move |((available, yanked, deprecated), requirement, prereleases)| {
                let stable: Vec<String> = available
                    .iter()
                    .filter(|version| !catalog.prereleases.contains(&version.as_str()))
                    .cloned()
                    .collect();
                let latest = if stable.is_empty() {
                    select(releases.clone()).boxed()
                } else {
                    latest_from(stable, catalog).boxed()
                };
                // Composer's `@RC` flags opt in even over release bounds.
                let text = VersionReq::new(&requirement);
                let opts_in = BoundedVersionReq::new(&text).is_some_and(|bounded| {
                    ecosystem
                        .formatter()
                        .requirement_opts_into_prereleases(bounded)
                });
                latest.prop_map(move |latest| {
                    json!({
                        "ecosystem": ecosystem.name(),
                        "requirement": requirement,
                        "available": available,
                        "latest": latest,
                        "yanked": yanked,
                        "deprecated": deprecated,
                        "prereleases": prereleases,
                        "stableOnly": !opts_in,
                    })
                })
            },
        )
}

/// Pre-releases admitted: the in-use version is listed as a pre-release.
fn prerelease_line_input(
    ecosystem: Ecosystem,
    catalog: Catalog,
    requirement: BoxedStrategy<String>,
) -> impl Strategy<Value = Value> {
    let classified = subsequence(catalog.all(), 1..=6);
    (listing(catalog), requirement, classified).prop_flat_map(
        move |((available, yanked, deprecated), requirement, prereleases)| {
            (
                latest_from(available.clone(), catalog),
                select(prereleases.clone()),
            )
                .prop_map(move |(latest, in_use)| {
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
                })
        },
    )
}

/// `latest_satisfying` inputs: `release_only` shapes requirements for the stable-only mode, `any`
/// for the mode that admits pre-releases.
pub(crate) fn latest_inputs(
    ecosystem: Ecosystem,
    catalog: Catalog,
    release_only: BoxedStrategy<String>,
    any: BoxedStrategy<String>,
) -> impl Strategy<Value = Value> {
    let recognised = move |requirement: &String| {
        ecosystem
            .formatter()
            .recognise_requirement(requirement)
            .is_some()
    };
    prop_oneof![
        stable_only_input(
            ecosystem,
            catalog,
            release_only.prop_filter("recognised", recognised).boxed()
        ),
        prerelease_line_input(
            ecosystem,
            catalog,
            any.prop_filter("recognised", recognised).boxed()
        ),
    ]
}
#[test]
#[ignore = "needs the Lean oracle; the formal-diff CI job runs it with --ignored"]
fn regressions_agree_with_the_model() {
    let mut oracle = Oracle::spawn();
    let mut failures = Vec::new();
    for (op, input) in REGRESSIONS.iter().flat_map(|group| group.iter()) {
        let input: Value = serde_json::from_str(input).expect("regression input is JSON");
        let (code, model) = (rust(op, &input), oracle.call(op, &input));
        if code != model {
            failures.push(format!("{op} {input}: rust {code}, model {model}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
