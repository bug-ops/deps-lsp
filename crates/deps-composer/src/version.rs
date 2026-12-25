//! Composer's version ordering: the typed form every comparator and range compares.
//!
//! A [`VersionKey`] reads a version the way `composer/semver` normalizes it: a tagged release,
//! a numeric branch (`1.2.x-dev`) at the top of its series, or a named branch, which has no
//! place in the order.

use std::cmp::Ordering;
use std::fmt;

/// The number `composer/semver` puts in place of each `x` of a numeric branch.
const SERIES_TOP: Number<'static> = Number::from_digits("9999999");

/// A numeric version component of any width, held as its digits without leading zeros, so no
/// component is ever read as a smaller number (#2710).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Number<'a> {
    // Declared first, so the derived order compares it first: a longer digit run is larger.
    width: usize,
    digits: &'a str,
}

impl<'a> Number<'a> {
    /// The number `segment` spells, or `None` unless it is a non-empty run of ASCII digits.
    pub(crate) fn parse(segment: &'a str) -> Option<Self> {
        (!segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()))
            .then(|| Self::from_digits(segment))
    }

    /// `run` must hold ASCII digits only; an empty run is zero.
    const fn from_digits(mut run: &'a str) -> Self {
        while let [b'0', ..] = run.as_bytes() {
            run = run.split_at(1).1;
        }
        Self {
            width: run.len(),
            digits: run,
        }
    }

    pub(crate) fn is_zero(self) -> bool {
        self.width == 0
    }

    /// The next number up.
    pub(crate) fn successor(self) -> String {
        let head = self.digits.trim_end_matches('9');
        let zeros = "0".repeat(self.digits.len() - head.len());
        let mut head = head.chars();
        let bumped = head
            .next_back()
            .and_then(|digit| digit.to_digit(10))
            .map_or(1, |digit| digit + 1);
        format!("{}{bumped}{zeros}", head.as_str())
    }
}

impl fmt::Display for Number<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.is_zero() { "0" } else { self.digits })
    }
}

/// One part of a version qualifier, declared in the order PHP's `version_compare` gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Part<'a> {
    Dev,
    Alpha,
    Beta,
    Rc,
    /// Closes every qualifier: a further number sorts above it, a further pre-release word below.
    End,
    Number(Number<'a>),
    /// `patch`/`pl`/`p`: stable, but above the release it patches.
    Patch,
}

/// The parts of a qualifier suffix (`beta1-dev`, `patch1-beta`). `stable` ends it, as
/// `composer/semver` drops the rest; an unknown word adds nothing.
fn qualifier(suffix: &str) -> Vec<Part<'_>> {
    let mut parts = Vec::new();
    let mut rest = suffix;
    while let Some(first) = rest.chars().next() {
        let tail = if first.is_ascii_digit() {
            let tail = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            let (run, _) = rest.split_at(rest.len() - tail.len());
            parts.push(Part::Number(Number::from_digits(run)));
            tail
        } else if first.is_ascii_alphabetic() {
            let tail = rest.trim_start_matches(|c: char| c.is_ascii_alphabetic());
            let (word, _) = rest.split_at(rest.len() - tail.len());
            match word.to_ascii_lowercase().as_str() {
                "dev" => parts.push(Part::Dev),
                "alpha" | "a" => parts.push(Part::Alpha),
                "beta" | "b" => parts.push(Part::Beta),
                "rc" => parts.push(Part::Rc),
                "patch" | "pl" | "p" => parts.push(Part::Patch),
                "stable" => break,
                _ => {}
            }
            tail
        } else {
            rest.split_at(first.len_utf8()).1
        };
        rest = tail;
    }
    parts.push(Part::End);
    parts
}

/// Whether `suffix` is a `patch` qualifier with no pre-release word, which Composer counts as
/// stable.
pub(crate) fn is_stable_patch(suffix: &str) -> bool {
    let parts = qualifier(suffix);
    matches!(parts.first(), Some(Part::Patch))
        && parts
            .iter()
            .all(|part| matches!(part, Part::Patch | Part::Number(_) | Part::End))
}

/// `version` without its build metadata, which takes no part in ordering.
pub(crate) fn strip_build(version: &str) -> &str {
    version.split('+').next().unwrap_or(version)
}

/// Splits `version` into its bare numeric-dot core and, if present, its raw stability
/// qualifier suffix (leading `-`/`_`/`.` separator stripped). Build metadata is discarded
/// first.
pub(crate) fn split_core_and_suffix(version: &str) -> (&str, Option<&str>) {
    let without_build = strip_build(version);
    let split_at = without_build
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(without_build.len());
    let (core, rest) = without_build.split_at(split_at);
    let rest = rest.trim_start_matches(['-', '_', '.']);
    (core, (!rest.is_empty()).then_some(rest))
}

/// `version` without a trailing `dev` and the separator before it.
fn strip_dev(version: &str) -> Option<&str> {
    let (head, tail) = version.split_at_checked(version.len().checked_sub(3)?)?;
    tail.eq_ignore_ascii_case("dev")
        .then(|| head.strip_suffix(['.', '-']).unwrap_or(head))
}

/// Composer spells a wildcard segment `*`, `x` or `X`.
pub(crate) fn is_wildcard_segment(segment: &str) -> bool {
    matches!(segment, "*" | "x" | "X")
}

/// The series of a `^` or `~` operand written as a numeric branch (`2.0` for `2.0.x-dev`).
pub(crate) fn branch_operand_series(operand: &str) -> Option<&str> {
    strip_dev(strip_build(operand))?
        .strip_suffix(['x', 'X', '*'])?
        .strip_suffix('.')
}

/// A release as `composer/semver` normalizes it and PHP's `version_compare` orders it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Release<'a> {
    // Without trailing zeros, so `1.0` and `1` are equal.
    numbers: Vec<Number<'a>>,
    // Always ends in `Part::End`.
    qualifier: Vec<Part<'a>>,
}

impl<'a> Release<'a> {
    fn new(mut numbers: Vec<Number<'a>>, qualifier: Vec<Part<'a>>) -> Self {
        while numbers.last().is_some_and(|number| number.is_zero()) {
            numbers.pop();
        }
        Self { numbers, qualifier }
    }

    /// A numeric branch: `1.2.x-dev` is `1.2.9999999.9999999-dev`.
    fn numeric_branch(version: &'a str) -> Option<Self> {
        let version = strip_build(version);
        let segments: Vec<&str> = strip_dev(version)?.split('.').collect();
        if segments.len() > 4
            || segments
                .first()
                .is_none_or(|first| is_wildcard_segment(first))
            || !segments.iter().any(|segment| is_wildcard_segment(segment))
        {
            return None;
        }
        let mut numbers = segments
            .iter()
            .map(|segment| {
                if is_wildcard_segment(segment) {
                    Some(SERIES_TOP)
                } else {
                    Number::parse(segment)
                }
            })
            .collect::<Option<Vec<_>>>()?;
        numbers.resize(4, SERIES_TOP);
        Some(Self::new(numbers, vec![Part::Dev, Part::End]))
    }
}

/// A version in Composer's order. Branch names sort below every release, which only serves
/// sorting: a comparator sees them through [`relate`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum VersionKey<'a> {
    /// `dev-<name>`, or any other text without a leading number: compared by name only.
    Branch(&'a str),
    /// A tagged release, or a numeric branch at the top of its series.
    Release(Release<'a>),
}

impl<'a> VersionKey<'a> {
    /// Reads `version`, which carries no `v` prefix.
    pub(crate) fn parse(version: &'a str) -> Self {
        if let Some(branch) = Release::numeric_branch(version) {
            return Self::Release(branch);
        }
        let (core, suffix) = split_core_and_suffix(version);
        if !core.starts_with(|c: char| c.is_ascii_digit()) {
            let name = match version.split_at_checked(4) {
                Some((prefix, name)) if prefix.eq_ignore_ascii_case("dev-") => name,
                _ => version,
            };
            return Self::Branch(name);
        }
        Self::Release(Release::new(
            core.split('.').map(Number::from_digits).collect(),
            qualifier(suffix.unwrap_or_default()),
        ))
    }
}

/// How a candidate stands to a bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relation {
    /// Both are releases or numeric branches.
    Ordered(Ordering),
    /// The same named branch.
    SameBranch,
    /// Different names, or a named branch against a release.
    OtherBranch,
}

pub(crate) fn relate(version: &str, bound: &str) -> Relation {
    match (VersionKey::parse(version), VersionKey::parse(bound)) {
        (VersionKey::Release(version), VersionKey::Release(bound)) => {
            Relation::Ordered(version.cmp(&bound))
        }
        (VersionKey::Branch(version), VersionKey::Branch(bound)) if version == bound => {
            Relation::SameBranch
        }
        _ => Relation::OtherBranch,
    }
}

/// Compares two versions by their [`VersionKey`].
pub(crate) fn compare_versions(a: &str, b: &str) -> Ordering {
    VersionKey::parse(a).cmp(&VersionKey::parse(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successor_carries_over_any_width() {
        for (number, expected) in [
            ("0", "1"),
            ("9", "10"),
            ("1099", "1100"),
            ("007", "8"),
            ("18446744073709551615", "18446744073709551616"),
        ] {
            assert_eq!(
                Number::parse(number).map(Number::successor).as_deref(),
                Some(expected)
            );
        }
        assert_eq!(Number::parse(""), None);
        assert_eq!(Number::parse("1a"), None);
    }

    /// Orders verified against PHP's `version_compare` algorithm.
    #[test]
    fn releases_sort_like_version_compare() {
        let ordered = [
            "dev-master",
            "1.0.0-dev",
            "1.0.0-alpha",
            "1.0.0-beta1-dev",
            "1.0.0-beta1",
            "1.0.0-RC1",
            "1.0.0",
            "1.0.0-patch1-beta",
            "1.0.0-patch1",
            "1.0.1",
            "1.0.9999999",
            "1.0.x-dev",
            "1.1.0",
            "1.x-dev",
            "18446744073709551615.0",
            "18446744073709551616.0",
        ];
        for pair in ordered.windows(2) {
            if let [low, high] = pair {
                assert_eq!(
                    compare_versions(low, high),
                    Ordering::Less,
                    "{low} < {high}"
                );
                assert_eq!(
                    compare_versions(high, low),
                    Ordering::Greater,
                    "{high} > {low}"
                );
            }
        }
        assert_eq!(compare_versions("1", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0-stable", "1.0"), Ordering::Equal);
    }

    #[test]
    fn numeric_branches_and_named_branches() {
        assert_eq!(
            relate("1.2.x-dev", "1.2.9999999.9999999-dev"),
            Relation::Ordered(Ordering::Equal)
        );
        // `-dev` without a wildcard is a release, not a branch.
        assert_eq!(
            relate("1.2-dev", "1.2.0-dev"),
            Relation::Ordered(Ordering::Equal)
        );
        assert_eq!(
            relate("1.2.x-dev+build", "1.2.x-dev"),
            Relation::Ordered(Ordering::Equal)
        );
        assert_eq!(relate("dev-master", "master"), Relation::SameBranch);
        assert_eq!(relate("dev-a", "dev-b"), Relation::OtherBranch);
        assert_eq!(relate("dev-master", "1.0"), Relation::OtherBranch);
    }

    #[test]
    fn branch_operand_series_needs_a_trailing_wildcard() {
        assert_eq!(branch_operand_series("2.0.x-dev"), Some("2.0"));
        assert_eq!(branch_operand_series("2.*-dev+build"), Some("2"));
        assert_eq!(branch_operand_series("2.0-dev"), None);
        assert_eq!(branch_operand_series("2.0.x"), None);
    }
}
