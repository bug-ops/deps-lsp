//! Which dependencies may be offered pre-release versions.

use std::collections::HashSet;

use crate::{ConcreteVersion, VersionReq};

use super::{BoundedVersionReq, EcosystemFormatter, RequirementGate, requirement_len_exceeds_cap};

/// Whether REFACTOR "Update to X" items may offer pre-release versions (#1885).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrereleasePolicy {
    /// Only the registry's own pick may be a pre-release; every other item must be stable.
    StableOnly,
    /// The dependency is already on a pre-release line, so pre-release items stay offered.
    IncludePrereleases,
}

impl PrereleasePolicy {
    /// Resolves the policy from ecosystem semantics rather than a blanket text check, so a
    /// dependency already on a pre-release line never loses its pre-release offers:
    ///
    /// 1. the registry pick is itself a pre-release (Composer `minimum-stability`, npm's
    ///    all-prerelease fallback);
    /// 2. the in-use version (lock file, or a concrete pin) is a published pre-release;
    /// 3. a lower-bound/exact comparator of the requirement names a published pre-release;
    /// 4. a strict-SemVer matcher's requirement carries a pre-release tag on such a comparator.
    ///
    /// 5. the ecosystem's own grammar says the requirement opts in
    ///    (`RequirementResolution::requirement_opts_into_prereleases`: Composer stability
    ///    flags, Maven/NuGet intervals, PEP 440 spellings).
    ///
    /// Upper bounds (`<2.0.0-0`) never opt in: they exist to exclude pre-releases.
    pub(super) fn for_dependency(
        prereleases: &HashSet<&str>,
        pick: Option<&ConcreteVersion>,
        in_use: Option<&ConcreteVersion>,
        requirement: &VersionReq,
        formatter: &dyn EcosystemFormatter,
    ) -> Self {
        if requirement_len_exceeds_cap(requirement.as_str()) {
            return Self::StableOnly;
        }
        let published_prerelease = |text: &str| prereleases.contains(text);
        let pick_is_prerelease = pick.is_some_and(|v| published_prerelease(v.as_str()));
        let in_use_is_prerelease = in_use.is_some_and(|v| published_prerelease(v.as_str()));
        let comparators = opt_in_comparator_versions(requirement.as_str());
        let names_published_prerelease = comparators.iter().any(|c| published_prerelease(c));
        let strict_tag = || {
            formatter
                .compile_requirement(requirement)
                .is_some_and(|m| m.strict_prerelease_exclusion())
                && comparators
                    .iter()
                    .any(|c| c.split('+').next().is_some_and(|core| core.contains('-')))
        };
        let ecosystem_opt_in = || {
            BoundedVersionReq::new(requirement)
                .is_some_and(|bounded| formatter.requirement_opts_into_prereleases(bounded))
        };
        if pick_is_prerelease
            || in_use_is_prerelease
            || names_published_prerelease
            || strict_tag()
            || ecosystem_opt_in()
        {
            Self::IncludePrereleases
        } else {
            Self::StableOnly
        }
    }
}

const OPERATOR_CHARS: &[char] = &['<', '>', '=', '~', '^', '!'];

/// Cuts `token` before every operator written against the preceding operand, as pub reads
/// `>=1.0.0<2.0.0` (#2727).
fn joined_clauses(mut token: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if token.is_empty() {
            return None;
        }
        let operand = token.trim_start_matches(OPERATOR_CHARS);
        // A lone `!` is a PEP 440 epoch or Gradle's `!!`, not an operator.
        let operand_len = operand
            .char_indices()
            .find(|&(at, c)| match c {
                '<' | '>' | '=' | '~' | '^' => true,
                '!' => operand.split_at(at).1.starts_with("!="),
                _ => false,
            })
            .map_or(operand.len(), |(at, _)| at);
        let (clause, rest) = token.split_at(token.len() - operand.len() + operand_len);
        token = rest;
        Some(clause)
    })
}

/// Version texts of the comparators in `requirement` that can opt a dependency in to
/// pre-releases: exact, lower-bound, caret and tilde comparators. `<`, `<=` and `!=` bounds
/// (and the upper end of a hyphen range) are skipped, since they never admit a pre-release.
/// Comparators need no whitespace between them.
pub(super) fn opt_in_comparator_versions(requirement: &str) -> Vec<&str> {
    let mut versions = Vec::new();
    let mut pending_operator = "";
    let mut skip_next = false;
    let tokens = requirement
        .split(|c: char| c.is_whitespace() || c == ',' || c == '|')
        .flat_map(joined_clauses);
    for token in tokens {
        if token == "-" {
            skip_next = true;
            continue;
        }
        let split_at = token
            .find(|c: char| !OPERATOR_CHARS.contains(&c))
            .unwrap_or(token.len());
        let (own_operator, rest) = token.split_at(split_at);
        if rest.is_empty() {
            pending_operator = own_operator;
            continue;
        }
        let operator = if own_operator.is_empty() {
            std::mem::take(&mut pending_operator)
        } else {
            pending_operator = "";
            own_operator
        };
        if std::mem::take(&mut skip_next) || operator.starts_with(['<', '!']) {
            continue;
        }
        versions.push(rest);
    }
    versions
}
