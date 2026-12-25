//! Version comparison and constraint matching for Dart packages.

use deps_core::normalize_operator_spacing;
use std::borrow::Cow;
use std::cmp::Ordering;

/// A single dot-separated SemVer 2.0.0 prerelease identifier (semver spec §11).
///
/// A purely numeric identifier compares numerically and always sorts below an
/// alphanumeric one; alphanumeric identifiers compare lexically by ASCII byte value
/// (case-sensitive — unlike NuGet's case-folded prerelease scheme, plain SemVer 2.0.0
/// does not fold case). Declaring `Numeric` before `AlphaNumeric` makes the derived
/// `Ord` rank every numeric identifier below every alphanumeric one, matching the spec.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PrereleaseIdentifier {
    Numeric(u64),
    AlphaNumeric(String),
}

impl PrereleaseIdentifier {
    fn parse(s: &str) -> Self {
        if !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = s.parse::<u64>()
        {
            return Self::Numeric(n);
        }
        Self::AlphaNumeric(s.to_string())
    }
}

/// Splits `version` into its bare numeric-dot core, raw prerelease suffix (after the first
/// `-`), and raw build suffix (after the first `+`).
fn split_version(version: &str) -> (&str, Option<&str>, Option<&str>) {
    let (without_build, build) = match version.split_once('+') {
        Some((head, build)) => (head, Some(build)),
        None => (version, None),
    };
    match without_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre), build),
        None => (without_build, None, build),
    }
}

fn parse_identifiers(suffix: &str) -> Vec<PrereleaseIdentifier> {
    suffix.split('.').map(PrereleaseIdentifier::parse).collect()
}

/// Parses a bare numeric-dot core string into its components, leniently taking each
/// dot-separated segment's leading digit run (defaulting to `0` for a non-numeric segment).
fn parse_core_parts(core: &str) -> Vec<u64> {
    core.split('.')
        .map(|s| {
            s.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .unwrap_or(0)
        })
        .collect()
}

/// Compares numeric cores, reading a missing trailing component as `0`.
fn compare_core_parts(a: &[u64], b: &[u64]) -> Ordering {
    (0..a.len().max(b.len()))
        .map(|i| {
            let ap = a.get(i).copied().unwrap_or(0);
            let bp = b.get(i).copied().unwrap_or(0);
            ap.cmp(&bp)
        })
        .find(|ordering| ordering.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// Whether `a` and `b` share their numeric core, whatever their suffixes.
fn same_core(a: &str, b: &str) -> bool {
    compare_core_parts(
        &parse_core_parts(split_version(a).0),
        &parse_core_parts(split_version(b).0),
    )
    .is_eq()
}

/// Compares two Dart version strings.
///
/// Numeric core components are compared first (a missing trailing component is treated as
/// `0`, so `"1.0"` and `"1.0.0"` compare equal), then SemVer 2.0.0 prerelease precedence
/// (spec §11) applies: a version with no prerelease outranks one with a prerelease of the
/// same core, and two prereleases are compared identifier-by-identifier, with a longer
/// identifier list outranking a shared-prefix shorter one. Unlike SemVer 2.0.0, pub treats
/// build metadata (`+...`) as significant: it breaks ties last, with the same identifier
/// ordering as a prerelease, and a version without build metadata sorts below one with it
/// (`0.8.13` < `0.8.13+1` < `0.8.13+23`).
///
/// # Examples
///
/// ```
/// use deps_dart::version::compare_versions;
/// use std::cmp::Ordering;
///
/// assert_eq!(compare_versions("2.0.0", "2.0.0-beta1"), Ordering::Greater);
/// assert_eq!(compare_versions("2.0.0-alpha", "2.0.0-beta"), Ordering::Less);
/// assert_eq!(compare_versions("1.0.0-alpha", "1.0.0-alpha.1"), Ordering::Less);
/// assert_eq!(compare_versions("0.8.13+1", "0.8.13+23"), Ordering::Less);
/// ```
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (a_core, a_pre, a_build) = split_version(a);
    let (b_core, b_pre, b_build) = split_version(b);

    let a_core_parts = parse_core_parts(a_core);
    let b_core_parts = parse_core_parts(b_core);

    match compare_core_parts(&a_core_parts, &b_core_parts) {
        Ordering::Equal => {}
        other => return other,
    }

    let prerelease = match (a_pre, b_pre) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a_pre), Some(b_pre)) => parse_identifiers(a_pre).cmp(&parse_identifiers(b_pre)),
    };
    prerelease.then_with(|| {
        a_build
            .map(parse_identifiers)
            .cmp(&b_build.map(parse_identifiers))
    })
}

/// Checks if a version satisfies a Dart version constraint.
///
/// Supports: ^, >=, >, <=, <, exact, any, and AND constraints, with or without whitespace between
/// the clauses.
///
/// As in pub, `^` is only accepted as the whole constraint: combined with any other clause it
/// admits no version. `<V` with a stable `V` excludes the pre-releases of `V` unless `V` is
/// undercut by a tighter maximum or the lower bound is itself a pre-release of `V`.
///
/// # Examples
///
/// ```
/// use deps_dart::version::version_matches_constraint;
///
/// assert!(!version_matches_constraint("2.0.0", ">=1.0.0<2.0.0"));
/// assert!(!version_matches_constraint("1.5.0", "^1.0.0 <2.0.0"));
/// ```
pub fn version_matches_constraint(version: &str, constraint: &str) -> bool {
    version_matches_normalized_constraint(version, &normalize_constraint(constraint))
}

/// Puts a space before every operator written against the preceding clause, as in
/// `>=1.0.0<2.0.0`, which pub_semver reads as two clauses.
pub(crate) fn separate_clauses(constraint: &str) -> Cow<'_, str> {
    let starts_joined_clause = |previous: char, next: char| {
        matches!(next, '<' | '>' | '^') && !previous.is_whitespace() && !"<>=^".contains(previous)
    };
    if !constraint
        .chars()
        .zip(constraint.chars().skip(1))
        .any(|(previous, next)| starts_joined_clause(previous, next))
    {
        return Cow::Borrowed(constraint);
    }
    let mut separated = String::with_capacity(constraint.len() + 1);
    let mut previous = None;
    for next in constraint.chars() {
        if previous.is_some_and(|previous| starts_joined_clause(previous, next)) {
            separated.push(' ');
        }
        separated.push(next);
        previous = Some(next);
    }
    Cow::Owned(separated)
}

/// Trims `constraint`, joins every operator, `^` included, to its operand, and separates adjacent
/// clauses, so that splitting on whitespace yields whole clauses.
pub(crate) fn normalize_constraint(constraint: &str) -> Cow<'_, str> {
    let spaced = normalize_operator_spacing(constraint.trim());
    let is_spaced_caret = spaced
        .split('^')
        .skip(1)
        .any(|operand| operand.starts_with(char::is_whitespace));
    let joined = if is_spaced_caret {
        let parts: Vec<&str> = spaced.split('^').map(str::trim_start).collect();
        Cow::Owned(parts.join("^"))
    } else {
        spaced
    };
    match separate_clauses(&joined) {
        Cow::Borrowed(_) => joined,
        Cow::Owned(separated) => Cow::Owned(separated),
    }
}

/// Whether a normalized constraint mixes `^` with another clause, which pub_semver rejects.
pub(crate) fn is_caret_combined(constraint: &str) -> bool {
    constraint.contains('^') && constraint.split_whitespace().nth(1).is_some()
}

/// Same as [`version_matches_constraint`], but takes a constraint that has already been
/// run through [`normalize_constraint`]. Callers that check many candidate versions
/// against the same constraint (e.g. a compiled [`RequirementMatcher`](deps_core::lsp_helpers::RequirementMatcher))
/// should normalize once and reuse it here instead of re-normalizing per candidate.
pub(crate) fn version_matches_normalized_constraint(version: &str, constraint: &str) -> bool {
    if constraint.is_empty() || constraint == "any" || constraint == "*" {
        return true;
    }

    if is_caret_combined(constraint) {
        return false;
    }

    // Whitespace-separated clauses are AND logic: pub_semver intersects each comparator.
    constraint
        .split_whitespace()
        .all(|clause| match_single_constraint(version, clause, constraint))
}

/// Whether some clause of `constraint` puts the lower bound on a pre-release of `maximum`'s core.
fn has_prerelease_floor_of(constraint: &str, maximum: &str) -> bool {
    constraint
        .split_whitespace()
        .filter(|clause| !clause.starts_with('<'))
        .map(|clause| clause.trim_start_matches(['>', '=']))
        .any(|floor| is_prerelease(floor) && same_core(floor, maximum))
}

/// Whether some clause of `constraint` puts the upper bound below `maximum`.
fn has_tighter_maximum(constraint: &str, maximum: &str) -> bool {
    constraint
        .split_whitespace()
        .filter(|clause| !clause.starts_with('>'))
        .map(|clause| clause.trim_start_matches(['<', '=']))
        .any(|ceiling| compare_versions(ceiling, maximum) == Ordering::Less)
}

/// Whether the exclusive bound `<maximum` of `constraint` excludes `version` as a pre-release of
/// it: pub_semver reads a stable maximum without build metadata as its first pre-release, but only
/// for the maximum that survives the intersection of all clauses.
fn is_excluded_prerelease(version: &str, maximum: &str, constraint: &str) -> bool {
    !is_prerelease(maximum)
        && !maximum.contains('+')
        && is_prerelease(version)
        && same_core(version, maximum)
        && !has_tighter_maximum(constraint, maximum)
        && !has_prerelease_floor_of(constraint, maximum)
}

/// Matches one clause; `constraint` is the whole conjunction it belongs to.
fn match_single_constraint(version: &str, clause: &str, constraint: &str) -> bool {
    if clause.starts_with('^') {
        let req_ver = clause.trim_start_matches('^');
        return matches_caret(version, req_ver);
    }

    if clause.starts_with(">=") {
        let req_ver = clause.trim_start_matches(">=").trim();
        return compare_versions(version, req_ver) != Ordering::Less;
    }

    if clause.starts_with('>') {
        let req_ver = clause.trim_start_matches('>').trim();
        return compare_versions(version, req_ver) == Ordering::Greater;
    }

    if clause.starts_with("<=") {
        let req_ver = clause.trim_start_matches("<=").trim();
        return compare_versions(version, req_ver) != Ordering::Greater;
    }

    if clause.starts_with('<') {
        let req_ver = clause.trim_start_matches('<').trim();
        return compare_versions(version, req_ver) == Ordering::Less
            && !is_excluded_prerelease(version, req_ver, constraint);
    }

    // Exact match
    compare_versions(version, clause) == Ordering::Equal
}

fn matches_caret(version: &str, requirement: &str) -> bool {
    // Same leading-digit-run extraction as `ver_parts` below, so a requirement segment with
    // a stray suffix (e.g. `"0-beta"`) zeroes to `0` instead of being dropped and shifting
    // every later segment's index.
    let req_parts: Vec<u64> = requirement
        .split('.')
        .filter_map(|p| p.split(|c: char| !c.is_ascii_digit()).next())
        .filter_map(|p| p.parse().ok())
        .collect();
    let ver_parts: Vec<u64> = version
        .split('.')
        .filter_map(|p| p.split(|c: char| !c.is_ascii_digit()).next())
        .filter_map(|p| p.parse().ok())
        .collect();

    if ver_parts.is_empty() || req_parts.is_empty() {
        return false;
    }

    if compare_versions(version, requirement) == Ordering::Less {
        return false;
    }

    let req_major = req_parts.first().copied().unwrap_or(0);
    let ver_major = ver_parts.first().copied().unwrap_or(0);

    if req_major == 0 {
        // ^0.x.y means >=0.x.y <0.(x+1).0
        let req_minor = req_parts.get(1).copied().unwrap_or(0);
        let ver_minor = ver_parts.get(1).copied().unwrap_or(0);
        ver_major == 0 && ver_minor == req_minor
    } else {
        // ^x.y.z means >=x.y.z <(x+1).0.0
        ver_major == req_major
    }
}

/// Whether `version` has a semver 2.0.0 prerelease component.
///
/// Pub requires published versions to be strict semver, so any hyphen
/// preceding optional `+build` metadata reliably marks a prerelease —
/// unlike deps-core's default keyword-based heuristic, this also catches
/// conventions not in its fixed list, e.g. Dart's `nullsafety` preview tag
/// (`2.10.0-nullsafety.1`) (#322).
pub fn is_prerelease(version: &str) -> bool {
    split_version(version).1.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compare_versions() {
        assert_eq!(compare_versions("1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.1", "1.0.0"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0.1"), Ordering::Less);
        assert_eq!(compare_versions("2.0.0", "1.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0"), Ordering::Equal);
    }

    /// Regression test for #418: a prerelease/qualifier suffix must not be silently
    /// truncated and tie with its stable counterpart.
    #[test]
    fn test_compare_versions_prerelease_vs_stable() {
        assert_eq!(compare_versions("2.0.0", "2.0.0-beta1"), Ordering::Greater);
        assert_eq!(compare_versions("2.0.0-beta1", "2.0.0"), Ordering::Less);
        assert_ne!(compare_versions("2.0.0", "2.0.0-beta1"), Ordering::Equal);
        assert_ne!(
            compare_versions("2.10.0-nullsafety.1", "2.10.0"),
            Ordering::Equal
        );
    }

    #[test]
    fn test_compare_versions_prerelease_identifier_ordering() {
        // Numeric identifiers always outrank below alphanumeric ones.
        assert_eq!(compare_versions("1.0.0-1", "1.0.0-alpha"), Ordering::Less);
        // Alphanumeric identifiers compare lexically, case-sensitively.
        assert_eq!(
            compare_versions("1.0.0-alpha", "1.0.0-beta"),
            Ordering::Less
        );
        // A numeric identifier compares numerically, not lexically.
        assert_eq!(
            compare_versions("1.0.0-alpha.2", "1.0.0-alpha.10"),
            Ordering::Less
        );
        // More prerelease fields outrank fewer when the shared prefix is equal.
        assert_eq!(
            compare_versions("1.0.0-alpha.1", "1.0.0-alpha"),
            Ordering::Greater
        );
    }

    /// #1687: pub orders `+N` build revisions; a bare version sorts below any build of it.
    #[test]
    fn test_compare_versions_build_metadata_significant() {
        for (a, b, expected) in [
            ("0.8.13+1", "0.8.13+23", Ordering::Less),
            ("0.8.13+23", "0.8.13+1", Ordering::Greater),
            ("0.8.13+9", "0.8.13+10", Ordering::Less),
            ("0.8.13+1", "0.8.13+1", Ordering::Equal),
            ("0.8.13", "0.8.13+1", Ordering::Less),
            ("1.0.0+build1", "1.0.0+build2", Ordering::Less),
            ("1.0.0-beta+2", "1.0.0-beta+10", Ordering::Less),
            ("1.0.0-beta+99", "1.0.0", Ordering::Less),
            ("0.8.14", "0.8.13+23", Ordering::Greater),
        ] {
            assert_eq!(compare_versions(a, b), expected, "{a} vs {b}");
        }
    }

    #[test]
    fn test_compare_versions_build_identifier_shapes() {
        for (a, b, expected) in [
            // Numeric identifiers sort below alphanumeric ones, as in prerelease.
            ("1.0.0+5", "1.0.0+abc", Ordering::Less),
            ("1.0.0+1.2", "1.0.0+1.10", Ordering::Less),
            ("1.0.0+1", "1.0.0+1.0", Ordering::Less),
            ("1.0.0+abc.1", "1.0.0+abc.2", Ordering::Less),
            ("1.0.0-alpha+9", "1.0.0-beta+1", Ordering::Less),
            ("1.0.0-alpha+1", "1.0.0-alpha+2", Ordering::Less),
            // A numeric id beyond u64 falls back to alphanumeric comparison (pinned behavior).
            ("1.0.0+99999999999999999999", "1.0.0+2", Ordering::Greater),
        ] {
            assert_eq!(compare_versions(a, b), expected, "{a} vs {b}");
        }
    }

    #[test]
    fn test_is_prerelease_ignores_hyphen_in_build() {
        assert!(!is_prerelease("1.0.0+build-x"));
        assert!(is_prerelease("1.0.0-beta+build-x"));
    }

    #[test]
    fn test_version_matches_constraint_build_revision() {
        assert!(version_matches_constraint("0.8.13+1", "0.8.13+1"));
        assert!(!version_matches_constraint("0.8.13+23", "0.8.13+1"));
        assert!(version_matches_constraint("0.8.13+23", ">=0.8.13+1"));
        assert!(!version_matches_constraint("0.8.13+1", ">0.8.13+1"));
        assert!(version_matches_constraint("0.8.13+23", "^0.8.13+1"));
    }

    /// Regression test for #418: sorting a version list must move every prerelease
    /// below its own base release, not tie with it.
    #[test]
    fn test_compare_versions_sorts_prerelease_below_stable() {
        let mut versions = vec!["2.0.0-beta1", "2.0.0", "2.0.0-alpha"];
        versions.sort_by(|a, b| compare_versions(a, b));
        assert_eq!(versions, vec!["2.0.0-alpha", "2.0.0-beta1", "2.0.0"]);
    }

    #[test]
    fn test_is_prerelease() {
        assert!(!is_prerelease("1.0.0"));
        assert!(!is_prerelease("1.0.0+build.1"));
        assert!(is_prerelease("1.0.0-dev.1"));
        // Not in deps-core's default keyword list, but still a valid semver
        // prerelease tag.
        assert!(is_prerelease("2.10.0-nullsafety.1"));
        assert!(is_prerelease("1.0.0-nullsafety.1+build"));
    }

    #[test]
    fn test_caret_constraint() {
        assert!(version_matches_constraint("1.0.0", "^1.0.0"));
        assert!(version_matches_constraint("1.5.0", "^1.0.0"));
        assert!(version_matches_constraint("1.99.99", "^1.0.0"));
        assert!(!version_matches_constraint("2.0.0", "^1.0.0"));
        assert!(!version_matches_constraint("0.9.0", "^1.0.0"));
    }

    /// Regression test for impl-critic M4/#418: a prerelease of the caret floor must not
    /// satisfy the constraint — pub_semver agrees `^1.0.0` excludes `1.0.0-beta`. Before the
    /// #418 fix, `compare_versions("1.0.0-beta", "1.0.0")` wrongly returned `Equal`, so the
    /// `Less`-rejection in `matches_caret` never triggered for this case.
    #[test]
    fn test_caret_constraint_excludes_own_floor_prerelease() {
        assert!(!version_matches_constraint("1.0.0-beta", "^1.0.0"));
    }

    #[test]
    fn test_caret_constraint_zero_major() {
        // ^0.1.0 means >=0.1.0 <0.2.0
        assert!(version_matches_constraint("0.1.0", "^0.1.0"));
        assert!(version_matches_constraint("0.1.5", "^0.1.0"));
        assert!(!version_matches_constraint("0.2.0", "^0.1.0"));
        assert!(!version_matches_constraint("0.99.0", "^0.1.0"));
        assert!(!version_matches_constraint("1.0.0", "^0.1.0"));
    }

    #[test]
    fn test_range_constraint() {
        assert!(version_matches_constraint("1.5.0", ">=1.0.0 <2.0.0"));
        assert!(version_matches_constraint("1.0.0", ">=1.0.0 <2.0.0"));
        assert!(!version_matches_constraint("2.0.0", ">=1.0.0 <2.0.0"));
        assert!(!version_matches_constraint("0.9.0", ">=1.0.0 <2.0.0"));
    }

    #[test]
    fn test_range_constraint_spaced_operators() {
        assert!(version_matches_constraint("1.15.0", ">= 1.15.0 < 2.0.0"));
        assert!(version_matches_constraint("1.99.0", ">= 1.15.0 < 2.0.0"));
        assert!(!version_matches_constraint("1.14.0", ">= 1.15.0 < 2.0.0"));
        assert!(!version_matches_constraint("2.0.0", ">= 1.15.0 < 2.0.0"));
    }

    /// #2718: pub_semver accepts `^` only as the whole constraint.
    #[test]
    fn test_caret_combined_with_other_clauses_admits_nothing() {
        for constraint in [
            "^1.0.0 <2.0.0",
            "^1.0.0 < 2.0.0",
            "^ 1.0.0 <2.0.0",
            "^1.0.0<2.0.0",
            ">=1.0.0 ^1.0.0",
            "1.5.0 ^1.0.0",
            "^1.0.0 ^1.0.0",
        ] {
            assert!(
                !version_matches_constraint("1.5.0", constraint),
                "{constraint}"
            );
        }
    }

    /// #2717: pub_semver does not require whitespace between clauses.
    #[test]
    fn test_clauses_without_whitespace() {
        for (version, constraint, expected) in [
            ("1.5.0", ">=1.0.0<2.0.0", true),
            ("2.0.0", ">=1.0.0<2.0.0", false),
            ("0.9.0", ">=1.0.0<2.0.0", false),
            ("2.0.0", ">= 1.0.0<= 2.0.0", true),
            ("2.0.1", ">=1.0.0<=2.0.0", false),
            ("1.0.0", "<2.0.0>1.0.0", false),
            ("1.5.0", "<2.0.0>1.0.0", true),
            ("1.0.0", "1.0.0<2.0.0", true),
            ("1.5.0", "1.0.0<2.0.0", false),
            ("2.0.0-alpha", ">=1.0.0-dev<2.0.0", false),
            ("2.0.0-alpha", ">=2.0.0-alpha<2.0.0", true),
        ] {
            assert_eq!(
                version_matches_constraint(version, constraint),
                expected,
                "{version} vs {constraint}"
            );
        }
    }

    /// #2720: the pre-release exclusion belongs to the tightest maximum only.
    #[test]
    fn test_prerelease_exclusion_follows_the_surviving_maximum() {
        for (version, constraint, expected) in [
            ("2.0.0-a", "<=2.0.0-b <2.0.0", true),
            ("2.0.0-a", "<2.0.0 <=2.0.0-b", true),
            ("2.0.0-a", "<2.0.0-b <2.0.0", true),
            ("2.0.0-c", "<=2.0.0-b <2.0.0", false),
            ("2.0.0-a", ">=1.0.0 <2.0.0 <=2.0.0-b", true),
            ("2.0.0-a", "<=2.0.0 <2.0.0", false),
            ("2.0.0-a", "<=2.0.0+1 <2.0.0", false),
            ("2.0.0-a", "<3.0.0 <2.0.0", false),
        ] {
            assert_eq!(
                version_matches_constraint(version, constraint),
                expected,
                "{version} vs {constraint}"
            );
        }
    }

    #[test]
    fn test_exact_constraint() {
        assert!(version_matches_constraint("1.0.0", "1.0.0"));
        assert!(!version_matches_constraint("1.0.1", "1.0.0"));
    }

    #[test]
    fn test_any_constraint() {
        assert!(version_matches_constraint("1.0.0", "any"));
        assert!(version_matches_constraint("99.0.0", "any"));
        assert!(version_matches_constraint("1.0.0", ""));
    }

    /// #2693: `<V` with a stable `V` excludes the pre-releases of `V`.
    #[test]
    fn test_exclusive_max_excludes_its_prereleases() {
        for (version, constraint, expected) in [
            ("2.0.0-alpha", "<2.0.0", false),
            ("2.0.0-alpha", ">=1.0.0 <2.0.0", false),
            ("2.0.0-alpha+1", "<2.0.0", false),
            ("1.9.9-alpha", "<2.0.0", true),
            ("2.0.0-alpha", ">=2.0.0-alpha <2.0.0", true),
            ("2.0.0-beta", ">2.0.0-alpha <2.0.0", true),
            ("2.0.0-beta", ">=1.0.0-dev <2.0.0", false),
            ("2.0.0-alpha", "<2.0.0-beta", true),
            ("2.0.0-alpha", "<2.0.0+1", true),
            ("2.0.0-alpha", "<=2.0.0", true),
        ] {
            assert_eq!(
                version_matches_constraint(version, constraint),
                expected,
                "{version} vs {constraint}"
            );
        }
    }

    /// #2697: any whitespace separates clauses.
    #[test]
    fn test_clauses_separated_by_tabs_or_newlines() {
        for constraint in [">=1.0.0\t<2.0.0", ">= 1.0.0\t<2.0.0", ">=1.0.0\n<2.0.0"] {
            assert!(!version_matches_constraint("3.0.0", constraint));
            assert!(version_matches_constraint("1.5.0", constraint));
        }
    }

    /// #2709: `^ 1.0.0` means `^1.0.0`.
    #[test]
    fn test_spaced_caret_constraint() {
        for constraint in ["^ 1.0.0", "^\t1.0.0", "  ^  1.0.0  "] {
            assert!(version_matches_constraint("1.0.0", constraint));
            assert!(version_matches_constraint("1.5.0", constraint));
            assert!(!version_matches_constraint("2.0.0", constraint));
        }
    }

    #[test]
    fn test_comparison_operators() {
        assert!(version_matches_constraint("1.5.0", ">=1.0.0"));
        assert!(version_matches_constraint("1.0.0", ">=1.0.0"));
        assert!(!version_matches_constraint("0.9.0", ">=1.0.0"));

        assert!(version_matches_constraint("2.0.0", ">1.0.0"));
        assert!(!version_matches_constraint("1.0.0", ">1.0.0"));

        assert!(version_matches_constraint("1.0.0", "<=1.0.0"));
        assert!(!version_matches_constraint("1.1.0", "<=1.0.0"));

        assert!(version_matches_constraint("0.9.0", "<1.0.0"));
        assert!(!version_matches_constraint("1.0.0", "<1.0.0"));
    }
}
