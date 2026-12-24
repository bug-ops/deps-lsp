//! NuGet version comparison, prerelease detection, and range/floating syntax.
//!
//! # Why this is hand-rolled
//!
//! No maintained Rust crate implements NuGet's versioning scheme. NuGet versions are
//! `Major.Minor.Patch[.Revision]` (1–4 numeric components, `Major` required) with SemVer2
//! prerelease precedence and case-insensitive prerelease label comparison; the workspace's
//! `semver` crate rejects both `1.2.3.4` (too many components) and `1.2` (too few) outright, so
//! it cannot parse the common NuGet forms. `deps-maven` set the precedent for a crate-local
//! hand-rolled comparator under the same constraint (no maintained crate for Maven's scheme).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::ops::Bound;

/// A single dot-separated prerelease identifier, per SemVer2 precedence rules:
/// numeric identifiers compare numerically and always sort below alphanumeric ones;
/// alphanumeric identifiers compare lexically. NuGet's twist: alphanumeric identifiers
/// compare case-insensitively (`1.0.0-Alpha == 1.0.0-alpha`), so they are lowercased at parse
/// time.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PrereleaseSegment {
    Numeric(u64),
    Alphanumeric(String),
}

impl PrereleaseSegment {
    fn parse(s: &str) -> Self {
        if !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = s.parse::<u64>()
        {
            return Self::Numeric(n);
        }
        Self::Alphanumeric(s.to_lowercase())
    }
}

impl Ord for PrereleaseSegment {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Alphanumeric(a), Self::Alphanumeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Alphanumeric(_)) => Ordering::Less,
            (Self::Alphanumeric(_), Self::Numeric(_)) => Ordering::Greater,
        }
    }
}

impl PartialOrd for PrereleaseSegment {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A parsed NuGet version: 4 numeric components (missing = 0) plus SemVer2 prerelease
/// segments. Build metadata is stripped during parsing and never retained — it is never
/// compared, and nothing in this crate round-trips a version string back from its parsed
/// form.
///
/// Kept crate-private so it cannot collide with the registry-facing `NuGetVersion` in
/// `types.rs` — this mirrors the `deps-maven` module split.
#[derive(Debug, Clone)]
pub(crate) struct ParsedVersion {
    major: u64,
    minor: u64,
    patch: u64,
    revision: u64,
    pre: Vec<PrereleaseSegment>,
}

impl ParsedVersion {
    pub(crate) fn parse(version: &str) -> Self {
        let version = version.trim();
        // Build metadata (after '+') is discarded — never compared, never retained.
        let core_and_pre = version.split('+').next().unwrap_or(version);
        let (core, pre) = match core_and_pre.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (core_and_pre, None),
        };

        let mut parts = core.split('.').map(|s| s.parse::<u64>().unwrap_or(0));
        let major = parts.next().unwrap_or(0);
        let minor = parts.next().unwrap_or(0);
        let patch = parts.next().unwrap_or(0);
        let revision = parts.next().unwrap_or(0);

        let pre = pre.map_or_default(|p| p.split('.').map(PrereleaseSegment::parse).collect());

        Self {
            major,
            minor,
            patch,
            revision,
            pre,
        }
    }
}

fn compare_pre(a: &[PrereleaseSegment], b: &[PrereleaseSegment]) -> Ordering {
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = x.cmp(y);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    // A larger set of prerelease fields has higher precedence when all preceding
    // identifiers are equal (SemVer2 rule).
    a.len().cmp(&b.len())
}

fn compare_parsed(a: &ParsedVersion, b: &ParsedVersion) -> Ordering {
    a.major
        .cmp(&b.major)
        .then_with(|| a.minor.cmp(&b.minor))
        .then_with(|| a.patch.cmp(&b.patch))
        .then_with(|| a.revision.cmp(&b.revision))
        .then_with(|| match (a.pre.is_empty(), b.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            // No prerelease has higher precedence than any prerelease of the same core.
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => compare_pre(&a.pre, &b.pre),
        })
}

/// Compares two NuGet version strings.
///
/// 4 numeric components (missing components treated as 0), then SemVer2 prerelease
/// precedence with case-insensitive prerelease label comparison. Build metadata is ignored.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    compare_parsed(&ParsedVersion::parse(a), &ParsedVersion::parse(b))
}

/// Orders two NuGet versions, or `None` unless both are strictly well formed.
///
/// Well formed means one to four numeric core segments, an optional `-prerelease` and an
/// optional `+metadata`, each made of non-empty dot-separated `[0-9A-Za-z-]` identifiers.
///
/// [`compare_versions`] never fails (an unparsable segment counts as 0), so it is only sound
/// after this validation.
///
/// # Examples
///
/// ```
/// use deps_nuget::version::try_compare_versions;
/// use std::cmp::Ordering;
///
/// assert_eq!(try_compare_versions("1.1.0", "1.0.9"), Some(Ordering::Greater));
/// assert_eq!(try_compare_versions("1.x", "1.0"), None);
/// ```
#[must_use]
pub fn try_compare_versions(a: &str, b: &str) -> Option<Ordering> {
    (is_strict_version(a) && is_strict_version(b)).then(|| compare_versions(a, b))
}

fn is_strict_version(version: &str) -> bool {
    let identifiers_ok = |text: &str| {
        text.split('.')
            .all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    };
    let (rest, metadata) = match version.split_once('+') {
        Some((rest, metadata)) => (rest, Some(metadata)),
        None => (version, None),
    };
    let (core, pre) = match rest.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (rest, None),
    };
    let segments: Vec<&str> = core.split('.').collect();
    (1..=4).contains(&segments.len())
        && segments
            .iter()
            .all(|s| s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok())
        && pre.is_none_or(identifiers_ok)
        && metadata.is_none_or(identifiers_ok)
}

/// The spelling NuGet names a release's files by: three numeric components, a fourth only when
/// it is not zero, no leading zeros, no build metadata, lowercased.
///
/// Text that is not a well-formed version only loses its build metadata and case.
pub(crate) fn normalize_version(version: &str) -> String {
    let without_build = version
        .split_once('+')
        .map_or(version, |(version, _)| version);
    if !is_strict_version(version) {
        return without_build.to_lowercase();
    }
    let (core, pre) = match without_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (without_build, None),
    };
    let ParsedVersion {
        major,
        minor,
        patch,
        revision,
        ..
    } = ParsedVersion::parse(core);
    let mut normalized = format!("{major}.{minor}.{patch}");
    if revision != 0 {
        normalized = format!("{normalized}.{revision}");
    }
    if let Some(pre) = pre {
        normalized = format!("{normalized}-{}", pre.to_lowercase());
    }
    normalized
}

/// Detects whether a NuGet version string is a prerelease version.
///
/// NuGet's rule is **structural**, not keyword-based: any version with a `-` suffix after
/// the numeric core is a prerelease, regardless of the label used. This must not be
/// confused with `deps_core::registry::Version`'s defaulted keyword-sniff implementation,
/// which recognizes only `-alpha|-beta|-rc|-dev|-pre|-snapshot|-canary|-nightly` — standard
/// .NET labels like `-rtm`, `-servicing.23`, `-CI-*`, and `-final` all match none of those
/// keywords and would be misreported as stable. See the `NuGetVersion` hand-written
/// `Version` impl in `types.rs`, which delegates here instead of using `impl_version!`.
pub fn is_prerelease(version: &str) -> bool {
    let without_build = version.split('+').next().unwrap_or(version);
    without_build.contains('-')
}

/// A parsed interval-notation version range (spec §2), produced once per dependency by
/// [`parse_range`] and reused by `crate::formatter::NuGetGrammar` against every candidate
/// version, instead of being re-parsed per candidate.
///
/// The bracket-interval *grammar* (delimiter parsing, malformed-input rejection) is shared
/// with `deps-maven`/`deps-gradle` via [`deps_core::interval`] (#821) — this is a type alias
/// over that shared enum with NuGet's own pre-parsed [`ParsedVersion`] bound type.
pub(crate) type VersionRange = deps_core::interval::VersionRange<ParsedVersion>;

/// Parses a NuGet interval-notation `range` (spec §2), once per dependency.
///
/// A bare version (no leading bracket) is a floor — an inclusive lower bound with no upper — under
/// `PackageReference`/`PackageVersion` semantics, and so is `N*` (see [`major_star_floor`]). A
/// bracketed range delegates to
/// [`deps_core::interval::parse_interval`] under [`deps_core::interval::BracketStyle::Standard`]
/// (NuGet has no reversed-bracket notation), which returns `None` for malformed syntax —
/// nested/stray brackets, a third comma-separated component, a no-comma body that isn't the
/// matching inclusive pair `[...]` (all silently accepted by this function before #821) — and
/// returns `Some(VersionRange::Empty)`, per #1595, for a bounded range that parses but can
/// never be satisfied (`[5.0,3.0]`, `(3.0,3.0)`), validated with `compare_parsed` rather than
/// a raw component-wise comparison of the unparsed strings.
pub(crate) fn parse_range(range: &str) -> Option<VersionRange> {
    let range = range.trim();
    if range.is_empty() {
        return None;
    }

    let first = range.chars().next()?;
    if first != '[' && first != '(' {
        // Bare version is a floor (minimum, inclusive) under PackageReference.
        let floor = major_star_floor(range);
        return deps_core::interval::range_from_edges(
            Bound::Included(ParsedVersion::parse(floor.as_deref().unwrap_or(range))),
            Bound::Unbounded,
            compare_parsed,
        );
    }

    deps_core::interval::parse_interval(
        range,
        deps_core::interval::BracketStyle::Standard,
        |b| Some(ParsedVersion::parse(b)),
        compare_parsed,
    )
}

/// The version a `N*` requirement stands for (`1*` is `10`).
///
/// NuGet.Client reads a lone star right after the major as a plain floor (`FloatRange.cs` lines
/// 299-310, behaviour `None`), not as a float.
pub(crate) fn major_star_floor(requirement: &str) -> Option<String> {
    let major = requirement.trim().strip_suffix('*')?;
    if major.is_empty() || !major.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let floor = format!("{major}0");
    is_strict_version(&floor).then_some(floor)
}

/// Whether `requirement` is matched as a floating pattern (see [`parse_float`]) rather than as a
/// range (see [`parse_range`]).
pub(crate) fn is_floating(requirement: &str) -> bool {
    requirement.contains('*') && major_star_floor(requirement).is_none()
}

/// Compares an "up to date" reference version against `range`'s floor, for range shapes
/// that express a minimum with no upper bound — a bare floor (`1.0.0`) or an explicit
/// open-ended minimum (`[1.0.0,)`, `(1.0.0,)`, `[1.0.0,]`). Both are the same
/// lower-bound-only `VersionRange::Interval` shape once parsed, so this classifies on that
/// shape rather than the range string's leading bracket character (a bare floor and `[1.0.0,)` must be
/// treated identically — see `is_bounded_requirement_up_to_date` in `crate::formatter`).
///
/// Returns `None` for exact pins, maximums, bounded ranges, floating patterns (`1.1.*`,
/// which `parse_range` cannot represent as a lower-bound-only interval), or unparseable input —
/// those already express a genuine compatibility window rather than a simple pin, so the caller should
/// fall back to `satisfies`.
pub(crate) fn compare_minimum_floor(range: &str, other: &str) -> Option<Ordering> {
    match parse_range(range)? {
        VersionRange::Interval(iv) => match (iv.lower(), iv.upper()) {
            (Bound::Included(v) | Bound::Excluded(v), Bound::Unbounded) => {
                Some(compare_parsed(v, &ParsedVersion::parse(other)))
            }
            _ => None,
        },
        VersionRange::Exact(_) | VersionRange::Empty => None,
    }
}

/// Whether restoring `range` lands exactly on `version`: `range` is an exact pin of it, or an
/// interval whose *inclusive* lower bound equals it under NuGet normalization (`1.2` == `1.2.0`).
///
/// NuGet restore picks the lowest applicable version, so only these shapes resolve to `version`
/// without a manifest edit. Fail-safe: a version above the lower bound is never reported, even
/// when the interval admits it. Returns `false` for unparseable input and floating patterns.
pub(crate) fn inclusive_lower_bound_equals(range: &str, version: &str) -> bool {
    if is_floating(range) {
        return false;
    }
    let wanted = ParsedVersion::parse(version);
    match parse_range(range) {
        Some(VersionRange::Exact(v)) => compare_parsed(&v, &wanted) == Ordering::Equal,
        Some(VersionRange::Interval(iv)) => matches!(
            iv.lower(),
            Bound::Included(v) if compare_parsed(v, &wanted) == Ordering::Equal
        ),
        Some(VersionRange::Empty) | None => false,
    }
}

/// Whether `version` falls inside an already-parsed NuGet interval `range`.
pub(crate) fn range_contains(version: &str, range: &VersionRange) -> bool {
    range_contains_parsed(&ParsedVersion::parse(version), range)
}

/// [`range_contains`] for a candidate that is already parsed, so many ranges can be tested
/// against one parse.
pub(crate) fn range_contains_parsed(version: &ParsedVersion, range: &VersionRange) -> bool {
    deps_core::interval::contains(version, range, compare_parsed)
}

/// Checks whether `version` satisfies a NuGet interval-notation `range` (spec §2).
///
/// Supports bare floors (`1.0`), exact pins (`[1.0]`), open/closed minimums and maximums
/// (`[1.0,)`, `(,1.0]`, ...), and bounded intervals (`[1.0,2.0)`, ...). Returns `false` for
/// unparseable ranges rather than panicking. Convenience wrapper around `parse_range` +
/// `range_contains` for callers that don't need to test more than one candidate against
/// the same range.
pub fn satisfies(version: &str, range: &str) -> bool {
    match parse_range(range) {
        Some(parsed_range) => range_contains(version, &parsed_range),
        None => false,
    }
}

/// A parsed floating version (spec §2), produced once per dependency by [`parse_float`] and
/// reused by `crate::formatter::NuGetGrammar` against every candidate version.
///
/// Mirrors the floating behaviours of NuGet.Versioning: a candidate matches when it is not below
/// `floor`, shares the first `fixed` numeric components with it, and is stable or, under a
/// `label`, a prerelease starting with that label.
pub(crate) struct FloatPattern {
    /// Number of leading numeric components pinned to `floor` (0 for `*`, 4 for `1.0.0-*`).
    fixed: usize,
    /// `None` admits stable versions only; `Some` also admits prereleases with this prefix.
    label: Option<String>,
    /// Inclusive lower bound, the `MinVersion` of NuGet's `VersionRange`.
    floor: ParsedVersion,
}

impl FloatPattern {
    /// Whether prerelease versions can match.
    pub(crate) const fn admits_prereleases(&self) -> bool {
        self.label.is_some()
    }

    /// The number of fixed components of a stable numeric float (`3.*` is 1), `None` for `*` and
    /// every prerelease-admitting form.
    pub(crate) fn stable_precision(&self) -> Option<usize> {
        (self.label.is_none() && self.fixed > 0).then_some(self.fixed)
    }
}

/// Parses a floating version, following `FloatRange.TryParse` in NuGet.Versioning
/// (NuGet.Client `7a84dac`, `FloatRange.cs` lines 214-351). Returns `None` for text NuGet
/// rejects and for text that does not float.
pub(crate) fn parse_float(pattern: &str) -> Option<FloatPattern> {
    let pattern = pattern.trim();
    // FloatRange.cs:224-232.
    if pattern == "*" {
        return float_pattern(0, None, "0.0.0");
    }
    if pattern == "*-*" {
        return float_pattern(0, Some(""), "0.0.0-0");
    }
    let body = pattern.strip_suffix('*')?;
    if pattern.contains('+') {
        return None;
    }

    if let Some((numeric, label)) = body.split_once('*') {
        // FloatRange.cs:233-283: `X.*-label*`, the first star right before the first dash.
        let label = label.strip_prefix('-')?;
        if numeric.contains('-') {
            return None;
        }
        let stable = format!("{numeric}0");
        let fixed = stable.split('.').count() - 1;
        let floor = format!("{stable}-{}", complete_label(label));
        return float_pattern(fixed, Some(label), &floor);
    }

    // FloatRange.cs:286-338: a single star at the end.
    let Some((numeric, label)) = body.split_once('-') else {
        let floor = format!("{body}0");
        // Lines 299-310: two to four components float, `1*` does not.
        let fixed = floor.split('.').count() - 1;
        return float_pattern(fixed, None, &floor).filter(|_| fixed > 0);
    };
    // Lines 312-331 and 54-60: the label prefix, completed to a valid version for the floor.
    let floor = format!("{numeric}-{}", complete_label(label));
    float_pattern(4, Some(label), &floor)
}

/// A label ending where a label identifier must start (`""`, `"rc."`) completed with `0`
/// (`FloatRange.cs` lines 270-274 and 322-326).
fn complete_label(label: &str) -> Cow<'_, str> {
    if label.is_empty() || label.ends_with('.') {
        Cow::Owned(format!("{label}0"))
    } else {
        Cow::Borrowed(label)
    }
}

/// `None` unless `floor` is a well-formed version and `fixed` names at most its four components.
fn float_pattern(fixed: usize, label: Option<&str>, floor: &str) -> Option<FloatPattern> {
    (fixed <= 4 && is_strict_version(floor)).then(|| FloatPattern {
        fixed,
        label: label.map(str::to_lowercase),
        floor: ParsedVersion::parse(floor),
    })
}

/// Returns true if `version`'s prerelease label starts with the lowercase `label_prefix`,
/// case-insensitively.
fn prerelease_label_starts_with(version: &str, label_prefix: &str) -> bool {
    let Some((_, pre)) = version.split_once('-') else {
        return false;
    };
    let pre = pre.split('+').next().unwrap_or(pre);
    pre.to_lowercase().starts_with(label_prefix)
}

/// Whether `version` (already parsed as `parsed`) matches an already-parsed floating-version
/// `pattern` (`FloatRange.Satisfies`, lines 112-191, plus the range's lower bound).
pub(crate) fn float_matches(version: &str, parsed: &ParsedVersion, pattern: &FloatPattern) -> bool {
    let core = |v: &ParsedVersion| [v.major, v.minor, v.patch, v.revision];
    let label_admits = parsed.pre.is_empty()
        || pattern
            .label
            .as_deref()
            .is_some_and(|label| prerelease_label_starts_with(version, label));
    label_admits
        && core(parsed)
            .iter()
            .zip(core(&pattern.floor))
            .take(pattern.fixed)
            .all(|(a, b)| *a == b)
        && compare_parsed(parsed, &pattern.floor) != Ordering::Less
}

/// Resolves a floating-version pattern (`*`, `1.1.*`, `*-*`, `1.2.0-rc.*`, ...) against a
/// list of available versions, returning the highest matching version.
///
/// Prerelease versions are excluded unless the pattern carries a `-` (`*-*`, `1.1.*-*`,
/// `1.2.0-rc.*`, `14.0.1-beta*`, `13.0.5-*`), and then only those whose label starts with the
/// text before the last `*`. The stable release of a floated version matches too. Versions below
/// the pattern's lowest admitted version never match: `1*-*` starts at `10.0.0-0`. Returns
/// `None` if the pattern cannot be parsed or no version matches.
///
/// # Examples
///
/// ```
/// use deps_nuget::version::resolve_float;
///
/// let versions = ["13.0.4", "14.0.1-beta1", "14.0.1-beta2"];
/// assert_eq!(resolve_float(&versions, "14.0.1-beta*"), Some("14.0.1-beta2"));
/// assert_eq!(resolve_float(&versions, "13.*"), Some("13.0.4"));
/// ```
pub fn resolve_float<'a, S: AsRef<str>>(versions: &'a [S], pattern: &str) -> Option<&'a str> {
    let float = parse_float(pattern)?;
    let candidates = versions.iter().map(|v| {
        let version = v.as_ref();
        (version, Cow::Owned(ParsedVersion::parse(version)))
    });
    versions
        .get(highest_float_match(candidates, &float)?)
        .map(AsRef::as_ref)
}

/// The position of the highest candidate matching `float`, the first one among equals.
///
/// Each candidate carries its parse, so a caller holding parsed versions does not parse again.
pub(crate) fn highest_float_match<'a>(
    candidates: impl Iterator<Item = (&'a str, Cow<'a, ParsedVersion>)>,
    float: &FloatPattern,
) -> Option<usize> {
    let mut best: Option<(usize, Cow<'a, ParsedVersion>)> = None;

    for (index, (version, parsed)) in candidates.enumerate() {
        if !float_matches(version, &parsed, float) {
            continue;
        }

        let is_better = best.as_ref().is_none_or(|(_, best_parsed)| {
            compare_parsed(&parsed, best_parsed) == Ordering::Greater
        });
        if is_better {
            best = Some((index, parsed));
        }
    }

    best.map(|(index, _)| index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn test_parse_range_accepts_well_formed_ranges() {
        assert!(parse_range("[1.0.0]").is_some());
        assert!(parse_range("[1.0,2.0)").is_some());
        assert!(parse_range("(1.0,2.0]").is_some());
        assert!(parse_range("1.0.0").is_some());
    }

    #[test]
    fn test_compare_minimum_floor_only_for_lower_bound_only_shapes() {
        for range in ["1.0", "[1.0,)", "(1.0,)"] {
            assert!(compare_minimum_floor(range, "1.0").is_some(), "{range}");
        }
        for range in ["[1.0,2.0)", "[1.0]", "(,2.0]", "(3.0,3.0)"] {
            assert_eq!(compare_minimum_floor(range, "1.0"), None, "{range}");
        }
    }

    #[test]
    fn test_parse_float_accepts_well_formed_floats() {
        assert!(parse_float("*").is_some());
        assert!(parse_float("*-*").is_some());
        assert!(parse_float("1.1.*").is_some());
        assert!(parse_float("1.1.*-*").is_some());
        for good in [
            "1.1*",
            "13.0.5-*",
            "14.0.1-beta*",
            "1*-*",
            "13.0.*-beta*",
            "*-rc.*",
        ] {
            assert!(parse_float(good).is_some(), "{good}");
        }
    }

    #[test]
    fn test_parse_range_rejects_malformed_range() {
        assert!(parse_range("[1.0,2.0").is_none());
    }

    #[test]
    fn test_parse_float_rejects_malformed_float() {
        for bad in [
            "1.*.0",
            "*.1",
            "1*",
            "abc.*",
            "1.2.3.4.*",
            "1.0.0-*+m",
            "1.0.0+m*",
            "1.0-a*-b*",
            "1.*-*-*",
            "1.0-a.*.*",
            "1.0.0-a..*",
            "[1.0.*,)",
        ] {
            assert!(parse_float(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn test_major_star_is_a_floor_and_not_a_float() {
        assert_eq!(major_star_floor(" 1* ").as_deref(), Some("10"));
        for floating in ["*", "1.*", "1.1*", "1*-*", "99999999999999999999*"] {
            assert!(is_floating(floating), "{floating}");
        }
        assert!(!is_floating("1*"));
        assert!(!satisfies("9.9.9", "1*"));
        assert!(satisfies("10.0.0", "1*"));
        assert!(!inclusive_lower_bound_equals("1*", "13.0.0"));
        assert!(inclusive_lower_bound_equals("1*", "10.0.0"));
    }

    #[test]
    fn test_normalize_version_matches_the_flat_container_spelling() {
        for (given, expected) in [
            ("13.0.3", "13.0.3"),
            ("13.0.3.0", "13.0.3"),
            ("13.0.3.4", "13.0.3.4"),
            ("1", "1.0.0"),
            ("1.2", "1.2.0"),
            ("01.02.003", "1.2.3"),
            ("2.0.0.0-Beta.1+build.5", "2.0.0-beta.1"),
            ("2.0.0+build", "2.0.0"),
            ("Not.A-Version", "not.a-version"),
        ] {
            assert_eq!(normalize_version(given), expected, "{given}");
        }
    }

    #[test]
    fn test_compare_versions_basic() {
        assert_eq!(compare_versions("1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.1", "1.0.0"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0.1"), Ordering::Less);
        assert_eq!(compare_versions("2.0.0", "1.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("10.0.0", "9.0.0"), Ordering::Greater);
    }

    #[test]
    fn test_compare_versions_missing_components_are_zero() {
        assert_eq!(compare_versions("1.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1", "1.0.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.2", "1.2.0.1"), Ordering::Less);
    }

    #[test]
    fn test_compare_versions_four_component() {
        assert_eq!(compare_versions("1.0.0.1", "1.0.0.0"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0.10", "1.0.0.9"), Ordering::Greater);
    }

    #[test]
    fn test_compare_versions_stable_beats_prerelease() {
        assert_eq!(compare_versions("1.0.0", "1.0.0-rc"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0-rc", "1.0.0"), Ordering::Less);
    }

    #[test]
    fn test_compare_versions_prerelease_case_insensitive() {
        assert_eq!(
            compare_versions("1.0.0-Alpha", "1.0.0-alpha"),
            Ordering::Equal
        );
        assert_eq!(
            compare_versions("1.0.0-RC.1", "1.0.0-rc.1"),
            Ordering::Equal
        );
    }

    #[test]
    fn test_compare_versions_prerelease_numeric_vs_alphanumeric() {
        // Numeric identifiers always have lower precedence than alphanumeric ones.
        assert_eq!(compare_versions("1.0.0-1", "1.0.0-alpha"), Ordering::Less);
    }

    #[test]
    fn test_compare_versions_prerelease_more_fields_higher_precedence() {
        assert_eq!(
            compare_versions("1.0.0-alpha.1", "1.0.0-alpha"),
            Ordering::Greater
        );
    }

    #[test]
    fn test_compare_versions_build_metadata_ignored() {
        assert_eq!(
            compare_versions("1.0.0+build1", "1.0.0+build2"),
            Ordering::Equal
        );
        assert_eq!(
            compare_versions("1.0.0-rc+build1", "1.0.0-rc+build2"),
            Ordering::Equal
        );
    }

    #[test]
    fn test_is_prerelease_dotnet_labels() {
        // Real .NET prerelease labels that the shared keyword sniff in
        // deps_core::registry::Version::is_prerelease (-alpha|-beta|-rc|-dev|-pre|-snapshot|
        // -canary|-nightly) would all misclassify as stable.
        assert!(is_prerelease("13.0.0-rtm"));
        assert!(is_prerelease("8.0.0-servicing.23"));
        assert!(is_prerelease("1.0.0-CI-20240101"));
        assert!(is_prerelease("6.0.0-final"));
        assert!(is_prerelease("7.0.0-preview.1"));
    }

    #[test]
    fn test_is_prerelease_stable() {
        assert!(!is_prerelease("1.0.0"));
        assert!(!is_prerelease("13.0.0"));
        assert!(!is_prerelease("1.0.0.5"));
    }

    #[test]
    fn test_is_prerelease_ignores_build_metadata() {
        assert!(!is_prerelease("1.0.0+build-with-dash"));
        assert!(is_prerelease("1.0.0-rc+build"));
    }

    #[test]
    fn test_satisfies_bare_is_minimum_inclusive() {
        assert!(satisfies("1.0.0", "1.0"));
        assert!(satisfies("2.0.0", "1.0"));
        assert!(!satisfies("0.9.0", "1.0"));
    }

    #[test]
    fn test_inclusive_lower_bound_equals() {
        assert!(inclusive_lower_bound_equals("[1.0,2.0)", "1.0.0"));
        assert!(inclusive_lower_bound_equals("[1.0.2]", "1.0.2"));
        assert!(!inclusive_lower_bound_equals("[1.0,2.0)", "1.5.0"));
        assert!(!inclusive_lower_bound_equals("(1.0,2.0)", "1.0.0"));
        assert!(!inclusive_lower_bound_equals("1.0.*", "1.0.0"));
        assert!(!inclusive_lower_bound_equals("not a range", "1.0.0"));
    }

    #[test]
    fn test_satisfies_exact_pin() {
        assert!(satisfies("1.0.0", "[1.0]"));
        assert!(satisfies("1.0", "[1.0.0]"));
        assert!(!satisfies("1.0.1", "[1.0]"));
    }

    #[test]
    fn test_satisfies_open_minimum() {
        assert!(satisfies("1.0.0", "[1.0,)"));
        assert!(satisfies("1.5.0", "[1.0,)"));
        assert!(!satisfies("0.9.0", "[1.0,)"));

        assert!(satisfies("1.0.1", "(1.0,)"));
        assert!(!satisfies("1.0.0", "(1.0,)"));
    }

    #[test]
    fn test_satisfies_open_maximum() {
        assert!(satisfies("1.0.0", "(,1.0]"));
        assert!(!satisfies("1.0.1", "(,1.0]"));

        assert!(satisfies("0.9.0", "(,1.0)"));
        assert!(!satisfies("1.0.0", "(,1.0)"));
    }

    #[test]
    fn test_satisfies_bounded() {
        assert!(satisfies("1.5.0", "[1.0,2.0]"));
        assert!(satisfies("2.0.0", "[1.0,2.0]"));
        assert!(!satisfies("2.0.0", "[1.0,2.0)"));
        assert!(!satisfies("1.0.0", "(1.0,2.0)"));
        assert!(satisfies("1.0.1", "(1.0,2.0)"));
        assert!(!satisfies("1.0.0", "(1.0,2.0]"));
        assert!(satisfies("1.0.1", "(1.0,2.0]"));
    }

    #[test]
    fn test_satisfies_malformed_range_returns_false() {
        assert!(!satisfies("1.0.0", ""));
        assert!(!satisfies("1.0.0", "[1.0"));
        assert!(!satisfies("1.0.0", "(,)"));
    }

    #[test]
    fn test_resolve_float_any_stable_only() {
        let versions: Vec<String> = ["1.0.0", "2.0.0-rc", "1.5.0"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(resolve_float(&versions, "*"), Some("1.5.0"));
    }

    #[test]
    fn test_resolve_float_any_including_prerelease() {
        let versions: Vec<String> = ["1.0.0", "2.0.0-rc", "1.5.0"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(resolve_float(&versions, "*-*"), Some("2.0.0-rc"));
    }

    #[test]
    fn test_resolve_float_numeric_prefix_stable() {
        let versions: Vec<String> = ["1.1.0", "1.1.5", "1.2.0", "1.1.9-beta"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(resolve_float(&versions, "1.1.*"), Some("1.1.5"));
    }

    #[test]
    fn test_resolve_float_numeric_prefix_including_prerelease() {
        let versions: Vec<String> = ["1.1.0", "1.1.5", "1.1.9-beta"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(resolve_float(&versions, "1.1.*-*"), Some("1.1.9-beta"));
    }

    #[test]
    fn test_resolve_float_prerelease_label_prefix_stable_wins() {
        let versions: Vec<String> = ["1.2.0-rc.1", "1.2.0-rc.2", "1.2.0"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(resolve_float(&versions, "1.2.0-rc.*"), Some("1.2.0"));
    }

    #[test]
    fn test_resolve_float_prerelease_label_prefix_no_stable() {
        let versions: Vec<String> = ["1.2.0-rc.1", "1.2.0-rc.2", "1.2.0-beta"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(resolve_float(&versions, "1.2.0-rc.*"), Some("1.2.0-rc.2"));
    }

    /// #2596: the dot belongs to the label prefix, as in NuGet's `FloatRange`.
    #[test]
    fn test_resolve_float_dotted_label_prefix_keeps_its_dot() {
        let versions = ["1.2.0-rc1", "1.2.0-rc.1"];
        assert_eq!(resolve_float(&versions, "1.2.0-rc.*"), Some("1.2.0-rc.1"));
        assert_eq!(resolve_float(&versions[..1], "1.2.0-rc.*"), None);
    }

    #[test]
    fn test_resolve_float_label_prefix_ignores_case() {
        let versions = ["1.2.0-rc1", "1.2.0-rc.1"];
        assert_eq!(resolve_float(&versions, "1.2.0-RC*"), Some("1.2.0-rc1"));
    }

    #[test]
    fn test_resolve_float_applies_the_lower_bound() {
        let versions = ["1.0.0", "1.2.0-beta", "9.0.0"];
        assert_eq!(resolve_float(&versions, "1*-*"), None);
        assert_eq!(
            resolve_float(&["9.0.0", "10.2.0-beta"], "1*-*"),
            Some("10.2.0-beta")
        );
        assert_eq!(resolve_float(&["1.0.0", "1.10.0"], "1.1*"), Some("1.10.0"));
        assert_eq!(resolve_float(&["1.0.0"], "1.1*"), None);
        assert_eq!(resolve_float(&["14.0.1-alpha"], "14.0.1-beta*"), None);
    }

    #[test]
    fn test_resolve_float_floating_part_with_label() {
        let versions = ["13.0.1-beta1", "13.0.2-rc1", "13.1.0-beta1"];
        assert_eq!(
            resolve_float(&versions, "13.0.*-beta*"),
            Some("13.0.1-beta1")
        );
        assert_eq!(resolve_float(&versions, "*-rc*"), Some("13.0.2-rc1"));
    }

    #[test]
    fn test_resolve_float_no_match_returns_none() {
        let versions: Vec<String> = vec!["2.0.0".to_string()];
        assert_eq!(resolve_float(&versions, "1.1.*"), None);
    }

    #[test]
    fn test_resolve_float_invalid_pattern_returns_none() {
        let versions: Vec<String> = vec!["1.0.0".to_string()];
        assert_eq!(resolve_float(&versions, "not-a-pattern"), None);
    }

    /// #821: `$(...)`'s parentheses trip the shared grammar's nested-bracket guard, so this
    /// bracketed MSBuild property reference is now rejected outright rather than parsing to a
    /// bounded 0.0.0-0.0.0 interval as it used to — see `NuGetFormatter::requirement_is_placeholder`'s
    /// doc (source of the `Unresolved` classification since #1380) for why that classification
    /// still matters independently of this.
    #[test]
    fn test_parse_range_rejects_bracketed_msbuild_property_reference() {
        assert!(parse_range("[$(MinVersion),$(MaxVersion))").is_none());
    }

    /// #1595: a bounded range that can never be satisfied — inverted bounds, or a
    /// zero-width range with either bound exclusive — parses to `VersionRange::Empty`
    /// (well-formed, unsatisfiable), not `None` (malformed syntax): `Empty` keeps the
    /// requirement decidable so `satisfies` correctly reports `false` for every candidate,
    /// rather than becoming undecidable as a `None` would.
    #[test]
    fn test_parse_range_degenerate_bounded_range_is_empty() {
        for degenerate in ["[5.0,3.0]", "(3.0,3.0)", "[3.0,3.0)", "(3.0,3.0]"] {
            assert_matches!(
                parse_range(degenerate),
                Some(deps_core::interval::VersionRange::Empty),
                "expected {degenerate:?} to parse to Empty"
            );
            assert!(!satisfies("1.5.0", degenerate));
        }
        assert!(!matches!(
            parse_range("[3.0,3.0]"),
            Some(deps_core::interval::VersionRange::Empty)
        ));
    }

    /// #821: these shapes must be rejected (`parse_range` returns `None`), not silently
    /// accepted — before this fix, `parse_range`'s independent, less-hardened grammar
    /// accepted all five, so `satisfies` wrongly returned `true` for a candidate that should
    /// have been undecidable instead. The shared grammar in `deps_core::interval` (also used
    /// by `deps-maven`/`deps-gradle`) already rejected every one of these.
    #[test]
    fn test_satisfies_rejects_all_malformed_interval_shapes() {
        for malformed in ["[[1.0,2.0)", "[1.0,2.0,3.0]", "(1.0)", "[]", "[1.0,2.0)]"] {
            assert!(
                parse_range(malformed).is_none(),
                "expected {malformed:?} to be rejected by parse_range"
            );
            assert!(
                !satisfies("1.5.0", malformed),
                "expected {malformed:?} to never satisfy any candidate"
            );
        }
    }

    #[test]
    fn test_try_compare_versions_orders_strict_versions() {
        assert_eq!(try_compare_versions("1.0.9", "1.1.0"), Some(Ordering::Less));
        assert_eq!(
            try_compare_versions("1.0.0-beta.2", "1.0.0-beta.10"),
            Some(Ordering::Less)
        );
        assert_eq!(
            try_compare_versions("1.0.0+a", "1.0.0+b"),
            Some(Ordering::Equal)
        );
        assert_eq!(
            try_compare_versions("1.2.3.4", "1.2.3"),
            Some(Ordering::Greater)
        );
    }

    #[test]
    fn test_try_compare_versions_rejects_malformed_versions() {
        for bad in [
            "",
            "1.x",
            "1..2",
            "1.2.3.4.5",
            "a",
            "1.0-",
            "1.0-be ta",
            "1.0+",
            "-1.0",
            "99999999999999999999999.0",
            "1.0-a..b",
            "*",
            "1.*",
            "[1.0,2.0)",
        ] {
            assert_eq!(try_compare_versions(bad, "1.0"), None, "{bad}");
            assert_eq!(try_compare_versions("1.0", bad), None, "{bad}");
        }
    }
}
