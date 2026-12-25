use crate::types::{NpmDependency, NpmDependencyOrigin, NpmDependencySection, NpmRegistryEntry};
use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, ComparatorOperator, DependencyFormatter, DiagnosticMessages,
    DiagnosticPolicy, MAX_REQUIREMENT_LEN, OsvNaming, PackageNaming, PackageRendering,
    RecognisedRequirement, RequirementMatcher, RequirementResolution, RewriteTarget, SourcePolicy,
    VersionGrammar, bare_meaning, format_version_replacing_by_shape, grammar_candidates,
    grammar_matcher, is_strict_comparator_list, requirement_len_exceeds_cap,
    up_to_date_via_compiled_matcher,
};
use deps_core::osv::{LockResolution, NonPublicRoute};
use deps_core::{ConcreteVersion, EcosystemId, InvalidPackageName, PackageName, VersionReq};
use std::borrow::Cow;

/// Failure from [`parse_range_safe`]: either `node_semver`'s own parse rejection, or the
/// parser panicking instead of returning one.
#[derive(Debug, thiserror::Error)]
pub enum RangeParseError {
    /// `node_semver::Range::parse` returned `Err` normally.
    #[error(transparent)]
    Malformed(#[from] node_semver::SemverError),
    /// `node_semver::Range::parse` panicked instead of returning `Err` (#1630: certain
    /// short, well-formed-looking inputs, e.g. `"~*"`, hit an internal `unreachable!()` in
    /// `node_semver` 2.2.0's range-parsing state machine).
    #[error("node_semver panicked while parsing a range")]
    Panicked,
    /// The requirement exceeds [`MAX_REQUIREMENT_LEN`] bytes and was rejected before
    /// reaching `node_semver` (#1483, #1653).
    #[error("version requirement exceeds {max} bytes")]
    TooLong {
        /// The byte cap that was exceeded.
        max: usize,
    },
}

/// Whether a version component (as split on `.`) is a wildcard token (`x`/`X`/`*`) or a
/// clean, fully-numeric value (see [`is_clean_numeral`]). The *last* component tolerates a
/// trailing `-prerelease` suffix on the *wildcard* token too (e.g. `"x-beta"` from
/// `"=x.x.x-beta"`, #1646) — real npm still
/// resolves a fully-wildcard component set with a prerelease tag on the last component to
/// "any version" (live-verified). This tolerance is deliberately restricted to the last
/// component: `"~1.x-beta.3"` is not valid npm range grammar (a prerelease suffix belongs
/// only on the version's final component, confirmed live to be a real npm parse error, #1646
/// impl-critic M2) and must not be silently accepted as a wildcard middle component. `None`
/// covers anything else (e.g. empty, or otherwise malformed) — [`classify_token_shape`]
/// treats that as "can't tell" rather than guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VersionComponentKind {
    Wildcard,
    Concrete,
}

/// Whether `part` is a clean, fully-numeric version component — nothing but ASCII digits,
/// no suffix of any kind. Deliberately stricter than a `starts_with` prefix check (a prior
/// version of this classifier used that looser check and, once shape 3's `TildeWildcardPatch`
/// rewrite started treating a `Concrete` match as "safe to substitute", it let a malformed or
/// suffixed trailing component — `"3-alpha"`, `"3+build"`, `"3abc"`, or `"3.4"` folded into
/// one component by `splitn(3, '.')` — silently misclassify as a clean patch number and get
/// rewritten away, discarding the differentiating suffix instead of erroring, #1646
/// code-review finding). All four of those shapes are confirmed live to panic
/// `node_semver::Range::parse` outright, same as a genuine `~1.x.3` — they must fall through
/// to the safe `catch_unwind` backstop, not be misclassified as `Concrete`.
fn is_clean_numeral(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
}

/// Classifies up to the first 3 dot-separated components of a partial-version-shaped
/// substring (e.g. `"1.x.3-beta"` from `"~1.x.3-beta"`, taken after stripping the `~`/`~>`/`=`
/// operator). Returns `None` for any component that is neither a wildcard token (a trailing
/// `-prerelease` suffix is only tolerated on the *last* component's wildcard check, see
/// [`VersionComponentKind`] — this tolerance does not extend to the `Concrete` check, see
/// [`is_clean_numeral`]) nor a clean, fully-numeric value, so [`classify_token_shape`] can
/// fall back to `catch_unwind` instead of guessing.
fn partial_version_components(version: &str) -> Option<Vec<VersionComponentKind>> {
    let parts: Vec<&str> = version.splitn(3, '.').collect();
    let last_index = parts.len() - 1;
    parts
        .iter()
        .enumerate()
        .map(|(index, part)| {
            let wildcard_token = if index == last_index {
                part.split('-').next().unwrap_or(part)
            } else {
                *part
            };
            if matches!(wildcard_token, "x" | "X" | "*") {
                Some(VersionComponentKind::Wildcard)
            } else if is_clean_numeral(part) {
                Some(VersionComponentKind::Concrete)
            } else {
                None
            }
        })
        .collect()
}

/// Re-merges a bare `~`/`~>`/`=`/`<=` operator token with the token immediately following it.
/// `node_semver`-compatible tooling binds internal whitespace right after these operators to
/// the same comparator (`"~ *"` behaves as `"~*"` — verified live against npm's own `semver`
/// package for #1646), but naive whitespace-splitting tokenization otherwise treats them as
/// two independent AND'd tokens, which neither [`classify_token_shape`] recognizes nor
/// `node_semver` can parse (both halves fail: `"~"` alone and `"*"` alone).
///
/// Borrows every token unchanged (`Cow::Borrowed`) and only allocates for the merged pair
/// itself — this runs on every [`parse_range_safe`] call, most of which see an ordinary
/// requirement with nothing to merge, so the common case stays allocation-free (#1646
/// code-review perf note).
fn merge_bare_operator_tokens<'a>(tokens: impl Iterator<Item = &'a str>) -> Vec<Cow<'a, str>> {
    let mut merged = Vec::new();
    let mut pending_operator = None;
    for token in tokens {
        if let Some(operator) = pending_operator.take() {
            merged.push(Cow::Owned(format!("{operator}{token}")));
        } else if matches!(token, "~" | "~>" | "=" | "<=") {
            pending_operator = Some(token);
        } else {
            merged.push(Cow::Borrowed(token));
        }
    }
    merged.extend(pending_operator.map(Cow::Borrowed));
    merged
}

/// Exclusive upper bound that replaces a partial `<=` operand (#1972): `node_semver` 2.2.0
/// reads `<=1` as `<=1.0.0-0`, but npm admits every `1.x.y`. Holds the already-incremented
/// component(s), so `<=1` is `Major(2)` and `<=1.2` is `MajorMinor { major: 1, minor: 3 }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartialUpper {
    Major(u64),
    MajorMinor { major: u64, minor: u64 },
}

impl PartialUpper {
    fn render(self) -> String {
        match self {
            Self::Major(major) => format!("<{major}.0.0-0"),
            Self::MajorMinor { major, minor } => format!("<{major}.{minor}.0-0"),
        }
    }
}

/// Outcome of [`classify_token_shape`] for a single whitespace-delimited comparator token
/// known to hit one of `node_semver` 2.2.0's `unreachable!()` panics (#1630).
enum TokenShape {
    /// No real narrower value exists to substitute — matches everything (wildcard major, e.g.
    /// `~*`, `~>*`, `=x.x.x-beta`). Rewritten to a bare `*` before re-parsing, which is
    /// `node_semver`'s own always-parseable "any version" token.
    Unresolvable,
    /// Concrete-wildcard-concrete tilde (`~1.x.3`, `~>1.x.3`, #1646): unlike `Unresolvable`,
    /// this has a precise real equivalent, since a wildcard minor already makes the trailing
    /// concrete patch irrelevant to the resulting bound — `~1.x.3` and `~1.x` share the same
    /// npm-verified bound (`>=1.0.0 <2.0.0-0`), and `~>` is npm's own documented synonym for
    /// `~` (live-verified: `~>1.x.3` resolves identically to `~1.x.3`, #1646 impl-critic S1 —
    /// treating it as `Unresolvable` instead would silently substitute "any version" for a
    /// narrower real bound, a *wrong* answer, strictly worse than the pre-#1646 safe `Err`).
    /// Rewritten to `~{major}.x` before re-parsing, dropping the `~>`/`~` distinction since
    /// npm doesn't make one for this shape either.
    TildeWildcardPatch { major: String },
    /// Partial `<=` operand (`<=1`, `<=1.2`, `<=1.x`, #1972): `node_semver` evaluates these
    /// as `<=N.0.0-0`, which excludes `1.2.3`. Rewritten to the equivalent exclusive upper
    /// bound. Unlike the panic shapes above, `node_semver` parses these without error, they
    /// are just evaluated wrongly.
    PartialLessOrEqual(PartialUpper),
}

/// Classifies the operand of a `<=` token (after the operator). `<=*` / `<=x.x.x` is
/// [`TokenShape::Unresolvable`]; full versions, prereleases, builds, malformed input and
/// `u64` overflow are `None` and keep their `node_semver` behaviour.
fn classify_less_or_equal_operand(operand: &str) -> Option<TokenShape> {
    let parts: Vec<&str> = operand
        .strip_prefix('v')
        .unwrap_or(operand)
        .split('.')
        .collect();
    if parts.len() > 3 {
        return None;
    }
    let mut numbers = Vec::with_capacity(parts.len());
    let mut seen_wildcard = false;
    for part in parts {
        if matches!(part, "x" | "X" | "*") {
            seen_wildcard = true;
        } else if seen_wildcard || !is_clean_numeral(part) {
            return None;
        } else {
            numbers.push(part.parse::<u64>().ok()?);
        }
    }
    match numbers.as_slice() {
        [] => Some(TokenShape::Unresolvable),
        [major] => Some(TokenShape::PartialLessOrEqual(PartialUpper::Major(
            major.checked_add(1)?,
        ))),
        [major, minor] => Some(TokenShape::PartialLessOrEqual(PartialUpper::MajorMinor {
            major: *major,
            minor: minor.checked_add(1)?,
        })),
        _ => None,
    }
}

/// Classifies a single, already-merged (see [`merge_bare_operator_tokens`]) comparator token
/// against the `node_semver` 2.2.0 `unreachable!()` panic shapes reachable from user input
/// (#1630, confirmed by reading `node_semver`'s own tilde/equals match arms in `range.rs`):
/// a tilde token (plain or `~>` — npm treats them as synonyms) whose partial version has a
/// wildcard major, regardless of trailing components (`~*`, `~x.2.3`, ...) — npm resolves all
/// of these to "any version" (live-verified, #1639); a tilde token whose minor is a wildcard
/// while its patch is concrete (`~1.x.3`, `~>1.x.3`, #1646); or an equals token whose *every*
/// present component is a wildcard (`~x`, `=x.x.x`, `=X.x`, #1639 — unlike tilde, an equals
/// token with a wildcard major but any concrete trailing component, e.g. `=x.2.3`, is a genuine
/// npm parse error, not "any version": live-verified against npm's own `semver` package).
///
/// Returns `None` for anything this can't classify, so [`parse_range_safe`] falls back to
/// `catch_unwind` instead of guessing. Mirrors the `deps-pypi`/`pep508_rs` precedent's shape: a
/// cheap pre-check that keeps the common cases off the panic-unwind-log path, not a full
/// grammar re-implementation — caret (`^`) ranges are not checked here since `node_semver`'s
/// caret match arms have no equivalent gap. Must never return `Some` for a token `node_semver`
/// can parse and evaluate correctly as-is (a false positive would silently rewrite valid
/// input); the one deliberate exception is a partial `<=` operand, which `node_semver` parses
/// but evaluates wrongly (#1972, see [`TokenShape::PartialLessOrEqual`]). For
/// `Unresolvable` specifically — rewritten to `*` and re-parsed rather than rejecting the whole
/// requirement outright, see [`parse_range_safe`] — must never return `Some(Unresolvable)` for
/// a shape that actually has a narrower real bound (that would silently produce a wrong,
/// overly permissive answer instead of a safe `Err`).
fn classify_token_shape(token: &str) -> Option<TokenShape> {
    if let Some(rest) = token.strip_prefix("~>").or_else(|| token.strip_prefix('~')) {
        let unprefixed = rest.strip_prefix('v').unwrap_or(rest);
        if let Some(comps) = partial_version_components(unprefixed)
            && comps.first() == Some(&VersionComponentKind::Wildcard)
        {
            return Some(TokenShape::Unresolvable);
        }
        let comps = partial_version_components(rest)?;
        if matches!(
            comps.as_slice(),
            [
                VersionComponentKind::Concrete,
                VersionComponentKind::Wildcard,
                VersionComponentKind::Concrete
            ]
        ) {
            return Some(TokenShape::TildeWildcardPatch {
                major: rest.split('.').next()?.to_string(),
            });
        }
        return None;
    }
    if let Some(operand) = token.strip_prefix("<=") {
        return classify_less_or_equal_operand(operand);
    }
    if let Some(rest) = token.strip_prefix('=') {
        let unprefixed = rest.strip_prefix('v').unwrap_or(rest);
        let comps = partial_version_components(unprefixed)?;
        if comps
            .iter()
            .all(|comp| *comp == VersionComponentKind::Wildcard)
        {
            return Some(TokenShape::Unresolvable);
        }
    }
    None
}

/// Panic-safe wrapper around [`node_semver::Range::parse`].
///
/// `node_semver` 2.2.0 has a reachable `unreachable!()` panic (#1630) for certain short
/// npm range strings instead of returning `Err`, which would otherwise crash the LSP
/// request handling this feeds (hover/completion/diagnostics/inlay hints all resolve
/// dependency requirements through it). Every `node_semver::Range::parse` call in
/// `deps-npm` and `deps-deno` (which delegates its own `npm:`/`jsr:` range parsing here)
/// must route through this wrapper instead of calling `node_semver::Range::parse`
/// directly.
///
/// `classify_token_shape` rejects/rewrites the known panic shapes upfront so the panic
/// path stays a rare backstop rather than the common path for these inputs (avoids a
/// `thread ... panicked at ...` block on stderr, plus a full backtrace under
/// `RUST_BACKTRACE=1`, on every re-diagnose of a manifest containing one) — mirrors why the
/// `deps-pypi`/`pep508_rs` precedent pre-validates before its own `catch_unwind` backstop.
///
/// A bare wildcard-major comparator (`~*`, `=x.x.x`, ...) has no narrower real value to
/// substitute, so it's rewritten to a bare `*` (`node_semver`'s own always-parseable "any
/// version" token) and re-parsed — whether it's the whole requirement on its own (#1639) or
/// combined with another comparator via `||`/whitespace (`*` doesn't narrow an AND'd
/// comparator's bound, and unions to "any version" across `||` — live-verified for #1646),
/// e.g. `"^1.0.0 ~*"` resolves to `^1.0.0`'s own bound rather than failing. `~1.x.3`/`~>1.x.3`
/// (#1646) are unconditionally rewritten to their real bound-equivalent `~1.x` instead — see
/// `TokenShape::TildeWildcardPatch`.
///
/// # Errors
///
/// Returns [`RangeParseError::TooLong`] when `requirement` exceeds
/// [`MAX_REQUIREMENT_LEN`] bytes (checked before any parsing, #1483),
/// [`RangeParseError::Malformed`] for an ordinary unparseable range, and
/// [`RangeParseError::Panicked`] when `node_semver` panics (or would panic, per the
/// pre-check above) instead — both are `Err`, so a caller that already treats a malformed
/// range as "unresolved"/"no match" needs no separate panic branch of its own.
///
/// # Examples
///
/// ```
/// # use std::assert_matches;
/// use deps_npm::parse_range_safe;
///
/// assert!(parse_range_safe("^1.0.0").is_ok());
/// assert!(parse_range_safe("not a range").is_err());
/// // Previously panicked (#1630), then a safe-but-wrong `Err` (npm actually resolves this to
/// // "any version"); now correctly `Ok` (#1639).
/// assert!(parse_range_safe("~*").is_ok());
/// // #1639: unlike tilde, an equals wildcard-major with any concrete trailing component is a
/// // genuine npm parse error, not "any version" (live-verified against npm's own `semver`).
/// assert!(parse_range_safe("=x.2.3").is_err());
/// assert!(parse_range_safe("=x.x.x").is_ok());
/// // #1646: combined with another comparator, the wildcard half no longer blocks the whole
/// // requirement from resolving.
/// assert!(parse_range_safe("^1.0.0 ~*").is_ok());
/// // #1646: `~1.x.3` now resolves to its real bound-equivalent `~1.x`, rather than failing.
/// assert!(parse_range_safe("~1.x.3").is_ok());
/// // #1646 impl-critic S1: `~>` is npm's own synonym for `~`, so `~>1.x.3` gets the same
/// // precise treatment — critically, `~>1.x.3 || ^3.0.0` must NOT resolve to "any version".
/// assert!(parse_range_safe("~>1.x.3").is_ok());
/// assert!(parse_range_safe("~>1.x.3 || ^3.0.0").is_ok());
/// // #1653: an oversized requirement is rejected before parsing.
/// use deps_core::lsp_helpers::MAX_REQUIREMENT_LEN;
/// use deps_npm::RangeParseError;
/// assert_matches!(
///     parse_range_safe(&"1".repeat(MAX_REQUIREMENT_LEN + 1)),
///     Err(RangeParseError::TooLong { max: MAX_REQUIREMENT_LEN })
/// );
/// ```
pub fn parse_range_safe(requirement: &str) -> Result<node_semver::Range, RangeParseError> {
    if requirement_len_exceeds_cap(requirement) {
        return Err(RangeParseError::TooLong {
            max: MAX_REQUIREMENT_LEN,
        });
    }
    let branches: Vec<Vec<(Cow<'_, str>, Option<TokenShape>)>> = requirement
        .split("||")
        .map(|branch| {
            merge_bare_operator_tokens(branch.split_whitespace())
                .into_iter()
                .map(|token| {
                    let shape = classify_token_shape(&token);
                    (token, shape)
                })
                .collect()
        })
        .collect();

    let rewrite_branch = |branch: &[(Cow<'_, str>, Option<TokenShape>)]| -> String {
        branch
            .iter()
            .map(|(token, shape)| match shape {
                Some(TokenShape::Unresolvable) => "*".to_string(),
                Some(TokenShape::TildeWildcardPatch { major }) => format!("~{major}.x"),
                Some(TokenShape::PartialLessOrEqual(upper)) => upper.render(),
                None => token.as_ref().to_string(),
            })
            .collect::<Vec<_>>()
            .join(" ")
    };

    let needs_rewrite = branches.iter().flatten().any(|(_, shape)| shape.is_some());

    // npm requires every `||`-branch to be independently valid — a wildcard branch
    // (rewritten to `*`) doesn't get a free pass for its siblings. `node_semver`'s own
    // combined-string parse doesn't always enforce this (observed to silently tolerate a
    // malformed branch once an already-matches-everything `*` branch is present), so each
    // rewritten branch is validated on its own before trusting the combined result.
    if needs_rewrite && branches.len() > 1 {
        for branch in &branches {
            let branch_str = rewrite_branch(branch);
            match std::panic::catch_unwind(|| node_semver::Range::parse(&branch_str)) {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(RangeParseError::from(e)),
                Err(_) => {
                    tracing::warn!(
                        requirement,
                        "node_semver panicked parsing a range branch, treating it as unparseable (#1630)"
                    );
                    return Err(RangeParseError::Panicked);
                }
            }
        }
    }

    let rewritten = needs_rewrite.then(|| {
        branches
            .iter()
            .map(|branch| rewrite_branch(branch))
            .collect::<Vec<_>>()
            .join(" || ")
    });
    let target = rewritten.as_deref().unwrap_or(requirement);

    match std::panic::catch_unwind(|| node_semver::Range::parse(target)) {
        Ok(result) => result.map_err(RangeParseError::from),
        Err(_) => {
            tracing::warn!(
                requirement,
                "node_semver panicked parsing a range, treating it as unparseable (#1630)"
            );
            Err(RangeParseError::Panicked)
        }
    }
}

/// Whether `version` is explicitly excluded by an OR-alternation gap in npm's `||`-joined
/// range grammar (#1601). `node_semver::Range`'s own bound values are private, so each
/// branch's admitted span is probed via its public `allows_any` rather than read as literal
/// edges (`deps-maven`'s/`deps-composer`'s approach) —
/// [`deps_core::interval::union_gap_excludes`] is the shared, representation-agnostic
/// predicate all three route through.
///
/// A branch that admits nothing at all (an internally-contradictory comparator set, e.g.
/// `">1.0.0 <1.0.0"`) is excluded from both the "past" and "before" sides rather than
/// spuriously satisfying both simultaneously — mirroring `deps-maven`'s own
/// [`deps_core::interval::VersionRange::Empty`] handling.
///
/// Each branch's satisfiability (`allows_any(&any)`) is computed once, up front, and paired
/// with the branch itself — not recomputed inside both the `admits_at_or_above` and
/// `admits_at_or_below` closures (code-review perf finding), since `union_gap_excludes` calls
/// each closure once per branch on every invocation.
fn node_semver_or_gap_excludes(
    branches: &[node_semver::Range],
    candidate: &node_semver::Version,
) -> bool {
    if branches.len() < 2 {
        return false;
    }
    let Ok(at_or_above) = parse_range_safe(&format!(">={candidate}")) else {
        return false;
    };
    let Ok(at_or_below) = parse_range_safe(&format!("<={candidate}")) else {
        return false;
    };
    let any = node_semver::Range::any();
    let members: Vec<(&node_semver::Range, bool)> = branches
        .iter()
        .map(|branch| (branch, branch.allows_any(&any)))
        .collect();
    deps_core::interval::union_gap_excludes(
        &members,
        |(branch, _satisfiable)| branch.satisfies(candidate),
        |(branch, satisfiable)| !satisfiable || branch.allows_any(&at_or_above),
        |(branch, satisfiable)| !satisfiable || branch.allows_any(&at_or_below),
    )
}

/// A requirement compiled by [`NodeSemverGrammar`].
///
/// `branches` is the requirement split on its top-level `||` and individually re-parsed, needed
/// only for the OR-alternation-gap check of
/// [`RequirementMatcher::explicitly_excludes`] (#1601), since `node_semver::Range`'s own bound
/// sets are private.
#[derive(Debug)]
pub struct NodeSemverRange {
    range: node_semver::Range,
    branches: Vec<node_semver::Range>,
}

/// The `node_semver::Range` grammar npm's registry and JSR both use for matching.
///
/// The single source of truth for `deps-npm`'s own [`NpmFormatter`] and `deps-deno`'s
/// `DenoFormatter` (#1478).
///
/// Compiling guards against an unresolved placeholder itself (#1374/#1377): a requirement for
/// which `deps_core::lsp_helpers::requirement_contains_template_placeholder` says `true` never
/// reaches `node_semver::Range::parse`, which might otherwise parse a placeholder-shaped string
/// loosely into an incorrect concrete range instead of failing closed. This internal guard only
/// ever runs that one shared detector, so a formatter that overrides
/// `RequirementResolution::bounded_requirement_is_unresolved` with native placeholder syntax of
/// its own must still check it before compiling.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{BoundedVersionReq, grammar_matcher};
/// use deps_core::{ConcreteVersion, VersionReq};
/// use deps_npm::NodeSemverGrammar;
///
/// let requirement = VersionReq::new("^1.0.0");
/// let bounded = BoundedVersionReq::new(&requirement).unwrap();
/// let matcher = grammar_matcher(NodeSemverGrammar, bounded).unwrap();
/// assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
/// assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
/// assert!(matcher.strict_prerelease_exclusion());
///
/// // An unresolved template placeholder never reaches `node_semver::Range::parse`.
/// let placeholder = VersionReq::new("{{ version }}");
/// let bounded = BoundedVersionReq::new(&placeholder).unwrap();
/// assert!(grammar_matcher(NodeSemverGrammar, bounded).is_none());
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct NodeSemverGrammar;

impl VersionGrammar for NodeSemverGrammar {
    type Version = node_semver::Version;
    type Compiled = NodeSemverRange;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<node_semver::Version> {
        node_semver::Version::parse(version.as_str()).ok()
    }

    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<NodeSemverRange> {
        let requirement = requirement.as_str();
        if deps_core::lsp_helpers::requirement_contains_template_placeholder(requirement) {
            return None;
        }
        let range = parse_range_safe(requirement).ok()?;
        let branches = requirement
            .split("||")
            .filter_map(|branch| parse_range_safe(branch.trim()).ok())
            .collect();
        Some(NodeSemverRange { range, branches })
    }

    fn satisfies(&self, compiled: &NodeSemverRange, version: &node_semver::Version) -> bool {
        compiled.range.satisfies(version)
    }

    /// `node_semver::Range::satisfies` excludes pre-releases unless the requirement itself pins
    /// the same `X.Y.Z` tuple with a pre-release tag: strict SemVer 2.0.0 semantics (#299).
    fn strict_prerelease_exclusion(&self, _: &NodeSemverRange) -> bool {
        true
    }

    /// #1601 (same class as Maven's #1590 disjoint-range gap and Composer's `||`-gap): a version
    /// not satisfied by any `||`-branch can still sit strictly between two of them, with nothing
    /// admitted in the gap.
    fn explicitly_excludes(
        &self,
        compiled: &NodeSemverRange,
        version: &node_semver::Version,
    ) -> bool {
        node_semver_or_gap_excludes(&compiled.branches, version)
    }
}

/// Maximum name length npm's registry accepts.
///
/// npm counts UTF-16 code units; this counts Unicode scalar values
/// (`str::chars().count()`) instead, which undercounts names containing
/// characters outside the Basic Multilingual Plane. Still strictly more
/// accurate than a byte-length check for the common case of non-ASCII names
/// within the BMP.
const MAX_NAME_LENGTH: usize = 214;

/// Names npm's own validator hard-rejects regardless of character content.
const BLOCKED_NAMES: [&str; 2] = ["node_modules", "favicon.ico"];

/// Reports whether every character of `segment` is in npm's unreserved set —
/// the set `encodeURIComponent` leaves untouched (`A-Za-z0-9` plus
/// `! ' ( ) * - . _ ~`). This mirrors npm's actual
/// `encodeURIComponent(segment) === segment` check: any other ASCII
/// punctuation or any non-ASCII character fails it.
fn is_url_friendly_segment(segment: &str) -> bool {
    segment.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '!' | '\'' | '(' | ')' | '*' | '-' | '.' | '_' | '~')
    })
}

/// [`EcosystemFormatter`](deps_core::lsp_helpers::EcosystemFormatter) implementation for npm.
pub struct NpmFormatter;

impl PackageNaming for NpmFormatter {
    /// Lints `name` against npm's own `validate-npm-package-name` rules.
    ///
    /// Deliberately permissive beyond what npm hard-rejects: uppercase letters are
    /// allowed (npm only warns for legacy packages, never rejects), and any
    /// character in npm's unreserved set (`! ' ( ) * - . _ ~` plus alphanumerics)
    /// is accepted, matching npm's `encodeURIComponent(name) === name` check
    /// exactly rather than an approximation of it.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] if `name` is empty, exceeds 214 characters,
    /// starts with `.` or `_`, is a reserved name (`node_modules`, `favicon.ico`),
    /// has a malformed `@scope/name` structure, or contains a character outside
    /// npm's unreserved set.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        if name.is_empty() {
            return Err(InvalidPackageName::new("name cannot be empty"));
        }
        if name.chars().count() > MAX_NAME_LENGTH {
            return Err(InvalidPackageName::new(format!(
                "name cannot exceed {MAX_NAME_LENGTH} characters"
            )));
        }
        if name.starts_with('.') {
            return Err(InvalidPackageName::new("name cannot start with a period"));
        }
        if name.starts_with('_') {
            return Err(InvalidPackageName::new(
                "name cannot start with an underscore",
            ));
        }
        if BLOCKED_NAMES
            .iter()
            .any(|blocked| name.eq_ignore_ascii_case(blocked))
        {
            return Err(InvalidPackageName::new(format!(
                "'{name}' is a reserved name"
            )));
        }

        // Scoped names are `@scope/name`; anything else with a '/' is invalid.
        let (scope, pkg_name) = match name.split_once('/') {
            Some((scope, pkg_name)) => {
                let Some(scope) = scope.strip_prefix('@') else {
                    return Err(InvalidPackageName::new("unscoped name cannot contain '/'"));
                };
                (Some(scope), pkg_name)
            }
            None => (None, name),
        };

        if let Some(scope) = scope {
            if scope.is_empty() {
                return Err(InvalidPackageName::new("scope cannot be empty"));
            }
            if !is_url_friendly_segment(scope) {
                return Err(InvalidPackageName::new(
                    "scope contains characters that are not URL-friendly",
                ));
            }
        }

        if pkg_name.is_empty() {
            return Err(InvalidPackageName::new("name cannot be empty"));
        }
        if pkg_name.contains('/') {
            return Err(InvalidPackageName::new(
                "name cannot contain more than one '/'",
            ));
        }
        if !is_url_friendly_segment(pkg_name) {
            return Err(InvalidPackageName::new(
                "name contains characters that are not URL-friendly",
            ));
        }

        Ok(())
    }
}

/// The precision a bare partial node-semver requirement (`5`, `1.2`) was written at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartialPrecision {
    Major,
    MajorMinor,
}

impl PartialPrecision {
    /// `Some` only for a bare 1- or 2-component all-digit requirement (an x-range), never for
    /// an operator-bearing, wildcard, or full `X.Y.Z` requirement.
    fn of(current: &str) -> Option<Self> {
        let mut parts = current.trim().split('.');
        let all_digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        parts.next().filter(|p| all_digits(p))?;
        match (parts.next(), parts.next()) {
            (None, _) => Some(Self::Major),
            (Some(minor), None) if all_digits(minor) => Some(Self::MajorMinor),
            _ => None,
        }
    }

    fn render(self, version: &node_semver::Version) -> String {
        match self {
            Self::Major => version.major.to_string(),
            Self::MajorMinor => format!("{}.{}", version.major, version.minor),
        }
    }
}

/// Whether `requirement` is a node-semver range that may be rewritten, for npm and Deno.
///
/// No comma; every `||` branch is either `operand - operand` or whitespace-separated `<`,
/// `<=`, `>`, `>=`, `=`, `~`, `~>`, `^` or bare comparators. An operand is an optional `v`,
/// one to three numbers or `x`/`X`/`*` wildcards, a `-prerelease` after all three, and an
/// optional `+build`. Stricter than [`parse_range_safe`], which reads a comma or a single
/// pipe, and also admits `^x` and `^*`, which it rejects.
///
/// # Examples
///
/// ```
/// use deps_npm::recognises_node_requirement;
///
/// assert!(recognises_node_requirement("^1.2 || 2.x"));
/// assert!(recognises_node_requirement("1.0.0 - 2.0.0"));
/// assert!(!recognises_node_requirement(">=1.0, <2.0"));
/// assert!(!recognises_node_requirement("==1.0.0"));
/// ```
#[must_use]
pub fn recognises_node_requirement(requirement: &str) -> bool {
    !requirement.contains(',') && requirement.split("||").all(is_node_branch)
}

fn is_node_branch(branch: &str) -> bool {
    if let Some((low, high)) = branch.split_once(" - ") {
        return is_node_operand(low.trim()) && is_node_operand(high.trim());
    }
    !branch.contains('|')
        && !branch.split_whitespace().any(|token| token == "-")
        && is_strict_comparator_list(branch, |operator, operand| {
            matches!(
                operator,
                ComparatorOperator::Bare
                    | ComparatorOperator::Less
                    | ComparatorOperator::LessOrEqual
                    | ComparatorOperator::Greater
                    | ComparatorOperator::GreaterOrEqual
                    | ComparatorOperator::Equal
                    | ComparatorOperator::Tilde
                    | ComparatorOperator::TildeGreater
                    | ComparatorOperator::Caret
            ) && is_node_operand(operand)
        })
}

fn is_node_operand(operand: &str) -> bool {
    let operand = operand.strip_prefix('v').unwrap_or(operand);
    let (version, build) = operand
        .split_once('+')
        .map_or((operand, None), |(version, build)| (version, Some(build)));
    let (core, prerelease) = version
        .split_once('-')
        .map_or((version, None), |(core, pre)| (core, Some(pre)));
    let is_suffix = |suffix: &str| {
        suffix
            .split('.')
            .all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    };
    let is_part = |part: &str| {
        matches!(part, "x" | "X" | "*")
            || (!part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part == "0" || !part.starts_with('0')))
    };
    let parts = core.split('.').count();
    parts <= 3
        && (prerelease.is_none() || parts == 3)
        && core.split('.').all(is_part)
        && prerelease.is_none_or(is_suffix)
        && build.is_none_or(is_suffix)
}

/// Renders a security-fix or fallback target for the node-semver requirement `current`.
///
/// Same as [`format_node_semver_replacing`] without the bare-partial precision rule, because
/// `5` -> `6` would admit older, possibly affected `6.x` releases below the target.
#[must_use]
pub fn format_node_semver_replacing_floor(version: &ConcreteVersion, current: &str) -> String {
    format_version_replacing_by_shape(
        version,
        current,
        bare_meaning(EcosystemId::Npm),
        RewriteTarget::Floor,
        || version.as_str().to_string(),
    )
}

/// Renders `version` as a replacement for the node-semver requirement `current` (npm and Deno).
///
/// A bare partial requirement (`5`, `1.2`) keeps its precision (`6`, `1.3`) so the rewrite
/// preserves the x-range meaning (#1895); a pre-release target falls back to the full exact
/// version, because a truncated form would not select it. Every other shape follows
/// [`format_version_replacing_by_shape`]: an explicit `^`/`~`/`=` operator is kept and the rest
/// collapse to a bare exact pin (#1576, #1885).
#[must_use]
pub fn format_node_semver_replacing(version: &ConcreteVersion, current: &str) -> String {
    let exact = || version.as_str().to_string();
    if let Some(precision) = PartialPrecision::of(current)
        && let Ok(parsed) = node_semver::Version::parse(version.as_str())
        && !parsed.is_prerelease()
    {
        return precision.render(&parsed);
    }
    format_version_replacing_by_shape(
        version,
        current,
        bare_meaning(EcosystemId::Npm),
        RewriteTarget::Update,
        exact,
    )
}

impl PackageRendering for NpmFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        version.to_string()
    }

    /// See [`format_node_semver_replacing`].
    fn format_version_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        format_node_semver_replacing(version, current)
    }

    /// A bare version is an exact pin for node-semver, so it is the narrowest rendering that
    /// excludes a newer withheld version from a caret/tilde range (#1892).
    fn format_version_exact_pin(&self, version: &ConcreteVersion) -> Option<String> {
        Some(self.format_version_for_text_edit(version))
    }

    fn package_url(&self, name: &PackageName) -> String {
        crate::registry::package_url(name.as_str())
    }
}

impl RequirementResolution for NpmFormatter {
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        recognises_node_requirement(requirement.as_str())
    }

    fn requirement_tag(
        &self,
        requirement: &deps_core::VersionReq,
    ) -> Option<deps_core::lsp_helpers::RequirementTag> {
        deps_core::lsp_helpers::dist_tag(requirement.as_str())
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        let text = requirement.as_str();
        // A bare word is a dist-tag.
        deps_core::lsp_helpers::is_version_word(text)
            || deps_core::lsp_helpers::is_comparator_list(text)
    }

    /// Precise npm semver range semantics through [`NodeSemverGrammar`], unlike the default
    /// `version_satisfies_requirement` heuristic this method deliberately does not reuse (see
    /// that method's docs). The unresolved-placeholder guard (#1374/#1377) lives inside the
    /// grammar itself; see its doc for why that's safe without an extra
    /// `self.requirement_is_unresolved` check here.
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(NodeSemverGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(NodeSemverGrammar, candidates))
    }

    /// Answers through the compiled npm matcher (#1656): the shared default's heuristic
    /// misreads comparators, `||`, hyphen ranges, and wildcard tilde/equals as outdated.
    fn is_bounded_requirement_up_to_date(
        &self,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> bool {
        up_to_date_via_compiled_matcher(self, requirement, latest)
    }

    // #1370/#1374/#1379/#1391: npm's requirement grammar has no placeholder syntax of its
    // own — `RequirementResolution::bounded_requirement_is_placeholder`'s shared default (the
    // `requirement_contains_template_placeholder` detector) already covers the only
    // unresolved shape npm has, so no override is needed here.
}

impl DiagnosticMessages for NpmFormatter {
    fn yanked_message(&self) -> &'static str {
        "This version is deprecated"
    }

    fn yanked_label(&self) -> &'static str {
        "*(deprecated)*"
    }
}

impl SourcePolicy for NpmFormatter {
    /// FR-009: widens [`SourcePolicy::can_resolve_source`] so a `.npmrc`-resolved
    /// `AlternateRegistry` is resolvable alongside the default public `Registry` — gates
    /// hover/diagnostics/code-actions onto the router's per-source dispatch
    /// (`NpmRegistry::fetch_versions`) instead of the source-blind path. `CustomRegistry`
    /// (FR-006's fail-closed state) keeps the default's `false`.
    fn resolves_alternate_registry(&self) -> bool {
        true
    }
}

impl DiagnosticPolicy for NpmFormatter {}

impl OsvNaming for NpmFormatter {}

impl DependencyFormatter for NpmFormatter {
    type Dep = NpmDependency;

    fn format_version_replacing_floor_for(
        &self,
        _dep: &NpmDependency,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        format_node_semver_replacing_floor(version, current)
    }

    /// Disables the manifest-requirement-level "requirement satisfiable only by a yanked
    /// version" diagnostic entirely (#436, follow-up to #205's plan.md §6): unconditionally
    /// `false`, for every requirement shape, not only ranges.
    ///
    /// npm's `Version::removal_status()` is genuinely per-version data (`npm deprecate` can
    /// target one version), but `npm deprecate` is routinely applied to *every* published
    /// version of a package at once (live-verified: the `request` package has all 126/126
    /// versions marked deprecated) — common enough that this diagnostic would frequently
    /// duplicate the dedicated package-level deprecation diagnostic
    /// ([`deps_core::lsp_helpers::DiagnosticMessages::deprecated_message`], issue #205), including for an exact-pin
    /// requirement (the case this hook used to still allow through). This does not touch
    /// [`Registry::reports_yanked`](deps_core::Registry::reports_yanked), which npm keeps at
    /// its default `true`: the independent in-use-version yanked check (#263,
    /// `crates/deps-core/src/lsp_helpers/diagnostics.rs`) reads real per-version data and
    /// stays live — e.g. a lockfile-pinned old version flagged by `npm deprecate pkg@"<1.2.3"`
    /// while `latest` is clean still surfaces its own "yanked" diagnostic.
    fn yanked_diagnostic_applies_to(
        &self,
        _dep: &NpmDependency,
        _requirement: &VersionReq,
    ) -> bool {
        false
    }

    /// A dependency routed by the top-level `registry=` entry is an unverified mirror of npmjs
    /// (an Artifactory/Nexus/Verdaccio proxy); a scope entry and every non-registry specifier
    /// are private (#1917): a scope registry is reported as such (#2423), a non-registry
    /// specifier stays silent.
    fn non_public_route(&self, dep: &NpmDependency) -> NonPublicRoute {
        dep.registry_entry()
            .map_or(NonPublicRoute::Private, NpmRegistryEntry::non_public_route)
    }

    /// A `peerDependencies` entry is never written to a lock file, so its missing resolved
    /// version is not a coverage gap (#1946).
    fn lock_resolution(&self, dep: &NpmDependency) -> LockResolution {
        let is_peer = matches!(
            dep.origin,
            NpmDependencyOrigin::Manifest {
                section: NpmDependencySection::PeerDependencies,
                ..
            }
        );
        if is_peer {
            LockResolution::NotLocked
        } else {
            LockResolution::Expected
        }
    }
}

#[cfg(test)]
mod tests {
    use deps_core::test_util::recognised;
    #[test]
    fn latest_satisfying_prefers_the_stable_latest_and_survives_it_being_unlisted() {
        use deps_core::lsp_helpers::{LatestSatisfying, latest_satisfying};
        use deps_core::{ConcreteVersion, PackageVersions, VersionReq};

        let listed = |latest: &str, available: &[&str]| {
            PackageVersions::new(
                ConcreteVersion::new(latest),
                available.iter().map(|v| ConcreteVersion::new(*v)).collect(),
            )
        };
        for (latest, available) in [
            ("1.2.0", &["1.3.0-beta.1", "1.2.0"][..]),
            ("9.9.9", &["1.2.0", "1.0.0"]),
        ] {
            assert_eq!(
                latest_satisfying(
                    &NpmFormatter,
                    &VersionReq::new("^1.0.0-beta.1"),
                    &listed(latest, available),
                    None,
                ),
                LatestSatisfying::Listed(ConcreteVersion::new("1.2.0")),
                "{latest}"
            );
        }
    }

    use super::*;
    use deps_core::NormalizeName;
    use deps_core::lsp_helpers::RequirementGate;
    use std::assert_matches;

    const REQUIREMENTS: &[&str] = &[
        "^1.2.3",
        "~1.2",
        "~1.2.3",
        "1.x",
        "1.2.x",
        "*",
        "",
        "latest",
        "1.2.3 - 2.3.4",
        ">=1.0.0 <2.0.0",
        "<1.5.0 || >=2.0.0",
        ">=1.0.0 <1.5.0 || >1.5.0 <2.0.0",
        "1.2.3",
        "=1.2.3",
        "~*",
        "{{ version }}",
        "^1.0.0-beta.1",
        ">1.0.0 <1.0.0",
        "||",
        "1.2.3 ||",
        ">=1.0.0-alpha <1.0.0",
        "workspace:*",
        "npm:foo@1",
        "^1.2.3 || ^2.0.0 || ^3.0.0",
        "<=1.2.3 || >=1.2.4 <1.2.5",
        "$(Version)",
    ];
    const VERSIONS: &[&str] = &[
        "0.5.0",
        "1.0.0-alpha",
        "1.0.0-beta.1",
        "1.0.0",
        "1.2.0",
        "1.2.3",
        "1.2.3+build",
        "1.2.4",
        "1.5.0",
        "1.8.0",
        "2.0.0",
        "2.0.0-rc.1",
        "2.5.0",
        "3.0.0",
        "v1.2.3",
        "garbage",
        "",
        "1.2",
    ];

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &NpmFormatter,
            REQUIREMENTS,
            VERSIONS,
        );
    }

    /// #1687: only pub treats `+build` as significant; SemVer ecosystems keep ignoring it.
    #[test]
    fn test_build_metadata_stays_ignored_for_pins() {
        use deps_core::lsp_helpers::{BuildMetadataPolicy, RequirementResolution};
        assert_eq!(
            NpmFormatter.build_metadata_policy(),
            BuildMetadataPolicy::Ignored
        );
        assert!(NpmFormatter.is_requirement_up_to_date(
            &deps_core::VersionReq::new("1.2.3+a"),
            &deps_core::ConcreteVersion::new("1.2.3+b"),
        ));
    }

    /// O2: npm never offers the #205 "Replace with X" rename action — its only
    /// successor signal is free text (`deprecated`'s message), and regex-extracting a
    /// package name from registry-controlled prose to rewrite a manifest is a
    /// typosquatting vector. `supports_package_rename` stays the trait default (`false`).
    #[test]
    fn test_supports_package_rename_false() {
        assert!(!NpmFormatter.supports_package_rename());
    }

    /// npm's deprecation wording reuses the trait default (only Composer overrides it,
    /// to match Packagist's "abandoned" vocabulary).
    #[test]
    fn test_deprecated_message_and_label_use_defaults() {
        let f = NpmFormatter;
        assert_eq!(f.deprecated_message(), "This package is deprecated");
        assert_eq!(f.deprecated_label(), "*(deprecated)*");
    }

    // #758: replaces several hand-written EcosystemFormatter tests. test_validate_package_name_length_boundary
    // below stays separate: its computed (`.repeat(n)`) boundary name doesn't fit the macro's literal-only lists.
    deps_core::formatter_conformance! {
        mod npm_formatter_conformance;
        build: NpmFormatter;
        package_url: {
            "react" => "https://www.npmjs.com/package/react",
            "@types/node" => "https://www.npmjs.com/package/@types/node",
        };
        accepts: [
            "@types/node", "@scope/_private", "@scope/.config", "lodash.debounce", "c8", "-", "a",
            "MyLegacyPackage",
            // encodeURIComponent leaves `!'()*-._~` untouched, so `*` is legitimate here.
            "weird*name"
        ];
        rejects: [
            "", "node_modules", "NODE_MODULES", "favicon.ico", "foo/bar", "a\\b", ".hidden",
            "_private", "@scope", "@/pkg", "@scope/", "@scope/pkg/extra",
            // Well-formed `@scope/name` but the scope segment contains a space.
            "@sco pe/valid-pkg",
            // Well-formed `@scope/name` but the name segment contains a space.
            "@valid-scope/pkg name"
        ];
        version_roundtrip: [
            "1.2.3", "1.2.3" => true,
            "1.2.3", "1" => true,
            "1.2.3", "1.2" => true,
            "1.2.3", "^1.2" => true,
            "1.2.3", "^1.0" => true,
            "1.5.0", "^1.2.3" => true,
            "10.1.3", "^10.1.3" => true,
            "10.2.0", "^10.1.3" => true,
            "1.2.3", "~1.2" => true,
            "1.2.5", "~1.2" => true,
            "1.2.3", "2.0.0" => false,
            "1.2.3", "1.3" => false,
            "2.0.0", "^1.2.3" => false
        ];
    }

    /// Boundary pair for `MAX_NAME_LENGTH`: exactly 214 chars accepted, 215 rejected.
    /// Computed (`.repeat(n)`) lengths, so this doesn't fit `formatter_conformance!`'s
    /// `literal`-only accepts/rejects lists above.
    #[test]
    fn test_validate_package_name_length_boundary() {
        let formatter = NpmFormatter;
        assert!(formatter.validate_package_name(&"a".repeat(214)).is_ok());
        assert!(formatter.validate_package_name(&"a".repeat(215)).is_err());
    }

    /// FR-009 (M7): `can_resolve_source` accepts `Registry` and `AlternateRegistry`, rejects
    /// `CustomRegistry` (FR-006's fail-closed state).
    #[test]
    fn test_can_resolve_source_fr009() {
        let formatter = NpmFormatter;
        assert!(formatter.can_resolve_source(&deps_core::DependencySource::Registry));
        assert!(
            formatter.can_resolve_source(&deps_core::DependencySource::AlternateRegistry {
                index: "https://npm.pkg.github.com".to_string(),
                mirrors_public_registry: false,
            })
        );
        assert!(
            !formatter.can_resolve_source(&deps_core::DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            })
        );
    }

    /// FR-015 (M7): no npmjs.com hover link for anything but the plain public registry.
    #[test]
    fn test_suppress_package_url_fr015() {
        let formatter = NpmFormatter;
        assert!(!formatter.suppress_package_url(&deps_core::DependencySource::Registry));
        assert!(
            formatter.suppress_package_url(&deps_core::DependencySource::AlternateRegistry {
                index: "https://npm.pkg.github.com".to_string(),
                mirrors_public_registry: false,
            })
        );
        assert!(
            formatter.suppress_package_url(&deps_core::DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            })
        );
    }

    #[test]
    fn test_format_version() {
        let formatter = NpmFormatter;
        assert_eq!(
            formatter.format_version_for_text_edit(&ConcreteVersion::new("1.0.214")),
            "1.0.214"
        );
        assert_eq!(
            formatter.format_version_for_text_edit(&ConcreteVersion::new("18.3.1")),
            "18.3.1"
        );
    }

    /// impl-critic S1: node-semver's bare version is an exact pin, not an implicit caret range
    /// (unlike Cargo) — so collapsing a space-separated AND range (or any other bounded shape)
    /// to a bare version always narrows what it accepts, never widens it, and must be allowed
    /// rather than refused (a refusal here would silently drop a real, safe rewrite, including
    /// a vulnerability-fix rewrite for a dependency declared as a range).
    #[test]
    fn test_format_version_replacing_space_separated_and_range_collapses_to_bare() {
        let formatter = NpmFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.4.0"),
                recognised(&formatter, ">=1.2.0 <2.0.0")
            ),
            "1.4.0"
        );
    }

    /// A bare requirement has no operator to protect — always rewritten to a plain version
    /// string.
    #[test]
    fn test_format_version_replacing_bare_requirement_stays_bare() {
        let formatter = NpmFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("2.0.0"),
                recognised(&formatter, "1.5.0")
            ),
            "2.0.0"
        );
    }

    /// #1885: an explicit operator is the user's update policy and survives the rewrite,
    /// matching Cargo, Dart, PyPI and Composer.
    #[test]
    fn test_format_version_replacing_keeps_caret_tilde_and_exact_operator() {
        let formatter = NpmFormatter;
        let new = ConcreteVersion::new("2.0.0");
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "^1.5.0")),
            "^2.0.0"
        );
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "~1.5.0")),
            "~2.0.0"
        );
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "=1.5.0")),
            "=2.0.0"
        );
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "*")),
            "2.0.0"
        );
    }

    #[test]
    fn test_format_version_replacing_bare_partial_keeps_precision_1895() {
        let formatter = NpmFormatter;
        let new = ConcreteVersion::new("6.2.1");
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "5")),
            "6"
        );
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, " 5 ")),
            "6"
        );
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "1.2")),
            "6.2"
        );
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "1.2.3")),
            "6.2.1"
        );
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "1.x")),
            "6.2.1"
        );
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "^5")),
            "^6.2.1"
        );
    }

    #[test]
    fn test_format_version_replacing_wildcards_and_full_versions_collapse_to_exact_1895() {
        let formatter = NpmFormatter;
        let new = ConcreteVersion::new("6.2.1");
        for current in ["*", "x", "1.x", "1.*", "1.2.x", "1.2.3", "0.0.1"] {
            assert_eq!(
                formatter.format_version_replacing(&new, recognised(&formatter, current)),
                "6.2.1",
                "{current}"
            );
        }
    }

    #[test]
    fn test_format_version_replacing_bare_partial_prerelease_target_is_exact_1895() {
        let formatter = NpmFormatter;
        let new = ConcreteVersion::new("6.0.0-beta.1");
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "5")),
            "6.0.0-beta.1"
        );
        assert_eq!(
            formatter.format_version_replacing(&new, recognised(&formatter, "1.2")),
            "6.0.0-beta.1"
        );
    }

    /// Real node-semver semantics for the #1892 retry: the caret rendering of a fallback admits
    /// the withheld newer version, the bare exact pin does not.
    #[test]
    fn test_exact_pin_excludes_withheld_version_where_caret_admits_it() {
        let withheld = ConcreteVersion::new("2.2.0");
        let fallback = ConcreteVersion::new("2.1.0");
        let admits = |requirement: &str| {
            let requirement = VersionReq::new(requirement);
            NpmFormatter.requirement_already_resolves_to(&requirement, &withheld)
        };
        let caret =
            NpmFormatter.format_version_replacing(&fallback, recognised(&NpmFormatter, "^1.0.0"));
        assert_eq!(caret, "^2.1.0");
        assert!(admits(&caret));
        let exact = NpmFormatter.format_version_exact_pin(&fallback).unwrap();
        assert!(!admits(&exact));
    }

    #[test]
    fn test_floor_safe_rendering_never_truncates_partial_requirement() {
        let fix = ConcreteVersion::new("4.17.21");
        assert_eq!(format_node_semver_replacing_floor(&fix, "3"), "4.17.21");
        assert_eq!(format_node_semver_replacing_floor(&fix, "1.2"), "4.17.21");
        assert_eq!(format_node_semver_replacing_floor(&fix, "^3"), "^4.17.21");
        assert_eq!(
            format_node_semver_replacing_floor(&fix, "~3.1.0"),
            "~4.17.21"
        );
    }

    #[test]
    fn test_tilde_update_keeps_declared_precision_1951() {
        let new = ConcreteVersion::new("19.3.1");
        assert_eq!(format_node_semver_replacing(&new, "~16"), "~19");
        assert_eq!(format_node_semver_replacing(&new, "~16.2"), "~19.3");
        assert_eq!(format_node_semver_replacing(&new, "~16.2.0"), "~19.3.1");
        assert_eq!(
            format_node_semver_replacing(&ConcreteVersion::new("19.3.1-rc.1"), "~16"),
            "~19.3.1-rc.1"
        );
        assert_eq!(format_node_semver_replacing_floor(&new, "~16"), "~19.3.1");
    }

    #[test]
    fn test_format_version_exact_pin_is_bare_version_1892() {
        let new = ConcreteVersion::new("1.4.0");
        assert_eq!(
            NpmFormatter.format_version_exact_pin(&new).as_deref(),
            Some("1.4.0")
        );
    }

    #[test]
    fn test_default_normalize_is_identity() {
        let formatter = NpmFormatter;
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("react")),
            deps_core::NormalizedName::for_test("react")
        );
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("@types/node")),
            deps_core::NormalizedName::for_test("@types/node")
        );
    }

    #[test]
    fn test_deprecated_messages() {
        let formatter = NpmFormatter;
        assert_eq!(formatter.yanked_message(), "This version is deprecated");
        assert_eq!(formatter.yanked_label(), "*(deprecated)*");
    }

    #[test]
    fn test_compile_requirement_satisfiable() {
        let formatter = NpmFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("^1.0.0"))
            .expect("valid npm range must compile");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    /// #1478: the matcher itself carries `strict_prerelease_exclusion`, not a separate
    /// per-formatter flag — proves `deps-npm`'s own compiled matcher opts in; `deps-deno`'s
    /// equivalent behavior is covered by its own end-to-end diagnostic test, since it reuses
    /// this exact matcher via `NodeSemverGrammar`.
    #[test]
    fn test_compile_requirement_matcher_opts_into_strict_prerelease_exclusion() {
        let formatter = NpmFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("^1.0.0"))
            .expect("valid npm range must compile");
        assert!(matcher.strict_prerelease_exclusion());
    }

    #[test]
    fn test_compile_requirement_unparseable_requirement_returns_none() {
        let formatter = NpmFormatter;
        assert!(
            formatter
                .compile_requirement(&VersionReq::new("not a range"))
                .is_none()
        );
    }

    /// #1639: `node_semver` 2.2.0 hits an internal `unreachable!()` (rather than returning
    /// `Err`) for a *bare* tilde requirement whose partial version has a wildcard major
    /// (`~*`/`~x`/`~X`, any trailing components) — reachable straight from `package.json` via
    /// `compile_bounded_requirement`. Real npm resolves all of these to "any version" (live-verified),
    /// so `parse_range_safe` now resolves them precisely instead of just catching the panic —
    /// asserted here by confirming the matcher admits an arbitrary version.
    #[test]
    fn test_compile_requirement_wildcard_major_resolves_to_any_version() {
        let formatter = NpmFormatter;
        for requirement in ["~*", "~x", "~X", "~>*", "~>x.2.3", "=*", "=x", "=X"] {
            let matcher = formatter
                .compile_requirement(&VersionReq::new(requirement))
                .unwrap_or_else(|| panic!("{requirement:?} must resolve to a real range"));
            assert_eq!(
                matcher.matches(&ConcreteVersion::new("999.999.999")),
                Some(true),
                "requirement {requirement:?} must match an arbitrary version"
            );
        }
    }

    /// #1639 at the wrapper level: a bare wildcard-major tilde/equals comparator now resolves
    /// to `Ok(Range::any())` instead of `Err(RangeParseError::Panicked)`, whether or not it's
    /// combined with another comparator. Unlike tilde, an equals comparator with a wildcard
    /// major but any *concrete* trailing component (`=x.2.3`) is a genuine npm parse error, not
    /// "any version" — live-verified against npm's own `semver` package — and must stay
    /// `Panicked` (`node_semver`'s equals `unreachable!()` site, `range.rs:782`, fires
    /// regardless of the trailing components, same as the tilde site at `range.rs:982`).
    /// npm requires every `||`-branch to be independently valid — a wildcard-resolving branch
    /// (`~*`) doesn't give its sibling branch a free pass, unlike `node_semver`'s own combined
    /// parse (observed to silently tolerate `"* || not-a-version"`, treating the whole range as
    /// `Ok`, when parsed as one joined string — the reason [`parse_range_safe`] validates each
    /// rewritten branch on its own instead of trusting the joined re-parse alone).
    #[test]
    fn test_parse_range_safe_or_branch_must_independently_parse() {
        assert!(parse_range_safe("~* || not-a-version").is_err());
        assert!(parse_range_safe("~* || ^1.0.0").is_ok());
        // #1646/#1650's `~1.x.3` precise rewrite composes with #1639's wildcard-major rule:
        // a branch that resolves precisely (not "any version") still lets its `~x` sibling
        // widen the whole OR to "any version".
        assert!(parse_range_safe("~1.x.3 || ~x").is_ok());
    }

    #[test]
    fn test_parse_range_safe_wildcard_major_resolves_to_any_version() {
        for requirement in ["~*", "~x", "~X", "~>*", "~>x.2.3", "=*", "=x", "=X"] {
            assert!(
                parse_range_safe(requirement).is_ok(),
                "requirement {requirement:?} must resolve to Ok"
            );
        }
        for requirement in ["=x.2.3", "=x.2", "=X.x.2"] {
            assert_matches!(
                parse_range_safe(requirement),
                Err(RangeParseError::Panicked),
                "requirement {requirement:?} (wildcard major, concrete trailing) must stay \
                 RangeParseError::Panicked for equals, unlike tilde"
            );
        }
        assert_matches!(
            parse_range_safe("not a range"),
            Err(RangeParseError::Malformed(_))
        );
        assert!(parse_range_safe("^1.0.0").is_ok());
        // `=` (Exact) tolerates a wildcard minor as long as the major is concrete — only a
        // wildcard *major* panics for this operator (unlike plain tilde's extra gap).
        assert!(parse_range_safe("=1.x.3").is_ok());
        // Plain tilde's gap requires patch to be concrete; a wildcard patch is fine.
        assert!(parse_range_safe("~1.x").is_ok());
    }

    /// #1639 impl-critic S1': `node_semver` and real npm both accept only a *lowercase* `v`
    /// prefix (`~v*`, `=v*`, `=vx` resolve to any version, live-verified) — an uppercase `V`
    /// is genuinely invalid in both, and must stay `Panicked`, not be silently accepted as an
    /// equivalent prefix (a v-prefix-case regression caught before merge, see #1639's PR
    /// history).
    #[test]
    fn test_parse_range_safe_lowercase_v_prefix_resolves_uppercase_stays_err() {
        for requirement in ["~v*", "=v*", "=vx"] {
            assert!(
                parse_range_safe(requirement).is_ok(),
                "requirement {requirement:?} (lowercase v) must resolve to Ok"
            );
        }
        for requirement in ["~V*", "=V*", "~Vx.2"] {
            assert!(
                parse_range_safe(requirement).is_err(),
                "requirement {requirement:?} (uppercase V) must stay Err, not be silently \
                 accepted as an equivalent to the lowercase-v shape"
            );
        }
    }

    /// #1646 shape 3: `~1.x.3` (plain tilde, concrete-wildcard-concrete) is rewritten to its
    /// real bound-equivalent `~1.x` instead of failing safe — npm resolves both to the same
    /// `>=1.0.0 <2.0.0-0` (live-verified against npm's own `semver` package). `~>1.x.3`
    /// (#1646 impl-critic S1) gets the identical treatment, since npm defines `~>` as a
    /// synonym for `~` — live-verified: `~>1.x.3` resolves to the exact same bound as
    /// `~1.x.3`, not "any version".
    #[test]
    fn test_compile_requirement_tilde_wildcard_patch_resolves_precisely() {
        let formatter = NpmFormatter;
        for (requirement, equivalent) in [
            ("~1.x.3", "~1.x"),
            ("~10.x.5", "~10.x"),
            ("~1.X.3", "~1.x"),
            ("~>1.x.3", "~1.x"),
            ("~> 1.x.3", "~1.x"),
        ] {
            let matcher = formatter
                .compile_requirement(&VersionReq::new(requirement))
                .unwrap_or_else(|| panic!("{requirement:?} must resolve to a real range"));
            let expected = formatter
                .compile_requirement(&VersionReq::new(equivalent))
                .unwrap();
            for version in ["1.0.0", "1.9.9", "2.0.0", "0.9.9"] {
                assert_eq!(
                    matcher.matches(&ConcreteVersion::new(version)),
                    expected.matches(&ConcreteVersion::new(version)),
                    "{requirement:?} and {equivalent:?} must agree on {version}"
                );
            }
        }
    }

    /// #1646 impl-critic S1 regression: combined via `||`, `~>1.x.3` must union with the
    /// other branch's own bound, not blow the whole requirement open to "any version" (the
    /// bug this fix replaces — `~>1.x.3` was previously misclassified as `Unresolvable` and
    /// so got the `*` substitution meant for genuine wildcard-major shapes).
    #[test]
    fn test_compile_requirement_tilde_wildcard_patch_or_combinator_does_not_widen_to_any() {
        let formatter = NpmFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("~>1.x.3 || ^3.0.0"))
            .expect("must resolve to a real range, not fail");
        // In-bound for one of the two branches.
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("3.5.0")), Some(true));
        // In the gap between `~1.x` (< 2.0.0) and `^3.0.0` (>= 3.0.0): must NOT match, unlike
        // a genuine "any version" resolution which would.
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.5.0")), Some(false));
    }

    /// #1646 shape 2: whitespace right after a bare `~`/`=` operator binds to the same
    /// comparator (`"~ *"` behaves as `"~*"`) rather than splitting into two independent
    /// tokens — live-verified against npm's own `semver` package.
    #[test]
    fn test_parse_range_safe_merges_whitespace_after_bare_operator() {
        for requirement in ["~ *", "= *", "~  *", "=  *"] {
            assert!(
                parse_range_safe(requirement).is_ok(),
                "requirement {requirement:?} must resolve to Ok, matching bare \"~*\"/\"=*\" (#1639)"
            );
        }
        // Combined with a real comparator, the merged wildcard half no longer blocks
        // resolution (shape 1, see below).
        assert!(parse_range_safe("^1.0.0 ~ *").is_ok());
        // #1646 impl-critic M4: whitespace-merging must also feed shape 3's precise rewrite,
        // not just the wildcard-major `Unresolvable` bucket.
        assert!(parse_range_safe("~ 1.x.3").is_ok());
    }

    /// #1646 impl-critic M2: a `-prerelease` suffix on a *middle* component (`~1.x-beta.3`,
    /// not valid npm range grammar — live-verified as a real npm parse error) must not be
    /// silently accepted as a wildcard component the way a *last*-component suffix is
    /// (`=x.x.x-beta`, shape 4). Must not be misresolved to `~1.x`'s bound.
    #[test]
    fn test_compile_requirement_prerelease_suffix_on_middle_component_is_not_wildcard() {
        let formatter = NpmFormatter;
        assert!(
            formatter
                .compile_requirement(&VersionReq::new("~1.x-beta.3"))
                .is_none(),
            "a prerelease suffix on a middle component must not resolve to a range at all"
        );
    }

    /// #1646 code-review finding (post-impl-critic): a malformed or suffixed *patch*
    /// component on an otherwise shape-3-shaped tilde range (`~{major}.x.{patch}`) must not
    /// be silently classified as `Concrete` and rewritten away — that would discard a
    /// differentiating suffix (a prerelease tag, build metadata, garbage, or a 4th dot
    /// segment folded into the patch slot by `splitn(3, '.')`) and misresolve to `~{major}.x`
    /// instead of erroring. All four inputs below are confirmed live to panic
    /// `node_semver::Range::parse` directly, same as a genuine `~1.x.3` — they must fall
    /// through to the same safe `catch_unwind` backstop, not resolve to a range at all.
    #[test]
    fn test_compile_requirement_tilde_wildcard_patch_with_malformed_patch_is_not_narrowed() {
        let formatter = NpmFormatter;
        for requirement in ["~1.x.3-alpha", "~1.x.3+build", "~1.x.3abc", "~1.x.3.4"] {
            assert!(
                formatter
                    .compile_requirement(&VersionReq::new(requirement))
                    .is_none(),
                "requirement {requirement:?} must not silently narrow to ~{{major}}.x's bound"
            );
            assert_matches!(
                parse_range_safe(requirement),
                Err(RangeParseError::Panicked),
                "requirement {requirement:?} must resolve to RangeParseError::Panicked"
            );
        }
    }

    /// #1646 shape 4: a fully-wildcard component set with a `-prerelease` suffix on the last
    /// component still resolves to "any version" in real npm (`=x.x.x-beta` -> `<any>`,
    /// live-verified), matching the plain bare-wildcard resolution (#1639).
    #[test]
    fn test_compile_requirement_prerelease_suffixed_wildcard_resolves_to_any_version() {
        let formatter = NpmFormatter;
        for requirement in ["=x.x.x-beta", "~x.x.x-beta", "~*.*.*-beta", "=X.X.X-beta.1"] {
            let matcher = formatter
                .compile_requirement(&VersionReq::new(requirement))
                .unwrap_or_else(|| panic!("{requirement:?} must resolve to a real range"));
            assert_eq!(
                matcher.matches(&ConcreteVersion::new("999.999.999")),
                Some(true),
                "requirement {requirement:?} must match an arbitrary version"
            );
            assert!(parse_range_safe(requirement).is_ok());
        }
    }

    /// #1646 shape 1: combined via `||` or whitespace, a wildcard-major comparator no longer
    /// blocks the whole requirement — npm's own semantics for this combination were
    /// live-verified against npm's `semver` package: OR-ing a wildcard with anything else
    /// unions to "any version" (since the wildcard branch alone already admits everything),
    /// and AND-ing a wildcard with anything else is a no-op (the wildcard is the identity
    /// element for intersection), leaving the other comparator's own bound.
    #[test]
    fn test_compile_requirement_combined_wildcard_comparator_resolves_precisely() {
        let formatter = NpmFormatter;

        // OR: unions to "any version", same as a bare `*`.
        let or_matcher = formatter
            .compile_requirement(&VersionReq::new("~* || ^1.0.0"))
            .expect("combined OR requirement must resolve");
        let any_matcher = formatter
            .compile_requirement(&VersionReq::new("*"))
            .unwrap();
        for version in ["0.1.0", "1.5.0", "5.0.0"] {
            assert_eq!(
                or_matcher.matches(&ConcreteVersion::new(version)),
                any_matcher.matches(&ConcreteVersion::new(version))
            );
        }

        // AND: the wildcard is a no-op, leaving `^1.0.0`'s own bound.
        let and_matcher = formatter
            .compile_requirement(&VersionReq::new("^1.0.0 ~*"))
            .expect("combined AND requirement must resolve");
        let caret_matcher = formatter
            .compile_requirement(&VersionReq::new("^1.0.0"))
            .unwrap();
        for version in ["0.9.0", "1.0.0", "1.5.0", "2.0.0"] {
            assert_eq!(
                and_matcher.matches(&ConcreteVersion::new(version)),
                caret_matcher.matches(&ConcreteVersion::new(version))
            );
        }
    }

    /// #1972: expectations are npm `semver` 7.8.5 `satisfies` results.
    #[test]
    fn test_compile_requirement_partial_less_or_equal_matches_npm() {
        let rows = [
            ("<=1", "1.2.3", true),
            ("<=1", "1.0.0-0", false),
            ("<=1", "2.0.0", false),
            ("<=0", "0.5.0", true),
            ("<=1.x", "1.5.0", true),
            ("<=1.2", "1.2.3", true),
            ("<=1.2", "1.3.0", false),
            ("<=1.2.x", "1.2.9", true),
            ("<=1.2.x", "1.3.0", false),
            ("<=v1", "1.9.0", true),
            ("<= 1", "1.2.3", true),
            ("<=1 || ^3", "3.1.0", true),
            ("<=1 || ^3", "2.0.0", false),
            ("^1.0.0 <=1", "1.5.0", true),
            ("<=*", "5.0.0", true),
            ("<=x.x.x", "5.0.0", true),
            ("<=1.2.3", "1.2.3", true),
            ("<=1.2.3", "1.2.4", false),
            (">1", "1.5.0", false),
            (">1", "2.0.0", true),
            (">1.2", "1.2.9", false),
            (">1.2", "1.3.0", true),
            ("<1.2", "1.1.9", true),
            ("<1.2", "1.2.0", false),
            (">=1.x", "1.0.0", true),
        ];
        for (requirement, version, expected) in rows {
            let matcher = NpmFormatter
                .compile_requirement(&VersionReq::new(requirement))
                .unwrap_or_else(|| panic!("{requirement:?} must compile"));
            assert_eq!(
                matcher.matches(&ConcreteVersion::new(version)),
                Some(expected),
                "{requirement:?} vs {version}"
            );
        }
    }

    #[test]
    fn test_partial_less_or_equal_overflow_is_not_rewritten() {
        let max = u64::MAX;
        assert!(classify_less_or_equal_operand(&max.to_string()).is_none());
        assert!(classify_less_or_equal_operand(&format!("1.{max}")).is_none());
        assert!(classify_less_or_equal_operand("1.2.3").is_none());
        assert!(classify_less_or_equal_operand("1.2.3-beta").is_none());
        assert!(classify_less_or_equal_operand("1.x.3").is_none());
        assert!(classify_less_or_equal_operand("").is_none());
    }

    #[test]
    fn test_is_requirement_up_to_date_partial_less_or_equal_1972() {
        assert!(npm_up_to_date("<=4", "4.18.1"));
        assert!(npm_up_to_date("<=4.18", "4.18.1"));
        assert!(!npm_up_to_date("<=3", "4.18.1"));
    }

    #[test]
    fn test_compile_requirement_unparseable_candidate_is_skipped() {
        let formatter = NpmFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("^1.0.0"))
            .unwrap();
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("not-a-version")),
            None
        );
    }

    /// §3.1 worked example counterpart for npm (this formatter also relies on the
    /// default loose `version_satisfies_requirement`).
    #[test]
    fn test_compile_requirement_comparator_list_satisfiable() {
        let formatter = NpmFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new(">=1.0.0 <2.0.0"))
            .unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
    }

    /// §3.3 case for npm: `^0.2.999` and latest `0.2.14` share the leading zero-major
    /// minor component, so the loose heuristic (and the removed `Outdated` gate) would
    /// call this up to date. The precise matcher must reject it.
    #[test]
    fn test_compile_requirement_caret_zero_mistyped_patch_is_unsatisfiable() {
        let formatter = NpmFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("^0.2.999"))
            .unwrap();
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("0.2.14")),
            Some(false)
        );
    }

    /// #436: the manifest-requirement-level yanked diagnostic never applies to npm, for
    /// any requirement shape — including an exact pin, which the pre-#436 exact-pin
    /// restriction used to still allow through.
    #[test]
    fn test_yanked_diagnostic_applies_to_always_false() {
        use crate::types::{NpmDependency, NpmDependencyOrigin, NpmDependencySection};

        let formatter = NpmFormatter;
        for requirement in ["1.2.3", "^1.2.3", "~1.2.3", ">=1.0.0 <2.0.0", "*", "1.x"] {
            // Mirrors the sole call site: `requirement` is always `dep.version_requirement().unwrap()`.
            let dep = NpmDependency {
                name: PackageName::new("lodash"),
                name_range: deps_core::Range::default(),
                version_req: Some(VersionReq::new(requirement)),
                version_range: None,
                origin: NpmDependencyOrigin::Manifest {
                    section: NpmDependencySection::Dependencies,
                    catalog_ref: None,
                },
                source: deps_core::parser::DependencySource::Registry,
                registry_entry: None,
                native_cooldown: None,
                package: None,
            };
            assert!(
                !formatter.yanked_diagnostic_applies_to(&dep, &VersionReq::new(requirement)),
                "expected {requirement:?} to be rejected"
            );
        }
    }

    fn explicitly_excludes(requirement: &str, version: &str) -> bool {
        let requirement = VersionReq::new(requirement);
        let bounded = BoundedVersionReq::new(&requirement).unwrap();
        let matcher = grammar_matcher(NodeSemverGrammar, bounded).unwrap();
        matcher.explicitly_excludes(&ConcreteVersion::new(version))
    }

    /// #1601: a version sitting in the gap between two `||`-branches is explicitly excluded,
    /// mirroring Maven's #1590 disjoint-range gap and Composer's own `||`-gap detection.
    #[test]
    fn test_explicitly_excludes_detects_or_alternation_gap() {
        let req = ">=1.0.0 <1.5.0 || >1.5.0 <2.0.0";
        assert!(explicitly_excludes(req, "1.5.0"));
        assert!(!explicitly_excludes(req, "1.2.0"));
        assert!(!explicitly_excludes(req, "1.8.0"));
        assert!(!explicitly_excludes(req, "0.5.0"));
        assert!(!explicitly_excludes(req, "2.5.0"));
    }

    /// #1601: the same gap, expressed with fully open-ended halves.
    #[test]
    fn test_explicitly_excludes_or_gap_open_ended_halves() {
        let req = "<1.5.0 || >1.5.0 <2.0.0";
        assert!(explicitly_excludes(req, "1.5.0"));
        assert!(!explicitly_excludes(req, "1.2.0"));
        assert!(!explicitly_excludes(req, "1.8.0"));
    }

    /// #1601's issue repro: unlike `deps-composer` (which cannot model a caret-only branch's
    /// bound, see that crate's own documented limitation), npm's probe-based approach handles
    /// this shape because it never needs a literal bound value.
    #[test]
    fn test_explicitly_excludes_or_gap_caret_branches() {
        let req = "^1.0.0 || ^3.0.0";
        assert!(explicitly_excludes(req, "2.5.0"));
        assert!(!explicitly_excludes(req, "1.5.0"));
        assert!(!explicitly_excludes(req, "3.5.0"));
    }

    /// A single branch alone has no "other side" to form a gap against.
    #[test]
    fn test_explicitly_excludes_or_gap_requires_at_least_two_branches() {
        assert!(!explicitly_excludes(">=1.0.0 <2.0.0", "5.0.0"));
    }

    /// A version covered by any branch is never excluded, regardless of how the other
    /// branches are shaped.
    #[test]
    fn test_explicitly_excludes_or_gap_false_when_covered() {
        let req = ">=1.0.0 <1.5.0 || >1.5.0 <2.0.0";
        assert!(!explicitly_excludes(req, "1.2.0"));
        assert!(!explicitly_excludes(req, "1.8.0"));
    }

    fn npm_up_to_date(requirement: &str, latest: &str) -> bool {
        NpmFormatter
            .is_requirement_up_to_date(&VersionReq::new(requirement), &ConcreteVersion::new(latest))
    }

    /// #2683: npm accepts `^v1.2.3`.
    #[test]
    fn test_is_requirement_up_to_date_caret_v_prefixed_requirement() {
        assert!(npm_up_to_date("^v1.2.3", "1.5.0"));
        assert!(!npm_up_to_date("^v1.2.3", "2.0.0"));
    }

    /// #1656: shapes the shared default heuristic misread as outdated.
    #[test]
    fn test_is_requirement_up_to_date_admitting_shapes() {
        for requirement in [
            "=4.18.1",
            "<5",
            ">=1",
            ">=0.0.0",
            ">=4.18.1",
            ">=4.0.0 <4.20.0",
            "^4 || ^5",
            "^3 || ^4",
            "4.18.1 - 5",
            "~*",
            "=*",
            "~x",
            "=x",
            "~ *",
            "~4.x",
            "=4.x",
            "*",
            "x",
            "^4.0.0",
            "4.18.1",
            "4.x",
            "~4",
            "~4.18",
            "~X",
            "=X",
            "<=4",
        ] {
            assert!(
                npm_up_to_date(requirement, "4.18.1"),
                "{requirement:?} must be up to date against 4.18.1"
            );
        }
    }

    #[test]
    fn test_is_requirement_up_to_date_excluding_shapes() {
        for requirement in [">=5", "<4", "^5 || ^6", "^4.5 <4.7", "=4.18.0", "1 - 3"] {
            assert!(
                !npm_up_to_date(requirement, "4.18.1"),
                "{requirement:?} must be outdated against 4.18.1"
            );
        }
    }

    /// #1622 S2 must survive the override: a caret's lower-bound floor is ignored.
    #[test]
    fn test_is_requirement_up_to_date_caret_floor_ignored() {
        assert!(npm_up_to_date("^1.5", "1.4.9"));
        assert!(!npm_up_to_date("^1.5", "2.0.0"));
    }

    #[test]
    fn test_requirement_status_compound_is_up_to_date() {
        use deps_core::lsp_helpers::{RequirementGate, RequirementStatus};
        assert_eq!(
            NpmFormatter.requirement_status(
                &VersionReq::new("^3 || ^4"),
                &ConcreteVersion::new("4.18.1")
            ),
            RequirementStatus::UpToDate
        );
    }

    #[test]
    fn test_is_requirement_up_to_date_oversized_is_true() {
        let oversized = "1".repeat(MAX_REQUIREMENT_LEN + 1);
        assert!(npm_up_to_date(&oversized, "4.18.1"));
    }

    #[test]
    fn test_parse_range_safe_length_cap_boundary() {
        let at_cap = format!("{}1.0.0", " ".repeat(MAX_REQUIREMENT_LEN - 5));
        assert_eq!(at_cap.len(), MAX_REQUIREMENT_LEN);
        assert!(!matches!(
            parse_range_safe(&at_cap),
            Err(RangeParseError::TooLong { .. })
        ));
        let over = format!("{at_cap} ");
        assert_matches!(
            parse_range_safe(&over),
            Err(RangeParseError::TooLong { max }) if max == MAX_REQUIREMENT_LEN
        );
    }

    #[test]
    fn test_range_parse_error_too_long_display() {
        assert_eq!(
            RangeParseError::TooLong { max: 256 }.to_string(),
            "version requirement exceeds 256 bytes"
        );
    }

    /// S1: a prerelease `latest` is judged by its numeric core (npm matchers exclude
    /// prereleases), so wildcard shapes keep their pre-#1656 answer.
    #[test]
    fn test_is_requirement_up_to_date_prerelease_latest() {
        for requirement in ["*", "x", "1.x", "~1.0", "^1.0.0"] {
            assert!(
                npm_up_to_date(requirement, "1.0.0-beta.3"),
                "{requirement:?}"
            );
        }
        for requirement in ["*", "x", "^4 || ^5", ">=4"] {
            assert!(
                npm_up_to_date(requirement, "5.0.0-beta.1"),
                "{requirement:?}"
            );
        }
        assert!(!npm_up_to_date(">=4 <5", "5.0.0-beta.1"));
    }

    /// S2 for compound requirements: a caret floor above `latest` never suggests a downgrade.
    #[test]
    fn test_is_requirement_up_to_date_compound_caret_floor_above_latest() {
        for requirement in ["^1.5 <1.9", "^1.5 || ^2", "^1.5 || ^2.0"] {
            assert!(npm_up_to_date(requirement, "1.4.9"), "{requirement:?}");
        }
        assert!(!npm_up_to_date("^1.5 <1.9", "1.9.5"));
        assert!(!npm_up_to_date("^1.5 || ^2", "3.0.0"));
    }

    #[test]
    fn test_is_requirement_up_to_date_degenerate_inputs_do_not_panic() {
        let _ = npm_up_to_date("", "4.18.1");
        let _ = npm_up_to_date("^4", "");
        let _ = npm_up_to_date("", "");
    }

    #[test]
    fn test_lock_resolution_exempts_only_peer_dependencies() {
        use crate::types::NpmDependencySection;
        use deps_core::position::Range;

        let dep = |section| NpmDependency {
            name: deps_core::PackageName::new("react"),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            origin: NpmDependencyOrigin::Manifest {
                section,
                catalog_ref: None,
            },
            source: deps_core::parser::DependencySource::Registry,
            registry_entry: None,
            native_cooldown: None,
            package: None,
        };
        let f = NpmFormatter;
        assert_eq!(
            f.lock_resolution(&dep(NpmDependencySection::PeerDependencies)),
            LockResolution::NotLocked
        );
        assert_eq!(
            f.lock_resolution(&dep(NpmDependencySection::Dependencies)),
            LockResolution::Expected
        );
        assert_eq!(
            f.lock_resolution(&dep(NpmDependencySection::DevDependencies)),
            LockResolution::Expected
        );
    }
}
