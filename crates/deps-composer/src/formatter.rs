use crate::types::{ComposerDependency, PackagistReplacement};
use crate::version::{
    Number, Relation, VersionKey, branch_operand_series, compare_versions, is_stable_patch,
    is_wildcard_segment, relate, split_core_and_suffix, strip_build,
};
use deps_core::ConcreteVersion;
use deps_core::Dependency;
use deps_core::EcosystemId;
use deps_core::InvalidPackageName;
use deps_core::NormalizeName;
use deps_core::PackageName;
use deps_core::StabilityFloor;
use deps_core::interval::{VersionRange, range_from_edges, tighter_lower, tighter_upper};
use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    OperatorGrammar, OsvNaming, PackageNaming, PackageRendering, PinResolution,
    RecognisedRequirement, RequirementGate, RequirementMatcher, RequirementResolution,
    RequirementStatus, ResolvedPin, RewriteTarget, SourcePolicy, VersionGrammar,
    concrete_pin_version, grammar_candidates, grammar_matcher, is_full_semver_shape,
    match_v_prefix_style, requirement_contains_template_placeholder,
};
use deps_core::normalize_operator_spacing;
use deps_core::osv::{NonPublicRoute, OsvPackageName};
use deps_core::pagination::ListCoverage;
use deps_core::parser::DependencySource;
use std::borrow::Cow;
use std::ops::Bound;

/// Whether `segment` matches Packagist's vendor/package name-segment charset: starts and ends
/// with an ASCII alphanumeric character, with only `.`, `_`, `-` allowed in between (Composer's
/// `composer.json` schema pattern, applied case-insensitively here — Composer itself lowercases
/// dependency names, so a mixed-case `require` entry is not on its own a rejection reason).
fn is_valid_composer_segment(segment: &str) -> bool {
    segment
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && segment
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Composer's own root-package version substitution keyword
/// (`composer/composer`'s `RootPackageLoader::isRootPackage`/`VersionParser`): pins a
/// dependency to the *root* package's own version, resolved by Composer itself at
/// generation time — most common in a monorepo lock-step split-package layout (e.g. the
/// Symfony/Laminas component split), where every split package's `composer.json` requires
/// its parent monorepo package as `self.version`. deps-lsp never resolves this itself.
const COMPOSER_SELF_VERSION: &str = "self.version";

/// Every operator Composer's grammar writes in front of a version.
const OPERATORS: [&str; 10] = ["<>", "!=", ">=", "<=", "==", "=", ">", "<", "^", "~"];

/// True when `requirement` is one of Composer's non-rewritable, non-numeric constraint
/// forms that `deps-lsp` must never overwrite with a literal registry version:
/// - the literal keyword [`COMPOSER_SELF_VERSION`] (#1373)
/// - an inline alias, `<branch-or-constraint> as <alias-version>`
///   (`composer/semver`'s `VersionParser::parseConstraints`, `\s+as\s+` grammar), e.g.
///   `"dev-main as 1.0.0"` — pins a branch/constraint while presenting a different version
///   to satisfied dependents (#1373). Composer requires whitespace on both sides of `as`,
///   so a plain `" as "` substring check cannot false-positive against a hyphenated
///   branch/package token (e.g. `"feature-as-x"` has no surrounding spaces).
/// - an unexpanded external-templating placeholder anywhere in the text
///   (`requirement_contains_template_placeholder`, #1374/#1379 impl-critic M2/M3) — any of the
///   five forms that predicate recognizes (`$VAR`/`${VAR}`, `{{ VAR }}`/`{% ... %}`, `@VAR@`,
///   `%VAR%`, `<%= VAR %>`); `composer.json` has no such grammar itself, but a manifest
///   pre-processed by external templating (`envsubst`, CI templating, `configure_file`) can
///   still leave one in place, e.g. `"${PSR_LOG}"`; `composer.json`'s parser preserves this as
///   an ordinary string, so it reaches [`RequirementResolution`]/[`PackageRendering`] just
///   like the two Composer-native forms above.
///
/// - a development branch (`dev-main`, `2.x-dev`, with or without `#<commit>`), a deliberate
///   pin no tagged release stands for (#2458)
/// - an operator outside Composer's grammar, which cannot be evaluated (#2459)
///
/// None of these forms is ever resolved by `deps-lsp` itself.
fn requirement_is_composer_unresolved(requirement: &str) -> bool {
    let trimmed = requirement.trim();
    trimmed == COMPOSER_SELF_VERSION
        || trimmed.contains(" as ")
        || requirement_contains_template_placeholder(requirement)
        || requirement_names_dev_branch(trimmed)
        || requirement_has_unknown_operator(trimmed)
}

/// Whether `c` ends one term of a constraint.
fn is_term_separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, ',' | '|')
}

/// The terms of a constraint, without their `#<reference>` suffixes.
fn constraint_terms(requirement: &str) -> impl Iterator<Item = &str> {
    requirement
        .split(is_term_separator)
        .map(|term| term.split_once('#').map_or(term, |(version, _)| version))
        .filter(|term| !term.is_empty())
}

/// Whether any term is a branch (`dev-<name>`, `<n>.x-dev`). An `@dev` stability flag is not one,
/// and neither is a `-dev` bound behind a range operator (`>= 1.0-dev`) or of a hyphen range.
fn requirement_names_dev_branch(requirement: &str) -> bool {
    let normalized = normalize_and_separators(requirement);
    let terms: Vec<&str> = constraint_terms(&normalized).collect();
    terms.iter().enumerate().any(|(i, term)| {
        let (term, _) = strip_stability_flag(term);
        let term = term.trim_start_matches('=').to_ascii_lowercase();
        let hyphen_bound = terms.get(i + 1) == Some(&"-")
            || i.checked_sub(1).and_then(|prev| terms.get(prev)) == Some(&"-");
        term.starts_with("dev-")
            || (term.ends_with("-dev")
                && !hyphen_bound
                && !term.starts_with(['<', '>', '!', '^', '~']))
    })
}

fn requirement_has_unknown_operator(requirement: &str) -> bool {
    constraint_terms(&normalize_and_separators(requirement)).any(|term| {
        let operand = OPERATORS
            .iter()
            .find_map(|operator| term.strip_prefix(operator))
            .unwrap_or(term);
        term != "-"
            && !operand.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '*' | '@'))
    })
}

/// Removes every `#<reference>` suffix, which takes no part in version matching (#2459).
fn strip_references(requirement: &str) -> Cow<'_, str> {
    if !requirement.contains('#') {
        return Cow::Borrowed(requirement);
    }
    let mut in_reference = false;
    Cow::Owned(
        requirement
            .chars()
            .filter(|&c| {
                if c == '#' {
                    in_reference = true;
                } else if is_term_separator(c) {
                    in_reference = false;
                }
                !in_reference
            })
            .collect(),
    )
}

/// Rewrites the normalized four-part form `X.Y.Z.0` (with any qualifier) to `X.Y.Z` (#2500).
fn trim_fourth_zero(version: &str) -> Cow<'_, str> {
    let (core, _) = split_core_and_suffix(version);
    let core = core.trim_end_matches('.');
    match core.strip_suffix(".0") {
        Some(head) if head.split('.').count() == 3 => Cow::Owned(format!(
            "{head}{}",
            version.strip_prefix(core).unwrap_or_default()
        )),
        _ => Cow::Borrowed(version),
    }
}

/// Pads a one- or two-segment version with zeros (`1.2` -> `1.2.0`): the release a bare `1.2`
/// installs (#2704), in the form OSV matches, which tells `2.0` from `2.0.0`.
fn pad_to_patch(version: &str) -> Cow<'_, str> {
    let (core, _) = split_core_and_suffix(version);
    match numeric_segments(core) {
        Some(segments) if segments.len() < 3 => {
            let qualifier = version.strip_prefix(core).unwrap_or_default();
            let zeros = ".0".repeat(3 - segments.len());
            Cow::Owned(format!("{core}{zeros}{qualifier}"))
        }
        _ => Cow::Borrowed(version),
    }
}

/// The side of an inline alias Composer actually installs, or `None` without an alias.
fn inline_alias_installed_side(requirement: &str) -> Option<&str> {
    requirement
        .split_once(" as ")
        .map(|(installed, _)| installed.trim())
}

/// The installed side of an inline alias, when it is a version or range that can be compared
/// (not a branch or placeholder).
pub(crate) fn comparable_alias_side(requirement: &str) -> Option<&str> {
    inline_alias_installed_side(requirement)
        .filter(|installed| !requirement_is_composer_unresolved(installed))
}

/// The single release `requirement` installs, in the spelling registries and OSV know: the
/// installed side of an inline alias (#2460), without `#<reference>`, `@stability` flag, `=`/`==`
/// marker, `v` prefix or fourth zero segment (#2500). A partial version is padded to `X.Y.Z`; a
/// non-zero fourth segment stays.
fn composer_exact_version(requirement: &str) -> Option<String> {
    let requirement = requirement.trim();
    let installed = inline_alias_installed_side(requirement).unwrap_or(requirement);
    if requirement_names_dev_branch(installed)
        || requirement_contains_template_placeholder(installed)
    {
        return None;
    }
    let installed = strip_references(installed);
    let (installed, _) = strip_stability_flag(installed.trim());
    let installed = installed.trim();
    let installed = installed
        .strip_prefix("==")
        .or_else(|| installed.strip_prefix('='))
        .unwrap_or(installed)
        .trim_start();
    if installed.contains(is_term_separator) {
        return None;
    }
    let version = trim_fourth_zero(strip_bound_v(installed));
    let version = pad_to_patch(&version);
    let four_segments = numeric_segments(&version).is_some_and(|segments| segments.len() == 4);
    (four_segments || is_full_semver_shape(&version)).then(|| version.into_owned())
}

/// Composer's version grammar. Shares `version_satisfies_requirement`'s hand-rolled comparator,
/// which has no external parser to fail on, so every candidate is decidable.
#[derive(Clone, Copy)]
struct ComposerGrammar;

impl VersionGrammar for ComposerGrammar {
    type Version = ConcreteVersion;
    type Compiled = ComposerRequirement;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<ConcreteVersion> {
        Some(version.clone())
    }

    /// `None` for an unresolved requirement, or a `dev-*`/`*-dev` branch or `@dev` flag, see
    /// [`ComposerFormatter::compile_bounded_requirement`].
    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<ComposerRequirement> {
        let text = requirement.as_str().trim();
        if requirement_is_composer_unresolved(text)
            || text.starts_with("dev-")
            || text.ends_with("-dev")
            || text.contains("@dev")
        {
            return None;
        }
        Some(ComposerRequirement::new(text.to_owned()))
    }

    fn satisfies(&self, compiled: &ComposerRequirement, version: &ConcreteVersion) -> bool {
        walk_requirement(&AdmitLeaf, version.as_str(), &compiled.requirement)
    }

    /// Composer's requirement grammar is not strict SemVer 2.0.0 (#299) — must not opt in.
    fn strict_prerelease_exclusion(&self, _: &ComposerRequirement) -> bool {
        false
    }

    fn explicitly_excludes(
        &self,
        compiled: &ComposerRequirement,
        version: &ConcreteVersion,
    ) -> bool {
        let version = version.as_str();
        // A `!=` or gap of one `||` branch excludes nothing another branch admits (#2705).
        !walk_requirement(&AdmitLeaf, version, &compiled.requirement)
            && (walk_requirement(&ExcludeLeaf, version, &compiled.requirement)
                || compiled
                    .or_gap_branches
                    .as_deref()
                    .is_some_and(|branches| or_gap_excludes_version(branches, version)))
    }
}

/// A requirement compiled by `ComposerGrammar`: its text and the bounds of its `||` branches,
/// derived once for the OR-gap check.
struct ComposerRequirement {
    requirement: String,
    or_gap_branches: Option<Vec<VersionRange<String>>>,
}

impl ComposerRequirement {
    fn new(requirement: String) -> Self {
        let or_gap_branches = or_gap_branches(&requirement);
        Self {
            requirement,
            or_gap_branches,
        }
    }
}

/// What `composer/semver` reads every all-wildcard spelling but a bare one as: any version,
/// named branches excepted.
const ANY_NUMERIC_VERSION: &str = ">=0.0.0.0-dev";

/// Strips a leading `v`/`V` and a trailing `@stability` flag from one term or OR-branch,
/// returning `None` for the match-all sentinel (empty, or a bare `*`, `x` or `X`). Other
/// wildcard spellings (`v*`, `*.*`, `x.x`) become [`ANY_NUMERIC_VERSION`] (#2725). The flag of a
/// comparator stays, as it qualifies the bound (see [`Comparator::bound`]).
fn strip_term_affixes(term: &str) -> Option<&str> {
    let term = term.trim();
    // Only strip when it leaves something behind — a bare "v"/"V" term must fall through
    // to the exact/partial match, not collapse to "" and hit the wildcard guard below.
    let (term, had_v) = match term.strip_prefix(['v', 'V']) {
        Some(rest) if !rest.is_empty() => (rest, true),
        _ => (term, false),
    };
    if parse_comparator(term).is_some() {
        return Some(term);
    }
    // Must run before the operator branches see the text, or a `@flag` is parsed as
    // part of the numeric core (#424).
    let (term, _stability_flag) = strip_stability_flag(term);
    let term = term.trim();
    if term.is_empty() || (!had_v && is_wildcard_segment(term)) {
        None
    } else if term.split('.').all(is_wildcard_segment) {
        Some(ANY_NUMERIC_VERSION)
    } else {
        Some(term)
    }
}

/// The part of `clause` before its trailing wildcard segments (`"3.x"` -> `"3"`), or `None`
/// without one.
fn wildcard_prefix(clause: &str) -> Option<&str> {
    let mut prefix = clause;
    while let Some((head, last)) = prefix.rsplit_once('.')
        && is_wildcard_segment(last)
    {
        prefix = head;
    }
    (prefix.len() < clause.len()).then_some(prefix)
}

/// Drops the `@stability` flag of a term written apart from its operator: Composer reads a flag
/// only on a term without spaces, so `>= 2.0@beta` is `>=2.0` (#2716).
fn drop_spaced_flags(requirement: &str) -> Cow<'_, str> {
    if !requirement.contains('@') {
        return Cow::Borrowed(requirement);
    }
    let mut after_operator = false;
    requirement
        .split_inclusive(is_term_separator)
        .map(|piece| {
            let term = piece.trim_end_matches(is_term_separator);
            if term.is_empty() {
                return Cow::Borrowed(piece);
            }
            let spaced = std::mem::replace(&mut after_operator, OPERATORS.contains(&term));
            match strip_stability_flag(term) {
                (version, Some(_)) if spaced && !version.is_empty() => {
                    let separator = piece.strip_prefix(term).unwrap_or_default();
                    Cow::Owned(format!("{version}{separator}"))
                }
                _ => Cow::Borrowed(piece),
            }
        })
        .collect::<String>()
        .into()
}

/// [`normalize_operator_spacing`] that keeps what the spacing says about `@stability` flags.
fn glue_operators(requirement: &str) -> Cow<'_, str> {
    match drop_spaced_flags(requirement) {
        Cow::Borrowed(requirement) => normalize_operator_spacing(requirement),
        Cow::Owned(requirement) => {
            Cow::Owned(normalize_operator_spacing(&requirement).into_owned())
        }
    }
}

/// Normalizes a top-level comma AND-separator to whitespace — Composer treats the two
/// identically (`composer/semver`'s `VersionParser::parseConstraints`) — and runs the result
/// through [`glue_operators`]. Shared by [`walk_requirement`]'s AND-splitting and
/// the OR-gap bound derivation ([`or_gap_branches`]) so both stay in sync, mirroring
/// this project's #1596/#1598 admit/exclude-walker dedup precedent.
fn normalize_and_separators(requirement: &str) -> Cow<'_, str> {
    if !requirement.contains(',') {
        return glue_operators(requirement);
    }
    let comma_normalized = requirement.replace(',', " ");
    Cow::Owned(glue_operators(&comma_normalized).into_owned())
}

/// Splits `s` on Composer's OR separator (#1609): `composer/semver`'s own
/// `VersionParser::parseConstraints` splits on `preg_split('{\s*\|\|?\s*}', ...)`, so a lone
/// `|` is accepted exactly like the documented `||`. Implemented as a manual scan collapsing
/// each maximal run of one-or-more `|` characters into a single split point (generalizing
/// "one or two pipes" to any run, so a stray `|||` degrades the same way rather than leaving a
/// spurious empty segment behind) — avoids a regex dependency for this.
///
/// Unlike naively splitting on every individual `|` character and filtering out empty strings,
/// this leaves a genuinely blank segment visible to the caller instead of silently discarding
/// it (impl-critic M1): two separator runs with only whitespace between them (`"A || || B"`),
/// or a trailing run (`"A ||"`), each produce an empty/whitespace-only element here. The
/// caller — [`walk_requirement`] and [`or_gap_branches`] — treats any such
/// blank-after-trim branch as a malformed OR expression (`composer/semver` itself rejects these
/// shapes) and fails closed, rather than the two callers silently disagreeing on how to handle
/// it depending on how the blanks happened to be produced.
///
/// Shared by [`walk_requirement`]'s OR-splitting and [`or_gap_branches`]'s `||`/`|`-
/// branch enumeration, mirroring this project's #1596/#1598 admit/exclude-walker dedup
/// precedent.
// `start`/`i` come from `char_indices()`, and every split point sits immediately before/after
// a single-byte ASCII `|`, always a char boundary.
pub(crate) fn split_or_branches(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_run = false;
    for (i, c) in s.char_indices() {
        if c == '|' {
            if !in_run {
                #[expect(
                    clippy::string_slice,
                    reason = "`start` and `i` come from `char_indices`, or are 0 or `len`"
                )]
                parts.push(&s[start..i]);
                in_run = true;
            }
        } else if in_run {
            start = i;
            in_run = false;
        }
    }
    #[expect(
        clippy::string_slice,
        reason = "`start` and `i` come from `char_indices`, or are 0 or `len`"
    )]
    parts.push(&s[if in_run { s.len() } else { start }..]);
    parts
}

/// Whether every one of `branches` is non-blank once trimmed — the shared malformed-OR guard
/// [`split_or_branches`]'s doc describes (impl-critic M1): a blank segment only ever comes from
/// a degenerate separator shape (`"A || || B"`, a trailing `"A ||"`), which `composer/semver`
/// itself rejects rather than treating as an implicit wildcard branch.
fn has_blank_or_branch(branches: &[&str]) -> bool {
    branches.iter().any(|b| b.trim().is_empty())
}

/// Whether `s`'s Composer numeric-dot core (before any qualifier suffix, and after a leading
/// `v`/`V` strip) is non-empty and entirely numeric.
///
/// [`increment_last_segment`] already applies this same discipline internally, but only to a
/// hyphen range's upper bound; this is the same check made reusable so the lower bound gets it
/// too (impl-critic S1) — without it, `compare_versions`' own `unwrap_or(0)` silently turns a
/// malformed bound like `"^1.0"` or `"abc"` into version `0`, which would make e.g.
/// `"^1.0 - 2.0"` or `"abc - 2.0"` admit everything below `hi` instead of falling closed —
/// exactly the fabricated-bound bug class #1610 already guards against for the upper edge.
fn has_valid_version_core(s: &str) -> bool {
    let (core, _suffix) = split_core_and_suffix(strip_bound_v(s));
    numeric_segments(core).is_some()
}

/// Whether two spellings name one release in Composer's normalized form, which disregards a `v`
/// prefix, zero padding, qualifier aliases and build metadata (`v1.2` is `1.2.0.0`). Text with
/// no numeric core (`dev-main`) names only itself.
pub(crate) fn is_same_release(a: &str, b: &str) -> bool {
    a == b
        || (has_valid_version_core(a)
            && has_valid_version_core(b)
            && compare_versions(strip_bound_v(a), strip_bound_v(b)).is_eq())
}

/// The dot segments of a numeric core, or `None` when one is not a number.
fn numeric_segments(core: &str) -> Option<Vec<Number<'_>>> {
    core.split('.').map(Number::parse).collect()
}

fn join_segments(segments: impl IntoIterator<Item = impl ToString>) -> String {
    segments
        .into_iter()
        .map(|segment| segment.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// `version` with the `-dev` stability, unless it already names one. Composer compares `<`, `>=`
/// and the lower edge of a hyphen range with this form, so they cover the bound's pre-releases.
fn dev_form(version: &str) -> Cow<'_, str> {
    match split_core_and_suffix(version) {
        (core, None) if !core.is_empty() => Cow::Owned(format!("{core}-dev")),
        _ => Cow::Borrowed(version),
    }
}

/// The half-open range `[lower, upper)` behind `^`, `~` and wildcard constraints: `upper`
/// increments the last of the `locked` leading segments and takes `-dev`, the lowest stability.
struct SegmentRange {
    lower: String,
    upper: String,
}

impl SegmentRange {
    fn new(nums: &[Number<'_>], locked: usize, lower: String) -> Option<Self> {
        let upper = increment_last_segment(&join_segments(nums.get(..locked)?))?;
        Some(Self {
            lower,
            upper: format!("{upper}-dev"),
        })
    }

    /// The range of the wildcard constraint `prefix.*`.
    fn wildcard(prefix: &str) -> Option<Self> {
        let nums = numeric_segments(strip_bound_v(prefix))?;
        Self::new(&nums, nums.len(), format!("{}-dev", join_segments(&nums)))
    }

    /// A named branch is never inside a range.
    fn contains(&self, version: &str) -> bool {
        CmpOp::Ge.admits(relate(version, &self.lower))
            && CmpOp::Lt.admits(relate(version, &self.upper))
    }
}

/// The operand of `^` or `~`: its numbers and the lower edge of the range it opens.
struct RangeOperand<'a> {
    nums: Vec<Number<'a>>,
    /// How many segments are written; a branch operand's trailing `x` counts as one.
    segments: usize,
    lower: String,
}

impl<'a> RangeOperand<'a> {
    /// A numeric branch (`2.0.x-dev`) is its own lower edge. Otherwise the edge takes `-dev`
    /// unless the operand names a stability or carries build metadata: Composer appends `-dev`
    /// to the whole operand, where the metadata swallows it (#2716).
    fn parse(operand: &'a str) -> Option<Self> {
        if let Some(series) = branch_operand_series(operand) {
            let nums = numeric_segments(series)?;
            return Some(Self {
                segments: nums.len() + 1,
                nums,
                lower: operand.to_owned(),
            });
        }
        let (core, suffix) = split_core_and_suffix(operand);
        let nums = numeric_segments(core)?;
        let lower = match suffix {
            Some(suffix) => format!("{core}-{suffix}"),
            None if operand.contains('+') => core.to_owned(),
            None => format!("{core}-dev"),
        };
        Some(Self {
            segments: nums.len(),
            nums,
            lower,
        })
    }
}

/// Resolves a hyphen range's already-split `(lo, hi)` bound text into a `(lower, upper)` edge
/// pair — the computation [`hyphen_range_edges`] shares for both the still-common exact-3-token
/// shape and its prefix-plus-extra-clauses extension (#1611 D2). `split_whitespace` (in
/// `hyphen_range_edges`'s own tokenizing) collapses any run of spaces around the hyphen for free
/// (matching composer/semver's own ` +- +` grammar — one or more spaces each side, impl-critic
/// M2), and never splits a hyphen embedded in a qualifier suffix with no surrounding whitespace
/// (`1.0.0-alpha`, kept together as one token).
///
/// `composer/semver`'s `VersionParser::parseConstraints` resolves the upper edge two different
/// ways depending on `hi`'s precision (impl-critic S2, verified against Composer's own docs:
/// `"1.0.0 - 2.1.0"` == `">=1.0.0 <=2.1.0"`):
/// - A "full" `hi` — 3 or more numeric segments, or one already carrying its own stability
///   suffix — is admitted up to and including itself (`<=hi`).
/// - A "partial" `hi` (1-2 numeric segments, no suffix) widens to `<(last-segment+1)-dev`
///   instead of a plain `<(last-segment+1)`: `-dev` is Composer's own lowest stability rank
///   (below `alpha`), so it excludes every version — prerelease or stable — at that boundary
///   core, the way Composer's real `-dev`-suffixed exclusive bound does; a plain
///   `<(last-segment+1)` would let a same-core prerelease (e.g. `2.1.0-beta` under
///   `"1.0 - 2.0"`) slip under it, since a prerelease sorts below its own stable release under
///   [`compare_versions`]' qualifier precedence.
///
/// Returns `None` when either edge's numeric core isn't itself valid ([`has_valid_version_core`],
/// impl-critic S1) — a malformed bound like `"^1.0 - 2.0"` must not silently become version `0`
/// and admit everything below `hi`.
fn hyphen_bounds_from_edges(lo: &str, hi: &str) -> Option<(Bound<String>, Bound<String>)> {
    if !has_valid_version_core(lo) || !has_valid_version_core(hi) {
        return None;
    }
    let lo = dev_form(strip_bound_v(lo)).into_owned();

    // Composer rejects a flag inside a hyphen range; it is ignored here.
    let hi_stripped = strip_bound_v(strip_stability_flag(hi).0);
    let (hi_core, hi_suffix) = split_core_and_suffix(hi_stripped);
    let full = hi_suffix.is_some() || hi_core.split('.').count() >= 3;
    let upper = if full {
        Bound::Included(hi_stripped.to_string())
    } else {
        let incremented = increment_last_segment(hi_core)?;
        Bound::Excluded(format!("{incremented}-dev"))
    };
    Some((Bound::Included(lo), upper))
}

/// A hyphen range's resolved `(lower, upper)` edge pair, plus any further AND-clauses trailing
/// the range (#1611 D2) — see [`hyphen_range_edges`]. `extra` borrows from the same
/// already-normalized text the caller tokenized to detect the hyphen shape in the first place
/// (code-review follow-up: sharing that one normalization pass, rather than each of
/// [`walk_requirement`]/[`branch_bound`] separately normalizing again for their own fallback
/// path, avoids a redundant re-scan for every ordinary, non-hyphen clause).
struct HyphenRangeMatch<'a> {
    lower: Bound<String>,
    upper: Bound<String>,
    extra: Vec<&'a str>,
}

/// Resolves a Composer Hyphenated Version Range (`X - Y`, #1608) to a single `(lower, upper)`
/// edge pair, plus any further AND-clauses trailing it (#1611 D2) — shared by
/// [`walk_requirement`] (evaluates the edges directly via [`RequirementLeaf::eval_edge`], no
/// `format!`/re-parse round trip) and [`branch_bound`] (feeds them into [`range_from_edges`] via
/// [`intersect_clause_bounds`]), so the two admit/OR-gap paths cannot independently drift out of
/// sync (impl-critic S3 — the same #1591-class risk this project's other admit/exclude walkers
/// already guard against).
///
/// Composer's AND-split regex never splits around a bare `-`, so a hyphen range AND-combined
/// with another clause (`"1.0 - 2.0 !=1.4.0"` == `">=1.0.0 <2.1.0-dev AND !=1.4.0"`) is valid
/// grammar. **`normalized` must already have been run through [`normalize_and_separators`] by
/// the caller** (impl-critic S1/S2/M1 follow-up, code-review follow-up for the single shared
/// pass) — without that, a spaced operator in a trailing clause (`"1.0 - 2.0 != 1.4.0"`) would be
/// torn into a bare `!=` token plus a bare `"1.4.0"` token by the whitespace tokenizing below,
/// inverting the exclusion into an admission (S1); a comma-joined trailing AND-group
/// (`"1.0 - 2.0 >=1.2,<1.8"`) would reach [`clause_bound`] as one unsplit, unparseable token
/// instead of two separate bounds, silently dropping the `<1.8` tightening (S2); and a comma
/// directly after `hi` with nothing following (`"1.0 - 2.0,"`) would be read as part of `hi`'s
/// own qualifier suffix, wrongly turning a partial upper bound into a "full" (inclusive,
/// unwidened) one (M1).
///
/// A single tokenizing pass and match handles both the still-common exact-3-token shape (`extra`
/// empty) and the extended prefix-plus-trailing-clauses shape uniformly — those extra tokens are
/// returned unvalidated, re-walked/re-intersected by the caller through the same path any
/// ordinary AND-clause takes.
///
/// A second hyphen range among the extra tokens (`"1.0 - 2.0 1.5 - 3.0"`) is not recognized as
/// such — only the branch's *leading* hyphen range is — so its own `-` token is walked as an
/// ordinary (unmatchable) clause and the whole branch fails closed, same as before this function
/// existed; this is a known, deliberately unaddressed coverage gap (impl-critic M2), not a
/// correctness bug.
///
/// Returns `None` when `normalized`'s leading tokens aren't hyphen-range shaped at all (fewer
/// than three tokens, or the second isn't a bare `-`), or via [`hyphen_bounds_from_edges`] when
/// either edge's numeric core isn't itself valid.
fn hyphen_range_edges(normalized: &str) -> Option<HyphenRangeMatch<'_>> {
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    let [lo, "-", hi, extra @ ..] = tokens.as_slice() else {
        return None;
    };
    let (lower, upper) = hyphen_bounds_from_edges(lo, hi)?;
    Some(HyphenRangeMatch {
        lower,
        upper,
        extra: extra.to_vec(),
    })
}

/// Shared OR (`||`/`|`)/AND (whitespace or comma)-splitting tree-walker for Composer's
/// requirement grammar, including its `v`-prefix and `@stability`-flag stripping — the
/// traversal `ComposerFormatter::version_satisfies_requirement` and
/// `ComposerRequirement::explicitly_excludes` both need identically (PR #1589 had to fix the same
/// `normalize_operator_spacing` spacing bug in both functions because they did not share this
/// walker; #1591 extracted it). #1603: a comma is Composer's other AND separator
/// (`">=1.0,<2.0"` == `">=1.0 <2.0"`) and must be split identically to whitespace, or a
/// comma-joined compound requirement silently collapses to its first clause (`eval_leaf`
/// strips the leading operator and treats everything after the first comma as part of a
/// single version string).
///
/// Any multi-token result — whether split on comma or whitespace — is always AND-combined
/// (impl-critic S3 follow-up to #1603): every legitimate single Composer clause (`^`/`~`,
/// `>=`/`<=`/`>`/`<`/`=`/`!=`, `X.Y.*` wildcard, exact/partial match) is exactly one token
/// once spacing is normalized, so there is no real single-clause shape with an internal
/// space to protect against splitting — unlike an earlier version of this function, which
/// only treated a multi-token run as AND when some token started with `>`/`<`, silently
/// collapsing e.g. `"^1.0 !=1.2.0"` to just its first token.
///
/// The branch is normalized ([`normalize_and_separators`]) once, up front — before checking for
/// a hyphenated range and before the generic AND-split, so neither has to re-normalize (a
/// code-review follow-up: the two used to normalize independently, redundantly re-scanning every
/// ordinary, non-hyphen clause). A hyphenated range (`"1.0 - 2.0"`, #1608) is checked next, on
/// the whole normalized branch before any AND-splitting: it is composer/semver's own `X +- +Y`
/// grammar form, but its own internal space would otherwise be mis-split into bogus AND-clauses
/// (`"1.0"`, `"-"`, `"2.0"`) by the generic whitespace split below. [`hyphen_range_edges`]
/// resolves it to a `(lower, upper)` edge pair evaluated directly via
/// [`RequirementLeaf::eval_edge`] — no `format!`/re-parse round trip (impl-critic S3) — plus any
/// further AND-clauses trailing the range prefix (#1611 D2, e.g. `"1.0 - 2.0 !=1.4.0"`), each
/// re-walked through this same function and AND-combined alongside the two edge results. A shape
/// it cannot characterize at all (non-numeric bound, no space-hyphen-space at all) falls through
/// to the generic split below, preserving this function's prior fail-closed behavior for it.
///
/// A blank branch produced by [`split_or_branches`] (impl-critic M1: a degenerate separator
/// shape like `"A || || B"` or a trailing `"A ||"`) fails the whole requirement closed
/// (`false`) rather than treating it as an implicit wildcard branch — `composer/semver` itself
/// rejects these shapes, and `false` is the correct answer for both the "admits" and
/// "explicitly excludes" questions on malformed input.
///
/// Only leaf evaluation and the AND-group's fold differ between the two callers — see
/// [`RequirementLeaf`].
fn walk_requirement<L: RequirementLeaf>(leaf: &L, version: &str, requirement: &str) -> bool {
    let version = strip_bound_v(version);
    let requirement = strip_references(requirement);

    // A `v` prefix or stability flag belongs to one branch, so the split comes first.
    if requirement.contains('|') {
        let branches = split_or_branches(&requirement);
        if has_blank_or_branch(&branches) {
            return false;
        }
        return branches
            .into_iter()
            .any(|part| walk_requirement(leaf, version, part.trim()));
    }

    let requirement = requirement.trim();
    if strip_term_affixes(requirement).is_none() {
        return leaf.on_wildcard();
    }

    let requirement = normalize_and_separators(requirement);
    let requirement = &*requirement;

    if let Some(hyphen) = hyphen_range_edges(requirement) {
        let edge_results = [
            leaf.eval_edge(version, hyphen.lower.as_ref().map(String::as_str), true),
            leaf.eval_edge(version, hyphen.upper.as_ref().map(String::as_str), false),
        ];
        return leaf.combine_and(
            edge_results.into_iter().chain(
                hyphen
                    .extra
                    .into_iter()
                    .map(|part| walk_requirement(leaf, version, part)),
            ),
        );
    }

    let parts: Vec<&str> = requirement.split_whitespace().collect();
    if parts.len() > 1 {
        return leaf.combine_and(
            parts
                .iter()
                .map(|part| walk_requirement(leaf, version, part)),
        );
    }

    let Some(&term) = parts.first() else {
        // Only separators (a bare `,`), which match nothing.
        return leaf.eval_leaf(version, requirement);
    };
    match strip_term_affixes(term) {
        Some(term) => leaf.eval_leaf(version, term),
        None => leaf.on_wildcard(),
    }
}

/// A single non-combinator requirement clause's evaluation, plumbed into [`walk_requirement`].
/// The OR/AND splitting and `v`-prefix/stability-flag normalization are identical for both
/// `ComposerFormatter::version_satisfies_requirement`'s "does this admit `version`" question
/// ([`AdmitLeaf`]) and `ComposerRequirement::explicitly_excludes`'s "does this explicitly ban `version`"
/// question ([`ExcludeLeaf`]) — only what a leaf decides, and how an AND-group folds its
/// clauses' results, differ.
///
/// The AND fold genuinely differs, not just the leaf: an "admit" AND-group needs every clause
/// satisfied (`>=1.0 <2.0` requires both bounds), but an "exclude" AND-group only needs one
/// `!=` clause to fire (`>=1.0 !=1.5.0 <2.0` bans 1.5.0 even though the range clauses never
/// individually exclude anything) — an `all()` fold would miss this, since the range clauses
/// never explicitly exclude anything on their own (fix-cycle #1571 M2).
trait RequirementLeaf {
    /// Result for an empty or bare `*` (match-all) clause.
    fn on_wildcard(&self) -> bool;

    /// Evaluates one clause with no `||` and no multi-token AND group left to split.
    fn eval_leaf(&self, version: &str, clause: &str) -> bool;

    /// Folds an AND-separated clause group's per-clause results.
    fn combine_and(&self, results: impl Iterator<Item = bool>) -> bool;

    /// Evaluates a single bound edge (a [`Bound`], from either side of a hyphen range, #1608,
    /// via [`hyphen_range_edges`]) directly, without building and re-parsing an
    /// operator-prefixed clause string (impl-critic S3). `lower` is `true` for the range's
    /// lower edge (an implicit `>=`/`>`), `false` for its upper edge (`<=`/`<`). `edge` is
    /// always `Included`/`Excluded` in practice (a hyphen range's edges are always concrete),
    /// but [`Bound::Unbounded`] is handled too — answering "admits everything" — so this stays
    /// total over its own parameter type rather than assuming a caller-specific invariant.
    ///
    /// For [`AdmitLeaf`] this is a plain version-vs-bound comparison, equivalent to what
    /// [`AdmitLeaf::eval_leaf`]'s own `>=`/`<=`/`>`/`<` branches compute. For [`ExcludeLeaf`] a
    /// bound edge never itself excludes a version — only a literal `!=` clause does (see
    /// [`ExcludeLeaf::eval_leaf`]) — so this always answers `false`, mirroring how
    /// `ExcludeLeaf::eval_leaf` itself answers `false` for a `>=`/`<=`/`>`/`<` clause.
    fn eval_edge(&self, version: &str, edge: Bound<&str>, lower: bool) -> bool;
}

/// [`RequirementLeaf`] for "does this admit `version`" — Composer's full requirement grammar
/// (`^`, `~`, `>=`/`<=`/`>`/`<`/`=`/`!=`, `X.Y.*` wildcard, exact/partial match).
struct AdmitLeaf;

impl RequirementLeaf for AdmitLeaf {
    fn on_wildcard(&self) -> bool {
        true
    }

    fn combine_and(&self, mut results: impl Iterator<Item = bool>) -> bool {
        results.all(|r| r)
    }

    fn eval_edge(&self, version: &str, edge: Bound<&str>, lower: bool) -> bool {
        let (bound, op) = match edge {
            Bound::Included(b) => (b, if lower { CmpOp::Ge } else { CmpOp::Le }),
            Bound::Excluded(b) => (b, if lower { CmpOp::Gt } else { CmpOp::Lt }),
            // No constraint from this side at all.
            Bound::Unbounded => return true,
        };
        op.admits(relate(version, bound))
    }

    fn eval_leaf(&self, version: &str, requirement: &str) -> bool {
        if let Some(req) = requirement.strip_prefix('^') {
            let req = strip_bound_v(req);
            return satisfies_caret(version, req);
        }

        if let Some(req) = requirement.strip_prefix('~') {
            let req = strip_bound_v(req);
            return satisfies_tilde_composer(version, req);
        }

        // `parse_comparator` strips its own `v`/`V` prefix independently of
        // `walk_requirement`'s leading strip (e.g. ">=v1.0.0"), or it would read as a branch name.
        if let Some(cmp) = parse_comparator(requirement) {
            return cmp.op.admits(relate(version, &cmp.bound()));
        }

        if let Some(prefix) = wildcard_prefix(requirement) {
            return SegmentRange::wildcard(prefix).is_some_and(|range| range.contains(version));
        }

        // A bare version is exact: `1.2` is `1.2.0.0`.
        is_same_release(version, requirement)
    }
}

/// [`RequirementLeaf`] for "does this explicitly ban `version`" (fix-cycle #1571): only a
/// `!=` leaf naming `version` exactly counts — every other clause shape has "no opinion"
/// rather than affirmatively excluding anything, which is why its AND fold is `any()` rather
/// than [`AdmitLeaf`]'s `all()`.
///
/// The intensional signal [`RequirementMatcher::explicitly_excludes`] needs, since scanning
/// `available` for "does something newer also match" cannot distinguish a `!=`-punched hole
/// from a fallback that legitimately exceeds the requirement's ceiling (both make
/// `version_satisfies_requirement` return `false` identically).
struct ExcludeLeaf;

impl RequirementLeaf for ExcludeLeaf {
    fn on_wildcard(&self) -> bool {
        false
    }

    fn combine_and(&self, mut results: impl Iterator<Item = bool>) -> bool {
        results.any(|r| r)
    }

    fn eval_edge(&self, _version: &str, _edge: Bound<&str>, _lower: bool) -> bool {
        false
    }

    fn eval_leaf(&self, version: &str, requirement: &str) -> bool {
        let Some(cmp) = parse_comparator(requirement) else {
            return false;
        };
        cmp.op == CmpOp::Ne && !cmp.op.admits(relate(version, &cmp.bound()))
    }
}

/// Strips a leading `v`/`V` from a clause's bound text — the same normalization
/// [`AdmitLeaf::eval_leaf`]'s own operator branches apply independently of
/// [`strip_term_affixes`]'s strip (a clause may carry its own `v` right after
/// its operator, e.g. `">=v1.0.0"`).
fn strip_bound_v(s: &str) -> &str {
    s.strip_prefix(['v', 'V']).unwrap_or(s)
}

/// Composer requirement comparator operators (`>=`, `<=`, `>`, `<`, `=`, `!=`) — the
/// operator-prefixed subset of Composer's grammar [`clause_bound`], [`AdmitLeaf::eval_leaf`] and
/// [`ExcludeLeaf::eval_leaf`] all recognize. Caret (`^`), tilde (`~`), the `X.Y.*` wildcard, and
/// a bare exact/partial match are not comparators and stay leaf-specific (see those functions'
/// own bodies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    /// `>=`
    Ge,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `<`
    Lt,
    /// `=` or `==`
    Eq,
    /// `!=` or `<>`
    Ne,
}

impl CmpOp {
    /// Composer's verdict: a named branch satisfies only `=` of its own name and `!=` of
    /// anything else (#2714).
    fn admits(self, relation: Relation) -> bool {
        match relation {
            Relation::Ordered(ord) => match self {
                Self::Ge => ord.is_ge(),
                Self::Le => ord.is_le(),
                Self::Gt => ord.is_gt(),
                Self::Lt => ord.is_lt(),
                Self::Eq => ord.is_eq(),
                Self::Ne => ord.is_ne(),
            },
            Relation::SameBranch => self == Self::Eq,
            Relation::OtherBranch => self == Self::Ne,
        }
    }
}

/// A parsed comparator clause: `op`, the bound `version` text without its `v`/`V` prefix and
/// surrounding whitespace (e.g. `">=v1.0.0"` -> `Ge` / `"1.0.0"`), and its `@stability` flag.
struct Comparator<'a> {
    op: CmpOp,
    version: &'a str,
    flag: Option<StabilityFloor>,
}

impl<'a> Comparator<'a> {
    /// The version Composer compares against: a stable bound, `patch` releases included, takes
    /// the stability of a non-`stable` flag (`<2.0@beta` is `<2.0-beta`), except under `=`, and
    /// otherwise see [`dev_form`].
    fn bound(&self) -> Cow<'a, str> {
        if self.op != CmpOp::Eq
            && let Some(modifier) = self.flag.and_then(flag_modifier)
            && let Some(base) = stable_base(self.version)
        {
            return Cow::Owned(format!("{base}-{modifier}"));
        }
        match self.op {
            CmpOp::Ge | CmpOp::Lt => dev_form(self.version),
            CmpOp::Le | CmpOp::Gt | CmpOp::Eq | CmpOp::Ne => Cow::Borrowed(self.version),
        }
    }
}

/// The version qualifier a `@stability` flag adds to a comparator's bound.
const fn flag_modifier(flag: StabilityFloor) -> Option<&'static str> {
    match flag {
        StabilityFloor::Dev => Some("dev"),
        StabilityFloor::Alpha => Some("alpha"),
        StabilityFloor::Beta => Some("beta"),
        StabilityFloor::Rc => Some("RC"),
        StabilityFloor::Stable => None,
    }
}

/// What a stability flag appends to, or `None` when `version` is not stable.
fn stable_base(version: &str) -> Option<&str> {
    let (core, suffix) = split_core_and_suffix(version);
    if core.is_empty() {
        return None;
    }
    match suffix {
        None => Some(core),
        Some(suffix) if suffix.eq_ignore_ascii_case("stable") => Some(core),
        Some(suffix) if is_stable_patch(suffix) => Some(strip_build(version)),
        Some(_) => None,
    }
}

/// Parses `clause`'s leading comparator operator (#1611 D1) — the single implementation shared
/// by [`clause_bound`], [`AdmitLeaf::eval_leaf`] and [`ExcludeLeaf::eval_leaf`], which previously
/// each re-implemented this identically (same order, same trim, same `v`-strip) with no
/// compiler-enforced link between them — the same bug class #1591 already extracted
/// [`walk_requirement`] to prevent. Returns `None` for anything else (caret, tilde, wildcard,
/// bare exact/partial match), left for the caller to handle.
///
/// Order matters: the two-character prefixes (`>=`, `<=`, `!=`) must be checked before their
/// single-character counterparts (`>`, `<`, `=`), or e.g. `">=1.0"` would be misparsed as `Gt`
/// with a leftover `"=1.0"`.
fn parse_comparator(clause: &str) -> Option<Comparator<'_>> {
    let (op, rest) = if let Some(rest) = clause.strip_prefix(">=") {
        (CmpOp::Ge, rest)
    } else if let Some(rest) = clause.strip_prefix("<=") {
        (CmpOp::Le, rest)
    } else if let Some(rest) = clause
        .strip_prefix("!=")
        .or_else(|| clause.strip_prefix("<>"))
    {
        (CmpOp::Ne, rest)
    } else if let Some(rest) = clause.strip_prefix('>') {
        (CmpOp::Gt, rest)
    } else if let Some(rest) = clause.strip_prefix('<') {
        (CmpOp::Lt, rest)
    } else {
        let rest = clause
            .strip_prefix("==")
            .or_else(|| clause.strip_prefix('='))?;
        (CmpOp::Eq, rest)
    };
    let (version, flag) = strip_stability_flag(rest.trim());
    Some(Comparator {
        op,
        version: strip_bound_v(version.trim()),
        flag,
    })
}

/// Increments `prefix`'s last dot-segment by one, forming the exclusive upper edge of a
/// [`SegmentRange`] or of a hyphen range's partial upper bound (`X - Y` -> `>=X <Y+1`, #1608).
///
/// Returns `None` — rather than silently fabricating a `0` segment (#1610's root-cause bug
/// class) — when any dot-segment is non-numeric (a malformed/typo'd bound like `"abc"`), which
/// makes the caller treat the clause/branch as an unrecognized shape: detection through it is
/// skipped, never a false positive.
fn increment_last_segment(prefix: &str) -> Option<String> {
    let parts = numeric_segments(prefix)?;
    let (last, head) = parts.split_last()?;
    let head = head.iter().map(ToString::to_string);
    Some(join_segments(head.chain([last.successor()])))
}

/// One AND-clause's contribution to its branch's overall admitted extent (#1601), expressed as
/// a [`deps_core::interval::VersionRange`] (#1610: reusing the same validated interval
/// representation `deps-maven`'s own OR/disjoint-range exclusion check builds on, rather than a
/// Composer-specific bound type). A bare version is [`VersionRange::Exact`]. Returns `None` for a
/// shape no bound is derived for:
///
/// - Caret (`^`) and tilde (`~`) clauses are left out, although their [`SegmentRange`] is
///   well-defined: deriving it here would widen what the gap check reports.
/// - A `!=` clause is handled by [`branch_bound`] itself, before this function is ever called
///   for it (it punctures a single point rather than restricting the branch's extent —
///   `ExcludeLeaf`'s own AND-fold already catches this independently, so it must not narrow the
///   bound derived here).
///
/// Excluding these shapes only means some real gaps go undetected — it is always safe, never
/// incorrect, mirroring `deps-maven`'s own defensive "unknown shape contributes no edge"
/// pattern in its `upper_edge`/`lower_edge`.
fn clause_bound(clause: &str) -> Option<VersionRange<String>> {
    let compare_owned = |a: &String, b: &String| compare_versions(a, b);
    if let Some(cmp) = parse_comparator(clause) {
        let v = cmp.bound().into_owned();
        // A branch name has no place in the order, so it gives no edge.
        if matches!(VersionKey::parse(&v), VersionKey::Branch(_)) {
            return None;
        }
        return match cmp.op {
            CmpOp::Ge => range_from_edges(Bound::Included(v), Bound::Unbounded, compare_owned),
            CmpOp::Le => range_from_edges(Bound::Unbounded, Bound::Included(v), compare_owned),
            CmpOp::Gt => range_from_edges(Bound::Excluded(v), Bound::Unbounded, compare_owned),
            CmpOp::Lt => range_from_edges(Bound::Unbounded, Bound::Excluded(v), compare_owned),
            CmpOp::Eq => Some(VersionRange::Exact(v)),
            // Handled by the caller before `clause_bound` is ever reached for it (it punctures
            // a single point rather than restricting the branch's extent) — see this
            // function's own doc.
            CmpOp::Ne => None,
        };
    }
    if let Some(prefix) = wildcard_prefix(clause) {
        // A malformed prefix (`abc.*`) has no range, rather than the range of version `0`.
        let range = SegmentRange::wildcard(prefix)?;
        return range_from_edges(
            Bound::Included(range.lower),
            Bound::Excluded(range.upper),
            compare_owned,
        );
    }
    has_valid_version_core(clause).then(|| VersionRange::Exact(strip_bound_v(clause).to_string()))
}

/// One `||`/`|`-branch's overall admitted extent, expressed as a
/// [`deps_core::interval::VersionRange`] built from [`range_from_edges`] (#1610). `branch` is
/// normalized once, up front (code-review follow-up, mirroring [`walk_requirement`]'s own
/// single-normalization structure — see that function's doc), then a hyphenated range (#1608) is
/// recognized on the whole normalized branch first, including its #1611 D2 extension for one or
/// more AND-clauses trailing the range prefix; otherwise each clause is AND-intersected from
/// scratch. Both cases share the same fold, [`intersect_clause_bounds`], which skips a `!=`
/// clause (non-narrowing, see [`clause_bound`]'s doc) and bails out entirely (`?`) on any other
/// unrecognized clause shape.
///
/// Returns `None` when no clause contributed a bound (an all-`!=`/bare-wildcard/unrecognized-clause
/// branch — functionally inert either way for [`or_gap_branches`]'s gap detection, so
/// omitting it from the `branches` list is equivalent to the alternative of keeping it with no
/// edges) or, via [`range_from_edges`], `Some(VersionRange::Empty)` when the intersected bound
/// turns out unsatisfiable (impl-critic M1: `lower > upper`, or equal with either edge
/// exclusive) — [`VersionRange::upper_edge`]/[`VersionRange::lower_edge`] give `Empty` no edge
/// either, so it contributes nothing to gap detection rather than manufacturing a fake gap out
/// of a branch that never admitted anything.
fn branch_bound(branch: &str) -> Option<VersionRange<String>> {
    strip_term_affixes(branch)?;
    let normalized = normalize_and_separators(branch.trim());
    let normalized = &*normalized;

    if let Some(hyphen) = hyphen_range_edges(normalized) {
        return intersect_clause_bounds(hyphen.lower, hyphen.upper, hyphen.extra);
    }

    let parts: Vec<&str> = normalized.split_whitespace().collect();
    let parts: Vec<&str> = if parts.is_empty() {
        vec![normalized]
    } else {
        parts
    };
    intersect_clause_bounds(Bound::Unbounded, Bound::Unbounded, parts)
}

/// AND-intersects each of `parts`' [`clause_bound`]s into a `(lower, upper)` pair, seeded
/// optionally by a hyphen range's already-resolved edges (#1611 D2) — shared by
/// [`branch_bound`]'s plain AND-clause loop and its hyphen-range-prefix extension so the two
/// folds cannot drift apart. A `!=` part is skipped (non-narrowing, see [`clause_bound`]'s doc) —
/// routed through the same [`parse_comparator`] this PR centralizes comparator recognition
/// behind (code-review follow-up), rather than a raw `starts_with("!=")` string check that could
/// silently drift from it — and any other clause [`clause_bound`] cannot characterize bails the
/// whole branch out (`?`) as an unrecognized shape, same as before this extraction.
fn intersect_clause_bounds<'a>(
    mut lower: Bound<String>,
    mut upper: Bound<String>,
    parts: impl IntoIterator<Item = &'a str>,
) -> Option<VersionRange<String>> {
    let compare_owned = |a: &String, b: &String| compare_versions(a, b);
    for part in parts {
        // Strips as `walk_requirement` does per clause; only a match-all one is skipped here.
        let Some(part) = strip_term_affixes(part) else {
            continue;
        };
        if parse_comparator(part).is_some_and(|cmp| cmp.op == CmpOp::Ne) {
            continue;
        }
        let clause = clause_bound(part)?;
        // Keeps an `Empty` clause from widening the branch through its `Unbounded` edges.
        if clause == VersionRange::Empty {
            return Some(VersionRange::Empty);
        }
        lower = tighter_lower(lower, clause.lower_edge().map(String::clone), compare_owned);
        upper = tighter_upper(upper, clause.upper_edge().map(String::clone), compare_owned);
    }
    range_from_edges(lower, upper, compare_owned)
}

/// Precompiles the per-branch bounds [`or_gap_excludes_version`] needs for OR-alternation gap
/// detection (#1601, same class as Maven's #1590 disjoint-range gap), once per requirement —
/// mirroring `deps-npm`'s `NodeSemverGrammar`, which compiles its OR branches at construction.
///
/// Returns `None` when the requirement has no `||`/`|` alternation or has a blank branch (a
/// malformed shape that fails closed). A match-all branch (a bare `*`, `x` or `X`), or one whose
/// bound [`branch_bound`] cannot characterize (caret/tilde — see [`clause_bound`]'s doc), is
/// filtered out of the list.
fn or_gap_branches(requirement: &str) -> Option<Vec<VersionRange<String>>> {
    let requirement = strip_references(requirement);
    if !requirement.contains('|') {
        return None;
    }
    let raw_branches = split_or_branches(&requirement);
    if has_blank_or_branch(&raw_branches) {
        return None;
    }
    Some(
        raw_branches
            .into_iter()
            .filter_map(|b| branch_bound(b.trim()))
            .collect(),
    )
}

/// Whether `version` is explicitly excluded by an OR-alternation gap: sitting past one branch's
/// upper edge and before another's lower edge — Composer's counterpart of `deps-maven`'s
/// `range::explicitly_excludes`, generalized through [`deps_core::interval::union_gap_excludes`]
/// (the same representation-agnostic predicate `deps-npm`'s own `||`-gap detection routes
/// through). `branches` come from [`or_gap_branches`].
///
/// The caller must have already ruled out coverage via the real matcher
/// (`ComposerFormatter::version_satisfies_requirement`) over the *whole* original requirement
/// (impl-critic S2): because [`or_gap_branches`] drops branches it cannot characterize, a
/// bound-derived "covered" check could never see a candidate admitted only by such a branch,
/// reporting both `matches == true` and `explicitly_excludes == true` simultaneously. Once that
/// check has passed, no member can be covering `version` either, so the `union_gap_excludes`
/// `covers` callback is intentionally always `false`.
///
/// A version stripped here is *only* used against [`compare_versions`]-based edge comparisons
/// (impl-critic S1) — the coverage check passes the original, unstripped `version` to the real
/// matcher instead, which already strips it internally ([`walk_requirement`]'s own leading
/// strip); `compare_versions` has no such built-in stripping, so a real Packagist tag left
/// un-stripped here (e.g. `v1.5.0`, common for `symfony/*`) would silently defeat every gap
/// comparison.
fn or_gap_excludes_version(branches: &[VersionRange<String>], version: &str) -> bool {
    let version = strip_bound_v(version);
    if matches!(VersionKey::parse(version), VersionKey::Branch(_)) {
        return false;
    }
    let cmp = |a: &str, b: &String| compare_versions(a, b);
    deps_core::interval::union_gap_excludes(
        branches,
        // Coverage is already ruled out by the real-matcher check in the caller.
        |_: &VersionRange<String>| false,
        |b: &VersionRange<String>| {
            deps_core::interval::admits_at_or_above(version, b.upper_edge(), cmp)
        },
        |b: &VersionRange<String>| {
            deps_core::interval::admits_at_or_below(version, b.lower_edge(), cmp)
        },
    )
}

/// Composer-specific LSP formatting.
///
/// Overrides version_satisfies_requirement to implement Composer's tilde (~)
/// operator semantics, which differ from npm:
/// - `~1.2.3` means `>=1.2.3 <1.3.0` (same as npm)
/// - `~1.2` means `>=1.2.0 <2.0.0` (DIFFERENT from npm where ~1.2 = >=1.2.0 <1.3.0)
pub struct ComposerFormatter;

impl PackageNaming for ComposerFormatter {
    fn normalized_spelling(&self, name: &PackageName) -> String {
        name.as_str().to_lowercase()
    }

    /// Lints `name` against Packagist's `vendor/package` coordinate shape (see
    /// `is_valid_composer_segment`), so a structurally invalid name is reported as
    /// "Invalid package name" instead of falling through to a registry lookup and rendering
    /// the generic "Registry lookup failed" diagnostic (#402).
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] if `name` is not exactly `vendor/package`, or either
    /// segment is empty, starts/ends with a separator, or contains a character outside
    /// Packagist's `[a-zA-Z0-9.\-_]` charset.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        let Some((vendor, package)) = name.split_once('/') else {
            return Err(InvalidPackageName::new(
                "name must be in 'vendor/package' form",
            ));
        };
        if package.contains('/') {
            return Err(InvalidPackageName::new("name must contain exactly one '/'"));
        }
        if !is_valid_composer_segment(vendor) {
            return Err(InvalidPackageName::new("vendor segment is malformed"));
        }
        if !is_valid_composer_segment(package) {
            return Err(InvalidPackageName::new("package segment is malformed"));
        }
        Ok(())
    }
}

fn render_composer_requirement(
    formatter: &ComposerFormatter,
    version: &ConcreteVersion,
    current: &str,
    target: RewriteTarget,
) -> String {
    OperatorGrammar::COMPOSER.replacing(version, current, target, |bound| {
        formatter.version_satisfies_requirement(version, &deps_core::VersionReq::new(bound))
    })
}

impl PackageRendering for ComposerFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        version.to_string()
    }

    /// Preserves `current`'s `v`-prefix style rather than inserting Packagist's tag text
    /// verbatim (#1435): unlike `deps-github-actions`/`deps-gitlab-ci` (tag pins) or
    /// `deps-swift` (whose `SwiftRegistry` already strips a GitHub tag's `v`/`V` prefix at
    /// fetch time — see `crate::registry`'s doc — so `version` here is never `v`-prefixed to
    /// begin with), Packagist's `p2` API reports a version's tag text unstripped (e.g.
    /// `v4.0.0-alpha1`), so without this override an unprefixed requirement like `3.28.0`
    /// would be rewritten to a `v`-prefixed one on every "update version" action even though
    /// Composer itself already strips `v`/`V` before comparing
    /// (`walk_requirement`'s own leading strip).
    fn format_version_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        render_composer_requirement(self, version, current, RewriteTarget::Update)
    }

    /// Exact pin that keeps `current`'s `v` style and `@stability` flag (#1892).
    fn format_version_exact_pin_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> Option<String> {
        let current = current.as_str();
        Some(OperatorGrammar::COMPOSER.exact_pin(version, current))
    }

    /// Same fix as [`format_version_replacing`](Self::format_version_replacing), for
    /// completion's insert path (#1435 S3): `typed_prefix` carries only what the user has
    /// typed so far, which is enough signal for a plain `v`-style check.
    fn format_version_for_completion(
        &self,
        version: &ConcreteVersion,
        typed_prefix: &str,
    ) -> String {
        match_v_prefix_style(typed_prefix, version.as_str())
    }

    fn package_url(&self, name: &PackageName) -> String {
        crate::registry::package_url(name.as_str())
    }
}

/// Whether the Composer constraint `requirement` opts in to pre-releases: a non-`@stable`
/// stability flag on any term, or a non-upper-bound comparator whose version carries a
/// pre-release qualifier.
fn composer_requirement_opts_into_prereleases(requirement: &str) -> bool {
    split_or_branches(requirement).into_iter().any(|branch| {
        let mut after_hyphen = false;
        branch
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|token| !token.is_empty())
            .any(|token| {
                if token == "-" {
                    after_hyphen = true;
                    return false;
                }
                let upper_of_hyphen_range = std::mem::take(&mut after_hyphen);
                let (bare, flag) = strip_stability_flag(token);
                if flag.is_some_and(|floor| floor < StabilityFloor::Stable) {
                    return true;
                }
                if upper_of_hyphen_range || bare.starts_with(['<', '!']) {
                    return false;
                }
                let version = bare.trim_start_matches(['>', '=', '^', '~', 'v', 'V']);
                composer_version_stability(version) < StabilityFloor::Stable
            })
    })
}

impl DependencyFormatter for ComposerFormatter {
    type Dep = ComposerDependency;

    /// Security-fix and fallback targets keep the operator but write the full version
    /// (`^2.0` -> `^2.9.1`), so the rewritten range never admits releases below the target.
    fn format_version_replacing_floor_for(
        &self,
        _dep: &ComposerDependency,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        render_composer_requirement(self, version, current, RewriteTarget::Floor)
    }

    /// Widens the rename quickfix's discoverability: without this, only a cursor on
    /// `version_range` (the default) reaches `generate_code_actions`, so a user reading
    /// "this package is abandoned" and clicking the package *name* — the very token the
    /// rename rewrites — would find no action offered.
    ///
    /// Rejects a degenerate (zero-width) `name_range` rather than reusing the default's
    /// `version_range`-only check plus this: `find_positions` (`parser.rs`) falls back to
    /// `Range::default()` — `(0,0)-(0,0)` — when its name-literal search misses (e.g. a
    /// legal escaped-solidus `"vendor\/package"` key), and `position_in_range` is
    /// inclusive on both ends, so an unguarded widen would make that sentinel
    /// *selectable* by a cursor resting on the file's opening `{` — reopening the exact
    /// `Range::default()` hazard `build_replacement_action`'s literal-span guard exists
    /// to prevent, just through the position check instead of the edit itself.
    ///
    /// This is the shared entry point [`generate_code_actions`](deps_core::lsp_helpers::generate_code_actions)
    /// uses to find "the dependency at this position" for *every* action kind, not only
    /// the rename — a cursor on the package name in `composer.json` now also surfaces
    /// the version-bump/vulnerability-fix actions it previously didn't (their edits still
    /// target `version_range` regardless of where the cursor landed, so this only widens
    /// where the actions are *offered from*, never what they write). Accepted, not scoped
    /// narrower to the rename alone: a single shared boolean gate has no per-action-kind
    /// dial, and a cursor on the name is exactly where a user reading "this package is
    /// abandoned" is likely to click for *any* fix, not just the rename.
    fn is_position_on_dependency(
        &self,
        dep: &ComposerDependency,
        position: deps_core::position::Position,
    ) -> bool {
        let name_range = dep.name_range();
        if name_range.start != name_range.end
            && deps_core::lsp_helpers::position_in_range(position, name_range)
        {
            return true;
        }
        dep.version_range()
            .is_some_and(|r| deps_core::lsp_helpers::position_in_range(position, r))
    }

    /// Supplies the concrete version of an exact constraint the shared text check cannot read:
    /// an inline alias, a `#<reference>` or `@stability` suffix, or `X.Y.Z.0`.
    fn resolved_pin_version(&self, dep: &ComposerDependency) -> PinResolution {
        let Some(requirement) = dep.version_requirement().map(deps_core::VersionReq::as_str) else {
            return PinResolution::Unresolved;
        };
        match composer_exact_version(requirement) {
            Some(version)
                if concrete_pin_version(requirement, EcosystemId::Composer).map(strip_bound_v)
                    != Some(version.as_str()) =>
            {
                PinResolution::Resolved {
                    pin: ResolvedPin::most_specific(ConcreteVersion::from(version.as_str())),
                    sibling_coverage: ListCoverage::Complete,
                }
            }
            _ => PinResolution::Unresolved,
        }
    }

    /// Packagist's canonical form is lowercase, and `composer.json` files
    /// legitimately carry mixed case (Composer resolves case-insensitively).
    /// This is the mirror image of NuGet: there, lowercasing kills the
    /// ecosystem; here, *not* lowercasing does (OSV is case-sensitive for
    /// every ecosystem except PyPI).
    ///
    /// Must stay ungated: this is plain OSV-classification logic reachable from `deps-cli`, not LSP-response code (#1545).
    fn osv_package_name(&self, dep: &ComposerDependency) -> Option<OsvPackageName> {
        OsvPackageName::new_or_skip(self.normalize_package_name(dep.name()).into_string())
    }

    /// A package left without `packagist.org` (disabled in `repositories`) while a registry-shaped
    /// (`composer`) repository remains is served by an unverified mirror, so the skipped OSV scan
    /// is reported (#2377). Every other route is private: a registry source is reported as such
    /// (#2423), git and path dependencies stay silent.
    fn non_public_route(&self, dep: &ComposerDependency) -> NonPublicRoute {
        let is_mirror = matches!(dep.source, DependencySource::CustomRegistry { .. })
            && dep.packagist_replacement == Some(PackagistReplacement::Mirror);
        if is_mirror {
            NonPublicRoute::UnverifiedMirror
        } else {
            NonPublicRoute::Private
        }
    }
}

/// The `deps-core` up-to-date heuristic over Composer's matcher. A type of its own, because
/// [`ComposerFormatter`] overrides the method that runs it.
struct UnflaggedHeuristic;

impl RequirementResolution for UnflaggedHeuristic {
    fn version_satisfies_bounded_requirement(
        &self,
        version: &ConcreteVersion,
        requirement: BoundedVersionReq<'_>,
    ) -> bool {
        walk_requirement(&AdmitLeaf, version.as_str(), requirement.as_str())
    }
}

impl RequirementResolution for ComposerFormatter {
    /// Comparators whose operands may carry an `@stability` flag; a `#<reference>` is not
    /// recognised.
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        let is_bare_flag = |term: &str| matches!(strip_stability_flag(term), ("", Some(_)));
        split_or_branches(requirement.as_str().trim())
            .into_iter()
            .all(|branch| {
                let branch = branch.trim();
                // `^5.0 @beta` writes the flag apart from its comparator; `@dev` alone is `*@dev`.
                let comparators: Vec<&str> = branch
                    .split_whitespace()
                    .enumerate()
                    .filter(|&(position, term)| position == 0 || !is_bare_flag(term))
                    .map(|(_, term)| term)
                    .collect();
                is_bare_flag(branch)
                    || deps_core::lsp_helpers::is_strict_comparator_list(
                        &comparators.join(" "),
                        |_, operand| {
                            deps_core::lsp_helpers::is_version_operand(
                                strip_stability_flag(operand).0,
                            )
                        },
                    )
            })
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        deps_core::lsp_helpers::is_comparator_list(requirement.as_str())
    }

    /// A `@dev`/`@alpha`/`@beta`/`@RC` stability flag on any term, or a comparator that
    /// itself names a pre-release (`2.0RC1`, `1.0-beta`). `@stable` and upper bounds
    /// (`<`, `<=`, `!=`) never opt in.
    fn requirement_opts_into_prereleases(&self, requirement: BoundedVersionReq<'_>) -> bool {
        composer_requirement_opts_into_prereleases(requirement.as_str())
    }

    /// Checks if a version satisfies a Composer version requirement.
    ///
    /// Handles Composer-specific operators:
    /// - `^` — caret, npm-style: locked at the first non-zero component from the left (major,
    ///   else minor, else patch), stricter than `deps-core`'s shared default caret check
    /// - `~X.Y.Z` — tilde with patch: `>=X.Y.Z <X.(Y+1).0`
    /// - `~X.Y` — tilde without patch: `>=X.Y.0 <(X+1).0.0` (Composer-specific!)
    /// - `X.Y.*` — wildcard: `>=X.Y <X.(Y+1)`, pre-releases of `X.Y` included
    /// - `X.Y` — exact: `X.Y.0.0`
    /// - `>=X <Y` — range (space = AND)
    /// - `X || Y` — OR combinator
    ///
    /// Delegates the OR/AND-splitting and `v`-prefix/`@stability`-flag normalization to the
    /// shared `walk_requirement` tree-walker (see `AdmitLeaf` for this method's leaf
    /// semantics).
    fn version_satisfies_bounded_requirement(
        &self,
        version: &ConcreteVersion,
        requirement: BoundedVersionReq<'_>,
    ) -> bool {
        walk_requirement(&AdmitLeaf, version.as_str(), requirement.as_str())
    }

    /// The shared heuristic reads a caret operand itself and would take a stability flag for
    /// part of its last component (`^8@beta`), so it gets the requirement without flags (#2684).
    fn is_bounded_requirement_up_to_date(
        &self,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> bool {
        let unflagged = deps_core::VersionReq::new(strip_version_flags(requirement.as_str()));
        let requirement = BoundedVersionReq::new(&unflagged).unwrap_or(requirement);
        UnflaggedHeuristic.is_bounded_requirement_up_to_date(requirement, latest)
    }

    /// An inline alias is compared by its installed side (#2460); it stays a placeholder, so it
    /// is never rewritten. Recognition (#2643) is judged on that compared text, so a comparable
    /// alias keeps its verdict.
    fn classify_requirement_status(
        &self,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> RequirementStatus {
        let installed = comparable_alias_side(requirement.as_str()).map(deps_core::VersionReq::new);
        let compared = installed
            .as_ref()
            .and_then(BoundedVersionReq::new)
            .unwrap_or(requirement);
        if self.bounded_requirement_is_unresolved(compared) {
            RequirementStatus::Unresolved
        } else if self.is_bounded_requirement_up_to_date(compared, latest) {
            RequirementStatus::UpToDate
        } else if self.recognises_bounded_requirement(compared) {
            RequirementStatus::Outdated
        } else {
            RequirementStatus::Unresolved
        }
    }

    /// Compiles `requirement` into a `ComposerRequirement` using the same
    /// `version_satisfies_requirement` comparator — Composer requirements have no separate
    /// "loose" vs. "precise" form to distinguish. Matches through
    /// `ComposerGrammar` (see [`deps_core::lsp_helpers::RequirementResolution::compile_bounded_requirement`] for the shared
    /// "undecidable" contract).
    ///
    /// The undecidable predicate rejects a `dev-*`/`*-dev` branch requirement (e.g.
    /// `"dev-master"`, `"1.0.x-dev"`) and a bare `@dev` minimum-stability flag (e.g.
    /// `"1.0.*@dev"`, `"2.0@dev"`): `PackagistRegistry::get_versions`
    /// (`expand_minified_versions`) filters exactly those version strings — and the `x-dev`
    /// shape `@dev` normalizes to — out of every result, so `available` — unlike every other
    /// ecosystem's, which is the plan's "unfiltered `get_versions` output" invariant — can
    /// never contain one, even when the branch itself is real and installable.
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(ComposerGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(ComposerGrammar, candidates))
    }

    /// #1373: `self.version` or an inline alias (see `requirement_is_composer_unresolved`)
    /// must never be reported as an unsatisfiable requirement — both are resolved entirely
    /// by Composer's own installer, not by any version published on Packagist, so
    /// `deps_core::lsp_helpers::requirement_is_unsatisfiable` (which checks this before
    /// calling `compile_bounded_requirement`) must treat them as unresolved instead of "no
    /// published version satisfies this".
    ///
    /// #1370/#1380: all three forms `requirement_is_composer_unresolved` covers
    /// (`self.version`, an inline alias, and a `$VAR`/`${VAR}` placeholder) are equally
    /// non-rewritable — Composer has no "concrete but undecidable, safe-to-rewrite" ref
    /// concept (unlike a SHA/branch pin) for `requirement_is_unresolved` to stay broader
    /// than this for, so its default delegates here rather than duplicating the detector.
    fn bounded_requirement_is_placeholder(&self, requirement: BoundedVersionReq<'_>) -> bool {
        requirement_is_composer_unresolved(requirement.as_str())
    }
}

impl DiagnosticMessages for ComposerFormatter {
    fn yanked_message(&self) -> &'static str {
        "This package is abandoned"
    }

    fn yanked_label(&self) -> &'static str {
        "*(abandoned)*"
    }

    /// Reuses Packagist's own "abandoned" wording for #205's package-level diagnostic,
    /// mirroring the yanked pair above rather than the trait default's generic
    /// "deprecated" — pattern reuse, not a new ecosystem-specific branch.
    fn deprecated_message(&self) -> &'static str {
        "This package is abandoned"
    }

    fn deprecated_label(&self) -> &'static str {
        "*(abandoned)*"
    }
}

impl DiagnosticPolicy for ComposerFormatter {
    /// Packagist's `abandoned` replacement name is a structured, registry-validated
    /// field (see `deprecation_from_abandoned` in `registry.rs`), unlike npm's free-text
    /// `deprecated` message — safe to offer as a rename target.
    fn supports_package_rename(&self) -> bool {
        true
    }
}

impl SourcePolicy for ComposerFormatter {
    fn resolves_alternate_registry(&self) -> bool {
        true
    }
}

impl OsvNaming for ComposerFormatter {}

/// Composer tilde semantics: the next-to-last given segment may rise.
///
/// - `~X.Y.Z.W` — `>=X.Y.Z.W <X.Y.(Z+1)`
/// - `~X.Y.Z` — `>=X.Y.Z <X.(Y+1)`
/// - `~X.Y` — `>=X.Y <(X+1)` (bumps MAJOR, unlike npm)
/// - `~X` — `>=X <(X+1)`
///
/// The edges are those of [`satisfies_caret`].
fn satisfies_tilde_composer(version: &str, req: &str) -> bool {
    // ASSUMPTION: Composer rejects `~1.2.*`; a trailing wildcard keeps reading as `0`.
    let req = wildcard_prefix(req).map_or(Cow::Borrowed(req), |prefix| {
        Cow::Owned(format!("{prefix}.0"))
    });
    let Some(RangeOperand {
        nums,
        segments,
        lower,
    }) = RangeOperand::parse(&req)
    else {
        return false;
    };
    let locked = segments.saturating_sub(1).max(1);
    SegmentRange::new(&nums, locked, lower).is_some_and(|range| range.contains(version))
}

/// Caret operator — npm-style semantics (also Composer's own, per its docs and
/// `VersionParser`): the range is bounded above at the first non-zero component from the left
/// (major, else minor, else patch) and bounded below at the requirement itself, with missing
/// trailing segments in `req` treated as zero. E.g. `^1.5` — `>=1.5.0 <2.0.0`; `^0.3.2` —
/// `>=0.3.2 <0.4.0`; `^0.0.3` — `>=0.0.3 <0.0.4`.
///
/// Both edges carry a synthetic `-dev` suffix when `req` itself names none: `dev` is the lowest
/// [`StabilityFloor`] rank, so appending it to the upper bound excludes every prerelease of the
/// next boundary version too (not just its stable release), and appending it to the lower bound
/// still admits a prerelease *of the requirement itself* (e.g. `^1.5` must admit `1.5.0-RC1`).
///
/// [`RangeOperand`] splits `req`'s stability suffix off before reading numbers, so a suffix
/// fused onto the last segment (`^0.0.3alpha1`) is not a garbled component, and rejects a
/// non-numeric requirement (`^abc`). Both also read a numeric branch operand and drop the
/// lower edge's `-dev` for build metadata.
fn satisfies_caret(version: &str, req: &str) -> bool {
    let Some(RangeOperand { nums, lower, .. }) = RangeOperand::parse(req) else {
        return false;
    };
    let Some(&major) = nums.first() else {
        return false;
    };
    let minor = nums.get(1).copied();

    let lock_len = if !major.is_zero() || nums.len() < 2 {
        1
    } else if minor.is_some_and(|m| !m.is_zero()) || nums.len() < 3 {
        2
    } else {
        3
    };

    SegmentRange::new(&nums, lock_len, lower).is_some_and(|range| range.contains(version))
}

/// Lenient, version-*qualifier* stability classification (matching Composer's `VersionParser`
/// keyword aliases `a`/`b` for alpha/beta), matched case-insensitively. An empty word (no
/// qualifier at all) classifies as [`StabilityFloor::Stable`], the top of the scale, and so
/// does any unrecognized suffix word — this happens to agree with Composer for its own
/// `stable`/`patch`/`pl`/`p` aliases (all release-equivalent), but is not a general
/// unknown-qualifier rule: a truly unrecognized word is not otherwise a valid Composer
/// stability suffix.
///
/// Deliberately distinct from [`StabilityFloor`]'s own strict [`std::str::FromStr`] impl
/// (#1444): a `minimum-stability` *config value* (or `@flag`) must reject an unrecognized
/// word, but a version string's own qualifier suffix has always been classified leniently —
/// this function preserves that unchanged behavior for `composer_version_stability`, while
/// `registry.rs`'s config-facing paths go through `StabilityFloor::from_str` instead.
fn qualifier_stability(word: &str) -> StabilityFloor {
    match word.to_ascii_lowercase().as_str() {
        "dev" => StabilityFloor::Dev,
        "alpha" | "a" => StabilityFloor::Alpha,
        "beta" | "b" => StabilityFloor::Beta,
        "rc" => StabilityFloor::Rc,
        _ => StabilityFloor::Stable,
    }
}

/// A version string's own Composer stability floor, read from the first word of the suffix
/// [`split_core_and_suffix`] yields, so a separator-less suffix (`1.0.0RC1`) classifies
/// identically to its hyphenated form (`1.0.0-RC1`) with no separate classification path to
/// drift out of sync (#424 S3).
///
/// `registry.rs` uses this instead of [`deps_core::Version::is_prerelease`] when filtering
/// "latest version" candidates against an [`effective_minimum_stability`]-computed floor: a
/// boolean prerelease flag cannot express "beta or newer, but not alpha" the way a
/// `minimum-stability: beta` manifest setting requires.
///
/// Strips a leading `v`/`V` before splitting — without this, `split_core_and_suffix`
/// finds its split point at that very first non-digit character, so a real candidate version
/// like `v2.3.0-alpha.1` (Packagist tags are routinely `v`-prefixed, e.g. every `symfony/*`
/// release) yields core `""` and qualifier word `"v"`, which [`qualifier_stability`] cannot
/// recognize and classifies as fully stable — silently reopening #422 for every `v`-prefixed
/// prerelease (#424 critique C1). `version_satisfies_requirement`'s own operator branches
/// already strip `v` before reaching `compare_versions`/`satisfies_caret`, so this is the only
/// caller of `split_core_and_suffix` that needed the same guard added directly.
///
/// [`effective_minimum_stability`]: crate::registry::effective_minimum_stability
pub(crate) fn composer_version_stability(version: &str) -> StabilityFloor {
    let version = strip_bound_v(version);
    // Branch versions (`dev-main`, `1.x-dev`) are dev whatever their numeric core looks like.
    let lower = version.to_ascii_lowercase();
    if lower.starts_with("dev-") || lower.ends_with("-dev") {
        return StabilityFloor::Dev;
    }
    let (_, suffix) = split_core_and_suffix(version);
    suffix.map_or(StabilityFloor::Stable, |suffix| {
        let rest = suffix.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        qualifier_stability(suffix.split_at(suffix.len() - rest.len()).0)
    })
}

/// Splits a trailing Composer per-dependency stability flag (`@stable`, `@RC`, `@beta`,
/// `@alpha`, `@dev`, matched case-insensitively) off `requirement`, returning the requirement
/// text with the flag removed and the flag's own word when one was recognized.
///
/// The flag is a syntax element of the *constraint* grammar
/// (`composer/semver`'s `VersionParser::parseStabilityFlag`), not part of the version-range
/// text itself, so it must be stripped before `satisfies_caret`/`satisfies_tilde_composer`/
/// `compare_versions` ever see the constraint. Left in place, every operator except caret
/// parses it as part of the numeric core instead (e.g. `~1.0@beta`'s minor segment becomes
/// `"0@beta"`) and silently never matches (#424); `satisfies_caret` itself now tolerates a
/// leftover flag by construction — it splits `req`'s own stability suffix off before parsing
/// digits, so `@beta` lands in the suffix text (where it degrades to the same `Stable`,
/// no-numeric qualifier as no suffix at all) rather than a garbled digit segment — but that is
/// an incidental side effect, not a substitute for stripping the flag up front.
///
/// `pub(crate)`: also used by `registry.rs`'s [`effective_minimum_stability`] to read
/// the flag as a per-dependency stability opt-in, overriding both the concrete-requirement
/// default and any manifest-level `minimum-stability`.
///
/// [`effective_minimum_stability`]: crate::registry::effective_minimum_stability
// `at_idx` comes from `rfind('@')`, an ASCII byte, so both slice bounds are always char
// boundaries.
pub(crate) fn strip_stability_flag(requirement: &str) -> (&str, Option<StabilityFloor>) {
    let Some(at_idx) = requirement.rfind('@') else {
        return (requirement, None);
    };
    #[expect(
        clippy::string_slice,
        reason = "`at_idx` is the offset of the ASCII `@`"
    )]
    let flag = &requirement[at_idx + 1..];
    match flag.parse::<StabilityFloor>() {
        #[expect(
            clippy::string_slice,
            reason = "`at_idx` is the offset of the ASCII `@`"
        )]
        Ok(floor) => (&requirement[..at_idx], Some(floor)),
        Err(_) => (requirement, None),
    }
}

/// `requirement` without the stability flags the shared heuristic would read as part of a
/// version. A comparator's flag qualifies its bound and a flag on its own stands for `*`, so both
/// stay.
fn strip_version_flags(requirement: &str) -> String {
    glue_operators(requirement)
        .split_inclusive(is_term_separator)
        .map(|piece| {
            let term = piece.trim_end_matches(is_term_separator);
            match strip_stability_flag(term) {
                (version, Some(_))
                    if !version.is_empty() && parse_comparator(version).is_none() =>
                {
                    let separator = piece.strip_prefix(term).unwrap_or_default();
                    Cow::Owned(format!("{version}{separator}"))
                }
                _ => Cow::Borrowed(piece),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ComposerDependency, ComposerSection};
    use deps_core::test_util::recognised;
    use std::cmp::Ordering;

    const REQUIREMENTS: &[&str] = &[
        "^1.2",
        "^1.2.3",
        "~1.2",
        "~1.2.3",
        ">=1.0",
        ">1.0",
        "<2.0",
        "<=1.5",
        "1.2.3",
        "=1.2.3",
        "1.*",
        "1.2.*",
        "*",
        "",
        "v1.2.3",
        ">=1.0,<2.0",
        ">=1.0 <2.0",
        ">=1.0,!=1.5.0,<2.0",
        "^1.0 || ^2.0",
        "<1.5 || >1.5",
        ">=1.0 <1.5 || >1.5 <2.0",
        "1.2 - 1.9",
        "!=1.5.0",
        "@dev",
        "dev-master",
        "1.0.x-dev",
        "1.0.*@dev",
        "2.0@dev",
        "1.2@stable",
        "self.version",
        "dev-main as 1.0.0",
        "${PSR_LOG}",
        "{{ version }}",
        "  ^1.0  ",
        "^1.0-beta",
        "garbage",
    ];
    const VERSIONS: &[&str] = &[
        "0.9.0",
        "1.0.0",
        "1.0.0-beta",
        "1.2.0",
        "1.2.3",
        "1.2.4",
        "1.5.0",
        "1.5.1",
        "1.9.9",
        "2.0.0",
        "2.0.0-RC1",
        "3.0.0",
        "v1.2.3",
        "dev-master",
        "garbage",
        "",
        "1.2",
        "1.2.3.4",
        "1.0.0-patch1",
    ];

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &ComposerFormatter,
            REQUIREMENTS,
            VERSIONS,
        );
    }
    use deps_core::NormalizedName;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::RequirementGate;
    use deps_core::position::{Position as DomainPosition, Range};
    use std::collections::HashMap;
    #[cfg(feature = "lsp-responses")]
    use tower_lsp_server::ls_types::Position;

    fn composer_explicitly_excludes(version: &str, requirement: &str) -> bool {
        ComposerGrammar.explicitly_excludes(
            &ComposerRequirement::new(requirement.to_string()),
            &ConcreteVersion::new(version),
        )
    }

    #[test]
    fn test_normalize_package_name() {
        let f = ComposerFormatter;
        assert_eq!(
            f.normalize_package_name(&PackageName::new("Vendor/Package")),
            deps_core::NormalizedName::for_test("vendor/package")
        );
        assert_eq!(
            f.normalize_package_name(&PackageName::new("symfony/console")),
            deps_core::NormalizedName::for_test("symfony/console")
        );
    }

    // #758: exact-value `package_url`/`validate_package_name` conformance, replacing
    // test_package_url, test_validate_package_name_accepts_valid_names, and
    // test_validate_package_name_rejects_invalid_names. `version_satisfies_requirement`'s
    // own tests stay hand-written below: Composer's tilde/caret/range/OR/`v`-prefix
    // semantics are extensively documented, historically-regression-driven behavior (#424,
    // #534, ...), not simple redundant literal lists.
    deps_core::formatter_conformance! {
        mod composer_formatter_conformance;
        build: ComposerFormatter;
        package_url: {
            "symfony/console" => "https://packagist.org/packages/symfony/console",
        };
        accepts: ["symfony/console", "vendor.name/pkg-name", "a/b"];
        rejects: [
            "",
            "symfony",
            "symfony/console/extra",
            "/console",
            "symfony/",
            "-vendor/pkg",
            "vendor/-pkg",
            "vendor name/pkg"
        ];
        format_version: [ "1.2.3" => "1.2.3" ];
    }

    /// #1435: an unprefixed requirement stays unprefixed when replaced with a `v`-prefixed
    /// registry tag — the bug this override fixes.
    #[test]
    fn test_format_version_replacing_preserves_unprefixed_style() {
        let f = ComposerFormatter;
        assert_eq!(
            f.format_version_replacing(
                &ConcreteVersion::new("v4.0.0-alpha1"),
                recognised(&f, "3.28.0")
            ),
            "4.0.0-alpha1"
        );
    }

    /// #1435: a `v`-prefixed requirement stays `v`-prefixed against an unprefixed registry
    /// version — the mirror-image case `match_v_prefix_style` already covers for GHA/GitLab.
    #[test]
    fn test_format_version_replacing_preserves_v_prefixed_style() {
        let f = ComposerFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("4.0.0"), recognised(&f, "v3.28.0")),
            "v4.0.0"
        );
    }

    #[test]
    fn test_wildcard() {
        let f = ComposerFormatter;
        assert!(
            f.version_satisfies_requirement(&ConcreteVersion::new("1.2.3"), &VersionReq::new("*"))
        );
        assert!(
            f.version_satisfies_requirement(&ConcreteVersion::new("99.0.0"), &VersionReq::new("*"))
        );
    }

    /// `RequirementLeaf::on_wildcard` is the one branch of the #1591 tree-walker extraction
    /// with no existing direct assertion on the `ExcludeLeaf` side (all other exclude coverage
    /// runs through `!=`-bearing requirements via `test_fallback_edit_excludes_newer_*` in
    /// `ecosystem.rs`) — an empty/`*` requirement never explicitly excludes anything, unlike
    /// `AdmitLeaf::on_wildcard` (see `test_wildcard` above), which always admits.
    #[test]
    fn test_composer_explicitly_excludes_wildcard_never_excludes() {
        assert!(!composer_explicitly_excludes("1.5.0", "*"));
        assert!(!composer_explicitly_excludes("1.5.0", ""));
    }

    #[test]
    fn test_caret_operator() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.3"),
            &VersionReq::new("^1.2")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new("^1.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("^1.2")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.3.0"),
            &VersionReq::new("^1.0")
        ));
    }

    /// #1617: `satisfies_caret` enforced only the major-version upper cutoff, silently
    /// admitting any minor/patch below the stated lower bound (e.g. `^1.5` wrongly admitted
    /// `1.1.0`/`1.2.0`/`1.4.0`).
    #[test]
    fn test_caret_enforces_minor_lower_bound() {
        let f = ComposerFormatter;
        // ^1.5 == >=1.5.0 <2.0.0
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new("^1.5")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.9"),
            &VersionReq::new("^1.5")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.9.0"),
            &VersionReq::new("^1.5")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.1.0"),
            &VersionReq::new("^1.5")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.0"),
            &VersionReq::new("^1.5")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.4.0"),
            &VersionReq::new("^1.5")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("^1.5")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.9.0"),
            &VersionReq::new("^1.5")
        ));
    }

    /// 0.x caret locks tighter (Composer follows npm semantics here): `^0.3.2` ==
    /// `>=0.3.2 <0.4.0`, so a lower patch within the same minor must still be rejected.
    #[test]
    fn test_caret_zero_major_locks_to_first_nonzero_component() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("0.3.2"),
            &VersionReq::new("^0.3.2")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("0.3.9"),
            &VersionReq::new("^0.3.2")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.3.1"),
            &VersionReq::new("^0.3.2")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.4.0"),
            &VersionReq::new("^0.3.2")
        ));

        // ^0.0.3 == >=0.0.3 <0.0.4 — locks all the way to patch.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("0.0.3"),
            &VersionReq::new("^0.0.3")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.0.2"),
            &VersionReq::new("^0.0.3")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.0.4"),
            &VersionReq::new("^0.0.3")
        ));
    }

    /// impl-critic S1: the upper bound must exclude every prerelease of the next boundary
    /// version too, not just its stable release — a plain `<2.0.0` cutoff wrongly admits
    /// `2.0.0-beta1` because a prerelease sorts below its own stable release.
    #[test]
    fn test_caret_upper_bound_excludes_prerelease_of_next_boundary() {
        let f = ComposerFormatter;
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0-beta1"),
            &VersionReq::new("^1.5")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0-dev"),
            &VersionReq::new("^1.5")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.4.0-RC1"),
            &VersionReq::new("^0.3.2")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.0.4-alpha"),
            &VersionReq::new("^0.0.3")
        ));
    }

    /// impl-critic M1: the lower bound must still admit a prerelease *of the requirement
    /// itself* when the requirement names no explicit stability (Composer/npm both allow this).
    #[test]
    fn test_caret_lower_bound_admits_prerelease_of_requirement_itself() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0-RC1"),
            &VersionReq::new("^1.5")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.4.9-RC1"),
            &VersionReq::new("^1.5")
        ));
    }

    /// impl-critic M2 / tester gap: a stability suffix on the requirement's own last segment
    /// must be preserved and attached to the *numeric core*, not appended after zero-padding
    /// (`^1.0-beta`'s lower bound is `1.0.0-beta`, not `1.0-beta.0`) — this must hold whether
    /// the requirement stops at the locked (minor) segment or goes deeper into a `0.0.x` core.
    #[test]
    fn test_caret_requirement_suffix_attaches_to_zero_padded_core() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0-beta"),
            &VersionReq::new("^1.0-beta")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("0.3.0-beta"),
            &VersionReq::new("^0.3-beta")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("0.3.5"),
            &VersionReq::new("^0.3-beta")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.4.0"),
            &VersionReq::new("^0.3-beta")
        ));

        // Referenced in `satisfies_caret`'s own doc comment: `^1.0.0-a1` must admit itself.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0-a1"),
            &VersionReq::new("^1.0.0-a1")
        ));

        // Tester gap: a fused, separator-optional suffix directly after the locking digit
        // (real Composer syntax, see `test_is_prerelease_marker_separatorless_suffix`) must
        // not corrupt the upper-bound's numeric parse and produce an inverted/unsatisfiable
        // range — `^0.0.3-alpha1` must admit its own exact version.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("0.0.3-alpha1"),
            &VersionReq::new("^0.0.3-alpha1")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.0.4"),
            &VersionReq::new("^0.0.3-alpha1")
        ));
    }

    /// impl-critic M3: a fully non-numeric requirement (typo/malformed) must be rejected, not
    /// silently treated as `0` and admit everything with a matching major.
    #[test]
    fn test_caret_malformed_requirement_rejected() {
        let f = ComposerFormatter;
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.5.0"),
            &VersionReq::new("^abc")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new("^abc")
        ));
    }

    /// A major of `u64::MAX` or beyond bounds the range like any other (#2710).
    #[test]
    fn test_caret_huge_major_bounds_the_range() {
        assert_admits(&[
            ("^18446744073709551615", "18446744073709551615.0.0", true),
            ("^18446744073709551615", "18446744073709551616.0.0", false),
            ("^18446744073709551616", "18446744073709551616.5", true),
            ("^18446744073709551616", "1.0", false),
        ]);
    }

    #[test]
    fn test_tilde_with_three_segments() {
        let f = ComposerFormatter;
        // ~1.2.3 means >=1.2.3 <1.3.0 (same as npm)
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.3"),
            &VersionReq::new("~1.2.3")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.9"),
            &VersionReq::new("~1.2.3")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.3.0"),
            &VersionReq::new("~1.2.3")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.2"),
            &VersionReq::new("~1.2.3")
        ));
    }

    #[test]
    fn test_tilde_with_two_segments_composer_specific() {
        let f = ComposerFormatter;
        // ~1.2 means >=1.2.0 <2.0.0 (DIFFERENT from npm ~1.2 = >=1.2.0 <1.3.0)
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.0"),
            &VersionReq::new("~1.2")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.9.9"),
            &VersionReq::new("~1.2")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("~1.2")
        )); // upper bound is <2.0.0
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.1.9"),
            &VersionReq::new("~1.2")
        )); // minor too low
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.9.0"),
            &VersionReq::new("~1.2")
        )); // major too low
    }

    #[test]
    fn test_wildcard_version() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.5"),
            &VersionReq::new("1.0.*")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.1.0"),
            &VersionReq::new("1.0.*")
        ));
    }

    /// #2725: only a bare wildcard matches a named branch; `v*` and `*.*` are
    /// `>=0.0.0.0-dev` to `composer/semver`.
    #[test]
    fn test_only_a_bare_wildcard_admits_named_branches() {
        let f = ComposerFormatter;
        let admits = |version: &str, requirement: &str| {
            f.version_satisfies_requirement(
                &ConcreteVersion::new(version),
                &VersionReq::new(requirement),
            )
        };
        for bare in ["*", "x", "X", "*@dev", "@dev", "* || 1.0"] {
            assert!(admits("dev-master", bare), "{bare}");
        }
        for numeric in [
            "v*",
            "V*",
            "vx",
            "*.*",
            "x.x",
            "x.*",
            "X.*",
            "v*.*",
            "*.x.*",
            "v*@dev",
            "*.*@beta",
            "*.* || 1.0",
            "1.0 | v*",
            "*.*, !=1.5.0",
            "v* !=1.5.0",
        ] {
            assert!(!admits("dev-master", numeric), "{numeric}");
            for release in ["0.0.0", "1.0.0-dev", "1.0.0", "v99.1", "2.x-dev"] {
                assert!(admits(release, numeric), "{numeric} vs {release}");
            }
            assert_eq!(
                f.requirement_status(
                    &VersionReq::new(numeric),
                    &ConcreteVersion::new("dev-master")
                ),
                RequirementStatus::Outdated,
                "{numeric}"
            );
            assert!(!composer_explicitly_excludes("3.0.0", numeric), "{numeric}");
        }
    }

    #[test]
    fn test_or_combinator() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new("1.0.0 || 2.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("1.0.0 || 2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("3.0.0"),
            &VersionReq::new("1.0.0 || 2.0.0")
        ));
    }

    #[test]
    fn test_range_constraint() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new(">=1.0 <2.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new(">=1.0 <2.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.9.0"),
            &VersionReq::new(">=1.0 <2.0")
        ));
    }

    #[test]
    fn test_range_constraint_spaced_operators() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new(">= 1.0 < 2.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new(">= 1.0 < 2.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.9.0"),
            &VersionReq::new(">= 1.0 < 2.0")
        ));
    }

    /// #1603: a comma is Composer's other AND separator, equivalent to whitespace — before
    /// the fix, `">=1.0.0,<2.0.0"` silently collapsed to its first clause (`>=1.0.0` alone),
    /// so a version above the upper bound was incorrectly admitted.
    #[test]
    fn test_comma_and_separator_equivalent_to_whitespace() {
        let f = ComposerFormatter;
        // Control: a plain caret requirement, unaffected by the comma fix.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new("^1.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("^1.0")
        ));

        // The comma-joined compound requirement must gate on BOTH bounds, not just the first.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new(">=1.0.0,<2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.5.0"),
            &VersionReq::new(">=1.0.0,<2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.5.0"),
            &VersionReq::new(">=1.0.0,<2.0.0")
        ));

        // A lone `!=` clause, comma-adjacent syntax aside.
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.1.0"),
            &VersionReq::new("!=1.1.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.0"),
            &VersionReq::new("!=1.1.0")
        ));

        // Compound: all three comma-separated clauses must hold.
        let compound = ">=1.0.0,<2.0.0,!=1.1.0";
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new(compound)
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new(compound)
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.1.0"),
            &VersionReq::new(compound)
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new(compound)
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.9.0"),
            &VersionReq::new(compound)
        ));

        // Control: a plain lower bound alone stays unaffected.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("5.0.0"),
            &VersionReq::new(">=1.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.5.0"),
            &VersionReq::new(">=1.0.0")
        ));
    }

    /// #1603 impl-critic follow-up: the cooldown-fallback safety net
    /// (`ComposerRequirement::explicitly_excludes`) shares `walk_requirement`'s comma split, so a
    /// `!=` clause placed after a comma is now reachable by `ExcludeLeaf` too.
    #[test]
    fn test_composer_explicitly_excludes_reaches_comma_separated_exclusion() {
        assert!(composer_explicitly_excludes(
            "1.5.0",
            ">=1.0.0,!=1.5.0,<2.0.0"
        ));
        assert!(!composer_explicitly_excludes(
            "1.6.0",
            ">=1.0.0,!=1.5.0,<2.0.0"
        ));
    }

    /// #1601: a candidate sitting in the gap between two `||`-branches is explicitly excluded
    /// by the union's shape, mirroring Maven's #1590 disjoint-range gap.
    #[test]
    fn test_composer_explicitly_excludes_detects_or_alternation_gap() {
        assert!(composer_explicitly_excludes(
            "1.5.0",
            ">=1.0 <1.5 || >1.5 <2.0"
        ));
        assert!(!composer_explicitly_excludes(
            "1.2.0",
            ">=1.0 <1.5 || >1.5 <2.0"
        ));
        assert!(!composer_explicitly_excludes(
            "1.8.0",
            ">=1.0 <1.5 || >1.5 <2.0"
        ));
        assert!(!composer_explicitly_excludes(
            "0.5.0",
            ">=1.0 <1.5 || >1.5 <2.0"
        ));
        assert!(!composer_explicitly_excludes(
            "2.5.0",
            ">=1.0 <1.5 || >1.5 <2.0"
        ));
    }

    /// #1601: the same gap, expressed with fully open-ended halves.
    #[test]
    fn test_composer_explicitly_excludes_or_gap_open_ended_halves() {
        assert!(composer_explicitly_excludes("1.5.0", "<1.5 || >1.5 <2.0"));
        assert!(!composer_explicitly_excludes("1.2.0", "<1.5 || >1.5 <2.0"));
        assert!(!composer_explicitly_excludes("1.8.0", "<1.5 || >1.5 <2.0"));
    }

    /// #1601 control: an existing `!=` exclusion inside a single (non-OR) requirement must
    /// remain correct after the OR-gap check is added alongside it.
    #[test]
    fn test_composer_explicitly_excludes_control_ne_exclusion_still_correct() {
        assert!(composer_explicitly_excludes("1.5.0", ">=1.0 !=1.5.0 <2.0"));
        assert!(!composer_explicitly_excludes("1.6.0", ">=1.0 !=1.5.0 <2.0"));
    }

    /// A `||`-branch built from an unrecognized clause shape (caret) contributes no edge, so
    /// a real gap between recognized branches is still detected, and a candidate that would
    /// only be "excluded" via the unrecognized branch's own (unmodeled) shape is never
    /// falsely flagged.
    #[test]
    fn test_composer_explicitly_excludes_or_gap_ignores_unrecognized_branch() {
        // `^3.0` contributes no edge; the gap between `>=1.0 <1.5` and `>1.5 <2.0` is still found.
        assert!(composer_explicitly_excludes(
            "1.5.0",
            ">=1.0 <1.5 || >1.5 <2.0 || ^3.0"
        ));
        // A candidate admitted by the caret branch is covered, so never excluded.
        assert!(!composer_explicitly_excludes(
            "3.2.0",
            ">=1.0 <1.5 || >1.5 <2.0 || ^3.0"
        ));
    }

    /// A single `||`-branch alone has no "other side" to form a gap against.
    #[test]
    fn test_composer_explicitly_excludes_or_gap_requires_at_least_two_branches() {
        assert!(!composer_explicitly_excludes("5.0.0", ">=1.0 <2.0"));
    }

    /// Documents the deliberate scope limit from `clause_bound`'s doc: a union made
    /// *entirely* of caret/tilde branches has no recognized bound anywhere, so
    /// `or_gap_branches` yields no branches to compare and never fires — this is
    /// always safe (no false exclusion), just a known gap in detection coverage, unlike npm's
    /// `NodeSemverGrammar`, whose probe-based approach handles this same shape (see that
    /// module's own `^1.0.0 || ^3.0.0` regression test).
    #[test]
    fn test_composer_explicitly_excludes_or_gap_all_caret_branches_undetected() {
        assert!(!composer_explicitly_excludes("2.5.0", "^1.0.0 || ^3.0.0"));
    }

    /// impl-critic S1: a real Packagist tag is routinely `v`-prefixed (every `symfony/*`
    /// release), and OR-gap detection must strip it before comparing, exactly like every
    /// other comparison path in this module — without the strip, `v1.5.0` silently failed to
    /// register as excluded while the unprefixed `1.5.0` correctly did.
    #[test]
    fn test_composer_explicitly_excludes_or_gap_strips_v_prefix() {
        let req = ">=1.0 <1.5 || >1.5 <2.0";
        assert!(composer_explicitly_excludes("v1.5.0", req));
        assert!(!composer_explicitly_excludes("v1.2.0", req));
        assert!(!composer_explicitly_excludes("v1.8.0", req));
    }

    /// impl-critic S2: a candidate actually admitted by an unrecognized (caret) branch must
    /// never simultaneously be reported as explicitly excluded by a gap between the OTHER,
    /// recognized branches — `ComposerRequirement::explicitly_excludes`'s real-matcher coverage check
    /// must see every branch, not just the ones with a derivable bound.
    #[test]
    fn test_composer_explicitly_excludes_or_gap_no_contradiction_with_opaque_branch() {
        let f = ComposerFormatter;
        let req = "<1.0 || ^1.5 || >=3.0";
        for candidate in ["1.5.0", "1.5", "1.9.9"] {
            let admitted = f.version_satisfies_requirement(
                &ConcreteVersion::new(candidate),
                &VersionReq::new(req),
            );
            let excluded = composer_explicitly_excludes(candidate, req);
            assert!(
                !(admitted && excluded),
                "{candidate}: admitted={admitted} excluded={excluded} must not both be true"
            );
            // `^1.5` genuinely admits all three, so this branch's coverage must win outright.
            assert!(admitted, "{candidate} should be admitted by ^1.5");
            assert!(!excluded, "{candidate} should not be reported excluded");
        }
    }

    /// impl-critic M1: a branch whose own bound is internally unsatisfiable (`>=5.0,<3.0`,
    /// inverted after AND-intersecting its clauses) must not manufacture a fake gap — it
    /// contributes no edge, the same as an unrecognized clause shape.
    #[test]
    fn test_composer_explicitly_excludes_or_gap_ignores_unsatisfiable_branch() {
        assert!(!composer_explicitly_excludes("4.0.0", "^1.0 || >=5.0,<3.0"));
    }

    /// impl-critic M4: two branches touching exactly at a shared inclusive boundary leave no
    /// real gap — the boundary version is genuinely covered by the second branch's inclusive
    /// lower edge, not caught between the two.
    #[test]
    fn test_composer_explicitly_excludes_or_gap_touching_inclusive_boundary_is_covered() {
        assert!(!composer_explicitly_excludes(
            "1.5.0",
            ">=1.0 <1.5 || >=1.5 <2.0"
        ));
    }

    /// Tester follow-up: `clause_bound`'s `<=` branch has no dedicated OR-gap regression test
    /// — the gap sits strictly between an inclusive `<=` upper edge and an exclusive `>` lower
    /// edge on the other branch, and the boundary versions on each side must resolve
    /// correctly (covered vs. excluded).
    #[test]
    fn test_composer_explicitly_excludes_or_gap_le_bound_clause() {
        let req = ">=1.0 <=1.5 || >1.6 <2.0";
        assert!(composer_explicitly_excludes("1.5.5", req));
        assert!(composer_explicitly_excludes("1.6.0", req));
        assert!(!composer_explicitly_excludes("1.2.0", req));
        assert!(!composer_explicitly_excludes("1.6.1", req));
        // Covered by the first branch's inclusive `<=1.5` edge, not a gap.
        assert!(!composer_explicitly_excludes("1.5.0", req));
    }

    /// Tester follow-up: `clause_bound`'s exact `=` branch (a single-point bound) has no
    /// dedicated OR-gap regression test — every version strictly between two exact pins is a
    /// genuine gap, and each pin itself must remain covered, not excluded.
    #[test]
    fn test_composer_explicitly_excludes_or_gap_exact_equals_clause() {
        let req = "=1.0 || =2.0";
        assert!(composer_explicitly_excludes("1.5.0", req));
        assert!(!composer_explicitly_excludes("1.0.0", req));
        assert!(!composer_explicitly_excludes("2.0.0", req));
        // Outside the union's overall span entirely — uncovered, not excluded.
        assert!(!composer_explicitly_excludes("0.5.0", req));
        assert!(!composer_explicitly_excludes("2.5.0", req));
    }

    /// #2565: `.x`/`.X` is Composer's other spelling of the `.*` wildcard, in every position.
    #[test]
    fn test_x_wildcard_matches_like_asterisk_2565() {
        let admits =
            |version: &str, requirement: &str| walk_requirement(&AdmitLeaf, version, requirement);
        for requirement in [
            "3.x",
            "3.X",
            "v3.x",
            "3.x.x",
            "3.*.*",
            "3.x@stable",
            "^1.0 || 3.x",
            "1.x|3.X",
        ] {
            assert!(admits("3.14.0", requirement), "{requirement}");
            assert!(admits("v3.0.0", requirement), "{requirement}");
            assert!(!admits("4.0.0", requirement), "{requirement}");
            assert!(!admits("30.0.0", requirement), "{requirement}");
        }
        assert!(admits("1.2.7", "1.2.x >=1.2.3"));
        for requirement in ["x", "X", "*.*", "x.x"] {
            assert!(admits("4.0.0", requirement), "{requirement}");
            assert!(
                !composer_explicitly_excludes("4.0.0", requirement),
                "{requirement}"
            );
        }
    }

    #[test]
    fn test_composer_explicitly_excludes_or_gap_x_wildcard_clause_2565() {
        let req = "1.0.x || 1.2.X";
        assert!(composer_explicitly_excludes("1.1.5", req));
        assert!(!composer_explicitly_excludes("1.0.99", req));
        assert!(!composer_explicitly_excludes("1.2.5", req));
        assert!(!composer_explicitly_excludes("1.3.0", req));
    }

    /// Tester follow-up: `clause_bound`'s wildcard (`.* `) branch and
    /// `increment_last_segment`'s exclusive-upper-edge derivation have no dedicated OR-gap
    /// regression test.
    #[test]
    fn test_composer_explicitly_excludes_or_gap_wildcard_clause() {
        let req = "1.0.* || 1.2.*";
        assert!(composer_explicitly_excludes("1.1.5", req));
        assert!(!composer_explicitly_excludes("1.0.99", req));
        assert!(!composer_explicitly_excludes("1.2.5", req));
        // Outside the union's overall span entirely — uncovered, not excluded.
        assert!(!composer_explicitly_excludes("0.9.0", req));
        assert!(!composer_explicitly_excludes("1.3.0", req));
    }

    /// Code-review finding: a malformed/typo'd wildcard clause whose prefix isn't actually
    /// numeric (`"abc.*"`) must not fabricate a bound by treating `"abc"` as version `0` —
    /// it must contribute no edge, the same as an unrecognized clause shape (caret/tilde/
    /// bare-partial). Before this fix, `composer_explicitly_excludes` wrongly returned `true`
    /// here even though the real matcher agrees `1.0.0` isn't admitted by either branch for
    /// an unrelated reason (no real gap, just plain non-admission).
    #[test]
    fn test_composer_explicitly_excludes_or_gap_ignores_non_numeric_wildcard_prefix() {
        let f = ComposerFormatter;
        let req = "abc.* || >=2.0";
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("1.0.0"), &VersionReq::new(req))
        );
        assert!(!composer_explicitly_excludes("1.0.0", req));
    }

    /// Tester follow-up: whitespace surrounding the comma AND-separator (on either side, or
    /// both) must normalize identically to the bare comma form.
    #[test]
    fn test_comma_with_surrounding_whitespace() {
        let f = ComposerFormatter;
        for req in [">=1.0,<2.0", ">=1.0, <2.0", ">=1.0 ,<2.0", ">=1.0 , <2.0"] {
            assert!(
                f.version_satisfies_requirement(
                    &ConcreteVersion::new("1.5.0"),
                    &VersionReq::new(req)
                ),
                "{req}"
            );
            assert!(
                !f.version_satisfies_requirement(
                    &ConcreteVersion::new("2.5.0"),
                    &VersionReq::new(req)
                ),
                "{req}"
            );
            assert!(
                !f.version_satisfies_requirement(
                    &ConcreteVersion::new("0.5.0"),
                    &VersionReq::new(req)
                ),
                "{req}"
            );
        }
    }

    /// impl-critic M4: an AND-group inside one `||`-branch, using the comma form, still
    /// admits/excludes correctly (already passing before this round, now pinned by a test).
    #[test]
    fn test_and_inside_or_with_commas() {
        let f = ComposerFormatter;
        let req = "^0.9 || >=1.0,<2.0,!=1.5.0";
        assert!(
            f.version_satisfies_requirement(&ConcreteVersion::new("1.6.0"), &VersionReq::new(req))
        );
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("1.5.0"), &VersionReq::new(req))
        );
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("2.0.0"), &VersionReq::new(req))
        );
    }

    /// impl-critic S3: a whitespace-AND clause list must combine every clause regardless of
    /// operator kind, mirroring the comma form's already-correct behavior — before this fix,
    /// only a group containing a `>`/`<`-prefixed token was split, so `"^1.0 !=1.2.0"`
    /// silently collapsed to just `^1.0` and admitted `1.2.0` anyway.
    #[test]
    fn test_and_split_handles_non_range_operator_tokens() {
        let f = ComposerFormatter;
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.0"),
            &VersionReq::new("^1.0 !=1.2.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.3.0"),
            &VersionReq::new("^1.0 !=1.2.0")
        ));
        // Parity with the comma form, which already worked.
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.0"),
            &VersionReq::new("^1.0,!=1.2.0")
        ));

        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.5"),
            &VersionReq::new("~1.0 !=1.0.5")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.6"),
            &VersionReq::new("~1.0 !=1.0.5")
        ));
    }

    /// #1608: composer/semver's Hyphenated Version Range grammar, `"1.0 - 2.0"` ==
    /// `">=1.0.0 <2.1"` (verified against `composer/semver`'s own
    /// `VersionParser::parseConstraints` hyphen-range regex), is now resolved by
    /// `walk_requirement`/`clause_bound` instead of failing closed.
    #[test]
    fn test_hyphen_range_syntax_is_admitted() {
        let f = ComposerFormatter;
        for v in ["1.0.0", "1.5.0", "2.0.0", "2.0.9"] {
            assert!(
                f.version_satisfies_requirement(
                    &ConcreteVersion::new(v),
                    &VersionReq::new("1.0 - 2.0")
                ),
                "{v} should be admitted by \"1.0 - 2.0\""
            );
        }
        // Below the lower bound, or at/above the exclusive upper bound (`2.1`, not `2.0`).
        for v in ["0.5.0", "2.1.0", "3.0.0"] {
            assert!(
                !f.version_satisfies_requirement(
                    &ConcreteVersion::new(v),
                    &VersionReq::new("1.0 - 2.0")
                ),
                "{v} should not be admitted by \"1.0 - 2.0\""
            );
        }
    }

    /// #1608: a hyphen embedded in a qualifier suffix directly adjacent to the version text
    /// (`1.0.0-alpha`, no surrounding whitespace) must not be mistaken for the hyphen-range
    /// separator — only a space-hyphen-space (`" - "`) counts.
    #[test]
    fn test_hyphen_range_lower_bound_carries_qualifier_suffix() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0-alpha"),
            &VersionReq::new("1.0.0-alpha - 2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.9.0"),
            &VersionReq::new("1.0.0-alpha - 2.0.0")
        ));
    }

    /// #1608: a plain (non-OR, non-`!=`) hyphen range never itself explicitly excludes a
    /// version — same as any other ordinary range clause.
    #[test]
    fn test_hyphen_range_never_explicitly_excludes_alone() {
        assert!(!composer_explicitly_excludes("1.5.0", "1.0 - 2.0"));
        assert!(!composer_explicitly_excludes("5.0.0", "1.0 - 2.0"));
    }

    /// #1608: two hyphen-range `||`-branches with a real gap between them are detected by the
    /// same OR-alternation-gap check the other clause shapes already exercise.
    #[test]
    fn test_hyphen_range_or_gap_detected() {
        let req = "1.0 - 1.4 || 1.6 - 2.0";
        assert!(composer_explicitly_excludes("1.5.0", req));
        assert!(!composer_explicitly_excludes("1.2.0", req));
        assert!(!composer_explicitly_excludes("1.8.0", req));
        assert!(!composer_explicitly_excludes("0.5.0", req));
        assert!(!composer_explicitly_excludes("2.5.0", req));
    }

    /// #1608 / #1611 D2: a malformed hyphen-adjacent shape (a second ` - ` landing inside what
    /// would be the upper bound) is not mistaken for a valid range extended with real
    /// AND-clauses — `hyphen_range_edges` does recognize `"1.0 - 2.0"` as a prefix here (#1611
    /// D2), but its trailing tokens (`"-"`, `"3.0"`) are not themselves a valid clause, so the
    /// AND-fold still fails closed overall, same as before this extension.
    #[test]
    fn test_hyphen_range_malformed_shape_fails_closed() {
        let f = ComposerFormatter;
        for v in ["1.0.0", "1.5.0", "2.0.0", "3.0.0"] {
            assert!(!f.version_satisfies_requirement(
                &ConcreteVersion::new(v),
                &VersionReq::new("1.0 - 2.0 - 3.0")
            ));
        }
    }

    /// #1611 D2: a hyphen range AND-combined with a further clause — valid composer/semver
    /// grammar (its AND-split regex never splits around a bare `-`) — is now recognized as the
    /// hyphen range's own bounds intersected with the trailing clause(s), rather than falling
    /// through unrecognized.
    #[test]
    fn test_hyphen_range_and_combined_with_exclusion() {
        let f = ComposerFormatter;
        let req = "1.0 - 2.0 !=1.4.0";
        // Within the range and not the excluded point: admitted.
        for v in ["1.0.0", "1.3.0", "1.5.0", "2.0.9"] {
            assert!(
                f.version_satisfies_requirement(&ConcreteVersion::new(v), &VersionReq::new(req)),
                "{v} should be admitted by {req:?}"
            );
        }
        // Outside the range, or exactly the excluded point: not admitted.
        for v in ["0.9.0", "1.4.0", "2.1.0", "3.0.0"] {
            assert!(
                !f.version_satisfies_requirement(&ConcreteVersion::new(v), &VersionReq::new(req)),
                "{v} should not be admitted by {req:?}"
            );
        }
        // The `!=` clause is explicitly excluded, distinct from merely "not admitted".
        assert!(composer_explicitly_excludes("1.4.0", req));
        assert!(!composer_explicitly_excludes("1.5.0", req));
        assert!(!composer_explicitly_excludes("2.5.0", req));
    }

    /// #1611 D2: the hyphen-range-prefix extension also works with more than one trailing
    /// AND-clause, and with the range itself inside an OR-alternation.
    #[test]
    fn test_hyphen_range_and_combined_with_multiple_clauses_and_or() {
        let f = ComposerFormatter;
        let req = "1.0 - 2.0 !=1.4.0 !=1.6.0";
        assert!(
            f.version_satisfies_requirement(&ConcreteVersion::new("1.5.0"), &VersionReq::new(req))
        );
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("1.4.0"), &VersionReq::new(req))
        );
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("1.6.0"), &VersionReq::new(req))
        );

        let or_req = "1.0 - 2.0 !=1.4.0 || 3.0 - 4.0";
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new(or_req)
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.4.0"),
            &VersionReq::new(or_req)
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("3.5.0"),
            &VersionReq::new(or_req)
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.5.0"),
            &VersionReq::new(or_req)
        ));
    }

    /// impl-critic S1 regression: a spaced operator in a hyphen range's trailing AND-clause
    /// (`"!= 1.4.0"`, a space after the operator) must normalize identically to its unspaced
    /// form, not be torn into a bare `!=` token (which admits almost everything, since its own
    /// "bound" ends up empty) plus a bare `"1.4.0"` token (misread as an exact-pin clause) —
    /// before the fix this inverted the exclusion into an admission of *only* `1.4.0`.
    #[test]
    fn test_hyphen_range_extra_clause_with_spaced_operator_not_inverted() {
        let f = ComposerFormatter;
        let spaced = "1.0 - 2.0 != 1.4.0";
        let unspaced = "1.0 - 2.0 !=1.4.0";
        for v in ["1.0.0", "1.3.0", "1.5.0", "2.0.9"] {
            assert_eq!(
                f.version_satisfies_requirement(&ConcreteVersion::new(v), &VersionReq::new(spaced)),
                f.version_satisfies_requirement(
                    &ConcreteVersion::new(v),
                    &VersionReq::new(unspaced)
                ),
                "{v} should agree between spaced/unspaced `!=`"
            );
            assert!(
                f.version_satisfies_requirement(&ConcreteVersion::new(v), &VersionReq::new(spaced)),
                "{v} should be admitted by {spaced:?}"
            );
        }
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.4.0"),
            &VersionReq::new(spaced)
        ));
        assert!(composer_explicitly_excludes("1.4.0", spaced));

        // A spaced `>=` trailing clause must also tighten the lower bound, not just admit
        // itself in isolation.
        let spaced_ge = "1.0 - 2.0 >= 1.2";
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.1.0"),
            &VersionReq::new(spaced_ge)
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new(spaced_ge)
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.9"),
            &VersionReq::new(spaced_ge)
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.1.0"),
            &VersionReq::new(spaced_ge)
        ));
    }

    /// impl-critic S2 regression: a comma-joined trailing AND-group after a hyphen range
    /// (`">=1.2,<1.8"`) must be split into two separate bounds before reaching `clause_bound`,
    /// not passed through as one unparseable token — otherwise the `<1.8` tightening is
    /// silently dropped in `branch_bound`'s OR-gap path, while the admit path (which always
    /// re-walks per-token) sees it correctly, so the two drift apart on the exact same input.
    #[test]
    fn test_hyphen_range_or_gap_comma_separated_extra_clause() {
        let comma_req = "1.0 - 2.0 >=1.2,<1.8 || 3.0 - 4.0";
        let spaced_req = "1.0 - 2.0 >=1.2 <1.8 || 3.0 - 4.0";
        for v in ["1.5.0", "1.9.0", "2.0.5", "2.5.0", "3.5.0"] {
            assert_eq!(
                composer_explicitly_excludes(v, comma_req),
                composer_explicitly_excludes(v, spaced_req),
                "{v} should agree between comma/space-separated extra clauses"
            );
        }
        // Within branch 1's tightened range: not excluded.
        assert!(!composer_explicitly_excludes("1.5.0", comma_req));
        // Past branch 1's `<1.8` upper edge but before branch 2's `3.0` lower edge: the gap.
        assert!(composer_explicitly_excludes("1.9.0", comma_req));
        assert!(composer_explicitly_excludes("2.0.5", comma_req));
        assert!(composer_explicitly_excludes("2.5.0", comma_req));
        // Within branch 2: not excluded.
        assert!(!composer_explicitly_excludes("3.5.0", comma_req));
    }

    /// impl-critic M1 regression: a comma directly after the hyphen range's upper bound —
    /// whether followed by more clauses or bare/trailing — must not be read as part of the
    /// bound's own qualifier suffix (which would wrongly turn a "partial" widened upper bound
    /// into a "full", unwidened, inclusive one).
    #[test]
    fn test_hyphen_range_comma_after_upper_bound_not_glued_to_bound() {
        let f = ComposerFormatter;
        // Comma before a further AND-clause: must behave like the space-separated form.
        let comma = "1.0 - 2.0, !=1.4.0";
        let spaced = "1.0 - 2.0 !=1.4.0";
        for v in ["1.5.0", "2.0.5", "1.4.0"] {
            assert_eq!(
                f.version_satisfies_requirement(&ConcreteVersion::new(v), &VersionReq::new(comma)),
                f.version_satisfies_requirement(&ConcreteVersion::new(v), &VersionReq::new(spaced)),
                "{v} should agree between comma/space-separated forms"
            );
        }
        // A bare trailing comma (nothing follows) must not glue to `hi` either — `2.0.5` stays
        // admitted, the same as the exact `"1.0 - 2.0"` case (widened partial upper bound).
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.5"),
            &VersionReq::new("1.0 - 2.0,")
        ));
    }

    /// #1609: composer/semver's `VersionParser::parseConstraints` splits OR-branches on
    /// `preg_split('{\s*\|\|?\s*}', ...)`, which accepts a lone `|` exactly like the documented
    /// `||` — `walk_requirement` must treat both identically.
    #[test]
    fn test_single_pipe_or_separator_equivalent_to_double() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new("1.0.0 | 2.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("1.0.0 | 2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("3.0.0"),
            &VersionReq::new("1.0.0 | 2.0.0")
        ));
    }

    /// #1609: the OR-alternation-gap check must reach a single-pipe-separated union exactly
    /// like a `||`-separated one.
    #[test]
    fn test_single_pipe_or_gap_detected() {
        let req = ">=1.0 <1.5 | >1.5 <2.0";
        assert!(composer_explicitly_excludes("1.5.0", req));
        assert!(!composer_explicitly_excludes("1.2.0", req));
        assert!(!composer_explicitly_excludes("1.8.0", req));
    }

    #[test]
    fn test_split_or_branches_single_and_double_pipe() {
        assert_eq!(split_or_branches("A || B"), ["A ", " B"]);
        assert_eq!(split_or_branches("A | B"), ["A ", " B"]);
        assert_eq!(split_or_branches("A || B || C"), ["A ", " B ", " C"]);
        // A run of 3+ pipes collapses to a single separator, not multiple empty branches.
        assert_eq!(split_or_branches("A ||| B"), ["A ", " B"]);
        assert_eq!(split_or_branches("A |||| B"), ["A ", " B"]);
    }

    /// impl-critic M1: a degenerate separator shape (two runs with only whitespace between
    /// them, or a trailing run) must produce a genuinely blank segment instead of silently
    /// dropping it — [`has_blank_or_branch`] is what the caller uses to detect and reject it.
    #[test]
    fn test_split_or_branches_blank_segment_from_degenerate_separators() {
        assert!(has_blank_or_branch(&split_or_branches("A || || B")));
        assert!(has_blank_or_branch(&split_or_branches("A ||")));
        assert!(has_blank_or_branch(&split_or_branches("|| A")));
        // A single run (however long) never produces a blank segment on its own.
        assert!(!has_blank_or_branch(&split_or_branches("A |||| B")));
        assert!(!has_blank_or_branch(&split_or_branches("A || B")));
    }

    /// impl-critic M1: the blank-OR-branch shapes above must fail the whole requirement closed
    /// (both admit and explicitly-excludes) rather than being treated as an implicit wildcard
    /// branch.
    #[test]
    fn test_blank_or_branch_fails_requirement_closed() {
        let f = ComposerFormatter;
        for req in ["^1.0 ||", "^1.0 || || ^2.0", "|| ^1.0"] {
            assert!(
                !f.version_satisfies_requirement(
                    &ConcreteVersion::new("9.9.9"),
                    &VersionReq::new(req)
                ),
                "{req}"
            );
            assert!(!composer_explicitly_excludes("9.9.9", req), "{req}");
        }
        // A single run of 3+ pipes is not itself a blank-branch shape — still a normal OR.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new("1.0.0 |||| 2.0.0")
        ));
    }

    /// `hyphen_range_edges` expects text already run through `normalize_and_separators` (see its
    /// own doc); every input here is normalization-idempotent (no operator/comma to collapse),
    /// so passing it directly is equivalent to normalizing first.
    #[test]
    fn test_hyphen_range_edges_shape_detection() {
        let hyphen = hyphen_range_edges("1.0 - 2.0").expect("exact 3-token shape");
        assert_eq!(hyphen.lower, Bound::Included("1.0-dev".to_string()));
        assert!(hyphen.extra.is_empty());

        let hyphen =
            hyphen_range_edges("1.0.0-alpha - 2.0.0").expect("qualifier-suffixed lower bound");
        assert_eq!(hyphen.lower, Bound::Included("1.0.0-alpha".to_string()));

        // impl-critic M2: multiple spaces on either side of the hyphen are still recognized
        // (composer/semver's own grammar is ` +- +`, one or more spaces each side).
        assert!(hyphen_range_edges("1.0  -  2.0").is_some());
        assert!(hyphen_range_edges("1.0 -   2.0").is_some());

        // No spaces around the hyphen at all: a qualifier suffix, not a range.
        assert!(hyphen_range_edges("1.0.0-alpha").is_none());

        // #1611 D2: a 4th-or-later token is recognized as trailing AND-clause(s), not rejected —
        // see test_hyphen_range_edges_recognizes_prefix_with_extra_tokens for the extraction
        // itself.
        assert!(hyphen_range_edges("1.0 - 2.0 - 3.0").is_some());
        assert!(hyphen_range_edges("1.0 - 2.0 !=1.4.0").is_some());

        assert!(hyphen_range_edges("1.0").is_none());
        assert!(hyphen_range_edges(" - 2.0").is_none());
        assert!(hyphen_range_edges("1.0 - ").is_none());
    }

    /// #1611 D2: [`hyphen_range_edges`] recognizes a hyphen range that is only a *prefix* of the
    /// branch, returning the remaining tokens for the caller to AND-combine, in addition to the
    /// still-supported exact-3-token shape.
    #[test]
    fn test_hyphen_range_edges_recognizes_prefix_with_extra_tokens() {
        let hyphen = hyphen_range_edges("1.0 - 2.0").expect("exact 3-token shape");
        assert_eq!(hyphen.lower, Bound::Included("1.0-dev".to_string()));
        assert_eq!(hyphen.upper, Bound::Excluded("2.1-dev".to_string()));
        assert!(hyphen.extra.is_empty());

        let hyphen =
            hyphen_range_edges("1.0 - 2.0 !=1.4.0").expect("hyphen-range prefix with 1 extra");
        assert_eq!(hyphen.lower, Bound::Included("1.0-dev".to_string()));
        assert_eq!(hyphen.upper, Bound::Excluded("2.1-dev".to_string()));
        assert_eq!(hyphen.extra, vec!["!=1.4.0"]);

        let hyphen = hyphen_range_edges("1.0 - 2.0 !=1.4.0 !=1.6.0")
            .expect("hyphen-range prefix with 2 extras");
        assert_eq!(hyphen.extra, vec!["!=1.4.0", "!=1.6.0"]);

        // No hyphen-range shape at all (second token isn't a bare `-`).
        assert!(hyphen_range_edges(">=1.0 <2.0 !=1.5.0").is_none());
        // Fewer than 3 tokens.
        assert!(hyphen_range_edges("1.0 -").is_none());
        // Invalid lower bound must still fail closed, prefix or not.
        assert!(hyphen_range_edges("^1.0 - 2.0 !=1.4.0").is_none());
    }

    /// #1611 D1: [`parse_comparator`] recognizes all 6 comparator operators, strips a leading
    /// `v`/`V` from the bound independently of any branch-level strip, and trims surrounding
    /// whitespace — the exact normalization `clause_bound`, `AdmitLeaf::eval_leaf` and
    /// `ExcludeLeaf::eval_leaf` each relied on independently before this shared parser.
    #[test]
    fn test_parse_comparator_recognizes_all_ops() {
        let cases: &[(&str, CmpOp, &str)] = &[
            (">=1.0.0", CmpOp::Ge, "1.0.0"),
            ("<=1.0.0", CmpOp::Le, "1.0.0"),
            (">1.0.0", CmpOp::Gt, "1.0.0"),
            ("<1.0.0", CmpOp::Lt, "1.0.0"),
            ("=1.0.0", CmpOp::Eq, "1.0.0"),
            ("!=1.0.0", CmpOp::Ne, "1.0.0"),
            // `v`/`V`-prefixed bound, independent of any branch-level strip.
            (">=v1.0.0", CmpOp::Ge, "1.0.0"),
            ("!=V1.0.0", CmpOp::Ne, "1.0.0"),
            // Whitespace between the operator and the bound.
            (">= 1.0.0", CmpOp::Ge, "1.0.0"),
            ("!= v1.0.0", CmpOp::Ne, "1.0.0"),
        ];
        for (clause, expected_op, expected_version) in cases {
            let cmp = parse_comparator(clause).unwrap_or_else(|| panic!("{clause} should parse"));
            assert_eq!(cmp.op, *expected_op, "{clause}");
            assert_eq!(cmp.version, *expected_version, "{clause}");
        }
    }

    /// #1611 D1: caret, tilde, the wildcard suffix, and a bare exact/partial match are not
    /// comparators — [`parse_comparator`] must leave them to the caller instead of misparsing
    /// e.g. `"^1.0.0"` as some operator.
    #[test]
    fn test_parse_comparator_rejects_non_comparator_shapes() {
        for clause in ["^1.0.0", "~1.2", "1.0.*", "1.0.0", ""] {
            assert!(parse_comparator(clause).is_none(), "{clause}");
        }
    }

    /// #1611 D1: `clause_bound`'s derived [`VersionRange`] and `AdmitLeaf::eval_leaf`'s own
    /// admit/reject decision (reached via `version_satisfies_requirement`) must agree at each
    /// operator's boundary — both now go through the same [`parse_comparator`], so they cannot
    /// independently drift out of sync (the #1591 bug class D1 guards against).
    #[test]
    fn test_clause_bound_agrees_with_admit_leaf_for_each_op() {
        let f = ComposerFormatter;
        let cases: &[(&str, &str, bool)] = &[
            (">=1.0.0", "1.0.0", true),
            (">=1.0.0", "0.9.9", false),
            ("<=1.0.0", "1.0.0", true),
            ("<=1.0.0", "1.0.1", false),
            (">1.0.0", "1.0.1", true),
            (">1.0.0", "1.0.0", false),
            ("<1.0.0", "0.9.9", true),
            ("<1.0.0", "1.0.0", false),
            ("=1.0.0", "1.0.0", true),
            ("=1.0.0", "1.0.1", false),
        ];
        for (clause, version, admitted) in cases {
            assert_eq!(
                f.version_satisfies_requirement(
                    &ConcreteVersion::new(*version),
                    &VersionReq::new(*clause)
                ),
                *admitted,
                "{clause} vs {version}"
            );
            let bound = clause_bound(clause).unwrap_or_else(|| panic!("{clause} should bound"));
            let contains =
                deps_core::interval::contains(*version, &bound, |a: &str, b: &String| {
                    compare_versions(a, b)
                });
            assert_eq!(
                contains, *admitted,
                "clause_bound vs eval_leaf for {clause}"
            );
        }
        // `!=` has no clause_bound (handled by the caller, see that function's doc).
        assert!(clause_bound("!=1.0.0").is_none());
    }

    #[test]
    fn test_clause_bound_edges_per_operator() {
        let ge = clause_bound(">=1.0").unwrap();
        assert_eq!(ge.lower_edge(), Bound::Included(&"1.0-dev".to_string()));
        assert_eq!(ge.upper_edge(), Bound::Unbounded);
        let lt = clause_bound("<2.0").unwrap();
        assert_eq!(lt.lower_edge(), Bound::Unbounded);
        assert_eq!(lt.upper_edge(), Bound::Excluded(&"2.0-dev".to_string()));
    }

    #[test]
    fn test_intersect_clause_bounds_contradictory_clauses_are_empty() {
        let lower = Bound::Included("1.0".to_string());
        assert_eq!(
            intersect_clause_bounds(lower, Bound::Unbounded, [">=1.0", "<1.0"]),
            Some(VersionRange::Empty)
        );
    }

    #[test]
    fn test_has_valid_version_core() {
        assert!(has_valid_version_core("1.0"));
        assert!(has_valid_version_core("1.0.0"));
        assert!(has_valid_version_core("v1.0"));
        assert!(has_valid_version_core("1.0.0-alpha"));
        // impl-critic S1: an operator-prefixed or non-numeric bound must not pass.
        assert!(!has_valid_version_core("^1.0"));
        assert!(!has_valid_version_core(">=1.0"));
        assert!(!has_valid_version_core("abc"));
        assert!(!has_valid_version_core(""));
    }

    /// impl-critic S1: a hyphen range whose `lo` isn't a valid bare version must not silently
    /// become version `0` via `compare_versions`' own `unwrap_or(0)` fallback — the whole
    /// requirement must fail closed instead of admitting everything below `hi`.
    #[test]
    fn test_hyphen_range_invalid_lower_bound_fails_closed() {
        let f = ComposerFormatter;
        for req in ["^1.0 - 2.0", ">=1.0 - 2.0", "abc - 2.0"] {
            assert!(
                !f.version_satisfies_requirement(
                    &ConcreteVersion::new("0.5.0"),
                    &VersionReq::new(req)
                ),
                "{req}"
            );
            assert!(
                !f.version_satisfies_requirement(
                    &ConcreteVersion::new("1.9.0"),
                    &VersionReq::new(req)
                ),
                "{req}"
            );
        }
    }

    /// impl-critic S2: composer/semver's own docs, `"1.0.0 - 2.1.0"` == `">=1.0.0 <=2.1.0"` —
    /// a "full" (3-segment) `hi` is admitted up to and including itself, unlike the partial
    /// (2-segment) `hi` case, which excludes even a same-core prerelease (see the next test).
    #[test]
    fn test_hyphen_range_full_upper_bound_is_inclusive() {
        let f = ComposerFormatter;
        let req = "1.0.0 - 2.1.0";
        assert!(
            f.version_satisfies_requirement(&ConcreteVersion::new("2.1.0"), &VersionReq::new(req))
        );
        // A prerelease/finer-grained version at the same numeric core sorts above a bare
        // `<=2.1.0` boundary under `compare_versions`' own qualifier precedence, so it is
        // correctly excluded (this was the exact bug impl-critic S2 found: the old
        // always-exclusive `<2.2` implementation incorrectly admitted both of these).
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.1.1-RC1"),
            &VersionReq::new(req)
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.1.0.1"),
            &VersionReq::new(req)
        ));
    }

    /// impl-critic S2: a "partial" (fewer than 3 numeric segments, no suffix) `hi` widens to a
    /// `-dev`-floored exclusive upper bound, so a same-core prerelease is correctly excluded —
    /// unlike a plain `<incremented` bound, which a prerelease sorts below and would slip
    /// through.
    #[test]
    fn test_hyphen_range_partial_upper_bound_excludes_same_core_prerelease() {
        let f = ComposerFormatter;
        let req = "1.0 - 2.0";
        assert!(
            f.version_satisfies_requirement(&ConcreteVersion::new("2.0.9"), &VersionReq::new(req))
        );
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.1.0-beta"),
            &VersionReq::new(req)
        ));
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("2.1.0"), &VersionReq::new(req))
        );
    }

    /// impl-critic S2: a `hi` that already carries its own stability suffix is treated as
    /// "full" (inclusive) regardless of its numeric segment count.
    #[test]
    fn test_hyphen_range_qualified_upper_bound_is_inclusive() {
        let f = ComposerFormatter;
        let req = "1.0.0 - 2.0.0-beta";
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0-beta"),
            &VersionReq::new(req)
        ));
        assert!(
            f.version_satisfies_requirement(&ConcreteVersion::new("1.5.0"), &VersionReq::new(req))
        );
        // A stable release at the same core outranks the `-beta` boundary, so it's excluded.
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("2.0.0"), &VersionReq::new(req))
        );
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("2.0.1"), &VersionReq::new(req))
        );
    }

    #[test]
    fn test_increment_last_segment() {
        assert_eq!(increment_last_segment("1.0"), Some("1.1".to_string()));
        assert_eq!(increment_last_segment("2"), Some("3".to_string()));
        // Non-numeric segments must not fabricate a `0` bound (#1610).
        assert_eq!(increment_last_segment("abc"), None);
        assert_eq!(increment_last_segment(""), None);
        assert_eq!(increment_last_segment("1.abc"), None);
        // A segment past any machine width carries instead of saturating (#2710).
        assert_eq!(
            increment_last_segment("1.18446744073709551615"),
            Some("1.18446744073709551616".to_string())
        );
    }

    /// A trailing/bare comma with nothing meaningful on one side must not panic or leave
    /// stray whitespace reaching `eval_leaf` — a dangling comma degrades to whatever real
    /// clause remains (mirrors trimming a trailing separator), not a crash or a corrupted
    /// comparison against a whitespace-padded string.
    #[test]
    fn test_comma_with_trailing_garbage_does_not_panic() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new("1.0.0,")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.1"),
            &VersionReq::new("1.0.0,")
        ));
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("1.0.0"), &VersionReq::new(","))
        );
    }

    #[test]
    fn test_bare_v_requirement_does_not_match_everything() {
        let f = ComposerFormatter;
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("1.2.3"), &VersionReq::new("v"))
        );
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("0.0.0"), &VersionReq::new("v"))
        );
    }

    /// Regression test for #418: a stability qualifier suffix must not be silently
    /// truncated and tie with its stable counterpart.
    #[test]
    fn test_compare_versions_prerelease_vs_stable() {
        assert_eq!(compare_versions("2.0.0", "2.0.0-beta1"), Ordering::Greater);
        assert_eq!(compare_versions("2.0.0-beta1", "2.0.0"), Ordering::Less);
        assert_ne!(compare_versions("2.0.0", "2.0.0-beta1"), Ordering::Equal);
    }

    #[test]
    fn test_compare_versions_qualifier_ordering() {
        // dev < alpha < beta < RC < stable.
        assert_eq!(
            compare_versions("1.0.0-dev", "1.0.0-alpha1"),
            Ordering::Less
        );
        assert_eq!(
            compare_versions("1.0.0-alpha1", "1.0.0-beta1"),
            Ordering::Less
        );
        assert_eq!(compare_versions("1.0.0-beta1", "1.0.0-RC1"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0-RC1", "1.0.0"), Ordering::Less);
        // Keyword aliases (a/b) and case-insensitivity.
        assert_eq!(
            compare_versions("1.0.0-a1", "1.0.0-alpha1"),
            Ordering::Equal
        );
        assert_eq!(compare_versions("1.0.0-b1", "1.0.0-beta1"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0-rc1", "1.0.0-RC1"), Ordering::Equal);
    }

    #[test]
    fn test_compare_versions_qualifier_numeric_suffix() {
        assert_eq!(
            compare_versions("1.0.0-beta2", "1.0.0-beta10"),
            Ordering::Less
        );
        assert_eq!(
            compare_versions("1.0.0-beta10", "1.0.0-beta2"),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("1.0.0-beta.1", "1.0.0-beta.2"),
            Ordering::Less
        );
    }

    /// Regression test for impl-critic M2: Composer's modifier regex allows any number of
    /// numeric groups after the stability keyword (`(?:[.-]?\d+)*`), so every group must be
    /// compared, not just the first — otherwise "alpha1.5" and "alpha1.2" silently tie.
    #[test]
    fn test_compare_versions_qualifier_multiple_numeric_groups() {
        assert_eq!(
            compare_versions("1.0.0-alpha1.5", "1.0.0-alpha1.2"),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("1.0.0-alpha1.2", "1.0.0-alpha1.5"),
            Ordering::Less
        );
        assert_ne!(
            compare_versions("1.0.0-alpha1.5", "1.0.0-alpha1.2"),
            Ordering::Equal
        );
    }

    #[test]
    fn test_compare_versions_numeric_segments_still_correct() {
        assert_eq!(compare_versions("1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.1", "1.0.0"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0.1"), Ordering::Less);
        assert_eq!(compare_versions("2.0.0", "1.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("10.0.0", "9.0.0"), Ordering::Greater);
    }

    /// A qualified alpha/beta/RC version must not tie with its stable release under this
    /// comparator. Note this only fixes `version_satisfies_requirement`'s own ordering — it
    /// does not, by itself, fix "latest version" selection: `registry.rs`'s
    /// `select_latest_matching` returns the first Packagist entry satisfying a requirement
    /// with no minimum-stability filter of its own, so a real alpha/beta/RC release (only
    /// `dev-*`/`*-dev` branches are filtered) can still be reported as "latest" for a
    /// concrete requirement like `>=1.0` (tracked separately).
    #[test]
    fn test_compare_versions_sorts_prerelease_below_stable() {
        let mut versions = vec!["2.0.0-beta1", "2.0.0", "2.0.0-alpha1", "2.0.0-RC1"];
        versions.sort_by(|a, b| compare_versions(a, b));
        assert_eq!(
            versions,
            vec!["2.0.0-alpha1", "2.0.0-beta1", "2.0.0-RC1", "2.0.0"]
        );
    }

    #[test]
    fn test_compare_versions_build_metadata_ignored() {
        assert_eq!(
            compare_versions("1.0.0+build1", "1.0.0+build2"),
            Ordering::Equal
        );
    }

    /// Build metadata must be stripped before the qualifier is parsed, not after — otherwise
    /// a qualifier suffix could be dragged into the discarded build segment or vice versa.
    #[test]
    fn test_compare_versions_qualifier_with_build_metadata() {
        assert_eq!(
            compare_versions("2.0.0-beta1+build1", "2.0.0-beta1+build2"),
            Ordering::Equal
        );
        assert_eq!(
            compare_versions("2.0.0-beta1+build1", "2.0.0+build2"),
            Ordering::Less
        );
        assert_eq!(
            compare_versions("2.0.0+build1", "2.0.0-beta1+build2"),
            Ordering::Greater
        );
    }

    /// Regression guard for a core with fewer dot segments than its counterpart (e.g. a
    /// Composer partial version): the missing trailing segment must be treated as `0`, not
    /// cause a spurious mismatch.
    #[test]
    fn test_compare_versions_partial_core_length_mismatch() {
        assert_eq!(compare_versions("1.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0", "1.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.1", "1.0.5"), Ordering::Greater);
        assert_eq!(compare_versions("1", "1.0.0-beta1"), Ordering::Greater);
    }

    #[test]
    fn test_comparison_operators() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new(">=2.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.1"),
            &VersionReq::new(">=2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.9.9"),
            &VersionReq::new(">=2.0.0")
        ));

        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.9.9"),
            &VersionReq::new("<2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("<2.0.0")
        ));

        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new("=1.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.1"),
            &VersionReq::new("=1.0.0")
        ));
    }

    /// impl-critic M5 regression: a spaced bare `=` (`"= 1.0.0"`) must still match exactly like
    /// its unspaced form (`"=1.0.0"`, see `test_comparison_operators` above) — #1603's fix made
    /// `walk_requirement`'s AND-split unconditional for any multi-token result, so without
    /// `normalize_operator_spacing` also collapsing whitespace after a bare `=`, this silently
    /// split into a no-op bare `=` clause AND-ed with a bare `"1.0.0"` clause, making the whole
    /// requirement unsatisfiable for every version, including its own exact pin.
    #[test]
    fn test_spaced_bare_equals_operator() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new("= 1.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.1"),
            &VersionReq::new("= 1.0.0")
        ));
    }

    #[test]
    fn test_exact_version() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.3"),
            &VersionReq::new("1.2.3")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.4"),
            &VersionReq::new("1.2.3")
        ));
    }

    #[test]
    fn test_partial_version() {
        let f = ComposerFormatter;
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("1.2.3"), &VersionReq::new("1"))
        );
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.3"),
            &VersionReq::new("1.2")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.0"),
            &VersionReq::new("1.2")
        ));
    }

    #[test]
    fn test_osv_package_name_lowercases_unlike_normalize_used_elsewhere() {
        use crate::types::{ComposerDependency, ComposerSection};
        use deps_core::position::{Position, Range};

        let f = ComposerFormatter;
        let dep = ComposerDependency {
            name: "Symfony/Http-Kernel".into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 1)),
            version_req: Some("^4.4".into()),
            version_range: None,
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };

        assert_eq!(
            f.osv_package_name(&dep),
            Some(OsvPackageName::new("symfony/http-kernel").unwrap())
        );
        // Regression guard: a future "tidy-up" that routes osv_package_name
        // through normalize_package_name directly instead of calling it
        // explicitly would still be correct for Composer, but this pins the
        // observable behavior so any drift is caught.
        assert_eq!(
            f.osv_package_name(&dep)
                .as_ref()
                .map(OsvPackageName::as_str),
            Some(f.normalize_package_name(&dep.name).as_str())
        );
    }

    #[test]
    fn test_v_prefix_stripped() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("v1.24.1"),
            &VersionReq::new("^1.24")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("v1.2.3"),
            &VersionReq::new("~1.2.3")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("v2.0.0"),
            &VersionReq::new(">=2.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("v1.0.5"),
            &VersionReq::new("1.0.*")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("v1.2.3"),
            &VersionReq::new("1.2.3")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("v2.0.0"),
            &VersionReq::new("^1.0")
        ));
    }

    /// #534: an uppercase-`V`-prefixed candidate version (real Packagist tags, e.g.
    /// `jeremykenedy/laravel2step`'s `V3.1.0`/`V4.0.0`) must be stripped identically to a
    /// lowercase `v` prefix, across caret, tilde, comparison-operator, wildcard, and
    /// exact/partial-match branches.
    #[test]
    fn test_uppercase_v_prefix_stripped() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("V3.1.0"),
            &VersionReq::new("^3.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("V1.24.1"),
            &VersionReq::new("^1.24")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("V1.2.3"),
            &VersionReq::new("~1.2.3")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("V4.0.0"),
            &VersionReq::new(">=3.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("V1.0.5"),
            &VersionReq::new("1.0.*")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("V3.1.0"),
            &VersionReq::new("3.1.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("V2.0.0"),
            &VersionReq::new("^1.0")
        ));
    }

    /// #534: the requirement side may itself carry an uppercase `V` prefix (bare, or right
    /// after an operator), and either side's case must not affect the result.
    #[test]
    fn test_uppercase_v_prefix_symmetric_on_requirement_side() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.3"),
            &VersionReq::new("V1.2.3")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("V1.2.3"),
            &VersionReq::new("V1.2.3")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("V1.2.3"),
            &VersionReq::new("v1.2.3")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("v1.2.3"),
            &VersionReq::new("V1.2.3")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new("^V1.2.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.9"),
            &VersionReq::new("~V1.2.3")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("^V1.2.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.5"),
            &VersionReq::new("V1.0.*")
        ));
    }

    /// #534: the wildcard branch with BOTH the candidate version and the requirement
    /// carrying an uppercase `V` prefix simultaneously — existing coverage only exercised
    /// one side at a time.
    #[test]
    fn test_uppercase_v_prefix_wildcard_both_sides() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("V1.0.5"),
            &VersionReq::new("V1.0.*")
        ));
    }

    /// #534: uppercase-`V` on the plain comparison-operator branches (`>=`, `<=`, `>`, `<`,
    /// `=`, `!=`), mirroring `test_v_prefix_on_comparison_operators` for lowercase `v`.
    #[test]
    fn test_uppercase_v_prefix_on_comparison_operators() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new(">=V1.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.9.0"),
            &VersionReq::new(">=V1.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new("<=V2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.5.0"),
            &VersionReq::new("<V2.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.1"),
            &VersionReq::new(">V2.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("=V2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("!=V2.0.0")
        ));
    }

    /// #534: a bare uppercase `"V"` requirement must fall through to exact/partial match
    /// unchanged, not collapse to `""` and be swallowed by the empty/wildcard guard —
    /// mirrors `test_bare_v_requirement_does_not_match_everything` for the lowercase case.
    #[test]
    fn test_bare_uppercase_v_requirement_does_not_match_everything() {
        let f = ComposerFormatter;
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("1.2.3"), &VersionReq::new("V"))
        );
        assert!(
            !f.version_satisfies_requirement(&ConcreteVersion::new("0.0.0"), &VersionReq::new("V"))
        );
    }

    #[test]
    fn test_v_prefix_symmetric_on_requirement_side() {
        let f = ComposerFormatter;
        // Exact pin with a `v`-prefixed requirement, matched against an un-prefixed
        // candidate (the common case: registry candidates already had `v` stripped).
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.3"),
            &VersionReq::new("v1.2.3")
        ));
        // Both sides `v`-prefixed.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("v1.2.3"),
            &VersionReq::new("v1.2.3")
        ));
        // Operator-prefixed requirement with a `v`-prefixed version literal.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new("^v1.2.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.9"),
            &VersionReq::new("~v1.2.3")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("^v1.2.0")
        ));
        // Wildcard with a `v`-prefixed requirement.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.5"),
            &VersionReq::new("v1.0.*")
        ));
    }

    /// #424 S2: `strip_stability_flag` recognizes every Composer stability flag word
    /// case-insensitively and leaves an unrecognized trailing `@word` alone.
    #[test]
    fn test_strip_stability_flag_recognizes_known_words() {
        assert_eq!(
            strip_stability_flag("^1.0@beta"),
            ("^1.0", Some(StabilityFloor::Beta))
        );
        assert_eq!(
            strip_stability_flag("^1.0@BETA"),
            ("^1.0", Some(StabilityFloor::Beta))
        );
        assert_eq!(
            strip_stability_flag("1.0.*@dev"),
            ("1.0.*", Some(StabilityFloor::Dev))
        );
        assert_eq!(
            strip_stability_flag("2.0@RC"),
            ("2.0", Some(StabilityFloor::Rc))
        );
        assert_eq!(
            strip_stability_flag("2.0@alpha"),
            ("2.0", Some(StabilityFloor::Alpha))
        );
        assert_eq!(
            strip_stability_flag("2.0@stable"),
            ("2.0", Some(StabilityFloor::Stable))
        );
    }

    #[test]
    fn test_strip_stability_flag_no_flag_present() {
        assert_eq!(strip_stability_flag("^1.0"), ("^1.0", None));
        assert_eq!(strip_stability_flag("*"), ("*", None));
    }

    /// An unrecognized trailing `@word` (not one of Composer's five stability flags) must be
    /// left untouched rather than silently swallowed.
    #[test]
    fn test_strip_stability_flag_unrecognized_word_left_alone() {
        assert_eq!(
            strip_stability_flag("^1.0@notaflag"),
            ("^1.0@notaflag", None)
        );
    }

    /// #424 S2 correctness prerequisite: with the flag stripped, a tilde requirement whose
    /// upper bound has no nonzero-major fast path to paper over a leftover flag must still
    /// compute the correct range.
    #[test]
    fn test_version_satisfies_requirement_at_flag_tilde_range() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.5"),
            &VersionReq::new("~1.2.3@beta")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.3.0"),
            &VersionReq::new("~1.2.3@beta")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.2"),
            &VersionReq::new("~1.2.3@beta")
        ));
    }

    /// #424: `composer_version_stability` classifies a version's own qualifier on the same
    /// `dev < alpha < beta < RC < stable` scale as [`qualifier_stability`], agreeing with
    /// `compare_versions`'s qualifier ordering (`test_compare_versions_qualifier_ordering`).
    #[test]
    fn test_composer_version_stability_orders_qualifiers() {
        assert_eq!(composer_version_stability("1.0.0-dev"), StabilityFloor::Dev);
        assert_eq!(
            composer_version_stability("1.0.0-alpha1"),
            StabilityFloor::Alpha
        );
        assert_eq!(
            composer_version_stability("1.0.0-beta1"),
            StabilityFloor::Beta
        );
        assert_eq!(composer_version_stability("1.0.0-RC1"), StabilityFloor::Rc);
        assert_eq!(composer_version_stability("1.0.0"), StabilityFloor::Stable);
    }

    /// #424 S3: a separator-less suffix classifies identically to its hyphenated form — the
    /// same qualifier parser (`split_core_and_suffix`) backs both.
    #[test]
    fn test_composer_version_stability_separatorless_suffix() {
        assert_eq!(
            composer_version_stability("2.0.0RC1"),
            composer_version_stability("2.0.0-RC1"),
        );
    }

    /// #424 critique C1 (CRITICAL regression): a `v`-prefixed prerelease (e.g. every
    /// `symfony/*`/`sylius/sylius` release) must still rank below `StabilityFloor::Stable` —
    /// before the fix, the leading `v`/`V` was consumed as the qualifier "word" itself,
    /// which the classifier cannot recognize and silently ranks as stable, reopening #422 for
    /// any package whose newest release is `v`-prefixed.
    #[test]
    fn test_composer_version_stability_strips_v_prefix() {
        for prerelease in [
            "v2.3.0-alpha.1",
            "v6.0.0-BETA1",
            "v2.0.0-alpha1",
            "V3.0.0-RC1",
        ] {
            assert!(
                composer_version_stability(prerelease) < StabilityFloor::Stable,
                "{prerelease:?} must rank below stable, not be swallowed as an unrecognized qualifier word"
            );
        }
    }

    /// #424 critique C1: a `v`-prefixed prerelease must rank strictly below a `v`-prefixed
    /// (or plain) stable release of the same series, matching the real Packagist ordering
    /// `sylius/sylius`'s `v2.3.0-alpha.1` vs. `v2.2.8` regressed on.
    #[test]
    fn test_composer_version_stability_v_prefixed_prerelease_below_stable() {
        assert!(
            composer_version_stability("v2.3.0-alpha.1") < composer_version_stability("v2.2.8")
        );
        assert!(composer_version_stability("v2.3.0-alpha.1") < composer_version_stability("2.3.0"));
    }

    /// Regression test for impl-critic S1: a `v`-prefixed literal on the plain
    /// comparison-operator branches (`>=`, `<=`, `>`, `<`, `=`, `!=`) must be stripped the
    /// same way the caret/tilde branches already do, not fall into
    /// `split_core_and_suffix`'s qualifier-suffix branch and compare as core `0`.
    #[test]
    fn test_v_prefix_on_comparison_operators() {
        let f = ComposerFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new(">=v1.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("0.9.0"),
            &VersionReq::new(">=v1.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new("<=v2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.5.0"),
            &VersionReq::new("<v2.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.1"),
            &VersionReq::new(">v2.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("=v2.0.0")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("!=v2.0.0")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new(">=v1.0.0 <v2.0.0")
        ));
    }

    #[test]
    fn test_compile_requirement_bare_at_dev_returns_none() {
        let f = ComposerFormatter;
        assert!(f.compile_requirement(&VersionReq::new("@dev")).is_none());
    }

    #[test]
    fn test_compile_requirement_satisfiable() {
        let f = ComposerFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("^1.2"))
            .expect("Composer requirement always compiles");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    /// S2 regression: `get_versions` filters `dev-*`/`*-dev` entries out of `available`, so
    /// a branch requirement must suppress the whole scan rather than being checked against
    /// a list that structurally can never contain it.
    #[test]
    fn test_compile_requirement_dev_branch_prefix_returns_none() {
        let f = ComposerFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("dev-master"))
                .is_none()
        );
    }

    #[test]
    fn test_compile_requirement_dev_branch_suffix_returns_none() {
        let f = ComposerFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("1.0.x-dev"))
                .is_none()
        );
    }

    /// Minor item: a bare `@dev` minimum-stability flag resolves against dev-stability
    /// packages, which normalize to the same filtered-out `x-dev` shape as a dev branch.
    #[test]
    fn test_compile_requirement_at_dev_stability_flag_returns_none() {
        let f = ComposerFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("1.0.*@dev"))
                .is_none()
        );
        assert!(f.compile_requirement(&VersionReq::new("2.0@dev")).is_none());
    }

    // --- #1373: self.version / inline-alias guard ---

    #[test]
    fn test_requirement_is_composer_unresolved_self_version() {
        assert!(requirement_is_composer_unresolved("self.version"));
        assert!(requirement_is_composer_unresolved("  self.version  "));
    }

    #[test]
    fn test_requirement_is_composer_unresolved_inline_alias() {
        assert!(requirement_is_composer_unresolved("dev-main as 1.0.0"));
        assert!(requirement_is_composer_unresolved("1.0.x-dev as 1.0.0"));
        assert!(requirement_is_composer_unresolved("^1.0 as 2.0"));
    }

    /// #1374 impl-critic M2: an unexpanded `$VAR`/`${VAR}` external-templating placeholder,
    /// anywhere in the requirement text, must be caught the same way npm/Cargo/Dart's own
    /// `requirement_contains_template_placeholder`-based guards catch it.
    #[test]
    fn test_requirement_is_composer_unresolved_dollar_placeholder() {
        assert!(requirement_is_composer_unresolved("${PSR_LOG}"));
        assert!(requirement_is_composer_unresolved("$PSR_LOG"));
        assert!(requirement_is_composer_unresolved("^1.0.0-$BUILD"));
    }

    /// A hyphenated branch/package token containing `as` with no surrounding whitespace
    /// must not false-positive against the inline-alias substring check.
    #[test]
    fn test_requirement_is_composer_unresolved_false_for_ordinary_requirements() {
        assert!(!requirement_is_composer_unresolved("^1.2"));
        assert!(!requirement_is_composer_unresolved("1.0.0-feature-as-x"));
        // #2458: a branch is a pin in itself.
        assert!(requirement_is_composer_unresolved("dev-master"));
        assert!(!requirement_is_composer_unresolved(""));
    }

    #[test]
    fn test_requirement_is_unresolved_trait_matches_free_function() {
        let f = ComposerFormatter;
        assert!(f.requirement_is_unresolved(&VersionReq::new("self.version")));
        assert!(f.requirement_is_unresolved(&VersionReq::new("dev-main as 1.0.0")));
        assert!(f.requirement_is_unresolved(&VersionReq::new("${PSR_LOG}")));
        assert!(!f.requirement_is_unresolved(&VersionReq::new("^1.2")));
    }

    /// A minimal [`ComposerDependency`] for probing [`deps_core::edit::replacement_text`]
    /// directly — its identity is irrelevant to the placeholder gate, which checks
    /// `current`/`version_literal()` only.
    fn placeholder_probe_dependency() -> ComposerDependency {
        ComposerDependency {
            name: PackageName::new("vendor/probe"),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        }
    }

    #[test]
    fn test_replacement_text_self_version_is_none() {
        use deps_core::edit::replacement_text;

        let f = ComposerFormatter;
        let dep = placeholder_probe_dependency();
        assert_eq!(
            replacement_text(&f, &dep, &ConcreteVersion::new("3.12.0"), "self.version"),
            None
        );
    }

    #[test]
    fn test_replacement_text_inline_alias_is_none() {
        use deps_core::edit::replacement_text;

        let f = ComposerFormatter;
        let dep = placeholder_probe_dependency();
        assert_eq!(
            replacement_text(
                &f,
                &dep,
                &ConcreteVersion::new("1.0.0"),
                "dev-main as 1.0.0"
            ),
            None
        );
    }

    #[test]
    fn test_replacement_text_dollar_placeholder_is_none() {
        use deps_core::edit::replacement_text;

        let f = ComposerFormatter;
        let dep = placeholder_probe_dependency();
        assert_eq!(
            replacement_text(&f, &dep, &ConcreteVersion::new("3.0.2"), "${PSR_LOG}"),
            None
        );
    }

    /// Positive control: an ordinary, resolved requirement must still be rewritten — the
    /// guard must not over-broadly suppress legitimate fixes.
    #[test]
    fn test_format_version_replacing_resolved_requirement_still_rewritten() {
        let f = ComposerFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("1.2.0"), recognised(&f, "^1.0")),
            "^1.2"
        );
    }

    #[test]
    fn test_compile_requirement_self_version_returns_none() {
        let f = ComposerFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("self.version"))
                .is_none()
        );
    }

    #[test]
    fn test_compile_requirement_inline_alias_returns_none() {
        let f = ComposerFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("dev-main as 1.0.0"))
                .is_none()
        );
    }

    #[test]
    fn test_compile_requirement_dollar_placeholder_returns_none() {
        let f = ComposerFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("${PSR_LOG}"))
                .is_none()
        );
    }

    /// #1373: `self.version` must never be reported as an unsatisfiable requirement — it
    /// is resolved entirely by Composer's own installer, not by any published version.
    #[test]
    fn test_requirement_is_unsatisfiable_self_version_suppressed() {
        use deps_core::lsp_helpers::requirement_is_unsatisfiable;
        let f = ComposerFormatter;
        let available = vec![ConcreteVersion::new("1.0.0"), ConcreteVersion::new("2.0.0")];
        assert!(!requirement_is_unsatisfiable(
            &f,
            &VersionReq::new("self.version"),
            &available
        ));
    }

    #[test]
    fn test_requirement_is_unsatisfiable_inline_alias_suppressed() {
        use deps_core::lsp_helpers::requirement_is_unsatisfiable;
        let f = ComposerFormatter;
        let available = vec![ConcreteVersion::new("1.0.0"), ConcreteVersion::new("2.0.0")];
        assert!(!requirement_is_unsatisfiable(
            &f,
            &VersionReq::new("dev-main as 1.0.0"),
            &available
        ));
    }

    #[test]
    fn test_requirement_is_unsatisfiable_dollar_placeholder_suppressed() {
        use deps_core::lsp_helpers::requirement_is_unsatisfiable;
        let f = ComposerFormatter;
        let available = vec![ConcreteVersion::new("1.0.0"), ConcreteVersion::new("2.0.0")];
        assert!(!requirement_is_unsatisfiable(
            &f,
            &VersionReq::new("${PSR_LOG}"),
            &available
        ));
    }

    fn vuln_fix_dv(fixed_version: &str) -> deps_core::osv::DependencyVulnerabilities {
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };
        use std::sync::Arc;

        let advisory = Arc::new(
            Advisory::new(
                "GHSA-0000-0000-0000".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new(fixed_version)]),
        );
        DependencyVulnerabilities::new(Capped::new(vec![advisory], 1)).with_fix_target_status(
            UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new(fixed_version),
            },
        )
    }

    /// #1373/#1370 end-to-end regression: `plan_vulnerability_fix` must never rewrite
    /// `self.version` to a literal fix version — `ComposerFormatter::requirement_is_placeholder`'s
    /// central gate (consulted via `deps_core::edit::requirement_is_placeholder_for`) fires
    /// first and short-circuits to `UnresolvedPlaceholder`, before `format_version_replacing`
    /// is ever reached (#1391: that method no longer guards placeholders itself).
    #[test]
    fn test_plan_vulnerability_fix_self_version_is_not_rewritten() {
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::position::{Position, Range};

        let version_range = Range::new(Position::new(0, 20), Position::new(0, 33));
        let dep = ComposerDependency {
            name: "monolog/monolog".into(),
            name_range: Range::default(),
            version_req: Some("self.version".into()),
            version_range: Some(version_range),
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };

        let dv = vuln_fix_dv("3.12.0");
        assert_eq!(
            plan_vulnerability_fix(
                &dep,
                version_range,
                "self.version",
                &dv,
                FixTargetContext::default(),
                &ComposerFormatter
            ),
            Err(deps_core::edit::VulnFixSkip::UnresolvedPlaceholder),
            "self.version must never be overwritten with a literal fix version"
        );
    }

    /// #1373 end-to-end regression: `plan_vulnerability_fix` must never rewrite an inline
    /// alias to a literal fix version.
    #[test]
    fn test_plan_vulnerability_fix_inline_alias_is_not_rewritten() {
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::position::{Position, Range};

        let version_range = Range::new(Position::new(0, 20), Position::new(0, 38));
        let dep = ComposerDependency {
            name: "symfony/console".into(),
            name_range: Range::default(),
            version_req: Some("dev-main as 1.0.0".into()),
            version_range: Some(version_range),
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };

        let dv = vuln_fix_dv("1.0.0");
        assert_eq!(
            plan_vulnerability_fix(
                &dep,
                version_range,
                "dev-main as 1.0.0",
                &dv,
                FixTargetContext::default(),
                &ComposerFormatter
            ),
            Err(deps_core::edit::VulnFixSkip::UnresolvedPlaceholder),
            "an inline alias must never be overwritten with a literal fix version"
        );
    }

    /// #1374 impl-critic M2 end-to-end regression: `plan_vulnerability_fix` must never
    /// rewrite an unexpanded `${VAR}` external-templating placeholder to a literal fix
    /// version — this is the exact shape `deps-cli update --dry-run` was observed live
    /// rewriting (`"psr/log": "${PSR_LOG}"` -> `"psr/log": "3.0.2"`) before this guard.
    #[test]
    fn test_plan_vulnerability_fix_dollar_placeholder_is_not_rewritten() {
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::position::{Position, Range};

        let version_range = Range::new(Position::new(0, 20), Position::new(0, 30));
        let dep = ComposerDependency {
            name: "psr/log".into(),
            name_range: Range::default(),
            version_req: Some("${PSR_LOG}".into()),
            version_range: Some(version_range),
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };

        let dv = vuln_fix_dv("3.0.2");
        assert_eq!(
            plan_vulnerability_fix(
                &dep,
                version_range,
                "${PSR_LOG}",
                &dv,
                FixTargetContext::default(),
                &ComposerFormatter
            ),
            Err(deps_core::edit::VulnFixSkip::UnresolvedPlaceholder),
            "an unexpanded ${{VAR}} placeholder must never be overwritten with a literal fix \
             version"
        );
    }

    /// Positive control: a resolved, well-formed requirement on the same dependency shape
    /// must still be rewritten. Uses an exact pin (not a `^`/`~` range) so the fix target
    /// does not already satisfy `current` — otherwise `bounded_requirement_already_resolves_to`
    /// would itself skip the edit as unnecessary, for an unrelated reason.
    #[test]
    fn test_plan_vulnerability_fix_resolved_requirement_still_returns_planned_edit() {
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::position::{Position, Range};

        let version_range = Range::new(Position::new(0, 20), Position::new(0, 25));
        let dep = ComposerDependency {
            name: "guzzlehttp/guzzle".into(),
            name_range: Range::default(),
            version_req: Some("6.0.0".into()),
            version_range: Some(version_range),
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };

        let dv = vuln_fix_dv("6.5.0");
        let planned = plan_vulnerability_fix(
            &dep,
            version_range,
            "6.0.0",
            &dv,
            FixTargetContext::default(),
            &ComposerFormatter,
        )
        .expect("a resolved requirement must still be rewritten to the fix version");
        assert_eq!(planned.edit.new_text, "6.5.0");
    }

    /// #1832 S6: Packagist names are case-insensitive, so the cache holds `monolog/monolog`
    /// while the manifest spells `Monolog/Monolog`; the shared lookup must still find it and
    /// steer the deprecated fix target to the next release.
    #[test]
    fn test_plan_vulnerability_fix_steers_past_deprecated_for_a_mixed_case_name() {
        use deps_core::RemovalStatus;
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::lsp_helpers::{PackageVersions, cached_package_versions};
        use deps_core::position::{Position, Range};
        use std::sync::Arc;

        let version_range = Range::new(Position::new(0, 20), Position::new(0, 25));
        let dep = ComposerDependency {
            name: "Monolog/Monolog".into(),
            name_range: Range::default(),
            version_req: Some("6.0.0".into()),
            version_range: Some(version_range),
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };
        let available: Arc<[ConcreteVersion]> = Arc::from(vec![
            ConcreteVersion::new("6.5.1"),
            ConcreteVersion::new("6.5.0"),
        ]);
        let flagged: Arc<[(ConcreteVersion, RemovalStatus)]> = Arc::from(vec![(
            ConcreteVersion::new("6.5.0"),
            RemovalStatus::AdvisoryDeprecated,
        )]);
        let cached = HashMap::from([(
            NormalizedName::for_test("monolog/monolog"),
            PackageVersions::new(ConcreteVersion::new("6.5.1"), available).with_yanked(flagged),
        )]);

        let registry = cached_package_versions(&cached, &dep, &ComposerFormatter);
        assert!(registry.is_some(), "the shared lookup is case-insensitive");
        let planned = plan_vulnerability_fix(
            &dep,
            version_range,
            "6.0.0",
            &vuln_fix_dv_verified("6.5.0", "6.5.1"),
            FixTargetContext::default().with_registry(registry),
            &ComposerFormatter,
        )
        .expect("the steered target is verified and plans an edit");
        assert_eq!(planned.edit.new_text, "6.5.1");
    }

    /// Like [`vuln_fix_dv`], but the verified target differs from the advisory's fixed version.
    fn vuln_fix_dv_verified(
        fixed_version: &str,
        verified_target: &str,
    ) -> deps_core::osv::DependencyVulnerabilities {
        vuln_fix_dv(fixed_version).with_fix_target_status(
            deps_core::osv::UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new(verified_target),
            },
        )
    }

    // --- #205 package-level deprecation ---

    #[test]
    fn test_deprecated_message_and_label_reuse_abandoned_wording() {
        let f = ComposerFormatter;
        assert_eq!(f.deprecated_message(), "This package is abandoned");
        assert_eq!(f.deprecated_label(), "*(abandoned)*");
    }

    #[test]
    fn test_supports_package_rename_true() {
        assert!(ComposerFormatter.supports_package_rename());
    }

    /// W1: the discoverability override must reject a degenerate (zero-width) name
    /// range — `find_positions` (`parser.rs`) falls back to `Range::default()`
    /// (`(0,0)-(0,0)`) on a name-locator miss, and `position_in_range` is inclusive on
    /// both ends, so an unguarded widen would make that sentinel selectable by a cursor
    /// resting on the file's opening `{`, reopening the C2 `Range::default()` hazard.
    #[test]
    fn test_is_position_on_dependency_rejects_zero_width_name_range() {
        let dep = ComposerDependency {
            name: "vendor/package".into(),
            name_range: Range::default(),
            version_req: Some("^1.0".into()),
            version_range: Some(Range::new(
                DomainPosition::new(1, 20),
                DomainPosition::new(1, 25),
            )),
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };

        let f = ComposerFormatter;
        assert!(
            !f.is_position_on_dependency(&dep, DomainPosition::new(0, 0)),
            "a degenerate name_range must never be selectable, even at its own (0,0) span"
        );
        // The version range still works normally.
        assert!(f.is_position_on_dependency(&dep, DomainPosition::new(1, 22)));
    }

    /// The override still widens discoverability for a real (non-degenerate) name
    /// range — the whole point of overriding the shared default.
    #[test]
    fn test_is_position_on_dependency_accepts_real_name_range() {
        let dep = ComposerDependency {
            name: "vendor/package".into(),
            name_range: Range::new(DomainPosition::new(1, 4), DomainPosition::new(1, 20)),
            version_req: Some("^1.0".into()),
            version_range: Some(Range::new(
                DomainPosition::new(1, 23),
                DomainPosition::new(1, 28),
            )),
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };

        let f = ComposerFormatter;
        assert!(f.is_position_on_dependency(&dep, DomainPosition::new(1, 10)));
    }

    /// T1 (D7(a)/C2): a Composer manifest with a legal escaped-solidus `"vendor\/package"`
    /// key must never offer a "Replace with X" rename action, rather than emitting a
    /// corrupting edit.
    ///
    /// #613: positions now come directly from the jsonc-parser AST, which correctly
    /// locates the escaped-solidus key's real span — unlike the pre-#613 literal-text
    /// search for the serde-unescaped `"vendor/package"`, which never matched it and left
    /// both `name_range` and `version_range` at their sentinel defaults. The *no rename
    /// action* guarantee no longer depends on that miss: it now holds because
    /// `build_replacement_action` slices `name_range` back out of `content` and compares
    /// it against the dependency's *unescaped* semantic name — the raw literal slice
    /// (`vendor\/package`, escape included) never textually equals the unescaped name
    /// (`vendor/package`), so the rename action is still correctly withheld.
    ///
    /// Exercised two ways: end to end through the real parser (today's actual behavior),
    /// and directly against `name_literal_guard`-shaped input (`version_range: Some(..)`,
    /// `name_range: Range::default()`) so the test still catches a regression if a future
    /// parser change ever reintroduces a degenerate `name_range`.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_generate_code_actions_escaped_solidus_name_offers_no_rename_action() {
        let json = r#"{"require": {"vendor\/package": "^1.0"}}"#;
        let uri = deps_core::test_util::test_uri("/test/composer.json");
        let parse_result = crate::parser::parse_composer_json(json, &uri).unwrap();
        assert_eq!(parse_result.dependencies.len(), 1);
        let dep = &parse_result.dependencies[0];
        assert_ne!(
            dep.name_range,
            Range::default(),
            "AST-derived positions must locate the escaped-solidus key's real span"
        );
        assert!(
            dep.version_range.is_some(),
            "AST-derived positions must find the version literal too, decoupled from the \
             name lookup"
        );

        let outcomes = deps_core::lsp_helpers::DependencyOutcomes::new().with_deprecation(
            deps_core::NormalizedName::for_test("vendor/package"),
            deps_core::Deprecation {
                reason: None,
                replacement: deps_core::ReplacementName::parse("other/package"),
            },
        );
        let cached = HashMap::new();
        let resolved = HashMap::new();
        let versions = deps_core::VersionData::new(&cached, &resolved).with_outcomes(&outcomes);

        let actions = deps_core::lsp_helpers::generate_code_actions(
            &parse_result,
            Position::new(0, 0),
            &uri,
            versions,
            deps_core::FreshnessSettings::Disabled,
            json,
            &NoNetworkRegistry,
            &ComposerFormatter,
        )
        .await;
        assert!(
            actions.iter().all(|a| !a.title.starts_with("Replace with")),
            "no rename action may be offered when the raw literal span (with its escape) \
             does not match the unescaped semantic name: {actions:?}"
        );

        // Direct regression guard for the guard mechanism itself (not just today's
        // incidental version_range coupling): a hand-built dependency with a valid
        // version_range but a degenerate name_range must still be rejected.
        let corrupted_dep = ComposerDependency {
            name: "vendor/package".into(),
            name_range: Range::default(),
            version_req: Some("^1.0".into()),
            version_range: Some(Range::new(
                DomainPosition::new(0, 33),
                DomainPosition::new(0, 37),
            )),
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };
        let corrupted_result = crate::parser::ComposerParseResult {
            dependencies: vec![corrupted_dep],
            uri: uri.clone(),
            minimum_stability: crate::parser::MinimumStability::Absent,
            dependency_truncation: None,
            invalid_declarations: Vec::new(),
        };
        let actions = deps_core::lsp_helpers::generate_code_actions(
            &corrupted_result,
            Position::new(0, 34),
            &uri,
            versions,
            deps_core::FreshnessSettings::Disabled,
            json,
            &NoNetworkRegistry,
            &ComposerFormatter,
        )
        .await;
        assert!(
            actions.iter().all(|a| !a.title.starts_with("Replace with")),
            "the name-literal guard must reject a degenerate name_range independent of \
             version_range: {actions:?}"
        );
    }

    /// Positive path (D7): a well-formed manifest with a real replacement name offers
    /// the "Replace with X" rename quickfix, targeting `name_range` with `replacement`.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_generate_code_actions_offers_rename_action_for_well_formed_manifest() {
        let json = r#"{"require": {"vendor/package": "^1.0"}}"#;
        let uri = deps_core::test_util::test_uri("/test/composer.json");
        let parse_result = crate::parser::parse_composer_json(json, &uri).unwrap();
        let dep = &parse_result.dependencies[0];
        assert_ne!(dep.name_range, Range::default());
        let version_range = dep.version_range.expect("version_range must be present");

        let outcomes = deps_core::lsp_helpers::DependencyOutcomes::new().with_deprecation(
            deps_core::NormalizedName::for_test("vendor/package"),
            deps_core::Deprecation {
                reason: None,
                replacement: deps_core::ReplacementName::parse("other/package"),
            },
        );
        let cached = HashMap::new();
        let resolved = HashMap::new();
        let versions = deps_core::VersionData::new(&cached, &resolved).with_outcomes(&outcomes);

        let actions = deps_core::lsp_helpers::generate_code_actions(
            &parse_result,
            version_range.start.into(),
            &uri,
            versions,
            deps_core::FreshnessSettings::Disabled,
            json,
            &NoNetworkRegistry,
            &ComposerFormatter,
        )
        .await;

        let ls_uri = deps_core::to_ls_uri(&uri);
        let rename = actions
            .iter()
            .find(|a| a.title == "Replace with other/package")
            .unwrap_or_else(|| panic!("expected a rename action, got: {actions:?}"));
        let edits = rename
            .edit
            .as_ref()
            .and_then(|e| e.changes.as_ref())
            .and_then(|c| c.get(&ls_uri))
            .expect("rename action must carry a WorkspaceEdit for this URI");
        assert_eq!(edits.len(), 1);
        assert_eq!(edits[0].range, dep.name_range.into());
        assert_eq!(edits[0].new_text, "other/package");
    }

    /// No-op [`deps_core::Registry`] so #205 code-action tests never hit the network —
    /// `generate_code_actions` calls `registry.get_versions` unconditionally after the
    /// registry-independent fix/rename actions are built.
    #[cfg(feature = "lsp-responses")]
    struct NoNetworkRegistry;

    #[cfg(feature = "lsp-responses")]
    impl deps_core::Registry for NoNetworkRegistry {
        fn get_versions<'a>(
            &'a self,
            _name: &'a PackageName,
        ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn deps_core::Version>>>>
        {
            Box::pin(async move { Ok(vec![]) })
        }

        fn get_latest_matching<'a>(
            &'a self,
            _name: &'a PackageName,
            _req: &'a VersionReq,
            _selection_context: &'a deps_core::SelectionContext,
        ) -> deps_core::ecosystem::BoxFuture<
            'a,
            deps_core::Result<Option<Box<dyn deps_core::Version>>>,
        > {
            Box::pin(async move { Ok(None) })
        }

        fn search_raw<'a>(
            &'a self,
            _query: &'a str,
            _limit: usize,
        ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn deps_core::Metadata>>>>
        {
            Box::pin(async move { Ok(vec![]) })
        }
    }

    /// #1656: a compound caret no longer gets hijacked by the single-caret shortcut.
    #[test]
    fn test_is_requirement_up_to_date_compound_caret_default_path() {
        assert!(ComposerFormatter.is_requirement_up_to_date(
            &VersionReq::new("^3.0 || ^4.0"),
            &ConcreteVersion::new("4.1.0")
        ));
    }

    /// S2 for compound requirements: a floor above `latest` never suggests a downgrade, while
    /// a `latest` past the upper bound is genuinely outdated.
    #[test]
    fn test_is_requirement_up_to_date_compound_caret_floor_above_latest() {
        let up_to_date = |requirement: &str, latest: &str| {
            ComposerFormatter.is_requirement_up_to_date(
                &VersionReq::new(requirement),
                &ConcreteVersion::new(latest),
            )
        };
        for requirement in ["^1.5 <1.9", "^1.5,<1.9", "^1.5 || ^2.0"] {
            assert!(up_to_date(requirement, "1.4.9"), "{requirement:?}");
        }
        assert!(!up_to_date("^1.5 <1.9", "1.9.5"));
    }

    /// #2683: Packagist keeps the published `v`, which a caret requirement must ignore.
    #[test]
    fn test_classify_requirement_status_caret_v_prefixed_latest() {
        let status = |requirement: &str, latest: &str| {
            ComposerFormatter
                .requirement_status(&VersionReq::new(requirement), &ConcreteVersion::new(latest))
        };
        for requirement in ["^8.0", "^v8.0", "^7.0 || ^8.0"] {
            assert_eq!(
                status(requirement, "v8.2.2"),
                RequirementStatus::UpToDate,
                "{requirement}"
            );
        }
        assert_eq!(status("^7.0", "v8.2.2"), RequirementStatus::Outdated);
    }

    #[test]
    fn test_osv_package_name_empty_name_is_skipped() {
        let f = ComposerFormatter;
        let dep = ComposerDependency {
            name: "".into(),
            name_range: Range::new(DomainPosition::new(0, 0), DomainPosition::new(0, 1)),
            version_req: Some("^1.0".into()),
            version_range: None,
            section: ComposerSection::Require,
            source: deps_core::parser::DependencySource::Registry,
            packagist_replacement: None,
        };
        assert_eq!(f.osv_package_name(&dep), None);
    }

    /// #2377: only a `CustomRegistry` dependency whose Packagist replacement is a mirror is
    /// reported; a reclassified (git) dependency keeps the mirror flag but stays silent.
    #[test]
    fn test_non_public_route_requires_custom_registry_and_mirror() {
        let dep = |source, packagist_replacement| ComposerDependency {
            name: "acme/pkg".into(),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            section: ComposerSection::Require,
            source,
            packagist_replacement,
        };
        let custom = || DependencySource::CustomRegistry {
            url: "packagist.org".into(),
        };
        let git = DependencySource::Git {
            url: "https://repo.corp.example/acme/pkg".into(),
            rev: None,
        };
        let f = ComposerFormatter;
        for (dependency, expected) in [
            (
                dep(custom(), Some(PackagistReplacement::Mirror)),
                NonPublicRoute::UnverifiedMirror,
            ),
            (
                dep(custom(), Some(PackagistReplacement::RepositoriesOnly)),
                NonPublicRoute::Private,
            ),
            (dep(custom(), None), NonPublicRoute::Private),
            (
                dep(git, Some(PackagistReplacement::Mirror)),
                NonPublicRoute::Private,
            ),
        ] {
            assert_eq!(f.non_public_route(&dependency), expected);
        }
    }

    #[test]
    fn test_requirement_opts_into_prereleases_stability_flags_and_qualifiers() {
        let opts = |req: &str| {
            ComposerFormatter.requirement_opts_into_prereleases(
                BoundedVersionReq::new(&VersionReq::new(req)).unwrap(),
            )
        };
        for opted in [
            "^2.0@beta",
            "^2.0@dev",
            "^1.0 || ^2.0@RC",
            ">=1.0@alpha <3.0",
            "2.0RC1",
            "^2.0.0-beta1",
            "1.0-beta - 2.0",
            ">=1.0-beta,<2.0",
        ] {
            assert!(opts(opted), "{opted} should opt in");
        }
        for stable in [
            "^2.0",
            "^2.0@stable",
            "<2.0.0-beta1",
            ">=1.0 <2.0",
            "!=2.0RC1",
            "1.0 - 2.0-beta",
            ">=1.0,<2.0-beta",
        ] {
            assert!(!opts(stable), "{stable} should not opt in");
        }
    }

    fn composer_update(current: &str, picked: &str) -> String {
        ComposerFormatter.format_version_replacing(
            &ConcreteVersion::new(picked),
            recognised(&ComposerFormatter, current),
        )
    }

    fn composer_floor(current: &str, picked: &str) -> String {
        ComposerFormatter.format_version_replacing_floor_for(
            &placeholder_probe_dependency(),
            &ConcreteVersion::new(picked),
            recognised(&ComposerFormatter, current),
        )
    }

    /// Spec 098 SC-009..SC-019 and the section 6 edge cases (#1933).
    #[test]
    fn test_update_keeps_operator_precision_and_stability_flag_1933() {
        for (current, picked, expected) in [
            ("^2.0", "3.12.1", "^3.12"),
            ("~6.0", "8.3.1", "~8.3"),
            ("~6.0.1", "8.3.1", "~8.3.1"),
            ("~1.2.3.4", "1.3.0.1", "~1.3.0.1"),
            ("^5.0@beta", "8.1.11", "^8.1@beta"),
            ("^5.0 @beta", "8.1.11", "^8.1 @beta"),
            ("^8.0@dev", "13.40.0", "^13.40@dev"),
            ("^2.0", "3.0.0-beta1", "^3.0.0-beta1"),
            ("^0.3", "0.5.2", "^0.5"),
            ("~1.2.3", "2.0", "~2.0.0"),
            ("^2.0.1", "3.2", "^3.2.0"),
            ("^0.0.3", "0.0.9", "^0.0.9"),
            ("^0.0", "0.0.9", "^0.0"),
            ("^0", "0.0.9", "^0"),
            ("^v2.0", "v3.12.1", "^v3.12"),
            ("^2.0", "v3.12.1", "^3.12"),
            ("^2.0 || ^3.0", "4.1.0", "4.1.0"),
            ("3.28.0", "4.0.0", "4.0.0"),
            ("v3.28.0", "4.0.0", "v4.0.0"),
            ("1.0@beta", "4.0.0", "4.0.0@beta"),
            (">=2.0", "3.1.0", ">=3.1.0"),
            (">= 2.0", "3.1.0", ">= 3.1.0"),
            (">2.0", "3.1.0", ">=3.1.0"),
            ("<3.0", "2.9.0", "2.9.0"),
            ("^2.0, >=2.1", "2.9.0", "^2.9"),
            ("^2.0 >=2.1", "2.9.0", "2.9.0"),
            (">=1.0 <2.0", "2.1.0", "2.1.0"),
            ("2.*", "3.2.1", "3.*"),
            ("2.0.*", "3.2.1", "3.2.*"),
            ("2.x", "3.2.1", "3.x"),
            ("2.0.X", "3.2.1", "3.2.X"),
            ("2.*@beta", "3.2.1", "3.*@beta"),
            ("v2.*", "v3.2.1", "v3.*"),
            ("2.*", "3.0.0-beta1", "3.0.0-beta1"),
            ("*", "3.2.1", "3.2.1"),
        ] {
            assert_eq!(
                composer_update(current, picked),
                expected,
                "{current} -> {picked}"
            );
        }
        for current in ["2.x-dev", "^", "^é"] {
            assert!(
                ComposerFormatter.recognise_requirement(current).is_none(),
                "{current}"
            );
        }
    }

    #[test]
    fn test_floor_target_writes_full_version_and_keeps_flag_1933() {
        assert_eq!(composer_floor("^2.0", "2.9.1"), "^2.9.1");
        assert_eq!(composer_floor("~6.0@beta", "6.9.1"), "~6.9.1@beta");
    }

    #[test]
    fn test_floor_target_replaces_wildcard_with_bare_pin_1950() {
        assert_eq!(composer_floor("2.*", "2.9.1"), "2.9.1");
        assert_eq!(composer_floor("2.0.x", "2.9.1"), "2.9.1");
    }

    #[test]
    fn test_exact_pin_keeps_stability_flag_and_v_style_1933() {
        let pin = |current: &str, picked: &str| {
            ComposerFormatter.format_version_exact_pin_replacing(
                &ConcreteVersion::new(picked),
                recognised(&ComposerFormatter, current),
            )
        };
        assert_eq!(pin("^2.0@beta", "2.9.1").as_deref(), Some("2.9.1@beta"));
        assert_eq!(pin("^v2.0", "2.9.1").as_deref(), Some("v2.9.1"));
        assert_eq!(pin("^2.0", "2.9.1").as_deref(), Some("2.9.1"));
    }

    /// Spec 098 Q9: branch and alias constraints never reach an update edit, so
    /// the renderer is never asked about them; the requirement gate still rejects them as
    /// non-version text.
    #[test]
    fn test_branch_constraints_are_not_range_rewritten_1933() {
        for current in ["dev-main", "1.0.x-dev", "dev-main as 1.0.x-dev"] {
            assert!(
                ComposerFormatter.recognise_requirement(current).is_none(),
                "{current}"
            );
        }
    }

    fn bounded(requirement: &str, check: impl FnOnce(BoundedVersionReq<'_>)) {
        let requirement = deps_core::VersionReq::new(requirement);
        check(BoundedVersionReq::new(&requirement).unwrap());
    }

    #[test]
    fn double_equals_diamond_and_reference_are_matched() {
        for (requirement, version, expected) in [
            ("==1.0.0", "1.0.0", true),
            ("== v3.0.2", "3.0.2", true),
            ("==1.0.0", "1.0.1", false),
            ("<>1.0.0", "1.0.0", false),
            ("<> 1.0.0", "1.0.1", true),
            ("4.0.0#abcdef", "v4.0.0", true),
            ("^4.0#abcdef || ^5.0", "5.1.0", true),
            ("7.4.0.0", "7.4.0", true),
            ("7.4.0.0", "7.4.1", false),
        ] {
            assert_eq!(
                ComposerFormatter.version_satisfies_requirement(
                    &ConcreteVersion::new(version),
                    &deps_core::VersionReq::new(requirement),
                ),
                expected,
                "{requirement} vs {version}"
            );
        }
    }

    #[test]
    fn dev_branches_and_unknown_operators_are_placeholders() {
        for requirement in [
            "dev-main",
            "2.5.x-dev",
            "dev-main#abc123",
            "3.x-dev",
            "^2.0 || dev-main",
            "~>1.0",
            "=>1.0",
        ] {
            bounded(requirement, |r| {
                assert!(
                    ComposerFormatter.bounded_requirement_is_placeholder(r),
                    "{requirement}"
                );
                assert_eq!(
                    ComposerFormatter
                        .classify_requirement_status(r, &ConcreteVersion::new("9.0.0")),
                    RequirementStatus::Unresolved,
                    "{requirement}"
                );
            });
        }
        for requirement in [
            "7.4.0@dev",
            ">=1.0-dev",
            "<>1.0.0",
            "^1.0 | ~2.0",
            "1.0 - 2.0",
        ] {
            bounded(requirement, |r| {
                assert!(
                    !ComposerFormatter.bounded_requirement_is_placeholder(r),
                    "{requirement}"
                );
            });
        }
    }

    #[test]
    fn outdated_inline_alias_is_reported_but_never_written() {
        let mut dep = placeholder_probe_dependency();
        dep.version_req = Some("6.0.0 as 7.0.0".into());
        assert_eq!(
            dep.rewrite_restriction(),
            Some(deps_core::RewriteRestriction::InlineAlias)
        );
        assert_eq!(
            deps_core::edit::plan_verified_fix(
                &dep,
                Range::default(),
                "6.0.0 as 7.0.0",
                "7.4.5",
                &ComposerFormatter,
            )
            .unwrap_err(),
            deps_core::edit::VulnFixSkip::InlineAlias
        );
    }

    #[test]
    fn dev_bounds_of_ranges_are_not_branches() {
        for requirement in [
            ">= 1.0-dev < 2.0",
            ">= 1.0-dev, < 2.0",
            "< 2.0-dev",
            "1.0 - 2.0-dev",
            "1.0-dev - 2.0",
        ] {
            bounded(requirement, |r| {
                assert_eq!(
                    ComposerFormatter
                        .classify_requirement_status(r, &ConcreteVersion::new("9.0.0")),
                    RequirementStatus::Outdated,
                    "{requirement}"
                );
            });
        }
        for requirement in ["== dev-main", "1.0 - 2.0 || 3.x-dev"] {
            assert!(requirement_names_dev_branch(requirement), "{requirement}");
        }
    }

    #[track_caller]
    fn assert_admits(cases: &[(&str, &str, bool)]) {
        for &(requirement, version, expected) in cases {
            assert_eq!(
                ComposerFormatter.version_satisfies_requirement(
                    &ConcreteVersion::new(version),
                    &VersionReq::new(requirement),
                ),
                expected,
                "{requirement:?} vs {version:?}"
            );
        }
    }

    #[test]
    fn lt_and_ge_compare_with_the_dev_form_of_a_stable_bound_2694() {
        assert_admits(&[
            ("<2.0", "2.0.0-beta", false),
            (">=1.0 <2.0", "2.0.0-beta", false),
            (">=2.0", "2.0.0-beta", true),
            (">=2.0", "2.0.0-dev", true),
            ("<2.0", "1.9.9", true),
            ("<2.0-beta", "2.0.0-alpha", true),
            ("<2.0-stable", "2.0.0-beta", true),
            (">=2.0-RC1", "2.0.0-beta", false),
            ("<2.0+build", "2.0.0-beta", false),
            (">2.0", "2.0.0-beta", false),
            ("<=2.0", "2.0.0-beta", true),
            ("1.0 - 2.0", "1.0.0-beta", true),
            ("1.0.0-RC1 - 2.0", "1.0.0-beta", false),
        ]);
        assert!(composer_explicitly_excludes("2.0.0-beta", "<2.0 || >=3.0"));
    }

    #[test]
    fn tilde_compares_numeric_segments_without_the_suffix_2700() {
        assert_admits(&[
            ("~1.2.3.4", "1.2.3.1", false),
            ("~1.2.3.4", "1.2.3.5", true),
            ("~1.2.3.4", "1.2.4", false),
            ("~1.2.3", "1.2.4-beta", true),
            ("~1.2.3", "01.2.3", true),
            ("~1.0.0", "1", true),
            ("~1.2.3", "1.3.0-beta", false),
            ("~1.2.3-beta", "1.2.3-beta", true),
            ("~1.2.3-beta", "1.2.3-alpha", false),
            ("~1.2", "1.2.0-beta", true),
            ("~1.2", "2.0.0-beta", false),
            ("~1", "1.0.0-beta", true),
            ("~1.2.*", "1.2.5", true),
            ("~1.abc", "1.0.0", false),
        ]);
    }

    #[test]
    fn bare_partial_is_exact_and_wildcard_is_a_range_2704() {
        assert_admits(&[
            ("1.2", "1.2.0", true),
            ("1.2", "1.2.0.0", true),
            ("1.2", "v1.2.0", true),
            ("1.2", "1.2.5", false),
            ("1.2", "1.2.0-beta", false),
            ("1", "1.2.3", false),
            ("1.2.*", "1.2", true),
            ("1.2.*", "1.2.0-beta", true),
            ("1.2.*", "1.2.9", true),
            ("1.2.*", "1.3.0-dev", false),
            ("1.2.*", "1.1.9", false),
            ("0.*", "0.9.0", true),
            ("dev-master", "dev-master", true),
            ("abc", "0.0.0", false),
        ]);
        assert!(composer_explicitly_excludes("1.5.0", "1.0.0 || 2.0.0"));
    }

    #[test]
    fn stability_flags_are_stripped_per_or_branch_2708() {
        for requirement in ["^1.0 || @dev", "@dev || ^1.0"] {
            assert_admits(&[(requirement, "1.5.0", true), (requirement, "3.0.0", true)]);
            assert!(
                ComposerFormatter
                    .recognise_requirement(requirement)
                    .is_some(),
                "{requirement}"
            );
            assert_eq!(
                ComposerFormatter.requirement_status(
                    &VersionReq::new(requirement),
                    &ConcreteVersion::new("1.5.0")
                ),
                RequirementStatus::UpToDate,
                "{requirement}"
            );
        }
        assert_admits(&[("v1.0@beta || v2.0@RC", "2.0.0", true)]);
        assert!(!composer_explicitly_excludes("1.5.0", "<1.0 || @dev"));
        assert!(composer_explicitly_excludes(
            "1.5.0",
            "<1.0@beta || >=2.0@beta"
        ));
    }

    #[test]
    fn stability_flag_on_a_caret_does_not_change_the_up_to_date_verdict_2684() {
        for (requirement, latest, expected) in [
            ("^8@beta", "v8.2.2", RequirementStatus::UpToDate),
            ("^1@beta", "3.14.0", RequirementStatus::Outdated),
            ("^0.2@beta", "0.5.0", RequirementStatus::Outdated),
            ("^0.2@beta", "0.2.9", RequirementStatus::UpToDate),
            ("^1.5@beta", "1.4.9", RequirementStatus::UpToDate),
            ("^7@beta || ^8@beta", "v8.2.2", RequirementStatus::UpToDate),
            ("^5@beta || ^6@beta", "v8.2.2", RequirementStatus::Outdated),
        ] {
            assert_eq!(
                ComposerFormatter.requirement_status(
                    &VersionReq::new(requirement),
                    &ConcreteVersion::new(latest)
                ),
                expected,
                "{requirement} vs {latest}"
            );
        }
    }

    #[test]
    fn bare_partial_pin_resolves_to_the_installed_release_2704() {
        for (requirement, expected) in [("1.2", "1.2.0"), ("2", "2.0.0"), ("v1.2@stable", "1.2.0")]
        {
            let mut dep = placeholder_probe_dependency();
            dep.version_req = Some(requirement.into());
            assert_eq!(
                ComposerFormatter.resolved_pin_version(&dep),
                PinResolution::Resolved {
                    pin: ResolvedPin::most_specific(ConcreteVersion::from(expected)),
                    sibling_coverage: ListCoverage::Complete,
                },
                "{requirement}"
            );
        }
    }

    #[test]
    fn comparator_stability_flag_qualifies_the_bound_2694() {
        assert_admits(&[
            ("<2.0@beta", "2.0.0-alpha", true),
            (">=1.0 <2.0@beta", "2.0.0-alpha", true),
            ("<2.0@beta >=1.0", "2.0.0-alpha", true),
            // A spaced flag is dropped, so this is `<2.0` (#2716).
            ("< 2.0@beta", "2.0.0-alpha", false),
            (">=2.0@beta", "2.0.0-alpha", false),
            (">=2.0@beta", "2.0.0-dev", false),
            (">=2.0@beta", "2.0.0-beta", true),
            (">=2.0@RC", "2.0.0-beta", false),
            (">2.0@beta", "2.0.0", true),
            (">2.0@beta", "2.0.0-RC1", true),
            ("<=2.0@beta", "2.0.0", false),
            ("<=2.0@beta", "2.0.0-beta", true),
            ("!=2.0@beta", "2.0.0", true),
            ("!=2.0@beta", "2.0.0-beta", false),
            ("<2.0-stable@beta", "2.0.0-alpha", true),
            ("<2.0-alpha@RC", "2.0.0-alpha", false),
            (">=2.0@stable", "2.0.0-beta", true),
            ("=2.0@beta", "2.0.0", true),
            ("1.0 - 2.0@beta", "2.0.5", true),
            ("1.0 - 2.0 <1.5@beta", "1.5.0-alpha", true),
            ("^2.0@beta", "2.0.0-alpha", true),
            ("*@beta", "2.0.0", true),
        ]);
        assert!(composer_explicitly_excludes(
            "2.0.0-beta",
            "!=2.0@beta || >=3.0"
        ));
        for (requirement, latest, expected) in [
            ("<2.0@beta", "2.0.0-alpha", RequirementStatus::UpToDate),
            ("< 2.0@beta", "1.9.0", RequirementStatus::UpToDate),
            (">=2.0@beta", "2.0.0-alpha", RequirementStatus::Outdated),
        ] {
            assert_eq!(
                ComposerFormatter.requirement_status(
                    &VersionReq::new(requirement),
                    &ConcreteVersion::new(latest)
                ),
                expected,
                "{requirement} vs {latest}"
            );
        }
    }

    /// A flag or `#<reference>` on one term of a branch must not drop the branch from the gap
    /// check.
    #[test]
    fn decorated_wildcard_branch_stays_in_the_or_gap_check_2708() {
        for requirement in ["1.*@beta || 3.*", "1.*#abc || 3.*"] {
            assert!(
                composer_explicitly_excludes("2.5.0", requirement),
                "{requirement}"
            );
        }
    }

    #[test]
    fn numberless_patch_is_above_the_stable_release_2704() {
        assert_admits(&[
            ("1.0.0", "1.0.0-patch", false),
            ("=1.0.0", "1.0.0-patch", false),
            ("1.0.0-patch", "1.0.0-patch", true),
            ("1.0.0-p", "1.0.0-patch", true),
            (">1.0.0", "1.0.0-patch", true),
            ("<=1.0.0", "1.0.0-pl", false),
            ("<1.0.1", "1.0.0-patch", true),
        ]);
        assert!(!is_same_release("1.0.0-patch", "1.0.0"));
    }

    #[test]
    fn numeric_ranges_do_not_admit_a_named_branch_2704() {
        assert_admits(&[
            ("0.*", "dev-master", false),
            ("^0", "dev-master", false),
            ("~0", "dev-master", false),
            ("*", "dev-master", true),
            ("2.*", "2.x-dev", true),
        ]);
    }

    /// `composer/semver` puts the lower bound of `~2.0.x-dev` on the branch itself
    /// (`2.0.9999999.9999999-dev`), above every `2.0.N` release.
    #[test]
    fn tilde_on_a_numeric_branch_admits_no_release_2700() {
        assert_admits(&[
            ("~2.0.x-dev", "2.0.5", false),
            ("~2.0.x-dev", "2.1.0", false),
        ]);
    }

    #[test]
    fn suffixed_requirement_never_reaches_the_in_use_version_verbatim_2704() {
        for (requirement, expected) in [
            ("7.4.0.1#abc", Some("7.4.0.1")),
            ("7.4.0.1@stable", Some("7.4.0.1")),
            ("=1.7.7.8@stable", Some("1.7.7.8")),
            ("7.4.0.1-beta@stable", None),
            ("1.2dev", None),
            ("1.2#abc", Some("1.2.0")),
            ("1.2.3@stable", Some("1.2.3")),
            ("7.4.0.1", Some("7.4.0.1")),
        ] {
            let mut dep = placeholder_probe_dependency();
            dep.version_req = Some(requirement.into());
            let in_use = deps_core::lsp_helpers::resolve_in_use_version(
                &dep,
                &deps_core::PackageKey::new(dep.name(), &ComposerFormatter),
                &HashMap::new(),
                None,
                &ComposerFormatter,
                EcosystemId::Composer,
            );
            assert_eq!(
                in_use.as_ref().map(ConcreteVersion::as_str),
                expected,
                "{requirement}"
            );
        }
    }

    #[test]
    fn inline_alias_is_compared_by_its_installed_side() {
        bounded("6.0.0 as 7.0.0", |r| {
            assert!(ComposerFormatter.bounded_requirement_is_placeholder(r));
            assert_eq!(
                ComposerFormatter.classify_requirement_status(r, &ConcreteVersion::new("7.0.0")),
                RequirementStatus::Outdated
            );
        });
        bounded("dev-main as 1.0.0", |r| {
            assert_eq!(
                ComposerFormatter.classify_requirement_status(r, &ConcreteVersion::new("2.0.0")),
                RequirementStatus::Unresolved
            );
        });
    }

    /// #2643: a reference is comparable yet unrecognised, so it gets no verdict.
    #[test]
    fn unrecognised_requirement_is_unresolved_not_outdated() {
        bounded("1.0#abc123", |r| {
            assert!(!ComposerFormatter.bounded_requirement_is_placeholder(r));
            assert!(!ComposerFormatter.recognises_bounded_requirement(r));
            assert_eq!(
                ComposerFormatter.classify_requirement_status(r, &ConcreteVersion::new("9.0.0")),
                RequirementStatus::Unresolved
            );
        });
    }

    #[test]
    fn exact_version_strips_composer_decorations() {
        for (requirement, expected) in [
            ("6.0.0 as 7.0.0", Some("6.0.0")),
            ("7.4.0@stable", Some("7.4.0")),
            ("7.4.0@dev", Some("7.4.0")),
            ("7.4.0.0", Some("7.4.0")),
            ("v7.4.0#abc", Some("7.4.0")),
            ("== 7.4.0", Some("7.4.0")),
            ("^7.4.0@stable", None),
            ("7.4@stable", Some("7.4.0")),
            ("1.2", Some("1.2.0")),
            ("v2", Some("2.0.0")),
            ("==1.2", Some("1.2.0")),
            ("1.2-beta1", Some("1.2.0-beta1")),
            ("1.2.*", None),
            ("^1.2", None),
            ("7.4.0.1", Some("7.4.0.1")),
            ("=1.7.7.8@stable", Some("1.7.7.8")),
            ("1.7.7.8#abc", Some("1.7.7.8")),
            ("7.4.0.1-beta", None),
            ("dev-main as 1.0.0", None),
            ("^6.0 as 7.0.0", None),
        ] {
            assert_eq!(
                composer_exact_version(requirement).as_deref(),
                expected,
                "{requirement}"
            );
        }
    }

    #[test]
    fn huge_components_are_not_read_as_zero_2710() {
        assert_admits(&[
            (">=18446744073709551616.0", "1.0", false),
            (">18446744073709551616.0", "1.0", false),
            ("<18446744073709551616.0", "1.0", true),
            ("18446744073709551616.0", "0", false),
            ("=18446744073709551616", "0.0.0", false),
            ("~18446744073709551616.0", "18446744073709551616.5", true),
            ("~18446744073709551616.0", "1.0", false),
            ("18446744073709551616.*", "18446744073709551616.9", true),
            ("1.0 - 18446744073709551616.0", "2.0", true),
            (">=1.0", "18446744073709551616.0", true),
            ("<1.0", "18446744073709551616.0", false),
            (">=1.0.0-beta18446744073709551616", "1.0.0-beta1", false),
        ]);
    }

    #[test]
    fn comparators_compare_a_named_branch_by_name_only_2714() {
        assert_admits(&[
            ("<2.0", "dev-master", false),
            ("<=2.0", "dev-master", false),
            (">=0", "dev-master", false),
            (">0", "dev-master", false),
            ("0 - 1.0", "dev-master", false),
            ("=1.0", "dev-master", false),
            ("!=1.0", "dev-master", true),
            ("!=dev-master", "dev-master", false),
            ("!=dev-master", "dev-main", true),
            ("=dev-master", "dev-master", true),
            (">=dev-master", "dev-master", false),
            ("<dev-master", "1.0", false),
        ]);
        assert!(composer_explicitly_excludes("dev-master", "!=dev-master"));
        assert!(!composer_explicitly_excludes("dev-master", "<1.0 || >=2.0"));
    }

    #[test]
    fn comparators_read_a_numeric_branch_at_the_top_of_its_series_2714() {
        assert_admits(&[
            (">1.2.0", "1.2.x-dev", true),
            ("!=1.2.0", "1.2.x-dev", true),
            ("<=1.2.3", "1.2.x-dev", false),
            ("<1.3", "1.2.x-dev", true),
            (">=1.3", "1.2.x-dev", false),
            ("1.2.x-dev", "1.2.x-dev", true),
            ("!=1.2.x-dev", "1.2.x-dev", false),
            (">=1.2.x-dev", "1.2.99", false),
        ]);
    }

    #[test]
    fn tilde_and_caret_handle_numeric_branches_2715() {
        assert_admits(&[
            ("~2.0.x-dev", "2.0.x-dev", true),
            ("~2.0.x-dev", "2.1.x-dev", false),
            ("~2.x-dev", "2.x-dev", true),
            ("^2.0.x-dev", "2.0.x-dev", true),
            ("^2.0.x-dev", "2.1.0", true),
            ("^2.0.x-dev", "2.0.0", false),
            ("^0.0.x-dev", "0.0.x-dev", true),
            ("^0.0.x-dev", "0.1.0", false),
            ("~1.2.3-beta", "1.2.x-dev", true),
            ("^1.2.3", "1.2.x-dev", true),
            ("^1.2.3", "2.x-dev", false),
        ]);
    }

    #[test]
    fn rare_shapes_follow_composer_2716() {
        assert_admits(&[
            ("^1.2.3+b", "1.2.3-beta", false),
            ("^1.2.3+b", "1.2.3", true),
            ("~1.2.3+b", "1.2.3-beta", false),
            ("~1.2.3+b", "1.2.3", true),
            (">=1.2.3+b", "1.2.3-beta", true),
            ("<=1.0.0-patch1@beta", "1.0.0-patch1", false),
            ("<=1.0.0-patch1@beta", "1.0.0-patch1-beta", true),
            ("<=1.0.0-patch1@beta", "1.0.0", true),
            (">= 2.0@beta", "2.0.0-alpha", true),
            (">= 2.0@beta", "2.0.0-dev", true),
            ("<= 2.0@beta", "2.0.0", true),
            (">= 1.0, < 2.0@beta", "2.0.0-alpha", false),
            ("< 2.0@beta || >= 3.0", "2.0.0-alpha", false),
        ]);
        assert!(!is_same_release("1.0.0-beta1-dev", "1.0.0-beta1"));
        assert!(is_same_release("1.0.0-beta1-dev", "1.0.0-b1.dev"));
    }

    #[test]
    fn union_does_not_exclude_what_it_admits_2705() {
        assert_admits(&[("!=1.5.0 || >=1.0.0", "1.5.0", true)]);
        assert!(!composer_explicitly_excludes("1.5.0", "!=1.5.0 || >=1.0.0"));
        assert!(composer_explicitly_excludes("1.5.0", "!=1.5.0 || >=2.0.0"));
    }
}
