use std::collections::HashMap;
use std::sync::Arc;

use futures::stream::{self, StreamExt};

use super::exemption::ExemptionCheck;
use super::formatter::pinned_ahead_of_latest;
use crate::deps_dev::DepsDevScope;
use crate::diagnostic::{
    CodeDescription, Diagnostic, DiagnosticKind, RelatedInformation, Severity,
};
use crate::ecosystem::declares_checked_version;
use crate::licenses::{
    ViolationReason, evaluate as evaluate_license_policy, resolve_license_entries,
};
use crate::native_cooldown::NativeGate;
use crate::osv::{OsvId, ScanOutcome, SkipReason, UpgradeStatus, diagnostic_severity_for};
use crate::position::{Position, Range};
use crate::redact::{RedactedUrl, redact_declaration_key, sanitize_invisible};
use crate::{
    BlockedRegistryOccurrence, ConcreteVersion, Dependency, Deprecation, DepsDevClient,
    EcosystemId, FetchCompleteness, FetchFailure, InvalidDeclarationReason, NormalizedName,
    PackageKey, PackageName, ParseResult, PublishTime, Quarantine, RegistryOccurrence,
    RejectedRegistryOccurrence, RemovalStatus, TypedParseResult, TyposquatSignal, VersionReq,
    format_relative_age,
};

use super::{
    CooldownBlocker, CooldownDisposition, DeclarationView, DependencyFormatter, DependencyGate,
    DiagnosticMessages, EcosystemFormatter, HeldOutcome, LatestVerdict, LookupMiss,
    NewerVersionFinding, NewestEligible, PackageVersions, RecognisedRequirement,
    RequirementMatcher, RequirementStatus, SuppressedKinds, VersionData, cooldown_disposition,
    judge_held_latest, resolve_scan_outcome, version_range_is_synthetic_empty,
};

/// Stable [`Diagnostic::code`] set on the unsatisfiable-requirement diagnostic.
///
/// Set by `generate_diagnostics_from_cache`, so `build_unsatisfiable_fix_action`'s
/// stashed `CodeAction::data` can name it and the `deps-lsp` handler's diagnostic-binding
/// step can match on it — the same mechanism `build_vulnerability_fix_action` uses with an
/// advisory id, generalized to a constant since this diagnostic has no per-instance
/// identifier.
pub const UNSATISFIABLE_DIAGNOSTIC_CODE: &str = "unsatisfiable-requirement";

/// Stable [`Diagnostic::code`] set on the license-policy-violation diagnostic (issue #661,
/// spec 010 Phase 2). See `apply_license_policy_rule`.
pub const LICENSE_POLICY_VIOLATION_DIAGNOSTIC_CODE: &str = "license-policy-violation";

/// Stable [`Diagnostic::code`] set on the typosquat-suspect diagnostic (issue #1437, spec
/// 071). See `apply_typosquat_rule`.
pub const TYPOSQUAT_DIAGNOSTIC_CODE: &str = "typosquat-suspect";

/// Shared upper bound on an attacker-controlled fragment interpolated into a diagnostic
/// or hover message before truncation (issue #1278).
///
/// Counted in Unicode scalar values, not bytes. Nine call sites across `deps-core` and
/// three ecosystem crates (`deps-github-actions`,
/// `deps-gitlab-ci`, `deps-npm`) each independently declared their own `= 128` constant for
/// this exact concern — most critically, `deps-github-actions` and `deps-gitlab-ci` each
/// declared a byte-for-byte identical `MAX_MUTABLE_REF_PIN_MESSAGE_VALUE_CHARS`, free to
/// drift apart since neither referenced the other. This is the single source of truth all of
/// them now share: `deps-core`'s own blocked-registry/license-policy/license-id sinks, and
/// the three ecosystem crates' mutable-ref-pin / pnpm-catalog sinks (see each call site's own
/// doc for why 128 is the right bound for *its* attacker-controlled value — this constant
/// only centralizes the number, not the reasoning, which differs per sink).
///
/// `MAX_DIAGNOSTIC_PROSE_CHARS`, `MAX_DIAGNOSTIC_NAME_CHARS`, and
/// `MAX_VERSION_DIAGNOSTIC_CHARS` are deliberately *not* folded into this constant despite
/// also equaling 128: each already has exactly one canonical declaration reused by name
/// across several call sites (not independent duplicates), and each name documents a
/// distinct semantic category (free-form prose vs. an identifier vs. a version string) that
/// a caller reading `MAX_DIAGNOSTIC_NAME_CHARS` at a use site depends on — collapsing them
/// into one generically-named constant would trade that self-documentation for no actual
/// deduplication. They do derive their value from this constant, though, so there is one
/// literal `128` shared by the nine sanitize-and-cap-sweep constants #1278 identified.
/// Other unrelated `= 128` consts elsewhere in the workspace — `licenses::MAX_SPDX_ID_CHARS`
/// and `git_ref::MAX_SHA_PIN_TITLE_NAME_CHARS` — are a different bound class, were never
/// part of #1278's list, and are deliberately left untouched; this constant makes no claim
/// about them.
pub const MAX_DIAGNOSTIC_VALUE_CHARS: usize = 128;

/// Maximum number of sibling occurrences a collapsed blocked-registry diagnostic's
/// `related_information` names individually before folding the rest into one "+N more" entry
/// (#944 S2).
///
/// A config-global declaration (a single blocked npm top-level `registry=`, or one
/// `NuGet.Config` `<add key>` source) can affect *every* dependency in the document — without
/// this cap, `push_collapsed_registry_diagnostics` would build up to
/// [`crate::MAX_DEPENDENCIES_PER_DOCUMENT`] `-` `1` `Location`s (each a cloned `Uri` plus a
/// message) into one diagnostic, republished on every keystroke, for a group whose size alone
/// already says everything the individual entries would ("every other dependency is affected
/// too").
const MAX_BLOCKED_REGISTRY_RELATED_INFO: usize = 9;

/// Maximum character count of a free-text prose value — an OSV advisory's `id`/`summary`, or
/// a registry-reported deprecation `reason` — interpolated into a diagnostic message before
/// it is truncated with an ellipsis marker (#1262, #1263 follow-up). Shared across both sinks
/// rather than one constant per call site: both go through
/// [`sanitize_advisory_text_for_diagnostic`] for the same reason (narrow-filtered free-form
/// prose that can legitimately carry RTL marks/emoji ZWJ), so a single cap keeps their
/// behavior in lockstep instead of letting two near-duplicate constants drift apart.
///
/// Mirrors [`MAX_DIAGNOSTIC_VALUE_CHARS`]'s bound (issue #1278). `advisory.summary` and
/// `deprecation.reason` are both genuinely untrusted, unbounded-length prose — OSV.dev
/// aggregates GHSA/RustSec/PyPA advisory databases plus community submissions, and
/// `summary`/a registry's deprecation `reason` both pass through unvalidated
/// (`OsvVulnRecord::into_advisory`, resp. the registry client). `advisory.id` is *not*
/// actually unbounded on the real path: `into_advisory` already rejects any record whose id
/// fails `crate::osv::OsvId::parse` (ASCII alphanumeric/`.`/`_`/`-`, `<= 128` bytes) before
/// an `Advisory` can exist, so this cap on `id` is defense-in-depth for a state that should
/// already be unreachable, not a fix for a reachable gap.
///
/// `pub(crate)`, not module-private: `lsp_helpers::hover`'s `push_vulnerability_hover_section`
/// (#1272) shares this exact bound for the same `advisory.summary` field rather than declaring
/// its own duplicate constant, per this project's shared-constant DRY rule. Kept as its own
/// named constant rather than folded into [`MAX_DIAGNOSTIC_VALUE_CHARS`] directly at each call
/// site (issue #1278) — its name documents "this is free-form prose" at every use, which a
/// bare `MAX_DIAGNOSTIC_VALUE_CHARS` would not. Deriving its value from that shared constant
/// is numeric convenience today (one literal `128` to change), not a semantic guarantee the
/// two bounds must always match — a future change tightening
/// [`MAX_DIAGNOSTIC_VALUE_CHARS`] for a URL/identifier-shaped value would silently also
/// shrink this prose bound with no test catching the coupling; give this constant its own
/// literal if that ever needs to be decoupled.
pub(crate) const MAX_DIAGNOSTIC_PROSE_CHARS: usize = MAX_DIAGNOSTIC_VALUE_CHARS;

/// Truncates `value` to at most `max_chars` characters, appending `…` when truncated.
///
/// So an attacker-controlled string interpolated into a diagnostic message can never
/// render an unbounded amount of text inline in the editor. Counts characters, not bytes,
/// so a truncation point never lands mid-character (`value` may contain multi-byte
/// UTF-8). `pub`, not module-private: `deps-github-actions`' mutable-ref-pin diagnostic
/// (issue #473) reuses this same chokepoint for its own attacker-controlled `name`/`tag`
/// interpolation, rather than duplicating the truncation logic in a second crate.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::truncate_for_diagnostic;
///
/// assert_eq!(truncate_for_diagnostic("short", 128), "short");
/// assert_eq!(truncate_for_diagnostic(&"a".repeat(200), 5), "aaaaa…");
/// ```
pub fn truncate_for_diagnostic(value: &str, max_chars: usize) -> std::borrow::Cow<'_, str> {
    if value.chars().count() <= max_chars {
        return std::borrow::Cow::Borrowed(value);
    }
    let mut truncated: String = value.chars().take(max_chars).collect();
    truncated.push('…');
    std::borrow::Cow::Owned(truncated)
}

/// Maximum character count of a dependency name interpolated into an unknown-package
/// diagnostic message (R5a/R5c/R5d), a `deps-cli` finding's `dependency_name` field, or
/// the hover header's link label, before it is truncated with an ellipsis marker
/// (#1242, #1246, #1259 critic S4).
///
/// Mirrors [`MAX_DIAGNOSTIC_VALUE_CHARS`]'s bound (issue #1278): [`PackageName`] itself is
/// deliberately unvalidated (see its own doc), so a manifest key of unbounded length would
/// otherwise reach these sinks unbounded too.
///
/// `pub(crate)`, not module-private: `lsp_helpers::hover`'s header label (#1259 critic
/// S4) shares this exact bound rather than declaring its own duplicate constant, per
/// this project's shared-constant DRY rule — the same reasoning
/// [`MAX_VERSION_DIAGNOSTIC_CHARS`]'s doc gives for its own `inlay_hints` reuse. Kept as its
/// own named constant rather than folded into [`MAX_DIAGNOSTIC_VALUE_CHARS`] directly at each
/// call site — its name documents "this is an identifier" at every use. Deriving its value
/// from that shared constant is numeric convenience today, not a semantic guarantee the two
/// bounds must always match (see [`MAX_DIAGNOSTIC_PROSE_CHARS`]'s doc for the concrete
/// drift scenario this note is guarding against).
pub(crate) const MAX_DIAGNOSTIC_NAME_CHARS: usize = MAX_DIAGNOSTIC_VALUE_CHARS;

/// Maximum character count of a version-shaped string (a manifest-declared requirement,
/// a lockfile-resolved version, or a registry-reported yanked/latest version)
/// interpolated into a diagnostic message or inlay-hint label before it is truncated
/// with an ellipsis marker (#1263, #1268).
///
/// Mirrors [`MAX_DIAGNOSTIC_NAME_CHARS`]'s bound: `req_str` comes from the parsed manifest,
/// `yanked_version`/`latest` come from registry version data, and a lockfile-resolved
/// version comes from a cloned repository's lock file — none of these are validated or
/// length-capped before reaching these sinks, and all are also missing
/// [`sanitize_invisible`]'s bidi/invisible-character neutralization before this fix.
///
/// `pub(crate)`, not module-private: `lsp_helpers::inlay_hints`' "update available"/"up
/// to date"/offline-marker labels (#1268) share this exact bound rather than declaring
/// their own duplicate constant, per this project's shared-constant DRY rule. Kept as its
/// own named constant rather than folded into [`MAX_DIAGNOSTIC_VALUE_CHARS`] directly at
/// each call site (issue #1278) — its name documents "this is a version string" at every
/// use. Deriving its value from that shared bound is numeric convenience today, not a
/// semantic guarantee the two must always match (see [`MAX_DIAGNOSTIC_PROSE_CHARS`]'s doc
/// for the concrete drift scenario this note is guarding against).
pub(crate) const MAX_VERSION_DIAGNOSTIC_CHARS: usize = MAX_DIAGNOSTIC_VALUE_CHARS;

/// Renders `name` safely for a client-visible diagnostic message or `dependency_name`-shaped
/// field (#1242, #1246): redact, then sanitize, then truncate, in that order.
///
/// 1. [`redact_declaration_key`] collapses a credential-shaped value (e.g. a manifest key
///    that turned out to hold `https://user:TOKEN@host/path`) to `***@host/...` first —
///    truncating before this step could cut the string exactly at the boundary the
///    credential-shape scan depends on, leaking a credential that straddles the cut (the
///    same ordering [`crate::redact::redact_parse_error_for_log`] uses, #1240).
/// 2. [`sanitize_invisible`] then neutralizes any remaining control/format character (in the
///    host/path remainder, or on the non-credential branch) that could splice a fabricated
///    line into a table row or forge a bidi-spoofed display name (#1246).
/// 3. [`truncate_for_diagnostic`] bounds the result so an oversized manifest key cannot
///    produce an unbounded diagnostic, JSON, or SARIF payload.
///
/// Takes `&PackageName` rather than `&str` so the type system itself blocks a future call
/// site from reintroducing a raw, unredacted `.as_str()` at one of these sinks.
///
/// # Examples
///
/// ```
/// use deps_core::PackageName;
/// use deps_core::lsp_helpers::redact_name_for_diagnostic;
///
/// let name = PackageName::new("serde");
/// assert_eq!(redact_name_for_diagnostic(&name), "serde");
///
/// let name = PackageName::new("https://svcacct:hunter2@gitlab.corp/g/p");
/// assert_eq!(redact_name_for_diagnostic(&name), "https://***@gitlab.corp/g/p");
/// ```
#[must_use]
pub fn redact_name_for_diagnostic(name: &PackageName) -> String {
    sanitize_and_truncate_for_diagnostic(
        &redact_declaration_key(name.as_str()),
        MAX_DIAGNOSTIC_NAME_CHARS,
    )
}

/// Renders `req` safely for a client-visible diagnostic message or `requirement`-shaped
/// field (#1258, #1300).
///
/// The same redact-then-sanitize-then-truncate pipeline [`redact_name_for_diagnostic`]
/// applies to a package name, reused here for a version requirement so the two sinks can't
/// drift apart. A requirement is not normally credential-bearing, but some ecosystems'
/// requirement syntax can embed a full URL (e.g. a git/VCS-pinned dependency) with an
/// authority-bearing credential in it, so the [`redact_declaration_key`] step stays
/// defense-in-depth here rather than being dropped as unnecessary. Shares
/// `MAX_VERSION_DIAGNOSTIC_CHARS` with `deps-core`'s own `inlay_hints`/diagnostic-message
/// uses of a version-shaped string, rather than a second, ad hoc cap declared at the call
/// site.
///
/// # Examples
///
/// ```
/// use deps_core::VersionReq;
/// use deps_core::lsp_helpers::redact_requirement_for_diagnostic;
///
/// let req = VersionReq::new("^1.0");
/// assert_eq!(redact_requirement_for_diagnostic(&req), "^1.0");
///
/// let req = VersionReq::new("https://svcacct:hunter2@gitlab.corp/g/p.git");
/// assert_eq!(
///     redact_requirement_for_diagnostic(&req),
///     "https://***@gitlab.corp/g/p.git"
/// );
/// ```
#[must_use]
pub fn redact_requirement_for_diagnostic(req: &VersionReq) -> String {
    sanitize_and_truncate_for_diagnostic(
        &redact_declaration_key(req.as_str()),
        MAX_VERSION_DIAGNOSTIC_CHARS,
    )
}

/// Sanitizes then truncates `value` for a client-visible diagnostic message,
/// `CodeAction` title, or similar single-line surface (#1252).
///
/// For a plain `&str` sink that is not a [`PackageName`] (e.g. a mutable-ref tag, a
/// host string) and so cannot go through [`redact_name_for_diagnostic`] — this applies
/// the same [`sanitize_invisible`]-then-[`truncate_for_diagnostic`] tail of that
/// pipeline without the [`redact_declaration_key`] step, which only makes sense for a
/// name-shaped, potentially credential-bearing value.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::sanitize_and_truncate_for_diagnostic;
///
/// assert_eq!(sanitize_and_truncate_for_diagnostic("v1.0.0", 128), "v1.0.0");
/// assert_eq!(
///     sanitize_and_truncate_for_diagnostic("bidi\u{202E}tag", 128),
///     "bidi tag"
/// );
/// ```
#[must_use]
pub fn sanitize_and_truncate_for_diagnostic(value: &str, max_chars: usize) -> String {
    truncate_for_diagnostic(&sanitize_invisible(value), max_chars).into_owned()
}

/// Narrow-filters, then truncates, `value` for the OSV advisory `id`/`summary` sinks in
/// `push_vulnerability_diagnostics` (#1262).
///
/// Deliberately uses `super::replace_markdown_unsafe_chars`'s narrow, explicit bidi/
/// invisible-character list (shared with [`crate::lsp_helpers::markdown_code_span`], so the
/// two can't drift) instead of [`sanitize_invisible`]'s whole-`Cf`/`Zl`/`Zp` category sweep: an OSV
/// advisory `summary` is free-form prose aggregated from GHSA/RustSec/PyPA plus community
/// submissions, and can legitimately carry right-to-left marks (U+200F, U+061C) or emoji ZWJ
/// sequences (U+200D) that a category-wide strip would mangle — the same rationale
/// [`crate::lsp_helpers::escape_markdown`] documents for reusing that narrower filter on
/// registry-supplied free text.
///
/// `summary` is the genuinely untrusted half of this sink — it passes through
/// `OsvVulnRecord::into_advisory` unvalidated. `id` is run through the same treatment for
/// defense-in-depth, but on the real path it is already constrained by
/// `crate::osv::OsvId::parse` (ASCII alphanumeric/`.`/`_`/`-`, `<= 128` bytes) before an
/// `Advisory` can exist at all, so this call is a no-op for `id` in practice.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::sanitize_advisory_text_for_diagnostic;
///
/// assert_eq!(sanitize_advisory_text_for_diagnostic("RUSTSEC-2024-0001", 128), "RUSTSEC-2024-0001");
/// assert_eq!(
///     sanitize_advisory_text_for_diagnostic("bidi\u{202E}summary", 128),
///     "bidi summary"
/// );
/// ```
#[must_use]
pub fn sanitize_advisory_text_for_diagnostic(value: &str, max_chars: usize) -> String {
    truncate_for_diagnostic(&super::replace_markdown_unsafe_chars(value), max_chars).into_owned()
}

/// Cap on how many sibling tags [`format_matched_tags`] names before collapsing the rest.
const MAX_SIBLING_TAGS_RENDERED: usize = 3;

/// Label for an advisory that matched another lock-file entry rather than the scanned version
/// (#1981). Ecosystem-independent: every lock-file ecosystem words the fact the same way.
const LOCK_ALTERNATIVE_MATCH_LABEL: &str = "also locked at";

/// Renders the sibling tags an advisory matched as one bounded, sanitized, comma-separated
/// string: each tag is stripped of invisible characters and truncated before the count-capped
/// join, so a registry-controlled tag name never reaches a message unbounded.
pub(crate) fn format_matched_tags(tags: &crate::osv::MatchedTags) -> String {
    let sanitized: Vec<String> = tags
        .iter()
        .map(|tag| sanitize_and_truncate_for_diagnostic(tag.as_str(), MAX_VERSION_DIAGNOSTIC_CHARS))
        .collect();
    crate::licenses::join_capped(&sanitized, MAX_SIBLING_TAGS_RENDERED)
}

/// States that a version is affected through sibling release tags of its commit rather than its
/// own tag, e.g. `matched release tag v4.9.0`.
///
/// The single place that words and sanitizes this fact, so hover, diagnostics and `deps-cli`
/// never describe it differently. The label comes from the ecosystem
/// ([`DiagnosticMessages::sibling_match_label`]); the tags are bounded and stripped of invisible
/// characters on display.
///
/// # Examples
///
/// ```
/// use deps_core::ConcreteVersion;
/// use deps_core::lsp_helpers::{DiagnosticMessages, SiblingMatchNote};
/// use deps_core::osv::MatchedTags;
///
/// struct Messages;
/// impl DiagnosticMessages for Messages {}
///
/// let tags = MatchedTags::new(ConcreteVersion::new("v4.9.0"), vec![]);
/// let note = SiblingMatchNote::new(&Messages, &tags);
/// assert_eq!(note.to_string(), "matched tag v4.9.0");
/// ```
///
/// A match on another lock-file entry reads `also locked at 1.2.5` for every ecosystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingMatchNote {
    label: &'static str,
    tags: crate::osv::MatchedTags,
}

impl SiblingMatchNote {
    /// Pairs `tags` (shared, not copied) with the label for their origin: the ecosystem's own
    /// for a release-tag match, `also locked at` for another lock-file entry.
    #[must_use]
    pub fn new(messages: &dyn DiagnosticMessages, tags: &crate::osv::MatchedTags) -> Self {
        let label = match tags.origin() {
            crate::osv::MatchOrigin::ReleaseTag => messages.sibling_match_label(),
            crate::osv::MatchOrigin::LockEntry => LOCK_ALTERNATIVE_MATCH_LABEL,
        };
        Self {
            label,
            tags: tags.clone(),
        }
    }

    /// The matched sibling tags, unsanitized.
    #[must_use]
    pub const fn tags(&self) -> &crate::osv::MatchedTags {
        &self.tags
    }
}

impl std::fmt::Display for SiblingMatchNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.label, format_matched_tags(&self.tags))
    }
}

/// The ` (ids; note)` detail of a flagged-latest message: advisory ids and the sibling-match
/// note, either or both, or nothing.
pub(crate) fn flagged_detail(
    advisory_ids: &[OsvId],
    via_sibling_tags: Option<&SiblingMatchNote>,
) -> String {
    let mut parts = Vec::new();
    if !advisory_ids.is_empty() {
        parts.push(OsvId::join(advisory_ids, ", "));
    }
    if let Some(note) = via_sibling_tags {
        parts.push(note.to_string());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join("; "))
    }
}

/// Stable [`Diagnostic::code`] set on the package-level deprecation diagnostic (issue #205).
///
/// Mirrors [`UNSATISFIABLE_DIAGNOSTIC_CODE`] — lets `build_replacement_action`'s stashed
/// `CodeAction::data` name it so the `deps-lsp` handler's diagnostic-binding step can
/// attach the "Replace with X" quickfix to the diagnostic it resolves.
pub const DEPRECATED_DIAGNOSTIC_CODE: &str = "deprecated-package";

/// Diagnostic severity levels for the four per-dependency issue categories.
///
/// Threaded from `DiagnosticsConfig` (`deps-lsp`) through
/// [`crate::ParsedManifest::generate_diagnostics`] into [`generate_diagnostics_from_cache`].
///
/// Since this type is `#[non_exhaustive]`, `deps_lsp::config::DiagnosticsConfig::to_severities`
/// builds one via [`Self::new`] plus a `with_*` chain rather than a struct literal — adding a
/// field here no longer forces that mapping to update at compile time. A new field must be
/// wired into `to_severities` by hand, or it silently keeps [`Self::new`]'s default forever.
///
/// # Examples
///
/// ```
/// use deps_core::DiagnosticSeverities;
/// use deps_core::diagnostic::Severity;
///
/// let severities = DiagnosticSeverities::default();
/// assert_eq!(severities.outdated, Severity::Hint);
/// assert_eq!(severities.unknown, Severity::Warning);
/// assert_eq!(severities.yanked, Severity::Warning);
/// assert_eq!(severities.unsatisfiable, Severity::Warning);
/// assert_eq!(severities.deprecated, Severity::Warning);
/// assert_eq!(severities.mutable_ref_pin, Severity::Hint);
/// assert!(severities.mutable_ref_pin_enabled);
/// assert_eq!(severities.sha_comment_mismatch, Severity::Warning);
/// assert_eq!(severities.unknown_ref, Severity::Warning);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticSeverities {
    /// Severity for a dependency with a newer version available.
    pub outdated: Severity,
    /// Severity for a dependency not found in the registry (or with an invalid name).
    pub unknown: Severity,
    /// Severity for a dependency pinned to a yanked/deprecated version.
    pub yanked: Severity,
    /// Severity for a dependency whose requirement matches zero published versions.
    pub unsatisfiable: Severity,
    /// Severity for a dependency on a package the registry reports as
    /// deprecated/abandoned (issue #205).
    pub deprecated: Severity,
    /// Severity for a dependency pinned to a mutable ref (a tag or branch) instead of a
    /// full commit SHA (issue #473, extended to GitLab CI by issue #634). Unused except by
    /// `deps-github-actions` and `deps-gitlab-ci` today — see each crate's own
    /// `MUTABLE_REF_PIN_DIAGNOSTIC_CODE` for the diagnostic this severity gates.
    /// Tunes loudness only; see [`Self::mutable_ref_pin_enabled`] for the on/off
    /// toggle.
    pub mutable_ref_pin: Severity,
    /// Whether the mutable-ref-pin diagnostic (issue #473, extended to GitLab CI by issue
    /// #634) runs at all, unused except by `deps-github-actions` and `deps-gitlab-ci`.
    /// Unlike every other field in this struct, `mutable_ref_pin` alone cannot silence the
    /// diagnostic — `Severity` has no suppression value, and severity is never
    /// treated as a suppression input anywhere in this codebase — so this diagnostic
    /// additionally needs a real presence toggle, mirroring
    /// `deps_lsp::config::DiagnosticsConfig::vulnerabilities_enabled`'s shape.
    pub mutable_ref_pin_enabled: bool,
    /// Severity for a SHA-pinned `uses:` step whose trailing version comment names a tag
    /// that is provably not the pinned commit's tag (`deps-github-actions`'s
    /// `SHA_COMMENT_MISMATCH_DIAGNOSTIC_CODE`). No `_enabled` toggle: only a provable
    /// mismatch is reported.
    pub sha_comment_mismatch: Severity,
    /// Severity for a tag pin whose ref is a full release that no published tag matches
    /// (`unknown-ref`, `UNKNOWN_REF_DIAGNOSTIC_CODE`; #1766). No `_enabled` toggle: only a
    /// full release shape that the complete tag list lacks is reported, so a branch pin like
    /// `ruby/setup-ruby@v1` never is; lower the severity to hide it in the editor.
    pub unknown_ref: Severity,
    /// Whether OSV vulnerability checking is enabled at all (issue #1517), mirroring
    /// `deps_lsp::config::DiagnosticsConfig::vulnerabilities_enabled`'s exact shape and
    /// default (`true`, opt-out). Consulted by the `deps-lsp` diagnostics handler to decide
    /// whether to attach [`crate::VersionData::latest_status`] at all: an *absent*
    /// [`crate::osv::LatestStatusMap`] means "not applicable" (this flag is `false`, so phase
    /// B never runs and there is nothing to verify), while a *present but empty* one means
    /// "unverified — fail closed" (checking is on, phase B just hasn't committed yet). Bundled
    /// here rather than threaded as a new parameter through `generate_diagnostics_internal`'s
    /// many call sites, the same reasoning [`Self::mutable_ref_pin_enabled`] already
    /// documents for its own on/off toggle.
    pub vulnerabilities_enabled: bool,
}

impl Default for DiagnosticSeverities {
    fn default() -> Self {
        Self::new()
    }
}

impl DiagnosticSeverities {
    /// Builds the default severity set (mirrors [`Self::default`], as an inherent `const fn`
    /// usable in const context — the `Default` trait itself cannot be `const` on stable Rust).
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal (including
    /// functional-update syntax, e.g. `DiagnosticSeverities { outdated: X, ..Default::default() }`)
    /// only works inside this crate, so every other crate must chain the `with_*` setters onto
    /// this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::DiagnosticSeverities;
    /// use deps_core::diagnostic::Severity;
    ///
    /// let severities = DiagnosticSeverities::new().with_outdated(Severity::Error);
    /// assert_eq!(severities.outdated, Severity::Error);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            outdated: Severity::Hint,
            unknown: Severity::Warning,
            yanked: Severity::Warning,
            unsatisfiable: Severity::Warning,
            deprecated: Severity::Warning,
            mutable_ref_pin: Severity::Hint,
            mutable_ref_pin_enabled: true,
            sha_comment_mismatch: Severity::Warning,
            unknown_ref: Severity::Warning,
            vulnerabilities_enabled: true,
        }
    }

    /// Overrides [`Self::outdated`]. See [`Self::new`] for the baseline every other
    /// field keeps unless also overridden.
    #[must_use]
    pub const fn with_outdated(mut self, outdated: Severity) -> Self {
        self.outdated = outdated;
        self
    }

    /// Overrides [`Self::unknown`]. See [`Self::with_outdated`].
    #[must_use]
    pub const fn with_unknown(mut self, unknown: Severity) -> Self {
        self.unknown = unknown;
        self
    }

    /// Overrides [`Self::yanked`]. See [`Self::with_outdated`].
    #[must_use]
    pub const fn with_yanked(mut self, yanked: Severity) -> Self {
        self.yanked = yanked;
        self
    }

    /// Overrides [`Self::unsatisfiable`]. See [`Self::with_outdated`].
    #[must_use]
    pub const fn with_unsatisfiable(mut self, unsatisfiable: Severity) -> Self {
        self.unsatisfiable = unsatisfiable;
        self
    }

    /// Overrides [`Self::deprecated`]. See [`Self::with_outdated`].
    #[must_use]
    pub const fn with_deprecated(mut self, deprecated: Severity) -> Self {
        self.deprecated = deprecated;
        self
    }

    /// Overrides [`Self::mutable_ref_pin`]. See [`Self::with_outdated`].
    #[must_use]
    pub const fn with_mutable_ref_pin(mut self, mutable_ref_pin: Severity) -> Self {
        self.mutable_ref_pin = mutable_ref_pin;
        self
    }

    /// Overrides [`Self::mutable_ref_pin_enabled`]. See [`Self::with_outdated`].
    #[must_use]
    pub const fn with_mutable_ref_pin_enabled(mut self, mutable_ref_pin_enabled: bool) -> Self {
        self.mutable_ref_pin_enabled = mutable_ref_pin_enabled;
        self
    }

    /// Overrides [`Self::sha_comment_mismatch`]. See [`Self::with_outdated`].
    #[must_use]
    pub const fn with_sha_comment_mismatch(mut self, sha_comment_mismatch: Severity) -> Self {
        self.sha_comment_mismatch = sha_comment_mismatch;
        self
    }

    /// Overrides [`Self::unknown_ref`]. See [`Self::with_outdated`].
    #[must_use]
    pub const fn with_unknown_ref(mut self, unknown_ref: Severity) -> Self {
        self.unknown_ref = unknown_ref;
        self
    }

    /// Overrides [`Self::vulnerabilities_enabled`]. See [`Self::with_outdated`].
    #[must_use]
    pub const fn with_vulnerabilities_enabled(mut self, vulnerabilities_enabled: bool) -> Self {
        self.vulnerabilities_enabled = vulnerabilities_enabled;
        self
    }
}

/// Requirement strings longer than this are rejected before compilation, rather than
/// compiled and scanned.
///
/// Enforced by [`requirement_is_unsatisfiable`] before it calls
/// [`RequirementResolution::compile_bounded_requirement`](super::RequirementResolution::compile_bounded_requirement).
/// No real manifest requirement in any supported ecosystem approaches this length; it exists
/// solely to bound the cost of an adversarial or corrupted requirement string. All eleven
/// ecosystems' `compile_bounded_requirement` implementations now parse `requirement` exactly once per
/// dependency and reuse the parsed form across every candidate in `matches` —
/// Maven/Gradle/NuGet's `RequirementMatcher`s were the last holdouts re-parsing per candidate,
/// fixed alongside this comment — so the scan itself is O(`available.len()`) in the size of
/// the candidate list, not the requirement. This cap stays as defense-in-depth against the
/// one-time parse cost: Maven's range union can still degrade non-linearly on a pathological
/// multi-KB comma union, and a stray oversized string is never a real requirement, only a
/// corrupted or adversarial one.
///
/// `pub` (#1483): also reused outside `deps-core` by any ecosystem-specific requirement
/// source that reaches its own range parser through a path other than `compile_bounded_requirement`
/// — e.g. `deps-npm`'s pnpm `catalog:` resolver, which calls `node_semver::Range::parse`
/// directly on a workspace-file-sourced string rather than through `compile_bounded_requirement`, and
/// so needs the same cap applied at its own call site instead of duplicating a second
/// constant (cross-ecosystem consistency rule, workspace `CLAUDE.md`).
pub const MAX_REQUIREMENT_LEN: usize = 256;

/// Reports whether `requirement`'s raw string is longer than [`MAX_REQUIREMENT_LEN`] bytes.
///
/// This is the shared CWE-400 bound applied before handing a requirement string to any
/// ecosystem's range/comparator parser (several, e.g. `node_semver::Range`, allocate roughly
/// 1.6 KB per `||` alternative, making an unbounded string a resource-exhaustion vector) or to
/// `compile_bounded_requirement`/`requirement_matches_only_yanked` (#1472 defense-in-depth: bounds the
/// one-time parse/scan cost of a pathological requirement string for every ecosystem, on top
/// of the bundler-specific algorithmic O(n^2) fix).
///
/// `pub` (#1483/#1490): reused outside `deps-core` by ecosystem-specific requirement sources
/// that reach their own range parser directly, before a [`VersionReq`] exists — e.g.
/// `deps-npm`'s pnpm `catalog:` resolver and its `npm:` alias/registry range parsing — rather
/// than duplicating this exact `str::len() > MAX_REQUIREMENT_LEN` comparison inline at each
/// call site (cross-ecosystem consistency rule, workspace `CLAUDE.md`). `requirement_is_oversized`
/// is the [`VersionReq`]-typed sibling for call sites that already hold a resolved requirement.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{MAX_REQUIREMENT_LEN, requirement_len_exceeds_cap};
///
/// assert!(!requirement_len_exceeds_cap("^1.0.0"));
/// assert!(requirement_len_exceeds_cap(&"1".repeat(MAX_REQUIREMENT_LEN + 1)));
/// ```
pub fn requirement_len_exceeds_cap(requirement: &str) -> bool {
    requirement.len() > MAX_REQUIREMENT_LEN
}

/// [`VersionReq`]-typed sibling of [`requirement_len_exceeds_cap`], for call sites that
/// already hold a resolved requirement rather than a raw string.
///
/// A length check only — it says nothing about whether `requirement`'s text is otherwise
/// well-formed or parses successfully; a short requirement can still be malformed, and this
/// returning `false` is not itself a validity guarantee.
///
/// `pub` (#1578): reused by callers outside `deps-core` that need this same size gate before
/// compiling a requirement, the same way [`requirement_len_exceeds_cap`] already is, rather
/// than duplicating the length check inline.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{MAX_REQUIREMENT_LEN, requirement_is_oversized};
/// use deps_core::VersionReq;
///
/// assert!(!requirement_is_oversized(&VersionReq::new("^1.0.0")));
/// assert!(requirement_is_oversized(&VersionReq::new(
///     &"1".repeat(MAX_REQUIREMENT_LEN + 1)
/// )));
/// ```
#[must_use]
pub fn requirement_is_oversized(requirement: &VersionReq) -> bool {
    requirement_len_exceeds_cap(requirement.as_str())
}

/// A [`VersionReq`] proven not [`requirement_is_oversized`].
///
/// The only way to construct one is through [`Self::new`]'s length check, so a
/// [`super::RequirementResolution`] hook (`classify_requirement_status[_for]`,
/// `is_bounded_requirement_up_to_date`, `compile_bounded_requirement`,
/// `bounded_requirement_already_resolves_to`) override receives a value that has already
/// passed the gate and has nothing oversized it could forget to reject.
///
/// #1648, #1652: replaces a manual `requirement_is_oversized` check repeated at every hook
/// override (and easy to omit at a new one) with a structural guarantee —
/// [`super::RequirementGate`], the entry point production callers use, constructs this type
/// before any override ever runs; a caller needing a distinct oversized outcome constructs it
/// itself at its own gate position.
#[derive(Clone, Copy, Debug)]
pub struct BoundedVersionReq<'a>(&'a VersionReq);

impl<'a> BoundedVersionReq<'a> {
    /// Constructs a `BoundedVersionReq`, or `None` when `requirement` is
    /// [`requirement_is_oversized`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::VersionReq;
    /// use deps_core::lsp_helpers::{BoundedVersionReq, MAX_REQUIREMENT_LEN};
    ///
    /// assert!(BoundedVersionReq::new(&VersionReq::new("^1.0.0")).is_some());
    ///
    /// let at_cap = VersionReq::new(&"1".repeat(MAX_REQUIREMENT_LEN));
    /// assert!(BoundedVersionReq::new(&at_cap).is_some());
    ///
    /// let oversized = VersionReq::new(&"1".repeat(MAX_REQUIREMENT_LEN + 1));
    /// assert!(BoundedVersionReq::new(&oversized).is_none());
    /// ```
    #[must_use]
    pub fn new(requirement: &'a VersionReq) -> Option<Self> {
        (!requirement_is_oversized(requirement)).then_some(Self(requirement))
    }

    /// Returns the wrapped requirement.
    #[must_use]
    pub const fn get(self) -> &'a VersionReq {
        self.0
    }

    /// Returns the wrapped requirement's raw string.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::VersionReq;
    /// use deps_core::lsp_helpers::BoundedVersionReq;
    ///
    /// let requirement = VersionReq::new("^1.0.0");
    /// let bounded = BoundedVersionReq::new(&requirement).unwrap();
    /// assert_eq!(bounded.as_str(), "^1.0.0");
    /// ```
    #[must_use]
    pub fn as_str(self) -> &'a str {
        self.get().as_str()
    }
}

/// Returns `true` when no published version satisfies `requirement`.
///
/// `available` must be non-empty, `requirement` must be a concrete (non-empty, resolved,
/// not implausibly long) constraint, and no entry in `available` — of any kind: stable,
/// prerelease, or yanked — may satisfy it. All of the following must hold for `true`:
///
/// 1. `!available.is_empty()` — an empty or not-yet-loaded list means "unknown", not
///    "unsatisfiable" (FR-004: no diagnostic while loading or offline).
/// 2. `!requirement.as_str().trim().is_empty()`.
/// 3. `BoundedVersionReq::new(requirement)` is `Some` — see [`MAX_REQUIREMENT_LEN`]; an
///    oversized requirement is treated the same as "unmodellable" (suppressed, not warned).
/// 4. `!formatter.bounded_requirement_is_unresolved(requirement)` (FR-005) — an unresolved
///    placeholder requirement was never actually checked against anything.
/// 5. `formatter.recognise_requirement(requirement)` is `Some` (#2656) — text in no syntax the
///    ecosystem recognises was not understood, so nothing is claimed about it.
/// 6. `!formatter.bounded_requirement_is_undecidable_given_available(requirement, available)` — this
///    ecosystem's registry can hide a published version that would have decided the match.
/// 7. `formatter.compile_bounded_requirement(requirement)` returns `Some(matcher)` — this
///    ecosystem opted in and the requirement string itself parses.
/// 8. Scanning `available` with `matcher.matches`: **at least one** candidate returned
///    `Some(false)`, and **none** returned `Some(true)`. Candidates returning `None`
///    (unparseable candidate strings) are skipped and count toward neither side —
///    condition 8's "at least one `Some(false)`" is load-bearing: if every candidate is
///    unparseable, nothing was decided, so the verdict is `false` (no diagnostic) rather
///    than a vacuous `true`.
///
/// The scan short-circuits on the first `Some(true)` — O(N) worst case, and the newest-first
/// ordering of `available` means a satisfiable requirement typically exits within the first
/// few entries.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{
///     BoundedVersionReq, requirement_is_unsatisfiable, DiagnosticMessages, DiagnosticPolicy, OsvNaming,
///     PackageNaming, PackageRendering, RequirementMatcher, RequirementResolution, SourcePolicy,
/// };
/// use deps_core::{ConcreteVersion, PackageName, VersionReq};
///
/// struct ExactMatcher(String);
/// impl RequirementMatcher for ExactMatcher {
///     fn matches(&self, version: &ConcreteVersion) -> Option<bool> {
///         Some(version.as_str() == self.0)
///     }
///
///     fn strict_prerelease_exclusion(&self) -> bool {
///         false
///     }
/// }
///
/// struct ExactFormatter;
/// impl PackageNaming for ExactFormatter {}
/// impl PackageRendering for ExactFormatter {
///     fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
///         version.to_string()
///     }
///     fn package_url(&self, name: &PackageName) -> String {
///         name.as_str().to_string()
///     }
/// }
/// impl RequirementResolution for ExactFormatter {
///     fn compile_bounded_requirement(
///         &self,
///         requirement: BoundedVersionReq<'_>,
///     ) -> Option<Box<dyn RequirementMatcher>> {
///         Some(Box::new(ExactMatcher(requirement.as_str().to_string())))
///     }
/// }
/// impl DiagnosticMessages for ExactFormatter {}
/// impl DiagnosticPolicy for ExactFormatter {}
/// impl SourcePolicy for ExactFormatter {}
/// impl OsvNaming for ExactFormatter {}
///
/// let available = vec![ConcreteVersion::new("1.0.0"), ConcreteVersion::new("0.9.0")];
/// assert!(requirement_is_unsatisfiable(
///     &ExactFormatter,
///     &VersionReq::new("2.0.0"),
///     &available,
/// ));
/// assert!(!requirement_is_unsatisfiable(
///     &ExactFormatter,
///     &VersionReq::new("1.0.0"),
///     &available,
/// ));
/// ```
pub fn requirement_is_unsatisfiable(
    formatter: &dyn EcosystemFormatter,
    requirement: &VersionReq,
    available: &[ConcreteVersion],
) -> bool {
    unsatisfiable_matcher(formatter, requirement, available).is_some()
}

/// Same decision as [`requirement_is_unsatisfiable`], but returns the compiled matcher that
/// decided it instead of discarding it.
///
/// Exists so [`apply_unsatisfiable_rule`] can reuse the matcher it already compiled here when
/// it later calls [`matching_prerelease_would_satisfy`], instead of calling
/// [`RequirementResolution::compile_bounded_requirement`](super::RequirementResolution::compile_bounded_requirement)
/// a second time for the same requirement (#1494).
fn unsatisfiable_matcher(
    formatter: &dyn EcosystemFormatter,
    requirement: &VersionReq,
    available: &[ConcreteVersion],
) -> Option<Box<dyn RequirementMatcher>> {
    if available.is_empty() || requirement.as_str().trim().is_empty() {
        return None;
    }
    let bounded = BoundedVersionReq::new(requirement)?;
    // #1391: also consults the placeholder hook directly, not only the unresolved one — closes
    // a gap for `deps-github-actions`/`deps-gitlab-ci`, whose
    // `bounded_requirement_is_unresolved` override answers a narrower question (see that
    // method's doc) and so would not by itself suppress this diagnostic for a placeholder
    // embedded in an otherwise concrete-looking ref (e.g. `v1.2-$BUILD`).
    if formatter.bounded_requirement_is_unresolved(bounded)
        || formatter.bounded_requirement_is_placeholder(bounded)
    {
        return None;
    }
    if RecognisedRequirement::is_refused(formatter, requirement) {
        return None;
    }
    if formatter.bounded_requirement_is_undecidable_given_available(bounded, available) {
        return None;
    }
    let matcher = formatter.compile_bounded_requirement(bounded)?;

    let mut saw_decided_false = false;
    for candidate in available {
        match matcher.matches(candidate) {
            Some(true) => return None,
            Some(false) => saw_decided_false = true,
            None => {}
        }
    }
    saw_decided_false.then_some(matcher)
}

/// Splits a strict-SemVer version string's stable `X.Y.Z` core from its pre-release
/// identifier, if `version` carries one — e.g. `"2.0.0-rc.1"` -> `Some("2.0.0")`,
/// `"2.0.0-rc.1+build.5"` -> `Some("2.0.0")`, `"2.0.0"` -> `None`.
///
/// `None` means `version` is already a stable release, not that it failed to parse — this
/// is a textual SemVer split, not a validating parse. Callers only rely on it for
/// strict-SemVer ecosystems (see
/// [`crate::lsp_helpers::RequirementMatcher::strict_prerelease_exclusion`]), whose registries
/// only publish spec-conformant version strings.
#[expect(
    clippy::string_slice,
    reason = "dash comes from str::find('-'), an ASCII byte, so it is always a char boundary"
)]
fn semver_prerelease_base(version: &str) -> Option<&str> {
    let core = version.split('+').next().unwrap_or(version);
    core.find('-').map(|dash| &core[..dash])
}

/// Reports whether `requirement` itself already names a pre-release tag — a `-` embedded
/// directly in a version token (no surrounding whitespace), as opposed to a whitespace-padded
/// hyphen range operator (npm's `"1.2.3 - 2.3.4"`).
///
/// Guards [`matching_prerelease_would_satisfy`] (#299 S1): when the requirement already pins
/// to a pre-release tuple (e.g. `^2.0.0-rc.5`), a published pre-release that fails to match is
/// rejected by ordinary version *ordering* against that explicit floor, not by SemVer's
/// default pre-release exclusion — enriching the message in that case would misattribute the
/// cause.
#[expect(
    clippy::indexing_slicing,
    reason = "i > 0 and i + 1 < bytes.len() guard bytes[i - 1]/bytes[i + 1] respectively"
)]
fn requirement_names_prerelease(requirement: &str) -> bool {
    let bytes = requirement.as_bytes();
    bytes.iter().enumerate().any(|(i, &b)| {
        b == b'-'
            && i > 0
            && i + 1 < bytes.len()
            && !bytes[i - 1].is_ascii_whitespace()
            && !bytes[i + 1].is_ascii_whitespace()
    })
}

/// For strict-SemVer ecosystems (see
/// [`crate::lsp_helpers::RequirementMatcher::strict_prerelease_exclusion`]), finds the newest
/// published, non-yanked pre-release in `available` whose stable core would satisfy
/// `requirement` — evidence that `requirement` reads as unsatisfiable only because SemVer's
/// default comparator excludes pre-releases, not because no compatible version was ever
/// published (#299).
///
/// `matcher` is `requirement`'s already-compiled [`RequirementMatcher`] — callers reach this
/// function only after [`unsatisfiable_matcher`] has already compiled `requirement` to decide
/// unsatisfiability, so this takes that matcher directly instead of recompiling `requirement`
/// a second time via `compile_bounded_requirement` (#1494).
///
/// Returns `None` when the matcher hasn't opted into strict pre-release exclusion,
/// `requirement` itself already names a pre-release (see [`requirement_names_prerelease`] — in
/// that shape a non-matching candidate is rejected by ordering against the requirement's own
/// explicit floor, not by pre-release exclusion), or no such pre-release exists. `available` is
/// assumed newest-first (see [`PackageVersions::available`]), so the first match found is the
/// newest.
fn matching_prerelease_would_satisfy(
    matcher: &dyn RequirementMatcher,
    requirement: &VersionReq,
    available: &[ConcreteVersion],
    yanked: &[(ConcreteVersion, RemovalStatus)],
) -> Option<String> {
    if requirement_names_prerelease(requirement.as_str()) {
        return None;
    }
    if !matcher.strict_prerelease_exclusion() {
        return None;
    }
    available.iter().find_map(|candidate| {
        let base = semver_prerelease_base(candidate.as_str())?;
        (!yanked.iter().any(|(y, _)| y == candidate)
            && matcher.matches(&ConcreteVersion::new(base)) == Some(true))
        .then(|| candidate.to_string())
    })
}

/// Looks up `candidate`'s [`RemovalStatus`] in `yanked`, preferring `Yanked` over
/// `AdvisoryDeprecated` when more than one entry shares `candidate`'s version string.
///
/// A registry response can carry duplicate entries for the same version string (see
/// `lifecycle.rs`'s in-use-version scan, which guards against exactly this by not stopping
/// at the first same-string match). `RemovalStatus` derives no `Ord`, so this can't be a
/// `.max()` — `Yanked` is explicitly preferred so a mixed-status duplicate never hides a
/// genuine hard yank behind a merely-deprecated entry for the same version (#437 M2).
fn status_for_version(
    yanked: &[(ConcreteVersion, RemovalStatus)],
    candidate: &ConcreteVersion,
) -> Option<RemovalStatus> {
    let mut found: Option<RemovalStatus> = None;
    for (y, status) in yanked {
        if y == candidate {
            if *status == RemovalStatus::Yanked {
                return Some(RemovalStatus::Yanked);
            }
            found = Some(*status);
        }
    }
    found
}

/// Returns the aggregate [`RemovalStatus`] when `requirement` is satisfied by at least one
/// entry in `available`, but every matching entry is yanked/deprecated — i.e. the dependency
/// is currently satisfiable only by a flagged version — and `None` otherwise.
///
/// The aggregate is `Yanked` if any matching entry's status is `Yanked`, else
/// `AdvisoryDeprecated` (the only other status `yanked` entries carry — see
/// [`PackageVersions::yanked`]). This lets the caller apply the same D5 gate #263 uses
/// (see [`crate::lsp_helpers::DependencyOutcome::yanked`]'s docs): suppress the diagnostic for an `AdvisoryDeprecated`
/// aggregate when a package-level deprecation finding co-occurs, but never for a `Yanked`
/// one, even if one of several matching entries is merely deprecated (#437).
///
/// Mutually exclusive with [`requirement_is_unsatisfiable`]: both scan `available` through the
/// same `formatter.compile_requirement` matcher, but this one additionally cross-references
/// `yanked` to distinguish "satisfied, but only by a flagged version" from "satisfied by an
/// ordinary version" or "not satisfied at all". Callers should only invoke this once
/// `requirement_is_unsatisfiable` has returned `false` for the same `requirement`/`available`
/// pair, so a match is already known to exist.
///
/// Shares these guards with `requirement_is_unsatisfiable` (empty `available`/`requirement`,
/// oversized `requirement`, unresolved placeholder `requirement`, uncompilable `requirement`)
/// — each returns `None` here for the identical reason it does there.
///
/// Unlike `requirement_is_unsatisfiable`, an undecided candidate (`matcher.matches` returns
/// `None` — an unparseable candidate string) does not just get skipped: it disqualifies a
/// verdict entirely. That candidate might have been a genuine non-yanked match this scan
/// simply could not evaluate, so claiming "every match is flagged" without accounting for it
/// would be a false positive — the same #206 conservatism (nothing decided means no
/// diagnostic, not a guess) applied to a different question than `requirement_is_unsatisfiable`
/// asks.
fn requirement_matches_only_yanked(
    formatter: &dyn EcosystemFormatter,
    requirement: &VersionReq,
    available: &[ConcreteVersion],
    yanked: &[(ConcreteVersion, RemovalStatus)],
) -> Option<RemovalStatus> {
    if available.is_empty() || yanked.is_empty() || requirement.as_str().trim().is_empty() {
        return None;
    }
    let bounded = BoundedVersionReq::new(requirement)?;
    if formatter.bounded_requirement_is_unresolved(bounded) {
        return None;
    }
    let matcher = formatter.compile_bounded_requirement(bounded)?;

    let mut saw_match = false;
    let mut saw_undecided = false;
    let mut aggregate: Option<RemovalStatus> = None;
    for candidate in available {
        match matcher.matches(candidate) {
            Some(true) => {
                saw_match = true;
                let status = status_for_version(yanked, candidate)?;
                if aggregate != Some(RemovalStatus::Yanked) {
                    aggregate = Some(status);
                }
            }
            Some(false) => {}
            None => saw_undecided = true,
        }
    }
    if saw_match && !saw_undecided {
        aggregate
    } else {
        None
    }
}

/// Generates diagnostics using cached versions (no network calls).
///
/// Uses pre-fetched version information from the lifecycle's parallel fetch.
/// This avoids making additional network requests during diagnostic generation.
///
/// # Arguments
///
/// * `parse_result` - Parsed dependencies from manifest
/// * `versions` - Latest (registry) and resolved (lock file) version maps, keyed by package name
/// * `formatter` - Ecosystem-specific formatting and comparison logic
/// * `uri` - Document URI, used only to anchor the [`crate::diagnostic::RelatedInformation`]
///   entries attached to a collapsed fetch-failure diagnostic (#479/#480 S2) — every other
///   diagnostic here is scoped to the document it's published under implicitly and doesn't
///   need it
/// * `freshness` - Whether to differentiate an "outdated" diagnostic still within the
///   release cooldown window (severity is unaffected either way — see the "Newer version
///   available" message below)
/// * `severities` - Configured severity for each diagnostic category
/// * `now` - The instant every publish age in this call is computed against. Taken as a
///   parameter rather than read internally via `PublishTime::now()` (issue #227 M4) so
///   callers can pin an exact cooldown-boundary instant deterministically in tests, and
///   so every dependency in one document is aged against the same instant.
pub fn generate_diagnostics_from_cache<P, F>(
    parse_result: &P,
    versions: VersionData<'_>,
    formatter: &F,
    uri: &url::Url,
    freshness: crate::freshness::FreshnessSettings,
    severities: DiagnosticSeverities,
    now: PublishTime,
) -> Vec<Diagnostic>
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    let deps = parse_result.own_dependencies();
    let mut diagnostics = Vec::with_capacity(deps.len());
    // Buffered separately (#479) so 2+ near-identical fetch failures collapse into one
    // diagnostic while still naming every dependency and keeping any `Actionable` hint (#478/#485).
    let mut fetch_failed: Vec<FetchFailureEntry> = Vec::new();

    // #394 S2: version-qualified OSV lookup keys, so two occurrences of one name pinned to
    // different versions never share a `Vulnerable`/`Clean` result; `None` falls back to plain-name lookup.
    let vuln_keys = versions.ecosystem.map(|ecosystem| {
        crate::osv::vulnerability_keys(
            parse_result,
            versions.resolved_map(),
            versions.candidates_map(),
            formatter,
            ecosystem,
        )
    });

    // Computed once and shared by `skip_reason_notice` below and the main per-dependency
    // loop's `RuleContext`, so `normalize_package_name` (an allocating call) never runs
    // twice for the same dependency (#1392 code-review finding 4). A synthetic `name_range()`
    // has no real document position and every rule anchors on it (critic S1, #905), so those
    // dependencies are dropped here rather than skipped in each consumer.
    let keyed_deps: Vec<(&P::Dep, PackageKey)> = deps
        .iter()
        .filter(|dep| dep.name_span() != crate::NameSpan::Synthetic)
        .map(|dep| (dep, PackageKey::new(dep.name(), formatter)))
        .collect();

    dependency_ceiling_notice(&mut diagnostics, parse_result);
    invalid_minimum_stability_notice(&mut diagnostics, parse_result);
    invalid_declaration_notices(&mut diagnostics, parse_result);
    offline_notice(&mut diagnostics, versions, deps);
    skip_reason_notice(
        &mut diagnostics,
        &keyed_deps,
        versions,
        uri,
        vuln_keys.as_ref(),
    );
    blocked_and_rejected_registry_diagnostics(&mut diagnostics, parse_result, deps);

    let suppression = versions
        .suppression
        .map_or_default(|set| set.resolve(formatter));

    for (dep, key) in &keyed_deps {
        let suppressed = suppression.for_package(key.normalized()).kinds();
        let declared = DeclarationView::of(&versions, key, dep.version_requirement(), formatter);
        let ctx = RuleContext {
            dep: *dep,
            key,
            versions: declared.apply(versions),
            formatter,
            severities,
            freshness,
            now,
            suppressed,
        };

        let start = diagnostics.len();
        let fetch_start = fetch_failed.len();
        let vulnerable_in_use = apply_dependency_rules(
            &mut diagnostics,
            &mut fetch_failed,
            &ctx,
            vuln_keys.as_ref(),
        );
        if !suppressed.is_empty() {
            let kept: Vec<Diagnostic> = diagnostics
                .drain(start..)
                .filter(|d| !suppressed.hides(d.kind(), vulnerable_in_use))
                .collect();
            diagnostics.extend(kept);
        }
        let emitted = diagnostics.iter_mut().skip(start).chain(
            fetch_failed
                .iter_mut()
                .skip(fetch_start)
                .map(|entry| &mut entry.diagnostic),
        );
        for diagnostic in emitted {
            diagnostic.set_subject(*dep);
        }
    }

    push_collapsed_fetch_failures(&mut diagnostics, fetch_failed, uri);
    // Constraints of one Poetry array share a name range, so name-anchored rules repeat.
    let mut seen = std::collections::HashSet::new();
    diagnostics.retain(|d| {
        let name = d.subject().map(|subject| subject.name().clone());
        seen.insert((d.range, d.message().to_owned(), name))
    });
    diagnostics
}

/// Runs the per-dependency rule pipeline (R2-R7) for one dependency.
///
/// Returns the dependency's resolved OSV finding (`None` when clean/skipped/unchecked) so the
/// caller can classify advisory diagnostics when applying user suppression rules.
fn apply_dependency_rules<'a, F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    fetch_failed: &mut Vec<FetchFailureEntry>,
    ctx: &RuleContext<'a, F>,
    vuln_keys: Option<&crate::osv::VulnKeys>,
) -> Option<&'a crate::osv::DependencyVulnerabilities> {
    let dep = ctx.dep;
    if !declares_checked_version(dep) {
        return None;
    }
    // R2, R3, R4 run before both terminal guards below: an OSV / deprecation / in-use-yanked
    // finding must never be hidden by an unrelated "latest" lookup failure (FR-007/US-004).
    let vulnerable_in_use = apply_vulnerability_rule(diagnostics, ctx, vuln_keys);
    // #2512 (M2): transitive lock pins emit advisories only, skipping R2a-R7.
    if dep.is_transitive() {
        return vulnerable_in_use;
    }
    apply_license_policy_rule(diagnostics, ctx);
    apply_typosquat_rule(diagnostics, ctx);
    apply_quarantined_rule(diagnostics, ctx);
    let deprecation_found = apply_deprecation_rule(diagnostics, ctx);
    let in_use_yanked_emitted = apply_in_use_yanked_rule(diagnostics, ctx, deprecation_found);

    let Some(package_versions) = ctx.cached_versions() else {
        apply_unknown_package_rule(diagnostics, fetch_failed, ctx);
        return vulnerable_in_use;
    };

    // Every rule below anchors its diagnostic on the declared version range.
    let Some(version_range) = dep.version_range() else {
        return vulnerable_in_use;
    };
    let version_range: Range = version_range;
    let resolved = ResolvedData {
        package_versions,
        version_range,
    };

    if apply_unsatisfiable_rule(diagnostics, ctx, &resolved) == RuleFlow::Stop {
        return vulnerable_in_use;
    }
    if apply_yanked_only_rule(
        diagnostics,
        ctx,
        &resolved,
        YankedOnlyPrior {
            deprecation_found,
            in_use_yanked_emitted,
        },
    ) == RuleFlow::Stop
    {
        return vulnerable_in_use;
    }
    apply_outdated_rule(diagnostics, ctx, &resolved, vuln_keys, vulnerable_in_use);
    vulnerable_in_use
}

/// Per-dependency inputs every rule in the pipeline reads.
///
/// Bundled so each rule takes one borrow instead of re-threading seven parameters (and so
/// no rule can read state a later refactor forgot to pass it). `VersionData<'a>`,
/// [`crate::freshness::FreshnessSettings`], and [`PublishTime`] are all `Copy`, so
/// `RuleContext` is held by value.
struct RuleContext<'a, F: DependencyFormatter> {
    dep: &'a F::Dep,
    /// Both spellings of `dep`'s name, computed once per dependency because five rules key
    /// their lookups on it.
    key: &'a PackageKey,
    versions: VersionData<'a>,
    formatter: &'a F,
    severities: DiagnosticSeverities,
    /// Whether an "outdated" diagnostic's message should differentiate a release
    /// still within its cooldown window (issue #227 §4.3). Read only by
    /// [`apply_outdated_rule`].
    freshness: crate::freshness::FreshnessSettings,
    /// The instant every publish age in this call is aged against. Read only by
    /// [`apply_outdated_rule`].
    now: PublishTime,
    /// The user-suppressed kinds for this dependency. Read only by [`apply_vulnerability_rule`],
    /// whose "+N more" count must exclude advisories the suppression hides (#1960).
    suppressed: SuppressedKinds,
}

impl<'a, F: DependencyFormatter> RuleContext<'a, F> {
    /// The registry cache entry for this dependency, tried under the normalized name
    /// first and the declared name second. `None` routes the dependency into the
    /// unknown-package family (R5) and ends its evaluation.
    fn cached_versions(&self) -> Option<&'a PackageVersions> {
        self.versions.cached_for(self.key)
    }
}

/// The registry-derived inputs the post-lookup rules (R6a, R6b, R7) share.
///
/// Constructing one requires both a cache hit (see [`RuleContext::cached_versions`])
/// and a declared version range, so a rule that reads either cannot be moved above the
/// guards that produce them.
struct ResolvedData<'a> {
    package_versions: &'a PackageVersions,
    version_range: Range,
}

/// Whether the per-dependency pipeline continues past a rule that is allowed to
/// suppress its successors.
///
/// Only rules that end the dependency's evaluation return this. The #263
/// in-use-version-yanked check (R4) deliberately does **not** return it — it must
/// co-emit with the outdated rule (R7) — so it cannot acquire suppression power
/// without a signature change a reviewer will see. With every rule otherwise
/// returning a plain `bool`, "emitted, does not stop" (R4) and "emitted, stops" (R6a/
/// R6b) would be indistinguishable at the call site — the #437-class confusion this
/// type exists to make visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleFlow {
    /// Evaluate the next rule for this dependency.
    Continue,
    /// Suppress every remaining rule for this dependency.
    Stop,
}

/// One buffered fetch-failure finding, collapsed by [`push_collapsed_fetch_failures`]
/// (R8).
///
/// `name` and `failure` are kept alongside the built `diagnostic` because the collapse
/// must still name every affected dependency (`related_information`) and must never
/// drop an `Actionable` hint (#478/#485) just because #479's collapse kicked in.
struct FetchFailureEntry {
    name: String,
    diagnostic: Diagnostic,
    failure: Option<FetchFailure>,
}

/// The two upstream-rule facts [`apply_yanked_only_rule`] gates on.
///
/// Bundled solely so its one construction site (in the orchestrator) uses Rust's
/// field-named struct-literal syntax instead of two adjacent positional `bool`
/// arguments — field-name binding is order-independent, so it rules out a silent
/// argument swap the same way [`offline_notice`]'s `versions`/`deps` parameters do for
/// its own two bools. Not threaded any further than that one call site. This is a
/// different fix than the `PriorFindings` struct an earlier draft of this refactor
/// used and the implementation critic had removed (M1): that one was rejected for a
/// false *conflation* safety claim ("mixing up which finding fed which field can't
/// happen"), not for this *argument-order* concern, and it was also passed as a
/// parameter to a second function beyond its one true reader — this type is not.
struct YankedOnlyPrior {
    deprecation_found: bool,
    in_use_yanked_emitted: bool,
}

/// Dependency-count-ceiling notice (#796).
///
/// Not part of the R0-R8 per-dependency pipeline below: a manifest whose dependency
/// count exceeded `deps-lsp`'s per-document ceiling
/// ([`crate::dependency_cap::MAX_DEPENDENCIES_PER_DOCUMENT`]) already had
/// `ParseResult::dependencies` truncated by `ecosystem::parse_manifest_blocking` before
/// this function ever saw it — every rule below only evaluates the retained subset. This
/// surfaces that truncation instead of leaving it silent, using the same file-level
/// `Position(0,0)` placement as [`offline_notice`], and runs first so it precedes every
/// other diagnostic in the returned `Vec`.
///
/// Reads: `parse_result.dependency_truncation()`.
/// Emits: at most one [`Severity::Information`].
fn dependency_ceiling_notice(diagnostics: &mut Vec<Diagnostic>, parse_result: &dyn ParseResult) {
    if let Some(crate::DependencyTruncation { kept, total }) = parse_result.dependency_truncation()
    {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticKind::Notice,
                Range {
                    start: Position::new(0, 0),
                    end: Position::new(0, 0),
                },
                format!(
                    "manifest declares {total} dependencies, exceeding deps-lsp's per-document \
                     limit of {kept}; only the first {kept} are tracked, fetched, and checked \
                     against the registry"
                ),
            )
            .with_severity(Severity::Information),
        );
    }
}

/// Invalid `minimum-stability`-style manifest field notice (#1444).
///
/// Not part of the R0-R8 per-dependency pipeline below: like
/// [`dependency_ceiling_notice`], this is a document-level fact, not a per-dependency one.
/// Composer's `minimum-stability` selection still falls back to
/// [`crate::selection::StabilityFloor::Stable`] exactly as it did before #1444 — this notice
/// makes that fallback visible instead of silent, rather than changing the fallback itself.
///
/// Reads: `parse_result.invalid_minimum_stability()`.
/// Emits: at most one [`Severity::Warning`], at the offending value's own range (or the
/// declaring key's range for a non-string value — see
/// [`crate::selection::InvalidStabilityOccurrence`]'s own doc).
fn invalid_minimum_stability_notice(
    diagnostics: &mut Vec<Diagnostic>,
    parse_result: &dyn ParseResult,
) {
    if let Some(occurrence) = parse_result.invalid_minimum_stability() {
        let raw = sanitize_and_truncate_for_diagnostic(&occurrence.raw, MAX_DIAGNOSTIC_VALUE_CHARS);
        diagnostics.push(
            Diagnostic::new(
                DiagnosticKind::Notice,
                occurrence.range,
                format!(
                    "minimum-stability \"{raw}\" is not one of dev, alpha, beta, RC, stable; \
                     \"stable\" is assumed when choosing the latest version"
                ),
            )
            .with_severity(Severity::Warning),
        );
    }
}

/// Notice for each declaration the parser skipped as invalid (#2170).
///
/// Without it a malformed entry is dropped silently and the user sees no sign that the
/// dependency is not being checked.
///
/// Reads: `parse_result.invalid_declarations()`.
/// Emits: one [`Severity::Warning`] per occurrence, at the declaration's own range, naming its
/// sanitized key ("unnamed declaration" when nothing is left of it) and the rejection reason.
fn invalid_declaration_notices(diagnostics: &mut Vec<Diagnostic>, parse_result: &dyn ParseResult) {
    for occurrence in parse_result.invalid_declarations() {
        let key = sanitize_and_truncate_for_diagnostic(
            &redact_declaration_key(&occurrence.key),
            MAX_DIAGNOSTIC_VALUE_CHARS,
        );
        let problem = match occurrence.reason {
            InvalidDeclarationReason::MalformedCoordinate => "is not a well-formed coordinate",
            InvalidDeclarationReason::MissingCoordinate => "declares no coordinate",
            InvalidDeclarationReason::UnsupportedValue => "has an unsupported value",
            InvalidDeclarationReason::UnresolvedImport => {
                "imports a file that could not be followed"
            }
            InvalidDeclarationReason::ReplacedByWorkspace => "is replaced by go.work",
        };
        let subject = if key.is_empty() {
            "unnamed declaration".to_owned()
        } else {
            format!("declaration \"{key}\"")
        };
        diagnostics.push(
            Diagnostic::new(
                DiagnosticKind::Notice,
                occurrence.range,
                format!("{subject} {problem} and is not checked"),
            )
            .with_severity(Severity::Warning),
        );
    }
}

/// R0 — file-level "offline" notice (#483 S2/I2).
///
/// `network.offline` silently degrades every diagnostic in this pipeline that depends
/// on a registry/OSV fetch — vulnerabilities never queried, "unknown"/"outdated"/
/// deprecation checks all working from whatever was already cached. Absence of a
/// warning must not read as "safe" in this *persistent, user-configured* mode. One
/// file-level diagnostic, not per-dependency: emitting one per affected dependency
/// (the per-dependency fetch-failure arm inside [`apply_unknown_package_rule`] is
/// suppressed while offline for exactly this reason, R5b below) would be strictly
/// noisier than the failure toast this same PR suppresses for being "unusable" — the
/// two must not contradict each other.
///
/// Reads: `versions.offline`, `deps` (only to check non-emptiness — takes the slice
/// itself, not two positional bools, so a caller can never silently swap them).
/// Emits: at most one [`Severity::Information`] at `Position(0,0)`, appended
/// first so it always precedes every other diagnostic in the returned `Vec`.
/// Suppressed by: nothing. Suppresses: R5b (see [`apply_unknown_package_rule`]).
fn offline_notice<D: Dependency>(
    diagnostics: &mut Vec<Diagnostic>,
    versions: VersionData<'_>,
    deps: &[D],
) {
    if versions.network.is_offline() && !deps.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticKind::Notice,
                Range {
                    start: Position::new(0, 0),
                    end: Position::new(0, 0),
                },
                "The session is offline (network.offline): dependency and vulnerability data \
                 reflects only what was already cached, not the current registry state",
            )
            .with_severity(Severity::Information),
        );
    }
}

/// Whether `reason` is transient/environment-dependent enough to warrant the persistent,
/// document-level [`skip_reason_notice`] (issue #1392 M1) — as opposed to
/// `NonRegistrySource`/`UnmappableName`/`UnmappableEcosystem`/`UnmatchableVersion` (a floating
/// `@v4` tag is the norm for GitHub Actions, not a transient state), which are structurally
/// permanent for as long as the dependency is declared the way it is (every `deno.json`
/// `jsr:` dependency is `UnmappableName` forever, for example) and would otherwise leave a
/// standing, unresolvable Problems-panel entry. `push_skip_reason_footer_hover_section`
/// has no such restriction: it renders per-dependency, on demand, not as a standing
/// diagnostic, so it uses [`SkipReason::unchecked_reason`] directly for every
/// non-`NonRegistrySource` variant.
///
/// [`SkipReason::SiblingTagsUnknown`] (phase A's truncated tag list or cold/failed tag fetch, and phase B's unknown
/// candidate siblings alike) is hover-only by design: for a repository over the tag fetch cap it
/// is as permanent as the structural reasons, so a standing Problems-panel entry could never be
/// resolved. [`SkipReason::UnverifiedRegistrySource`] is hover-only for the same reason: it holds
/// for as long as the registry override is configured. [`SkipReason::LockAlternativesUnchecked`]
/// is hover-only too: it follows from the lock file's shape, which a user cannot change per
/// dependency. [`SkipReason::PrivateRegistrySource`] is hover-only like the unverified mirror.
const fn should_notify_in_diagnostics(reason: SkipReason) -> bool {
    match reason {
        SkipReason::NoConcreteVersion
        | SkipReason::ResolvedTagNotFullVersion
        | SkipReason::CanonicalNameUnconfirmed
        | SkipReason::QueryFailed
        | SkipReason::Truncated
        | SkipReason::UnevaluableAdvisoryRange
        | SkipReason::InvalidAdvisoryRecord => true,
        SkipReason::NonRegistrySource
        | SkipReason::UnverifiedRegistrySource
        | SkipReason::UnresolvedRepositorySource
        | SkipReason::PrivateRegistrySource
        | SkipReason::UnmappableName
        | SkipReason::TemplatedName
        | SkipReason::UnmappableEcosystem
        | SkipReason::UnmatchableVersion
        | SkipReason::SiblingTagsUnknown
        | SkipReason::LockAlternativesUnchecked
        | SkipReason::VersionSelector => false,
    }
}

/// R0b — file-level "vulnerability data not checked" notice for non-offline
/// `SkipReason`s (issue #1392), extending [`offline_notice`]'s #483 mechanism to the far
/// more common case where the OSV scan itself skipped a dependency — most often
/// `NoConcreteVersion`: a semver-range requirement with no committed lock file, which is
/// how most real `Cargo.toml`/`package.json` dependencies are declared. Without this,
/// such a dependency's vulnerability section renders nothing and is visually
/// indistinguishable from one that was scanned and found clean.
///
/// Wording deliberately states only the fact ("no resolved or exact version was
/// available"), not a remedy: adding/updating a lock file does not itself re-run the OSV
/// scan for an already-open document (a separate, pre-existing staleness gap tracked
/// outside #1392), so a phrase like "add a lock file to fix this" would overclaim.
///
/// One file-level diagnostic, not per-dependency, for the same noise reason
/// [`offline_notice`] documents just above: `NoConcreteVersion` alone would otherwise put
/// an "Information" squiggle on nearly every dependency in a lockfile-less manifest. Every
/// individual skipped dependency still survives via `related_information` (name + its own
/// reason), capped at [`MAX_BLOCKED_REGISTRY_RELATED_INFO`] like
/// `push_collapsed_registry_diagnostics`'s sibling cap, so the notice never grows
/// unbounded with document size.
///
/// Suppressed while `versions.offline`: [`offline_notice`] already covers that case with
/// broader wording (version *and* vulnerability data unchecked); showing both would be
/// redundant. Only counts reasons [`should_notify_in_diagnostics`] accepts — unlike the
/// hover footer, `UnmappableName`/`UnmappableEcosystem` are excluded here (M1), alongside
/// `NonRegistrySource` (`unchecked_reason` returns `None` for it).
///
/// Reads: `versions.offline`, `versions.vulnerabilities`, looked up per dependency via the
/// shared [`resolve_scan_outcome`] (name-range key, then normalized name, then declared
/// name — the same chain [`apply_vulnerability_rule`] and `hover::generate_hover` use) —
/// not by iterating the vulnerability map's values directly, which would double-count
/// nothing but also silently drop or misattribute duplicate-name occurrences pinned to
/// different versions (#394 S2's same concern), or surface a stale entry for a dependency
/// no longer in `deps` at all. `keyed_deps` is precomputed once by the caller and
/// shared with the main per-dependency loop, so `EcosystemFormatter::normalize_package_name`
/// (an allocating call) never runs twice for the same dependency.
/// Emits: at most one [`Severity::Information`] at `Position(0,0)`, appended right after
/// [`offline_notice`] so both file-level R0 notices stay adjacent.
fn skip_reason_notice<D: Dependency>(
    diagnostics: &mut Vec<Diagnostic>,
    keyed_deps: &[(&D, PackageKey)],
    versions: VersionData<'_>,
    uri: &url::Url,
    vuln_keys: Option<&crate::osv::VulnKeys>,
) {
    if versions.network.is_offline() {
        return;
    }
    let Some(vulnerabilities) = versions.vulnerabilities else {
        return;
    };

    struct SkippedEntry {
        // Redacted via `redact_name_for_diagnostic` before storage (#1392 code-review
        // finding 1) — `PackageName` is unbounded/unvalidated registry-adjacent input,
        // the same sink `push_vulnerability_diagnostics`/`push_deprecation_diagnostic`
        // already guard.
        name: String,
        range: Range,
        reason_text: &'static str,
    }

    let mut entries: Vec<SkippedEntry> = Vec::new();
    for (dep, key) in keyed_deps {
        let outcome = resolve_scan_outcome(vulnerabilities, *dep, vuln_keys, key);

        if let Some(ScanOutcome::Skipped(reason)) = outcome
            && should_notify_in_diagnostics(*reason)
            && let Some(reason_text) = reason.unchecked_reason()
        {
            entries.push(SkippedEntry {
                name: redact_name_for_diagnostic(dep.name()),
                range: version_anchor_range(*dep),
                reason_text,
            });
        }
    }
    if entries.is_empty() {
        return;
    }

    let count = entries.len();
    let dependency_word = if count == 1 {
        "dependency"
    } else {
        "dependencies"
    };
    let mut distinct_reasons: Vec<&'static str> =
        entries.iter().map(|entry| entry.reason_text).collect();
    distinct_reasons.sort_unstable();
    distinct_reasons.dedup();
    let joined_reasons = distinct_reasons.join("; ");

    let shown = entries.len().min(MAX_BLOCKED_REGISTRY_RELATED_INFO);
    #[expect(
        clippy::indexing_slicing,
        reason = "shown is entries.len().min(...), so entries[..shown] is always in bounds"
    )]
    let mut related_information: Vec<RelatedInformation> = entries[..shown]
        .iter()
        .map(|entry| {
            RelatedInformation::new(
                uri.clone(),
                entry.range,
                format!("'{}': {}", entry.name, entry.reason_text),
            )
        })
        .collect();
    let remaining = entries.len() - shown;
    if remaining > 0 {
        related_information.push(RelatedInformation::new(
            uri.clone(),
            Range {
                start: Position::new(0, 0),
                end: Position::new(0, 0),
            },
            format!("and {remaining} more dependencies not checked for vulnerabilities"),
        ));
    }

    diagnostics.push(
        Diagnostic::new(
            DiagnosticKind::Notice,
            Range {
                start: Position::new(0, 0),
                end: Position::new(0, 0),
            },
            format!(
                "vulnerability data was not checked for {count} {dependency_word}: \
                 {joined_reasons}"
            ),
        )
        .with_severity(Severity::Information)
        .with_related_information(related_information),
    );
}

/// R1/R1b — blocked- and rejected-registry notices (#443/plan-1b §1.7, #1438).
///
/// A registry index blocked by `registries.workspace_registries`, or a registry-config entry
/// rejected for any other reason (malformed URL, non-https, embedded userinfo, undefined
/// `${VAR}`, ...), must not degrade silently. Independent of the dependency loop below: an
/// affected dependency never reaches version resolution, so it would otherwise leave no trace
/// at all in the editor.
///
/// Reads: `parse_result.blocked_registries()` and `parse_result.rejected_registries()` —
/// independent data sources (an ecosystem's own config layer guarantees no dependency is ever
/// reported by both, see [`crate::net_policy::RegistryRejectionClassifier`]'s doc), each run
/// through [`declaration_grouped_registry_diagnostics`] separately so the two mechanisms never
/// interact. `dependency_names` is built at most once here (#1438 code review finding 3;
/// #1242/#1246's original "skip the redaction pass when nothing to report" optimization now
/// covers both paths together, not just the blocked one) and shared by both.
///
/// Emits: one diagnostic per **distinct declaration key** per path ([`Severity::Information`]
/// for a block, [`Severity::Warning`] for a rejection), anchored at the first affected
/// dependency's range — message truncated at [`MAX_DIAGNOSTIC_VALUE_CHARS`]. Every *other*
/// dependency sharing that declaration key survives via `related_information` on that same
/// diagnostic, up to [`MAX_BLOCKED_REGISTRY_RELATED_INFO`] named individually plus a trailing
/// "+N more" entry beyond that (#944 M8/S2), rather than being silently dropped. Pushed after
/// R0, before any per-dependency diagnostic. Suppressed by: nothing. Suppresses: nothing.
///
/// Grouped by declaration key, not by `(class/reason, raw value)` (#925 S2, then corrected by
/// a later code-review pass): a config-global declaration (e.g. a single blocked npm `.npmrc`
/// top-level `registry=` line, or one `NuGet.Config` `<add key>` source) applies identically
/// to every dependency it affects, so pushing one entry per *dependency* — as each ecosystem's
/// `ParseResult` override does — can fan out to as many identical diagnostics as dependencies
/// affected (up to [`crate::MAX_DEPENDENCIES_PER_DOCUMENT`]) for one underlying declaration.
/// Grouping by value instead of the declaration key looked equivalent but was not: two
/// *independently* declared sources that merely happen to share a raw value (e.g. an npm
/// top-level `registry=` and an unrelated `@scope:registry=`, both routed to the same URL)
/// would silently collapse to one diagnostic, leaving every dependency routed through the
/// second declaration with no diagnostic at all — see [`ParseResult::blocked_registries`]'s
/// own doc for why the key must identify the declaration, never the value.
fn blocked_and_rejected_registry_diagnostics<D: Dependency>(
    diagnostics: &mut Vec<Diagnostic>,
    parse_result: &dyn ParseResult,
    deps: &[D],
) {
    let blocked = parse_result.blocked_registries();
    let rejected = parse_result.rejected_registries();
    if blocked.is_empty() && rejected.is_empty() {
        // #1242/#1246 perf follow-up: nothing to report (the common case) — skip building
        // `dependency_names` below, which would otherwise redact every dependency's name
        // unconditionally for a map neither path would read.
        return;
    }

    // Built once, not per sibling occurrence nor per path (#944 M3, #1438 code review finding
    // 3), for `related_information` naming; keyed on `Range` to match
    // `RegistryOccurrence::range`'s type (#1071 S2). Redacted via `redact_name_for_diagnostic`
    // (#1242, #1246): this name reaches the same client-visible `related_information` text as
    // `FetchFailureEntry.name`.
    let dependency_names: HashMap<Range, String> = deps
        .iter()
        .map(|dep| (dep.name_range(), redact_name_for_diagnostic(dep.name())))
        .collect();
    let uri = parse_result.uri();

    if !blocked.is_empty() {
        declaration_grouped_registry_diagnostics(
            diagnostics,
            blocked,
            uri,
            &dependency_names,
            build_blocked_registry_diagnostic,
            |name| match name {
                Some(name) => format!("'{name}' also blocked by the same registry policy"),
                None => "also blocked by the same registry policy".to_string(),
            },
            |remaining| {
                format!(
                    "and {remaining} more dependencies also blocked by the same registry policy"
                )
            },
        );
    }
    if !rejected.is_empty() {
        declaration_grouped_registry_diagnostics(
            diagnostics,
            rejected,
            uri,
            &dependency_names,
            build_rejected_registry_diagnostic,
            |name| match name {
                Some(name) => format!("'{name}' also rejected by the same registry entry"),
                None => "also rejected by the same registry entry".to_string(),
            },
            |remaining| {
                format!(
                    "and {remaining} more dependencies also rejected by the same registry entry"
                )
            },
        );
    }
}

/// Groups `occurrences` by declaration key and pushes one collapsed diagnostic per group —
/// the algorithm shared by [`blocked_and_rejected_registry_diagnostics`]'s two call sites
/// (#1438 code review finding 4: previously two near-identical ~60-line copies, one per
/// occurrence type). `build_diagnostic` renders one occurrence; `sibling_message`/
/// `remaining_message` render a collapsed group's `related_information` text, the one place
/// the two callers' wording genuinely differs.
fn declaration_grouped_registry_diagnostics<O: RegistryOccurrence>(
    diagnostics: &mut Vec<Diagnostic>,
    occurrences: Vec<O>,
    uri: &url::Url,
    dependency_names: &HashMap<Range, String>,
    build_diagnostic: impl Fn(&O) -> Diagnostic,
    sibling_message: impl Fn(Option<&str>) -> String,
    remaining_message: impl Fn(usize) -> String,
) {
    // #944 M3: `HashMap` grouping keeps this O(n); `order` preserves first-seen declaration-key
    // order so output stays deterministic independent of `HashMap` iteration order.
    let mut order: Vec<String> = Vec::new();
    let mut groups: HashMap<String, Vec<O>> = HashMap::new();
    for occurrence in occurrences {
        let key = occurrence.declaration_key().to_string();
        groups
            .entry(key.clone())
            .or_insert_with(|| {
                order.push(key.clone());
                Vec::new()
            })
            .push(occurrence);
    }

    for key in order {
        if let Some(entries) = groups.remove(&key) {
            push_collapsed_registry_diagnostics(
                diagnostics,
                entries,
                uri,
                dependency_names,
                &build_diagnostic,
                &sibling_message,
                &remaining_message,
            );
        }
    }
}

/// Builds the [`Diagnostic`] for one [`BlockedRegistryOccurrence`], anchored at its own range.
///
/// Includes `declaration_key` alongside `raw_value` (impl-critic M1 on #965/#966): without it,
/// two independently declared sources sharing the same `raw_value` — a real, intended shape,
/// see [`BlockedRegistryOccurrence::raw_value`]'s own doc — render as byte-identical messages,
/// even though each is its own diagnostic anchored at a different declaration.
fn build_blocked_registry_diagnostic(occurrence: &BlockedRegistryOccurrence) -> Diagnostic {
    // #936: redact before truncating so host/path stay identifiable while a query-string
    // credential never reaches this client-visible diagnostic.
    let redacted_value = RedactedUrl::new(&occurrence.raw_value).into_inner();
    // `declaration_key` is opaque (e.g. "top-level") for most ecosystems and would be mangled
    // by an unconditional userinfo-scan, so redaction only runs when the key looks like a URL —
    // see `redact_declaration_key`'s own doc comment for the exact gate and its history (#981,
    // #993).
    let redacted_key = redact_declaration_key(&occurrence.declaration_key);
    Diagnostic::new(
        DiagnosticKind::Notice,
        occurrence.range,
        format!(
            "registry index \"{}\" {} (host class: {}; declaration: {}){}",
            sanitize_and_truncate_for_diagnostic(&redacted_value, MAX_DIAGNOSTIC_VALUE_CHARS),
            occurrence.block.reason(),
            occurrence.block.class(),
            sanitize_and_truncate_for_diagnostic(&redacted_key, MAX_DIAGNOSTIC_VALUE_CHARS),
            occurrence.block.hint_suffix(),
        ),
    )
    .with_severity(Severity::Information)
}

/// Builds the [`Diagnostic`] for one [`RejectedRegistryOccurrence`], anchored at its own
/// range — mirrors [`build_blocked_registry_diagnostic`]'s shape.
fn build_rejected_registry_diagnostic(occurrence: &RejectedRegistryOccurrence) -> Diagnostic {
    let redacted_value = RedactedUrl::new(&occurrence.raw_value).into_inner();
    let redacted_key = redact_declaration_key(&occurrence.declaration_key);
    Diagnostic::new(
        DiagnosticKind::Notice,
        occurrence.range,
        format!(
            "registry entry \"{}\" rejected: {} (declaration: {})",
            sanitize_and_truncate_for_diagnostic(&redacted_value, MAX_DIAGNOSTIC_VALUE_CHARS),
            occurrence.reason,
            sanitize_and_truncate_for_diagnostic(&redacted_key, MAX_DIAGNOSTIC_VALUE_CHARS),
        ),
    )
    // impl-critic M1 (#1438 code review): `Warning`, not `Information` like the sibling
    // `BlockedHost` diagnostic — every reason here either is itself an unintended
    // misconfiguration, or (NuGet's `UnsupportedFeedKind`, issue #1504) is only ever reported
    // when it leaves the dependency with no usable source at all — neither is `BlockedHost`'s
    // deliberate policy decision, so both warrant the same severity.
    .with_severity(Severity::Warning)
}

/// R1/R1b collapse (#944 M8, capped per S2; genericized over [`RegistryOccurrence`] by #1438
/// code review finding 4): mirrors [`push_collapsed_fetch_failures`]'s pattern so two
/// dependencies sharing one declaration both stay discoverable, instead of the second silently
/// losing its diagnostic to dedup. `0` -> nothing. `1` -> the single diagnostic verbatim.
/// `n >= 2` -> one diagnostic anchored at the first occurrence's own range, with
/// `related_information` naming up to [`MAX_BLOCKED_REGISTRY_RELATED_INFO`] other affected
/// dependencies at their own range, plus a trailing "+N more" entry beyond that cap.
fn push_collapsed_registry_diagnostics<O: RegistryOccurrence>(
    diagnostics: &mut Vec<Diagnostic>,
    entries: Vec<O>,
    uri: &url::Url,
    dependency_names: &HashMap<Range, String>,
    build_diagnostic: &impl Fn(&O) -> Diagnostic,
    sibling_message: &impl Fn(Option<&str>) -> String,
    remaining_message: &impl Fn(usize) -> String,
) {
    #[expect(
        clippy::indexing_slicing,
        reason = "the 0/1 arms are matched separately, so this arm only runs with len() >= 2, \
                  making both entries[0] and the entries[1..] slice below valid"
    )]
    match entries.len() {
        0 => {}
        1 => diagnostics.extend(entries.iter().map(build_diagnostic)),
        _ => {
            let diagnostic = build_diagnostic(&entries[0]);
            let siblings = &entries[1..];
            let shown = siblings.len().min(MAX_BLOCKED_REGISTRY_RELATED_INFO);
            #[expect(
                clippy::indexing_slicing,
                reason = "shown is siblings.len().min(...), so siblings[..shown] is always \
                          in bounds"
            )]
            let mut related_information: Vec<RelatedInformation> = siblings[..shown]
                .iter()
                .map(|occurrence| {
                    let range = occurrence.range();
                    let name = dependency_names.get(&range).map(String::as_str);
                    RelatedInformation::new(uri.clone(), range, sibling_message(name))
                })
                .collect();
            let remaining = siblings.len() - shown;
            if remaining > 0 {
                related_information.push(RelatedInformation::new(
                    uri.clone(),
                    diagnostic.range,
                    remaining_message(remaining),
                ));
            }
            diagnostics.push(diagnostic.with_related_information(related_information));
        }
    }
}

/// R2 — OSV vulnerability findings (#394 S2, FR-007/US-004).
///
/// Emitted before either terminal guard in the orchestrator (registry outage, no
/// version range) so a registry failure never suppresses an OSV finding — the two are
/// independent data sources.
///
/// Reads: `ctx.versions.vulnerabilities`; `vuln_keys` looked up by `ctx.dep.name_range()`
/// (#394 S2, preferred), falling back to `ctx.normalized_name`, then `ctx.dep.name()` —
/// first `Some(ScanOutcome::Vulnerable(_))` wins.
/// Emits: N advisory diagnostics (in `dv.advisories.items()` order) plus an optional
/// "+N more advisories" entry, via [`push_vulnerability_diagnostics`].
/// Suppressed by: nothing — not gated on `can_resolve_source`.
/// Suppresses: nothing.
///
/// Returns the resolved [`crate::osv::DependencyVulnerabilities`] (`None` when this
/// dependency is clean/skipped/unchecked) so the orchestrator can thread it into R7's
/// [`flagged_latest_duplicates_vulnerability_finding`] (issue #1532 code-review finding 3)
/// instead of that function re-running the identical [`resolve_scan_outcome`] lookup.
fn apply_vulnerability_rule<'a, F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'a, F>,
    vuln_keys: Option<&crate::osv::VulnKeys>,
) -> Option<&'a crate::osv::DependencyVulnerabilities> {
    let vulnerabilities = ctx.versions.vulnerabilities?;
    let Some(ScanOutcome::Vulnerable(dv)) =
        resolve_scan_outcome(vulnerabilities, ctx.dep, vuln_keys, ctx.key)
    else {
        return None;
    };
    push_vulnerability_diagnostics(
        diagnostics,
        ctx.dep,
        dv,
        ctx.formatter,
        ctx.suppressed,
        ExemptionCheck::new(ctx.versions.advisory_exemptions, ctx.now),
    );
    Some(dv)
}

/// R2a — SPDX license-policy violation (issue #661, spec 010 Phase 2).
///
/// Runs between R2 and R3 in the pipeline (not renumbered as R3 to avoid relabeling every
/// subsequent rule's doc comment) — independent of registry-cache lookup like R2/R3/R4, so
/// it must never be hidden by an unrelated "latest" lookup failure.
///
/// Reads: `ctx.versions.license_policy` — the gate; `None` (no policy configured) or an
/// empty policy means nothing to check. `deps-lsp`'s `handlers/diagnostics.rs::
/// generate_diagnostics_internal` attaches this unconditionally at every diagnostics-
/// generation call site (pull *and* push paths alike — see
/// [`super::VersionData::license_policy`]'s doc comment), so this is a no-op only when no
/// policy is actually configured. `ctx.versions.license_prefetch`, keyed by normalized
/// package name — today populated for tier-3 ecosystems only (Dart/Swift/Gradle/Deno, see
/// that field's own doc comment), but this rule makes no ecosystem-specific assumption and
/// needs no change as coverage widens. A dependency with no entry in `license_prefetch` is
/// silently skipped (NFR-003 graceful degradation) — there is no license data to evaluate,
/// which must never be treated as a violation.
/// Emits: at most one diagnostic (`LICENSE_POLICY_VIOLATION_DIAGNOSTIC_CODE`) on
/// `ctx.dep.name_range()` via [`crate::licenses::evaluate`] — [`ViolationReason::Denied`]
/// renders [`Severity::Error`], [`ViolationReason::NotAllowed`]
/// [`Severity::Warning`] (severity is not user-configurable: spec 010 plan.md's
/// resolved config shape is `{ allow?, deny? }` only).
/// Suppressed by: nothing outright — a [`crate::LicenseSource::PomFreeText`] ecosystem's
/// (Gradle's Maven Central POM) license names are free text (e.g. `"The Apache Software
/// License, Version 2.0"`), never SPDX identifiers, so they are normalized via
/// [`resolve_license_entries`] before evaluation (issue #679/#687/#688; previously
/// Gradle was excluded from this rule entirely, issue #660/#661 critic C2). An entry the
/// normalization table doesn't recognize is dropped rather than guessed at, and if *any*
/// of a dependency's declared license entries fails to normalize, this rule suppresses
/// only a `NotAllowed` conclusion (issue #679 critic S1: the surviving, normalized
/// entries are incomplete evidence — an allow-list check that fires on "no entry
/// matches" would otherwise manufacture a false violation from the entries that happened
/// to drop). A `Denied` conclusion is still emitted even with a partially-unrecognized
/// license list, since a normalized entry matching `deny` is real evidence regardless of
/// what else on the POM wasn't recognized — dropping entries can only ever *miss* a
/// denial, never fabricate one.
/// Suppresses: nothing.
fn apply_license_policy_rule<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'_, F>,
) {
    let Some(policy) = ctx.versions.license_policy else {
        return;
    };
    let Some(license) = ctx
        .versions
        .license_prefetch
        .and_then(|prefetch| prefetch.get(ctx.key.normalized()))
    else {
        return;
    };
    let license_source = ctx.versions.license_source.unwrap_or_default();
    let (normalized_license, all_matched) = resolve_license_entries(license_source, license);
    let suppress_not_allowed = !all_matched;
    let Some(violation) = evaluate_license_policy(&normalized_license, policy) else {
        return;
    };
    if suppress_not_allowed && violation.reason == ViolationReason::NotAllowed {
        return;
    }

    let severity = match violation.reason {
        ViolationReason::Denied => Severity::Error,
        ViolationReason::NotAllowed => Severity::Warning,
    };
    diagnostics.push(
        Diagnostic::new(
            DiagnosticKind::LicensePolicy,
            ctx.dep.name_range(),
            format!(
                "{}: {} {}",
                redact_name_for_diagnostic(ctx.dep.name()),
                sanitize_and_truncate_for_diagnostic(
                    &violation.license,
                    MAX_DIAGNOSTIC_VALUE_CHARS
                ),
                violation.reason
            ),
        )
        .with_severity(severity),
    );
}

/// R2b — typosquat-suspect declared-dependency signal (issue #1437, spec 071).
///
/// Reads `ctx.versions.typosquat_prefetch`, a background pre-fetch
/// (`deps-lsp::document::typosquat::run_typosquat_prefetch`) merged into `VersionData`
/// before this pipeline runs — see that field's doc for why this lives directly inside
/// [`generate_diagnostics_from_cache`] rather than behind `ParsedManifest::generate_diagnostics`'s
/// default impl (issue #1437 security-review finding: an ecosystem override that calls
/// this function directly, as `deps-npm`'s catalog-diagnostics override does, must not be
/// able to bypass the typosquat signal, exactly the same "picked up automatically by every
/// caller" contract [`apply_license_policy_rule`] already has via `license_prefetch`). Keyed
/// by normalized package name. A dependency with no entry — the feature
/// disabled, the ecosystem not deps.dev-covered, offline, or no candidate clearing the ratio
/// gate — is silently skipped (NFR-003 graceful degradation), mirroring
/// [`apply_license_policy_rule`].
/// Emits: at most one [`Severity::Hint`] diagnostic ([`TYPOSQUAT_DIAGNOSTIC_CODE`]) naming
/// the suspected intended package — deliberately the weakest severity in this pipeline (spec
/// FR-004: a *possible* mistake, not a confirmed vulnerability).
/// Suppressed by: `ctx.formatter.source_is_public_registry_content(&ctx.dep.source())`
/// re-checked here (issue #1437 impl-critic N1), not just trusted from prefetch time — a
/// dependency whose source switched from a public registry to path/git/an alternate
/// registry *after* the background prefetch resolved a signal for it must not keep
/// rendering that now-stale hint for a since-privatized dependency; this check is free (no
/// network call, just re-derives from the dependency's current, already-parsed source).
/// Suppresses: nothing.
fn apply_typosquat_rule<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'_, F>,
) {
    let Some(signal) = ctx
        .versions
        .typosquat_prefetch
        .and_then(|signals| signals.get(ctx.key.normalized()))
    else {
        return;
    };
    if !ctx
        .formatter
        .source_is_public_registry_content(&ctx.dep.source())
    {
        return;
    }

    diagnostics.push(
        Diagnostic::new(
            DiagnosticKind::Typosquat,
            ctx.dep.name_range(),
            format!(
                "{} has far fewer dependents ({}) than the similarly named {} ({}) — double-\
                 check this isn't a typo or a typosquat",
                redact_name_for_diagnostic(ctx.dep.name()),
                signal.declared_dependent_count,
                redact_name_for_diagnostic(&PackageName::new(signal.suspected_name.as_str())),
                signal.suspected_dependent_count,
            ),
        )
        .with_severity(Severity::Hint),
    );
}

/// Bounds how many concurrent per-dependency typosquat fetches [`fetch_typosquat_signals`]
/// issues at once — a background, opt-in signal (issue #1437), not on any latency-critical
/// path, mirroring `deps-lsp::document::osv_scan::LICENSE_PREFETCH_CONCURRENCY`'s reasoning.
const TYPOSQUAT_FETCH_CONCURRENCY: usize = 8;

/// [`fetch_typosquat_signals`]'s result: the positive signals found, plus whether every
/// eligible declared dependency's evaluation actually completed (issue #1463).
///
/// A caller deciding whether it may treat this fan-out as a finished check (versus one that
/// must be retried later, e.g. `deps-lsp::document::typosquat::run_typosquat_prefetch`'s
/// debounced-edit gate) needs [`completeness`](Self::completeness) — `signals` alone cannot
/// distinguish "checked every eligible dependency, none were suspects" from "deps.dev was
/// unreachable for at least one of them".
#[derive(Debug, Clone, PartialEq)]
pub struct TyposquatFetchOutcome {
    /// The positive signals resolved, keyed by the ecosystem-normalized package name.
    pub signals: HashMap<NormalizedName, TyposquatSignal>,
    /// [`FetchCompleteness::Complete`] only if every eligible dependency's evaluation — every
    /// deps.dev call it needed — returned a definitive answer, fresh or memoized.
    pub completeness: FetchCompleteness,
}

/// Resolves a [`TyposquatSignal`] for every distinct direct dependency name declared in
/// `parse_result` (issue #1437, spec 071).
///
/// The result is keyed by the name's ecosystem-normalized spelling; the deps.dev request
/// carries the declared spelling of the first occurrence.
///
/// Also reports whether the fan-out actually completed (issue #1463) — see
/// [`TyposquatFetchOutcome`].
///
/// **Not** called from this diagnostics pipeline itself (NFR-002: diagnostics generation
/// must never `.await` a deps.dev fan-out inline) — the sole caller is
/// `deps-lsp::document::typosquat::run_typosquat_prefetch`, a background document-lifecycle
/// task that merges the result into `deps-lsp`'s own `DocumentState::signals.typosquats` map,
/// from which [`VersionData::typosquat_prefetch`] is populated synchronously before
/// [`generate_diagnostics_from_cache`] runs — see that field's doc for the full picture and
/// why this design (not an inline await behind `ParsedManifest::generate_diagnostics`) is also
/// what makes the signal automatically reach every ecosystem's `generate_diagnostics`
/// override, not just ecosystems that remember to opt in. `pub`, not `pub(crate)`: called
/// from outside this crate (`deps-lsp`).
///
/// Zero HTTP requests when `client` is `None` (FR-009: `policy.typosquat.enabled` is
/// `false`), `network` is [`NetworkMode::Offline`](crate::NetworkMode::Offline), or
/// `ecosystem_id` is one of the six ecosystems deps.dev does not cover (FR-002) —
/// all checked before any dependency name is even collected; each such early-out reports
/// [`FetchCompleteness::Complete`], since none of them is a transient condition a retry
/// could resolve.
///
/// `formatter.source_is_public_registry_content(&dep.source())` gates each dependency
/// individually (security review finding, issue #1437): a private/internal/git/path
/// dependency's name must never be sent to deps.dev, mirroring
/// `crate::lsp_helpers::hover`'s `spawn_trust_signal_fetch` — deliberately the stricter
/// `source_is_public_registry_content`, not the weaker `EcosystemFormatter::can_resolve_source`
/// some ecosystems widen to cover any *resolvable* (not necessarily public) registry.
pub async fn fetch_typosquat_signals(
    ecosystem_id: EcosystemId,
    parse_result: &dyn ParseResult,
    formatter: &dyn EcosystemFormatter,
    network: crate::NetworkMode,
    client: Option<&Arc<DepsDevClient>>,
) -> TyposquatFetchOutcome {
    let complete = TyposquatFetchOutcome {
        signals: HashMap::new(),
        completeness: FetchCompleteness::Complete,
    };

    let Some(client) = client else {
        return complete;
    };
    let Some(scope) = DepsDevScope::new(ecosystem_id, network) else {
        return complete;
    };

    let Some(targets) = scope.targets(parse_result.dependencies(), formatter) else {
        return complete;
    };

    let resolved = stream::iter(targets.iter())
        .map(|target| {
            let client = Arc::clone(client);
            async move {
                let (signal, completeness) = client.typosquat_signal(&target).await;
                (target, signal, completeness)
            }
        })
        .buffer_unordered(TYPOSQUAT_FETCH_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;

    let mut signals = HashMap::new();
    let mut completeness = FetchCompleteness::Complete;
    for (target, signal, key_completeness) in resolved {
        completeness = completeness.combine(key_completeness);
        if let Some(signal) = signal {
            signals.insert(target.normalized().clone(), signal);
        }
    }
    TyposquatFetchOutcome {
        signals,
        completeness,
    }
}

/// Collects and batch-fetches GOSSIP cooldown/low-usage findings for every declared
/// dependency of one document (issue #1456, spec 072).
///
/// The deps-lsp-facing counterpart of [`fetch_typosquat_signals`], but issuing ONE
/// `GetFindingsBatch` POST for the whole document (via
/// [`DepsDevClient::gossip_findings_batch`]) rather than one call per dependency.
///
/// **Not** called from this diagnostics pipeline itself (NFR-002, same rationale as
/// [`fetch_typosquat_signals`]) — the sole caller is
/// `deps-lsp::document::gossip_prefetch::run_gossip_prefetch`, a background
/// document-lifecycle task that merges the result into `deps-lsp`'s own
/// `DocumentState::signals.gossip_findings` map, from which
/// [`crate::lsp_helpers::VersionData::gossip_prefetch`] is populated synchronously. `pub`,
/// not `pub(crate)`: called from outside this crate (`deps-lsp`).
///
/// Zero HTTP requests when `client` is `None` (`policy.gossip.enabled` is `false`),
/// `network` is [`NetworkMode::Offline`](crate::NetworkMode::Offline), or `ecosystem_id`
/// is one of the six ecosystems deps.dev does not cover — all checked before
/// any dependency name is even collected.
///
/// `formatter.source_is_public_registry_content(&dep.source())` gates each dependency
/// individually, mirroring [`fetch_typosquat_signals`]'s identical per-dependency privacy
/// gate (issue #1456 FR-009/NFR-005).
pub async fn fetch_gossip_findings_batch(
    ecosystem_id: EcosystemId,
    parse_result: &dyn ParseResult,
    formatter: &dyn EcosystemFormatter,
    network: crate::NetworkMode,
    client: Option<&Arc<DepsDevClient>>,
) -> HashMap<NormalizedName, crate::GossipFindings> {
    let Some(client) = client else {
        return HashMap::new();
    };
    let Some(scope) = DepsDevScope::new(ecosystem_id, network) else {
        return HashMap::new();
    };
    let Some(targets) = scope.targets(parse_result.dependencies(), formatter) else {
        return HashMap::new();
    };

    client.gossip_findings_batch(&targets).await
}

/// Force-refetches GOSSIP findings for `keys` under `ecosystem_id`'s deps.dev system,
/// bypassing the per-package memo (issue #1456, spec 072 FR-011/M21).
///
/// The deps-lsp-facing counterpart of [`fetch_gossip_findings_batch`] (which encapsulates
/// the same `EcosystemId` -> deps.dev `system` mapping `deps_dev_system` is
/// `pub(crate)`-only for), for a caller that has already detected a version-equality
/// mismatch (FR-008) via `DocumentState::signals.gossip_findings` and knows the normal
/// memo-respecting path would just return the same stale answer.
///
/// The request carries each key's declared spelling; the result is keyed by the normalized
/// one, and a response for a name the request did not send is dropped.
///
/// Returns an empty map immediately, with no network call, when `ecosystem_id` isn't one of
/// the eight deps.dev-covered ecosystems — the sole caller,
/// `deps-lsp::document::gossip_prefetch`'s mismatch-detection function, is only ever able to
/// populate `keys` from an ecosystem that already had `gossip_findings` entries in the
/// first place, so this early-out is defensive, not expected to fire in practice.
pub async fn force_refresh_gossip_findings(
    ecosystem_id: EcosystemId,
    keys: &[PackageKey],
    client: &Arc<DepsDevClient>,
) -> HashMap<NormalizedName, crate::GossipFindings> {
    let Some(scope) = DepsDevScope::new(ecosystem_id, crate::NetworkMode::Online) else {
        return HashMap::new();
    };
    let Some(targets) = scope.readmit(keys) else {
        return HashMap::new();
    };

    client.force_refresh_gossip_findings(&targets).await
}

/// R3a — package-level quarantine finding (#2324, PEP 792 `quarantined`).
///
/// Mirrors [`apply_deprecation_rule`]'s `can_resolve_source` guard against the #248
/// coincidental-namesake hazard, runs before the `cached_versions` guard so `"versions": []`
/// packages still surface, and never suppresses R4/R6b/Outdated or gets hidden by
/// `SuppressedKinds::hides`.
fn apply_quarantined_rule<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'_, F>,
) {
    let quarantine = ctx
        .formatter
        .can_resolve_source(&ctx.dep.source())
        .then(|| {
            ctx.versions
                .outcomes
                .and_then(|o| o.quarantine(ctx.key.normalized()))
        })
        .flatten();
    if let Some(quarantine) = quarantine {
        push_quarantined_diagnostic(diagnostics, ctx.dep, quarantine);
    }
}

/// R3 — package-level deprecation finding (#205, I4).
///
/// Emitted independently of the in-use-yanked check (R4), for the same FR-007-style
/// reason as R2 — a registry-reported deprecation must never be suppressed by an
/// unrelated "latest" lookup failure.
///
/// Reads: `ctx.formatter.can_resolve_source(&ctx.dep.source())` **and**
/// `ctx.versions.outcomes.deprecation(ctx.normalized_name)`. I4: the `can_resolve_source`
/// gate is folded into the returned value (not just the push) so this rule, R4's D5
/// gate, and R6b's #437 mirror of it all see the same answer — `versions.outcomes`'
/// deprecation channel is name-keyed, so a git/path/SDK occurrence sharing a name with
/// an unrelated registry-resolved package (the #248 coincidental-namesake hazard) must
/// not surface a diagnostic for a package it doesn't actually resolve against.
/// Emits: 1 deprecation diagnostic (`DEPRECATED_DIAGNOSTIC_CODE`) via
/// [`push_deprecation_diagnostic`].
/// Suppressed by: nothing — never suppressed by a registry outage (same FR-007
/// reasoning as R2).
/// Suppresses: R4 conditionally (D5, see [`apply_in_use_yanked_rule`]), R6b
/// conditionally (#437, see [`apply_yanked_only_rule`]) — both read only this rule's
/// return value (presence), never its content.
fn apply_deprecation_rule<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'_, F>,
) -> bool {
    let deprecation = ctx
        .formatter
        .can_resolve_source(&ctx.dep.source())
        .then(|| {
            ctx.versions
                .outcomes
                .and_then(|o| o.deprecation(ctx.key.normalized()))
        })
        .flatten();
    if let Some(dep_info) = deprecation {
        push_deprecation_diagnostic(
            diagnostics,
            ctx.dep,
            ctx.formatter,
            dep_info,
            ctx.severities,
        );
    }
    deprecation.is_some()
}

/// R4 — in-use-version yanked check (#263, #394 S1, D5).
///
/// Two independent yanked-version checks exist in this pipeline: this one (#263)
/// flags the specific in-use version (lockfile-resolved, or an exact manifest pin)
/// when it is yanked, while R6b ([`apply_yanked_only_rule`], #247) flags a declared
/// *range* requirement that can currently only be satisfied by a yanked version, even
/// with no lockfile at all. They answer different questions and neither subsumes the
/// other, but for a dependency pinned to the one version that also happens to be the
/// only version satisfying its own requirement, both would fire on the same
/// dependency — this rule's return value lets R6b dedup that case.
///
/// The two checks deliberately keep different outdated-interaction policies — this is
/// not an oversight. This (#263) check has no `continue`, so it co-emits alongside an
/// "outdated" diagnostic for the same dependency (see
/// `test_generate_diagnostics_from_cache_yanked_and_outdated_both_emitted`). R6b does
/// `continue`, suppressing "outdated" for the same dependency (see
/// `test_yanked_only_match_suppresses_outdated_diagnostic`). Each policy was
/// independently reviewed and tested before this merge; harmonizing them is out of
/// scope here.
///
/// Reads: `ctx.versions.outcomes.yanked(ctx.normalized_name)` -> `(yanked_version,
/// status)`; `ctx.versions.ecosystem`; `super::resolve_in_use_version(...)`.
/// Gate D5 (`deprecation_found`): a package-level deprecation finding suppresses this
/// check — but only when the underlying yanked finding's status is
/// `AdvisoryDeprecated`, never when it is `Yanked`. A genuine hard yank ("the exact
/// version you pinned was withdrawn") is strictly more actionable than a package-level
/// deprecation notice ("the project is archived"), so it must never be hidden behind
/// one. Requires an *actual* yanked (#263) entry with that status — uses
/// `is_some_and`, **not** `is_none_or`: a vacuous `None` (no #263 entry) must NOT count
/// as "suppress". R6b reads a different data source (`package_versions.yanked`) and,
/// as of #437, applies this identical D5 polarity *independently* from its own matched
/// entry's status, regardless of what this check decided — this is deliberately NOT
/// folded into this rule's return value (an earlier version of this fix did that, and
/// thereby let a suppressed-`AdvisoryDeprecated` #263 entry also silently gate off a
/// same-dependency #247 match whose own aggregate was `Yanked` — reintroducing the
/// exact bug #437 exists to close, just through the other branch).
/// Gate #394 S1: when multiple occurrences share `normalized_name`, the finding
/// recorded under it may belong to a *different* occurrence (e.g.
/// `[dependencies] time = "=0.1.43"`, yanked, and `[dev-dependencies] time =
/// "=0.1.44"`, not yanked — both name-keyed to the same `yanked_version`). Emitting
/// unconditionally would push a false-positive "yanked" diagnostic onto the safe
/// occurrence, for a version string that does not even appear on that line. Gated on
/// `ctx.versions.ecosystem` being set (production always sets it; the check is
/// skipped, matching pre-#394 behavior, for the test fixtures that do not) via
/// `is_none_or`.
/// Emits: 1 yanked diagnostic on [`version_anchor_range`]. Message is
/// deliberately `"{yanked_message()} ({version})"` — do not "harmonize" it with R6b's
/// message (`"{yanked_message()}; latest is {latest}"`), which differs on purpose.
/// Suppressed by: D5 above. Not gated on `can_resolve_source`.
/// Suppresses: nothing — deliberately returns `bool`, not [`RuleFlow`], so it
/// structurally cannot stop the pipeline.
///
/// Returns whether a diagnostic was actually **pushed** — never `true` for a
/// D5-suppressed finding, and never merely "a #263 entry existed". [`apply_yanked_only_rule`]
/// reads this as its dedup gate.
fn apply_in_use_yanked_rule<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'_, F>,
    deprecation_found: bool,
) -> bool {
    let deprecation_suppresses_yanked = deprecation_found
        && ctx
            .versions
            .outcomes
            .and_then(|o| o.yanked(ctx.key.normalized()))
            .is_some_and(|(_, status)| *status != RemovalStatus::Yanked);

    if deprecation_suppresses_yanked {
        false
    } else if let Some((yanked_version, _status)) = ctx
        .versions
        .outcomes
        .and_then(|o| o.yanked(ctx.key.normalized()))
        && ctx.versions.ecosystem.is_none_or(|ecosystem| {
            super::resolve_in_use_version(
                ctx.dep,
                ctx.key,
                ctx.versions.resolved_map(),
                ctx.versions.candidates_map(),
                ctx.formatter,
                ecosystem,
            )
            .as_ref()
                == Some(yanked_version)
        })
    {
        let yanked_version = sanitize_and_truncate_for_diagnostic(
            yanked_version.as_str(),
            MAX_VERSION_DIAGNOSTIC_CHARS,
        );
        diagnostics.push(
            Diagnostic::new(
                DiagnosticKind::Yanked,
                version_anchor_range(ctx.dep),
                format!("{} ({})", ctx.formatter.yanked_message(), yanked_version),
            )
            .with_severity(ctx.severities.yanked),
        );
        true
    } else {
        false
    }
}

/// R5 — unknown-package family. Reached only when [`RuleContext::cached_versions`]
/// returns `None`. Always terminal — the orchestrator `continue`s unconditionally
/// after calling this.
///
/// R5-guard `in_lockfile` (#248): if `ctx.versions.resolved` contains either key, the
/// absence of cached versions is never reported as "unknown" or "invalid name" — a
/// registry fetch may simply have been rate-limited. The one exception (#1884) is an
/// attempted fetch that failed ([`FetchFailure::was_attempted`]): the user still sees
/// R5c, since otherwise the lock-file version hides that the registry was never
/// reached. [`FetchFailure::NotAttempted`] placeholders stay silent for lock-file
/// dependencies.
///
/// `fetch_failure = can_resolve_source(&dep.source()) &&
/// outcomes.fetch_failure(normalized_name)` — a fetch error/timeout (#267) is not
/// evidence the package doesn't exist, so it is reported distinctly from a genuine
/// "not found".
///
/// `match formatter.validate_package_name(dep.name())` — **arm order is
/// load-bearing**:
/// 1. `Err(reason)` without a lock-file version -> R5a
///    `Invalid package name '{name}': {reason}`. Fires regardless of
///    `can_resolve_source`/`fetch_failure` — a fetch failure must never mask an
///    invalid name. With a lock-file version an invalid name stays silent.
/// 2. `Err(_)` with a lock-file version -> nothing (the arm exists so the guarded arm 1
///    cannot fall through to the `Ok` arms).
/// 3. `Ok(())` + `fetch_failure.is_some()` + `versions.offline` -> R5b emits nothing
///    (#483 I2): this is a deliberately configured mode, not a registry outage, and
///    [`offline_notice`]'s file-level notice already covers this dependency.
/// 4. `Ok(())` + `fetch_failure` that is `Some` and (no lock-file version, or
///    [`FetchFailure::was_attempted`]) -> R5c: queued into `fetch_failed`
///    (deferred, collapsed by [`push_collapsed_fetch_failures`] — R8) rather than
///    pushed inline, since a fetch failure is a registry-wide condition that can hit
///    many dependencies identically.
/// 5. `Ok(())` + lock-file version + a reportable [`LookupMiss`] (see
///    [`VersionData::reportable_lookup_miss`]) -> R5f (`NotFound`) or R5g
///    (`NoComparableVersions`) notice, capped at `Information` severity (#1891); otherwise
///    nothing (#248: transport failures and unattributed misses stay silent).
/// 6. `Ok(())` + `NoComparableVersions` without a lock-file version -> R5e emits nothing (#550): the registry
///    fetch succeeded and the package demonstrably exists, it just has zero versions
///    comparable to the declared requirement (e.g. `dtolnay/rust-toolchain`'s only tag
///    `v1` isn't full semver) — reported by neither R5c ("couldn't be asked") nor R5d
///    ("no evidence it exists"). Checked before R5d so it takes priority over the
///    "absent cache entry" heuristic that would otherwise misclassify it.
///    A locally decided miss ([`LookupMiss::NotLookedUp`], #1901) is silent for the same
///    reason: no registry was asked, so there is no evidence either way.
/// 7. `Ok(())` + `can_resolve_source` -> R5d `Unknown package '{name}'`.
/// 8. `Ok(())` -> nothing (#248: unresolvable source, absent cache entry means "never
///    fetched").
fn apply_unknown_package_rule<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    fetch_failed: &mut Vec<FetchFailureEntry>,
    ctx: &RuleContext<'_, F>,
) {
    let dep = ctx.dep;
    let in_lockfile = ctx.versions.is_resolved_for(ctx.dep, ctx.key);

    let can_resolve_source = ctx.formatter.can_resolve_source(&dep.source());
    let fetch_failure: Option<&FetchFailure> = can_resolve_source
        .then(|| {
            ctx.versions
                .outcomes
                .and_then(|o| o.fetch_failure(ctx.key.normalized()))
        })
        .flatten();
    let lookup_miss = ctx
        .versions
        .reportable_lookup_miss(dep, ctx.key, ctx.formatter);
    let silent_miss = matches!(
        ctx.versions.lookup_miss_for(ctx.key),
        Some(LookupMiss::NoComparableVersions | LookupMiss::NotLookedUp)
    );
    match ctx.formatter.validate_package_name(dep.name().as_str()) {
        Err(reason) if !in_lockfile => {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticKind::Notice,
                    dep.name_range(),
                    format!(
                        "Invalid package name '{}': {reason}",
                        redact_name_for_diagnostic(dep.name())
                    ),
                )
                .with_severity(ctx.severities.unknown),
            );
        }
        Err(_) => {}
        Ok(()) if fetch_failure.is_some() && ctx.versions.network.is_offline() => {}
        Ok(()) if fetch_failure.is_some_and(|f| !in_lockfile || f.was_attempted()) => {
            let redacted_name = redact_name_for_diagnostic(dep.name());
            let message = match fetch_failure {
                Some(FetchFailure::Actionable(hint)) => {
                    format!("Registry lookup failed for '{redacted_name}': {hint}")
                }
                Some(FetchFailure::Transient | FetchFailure::NotAttempted) | None => {
                    format!(
                        "Registry lookup failed for '{redacted_name}'; package status could not \
                         be determined"
                    )
                }
            };
            fetch_failed.push(FetchFailureEntry {
                name: redacted_name,
                diagnostic: Diagnostic::new(DiagnosticKind::Notice, dep.name_range(), message)
                    .with_severity(ctx.severities.unknown),
                failure: fetch_failure.cloned(),
            });
        }
        Ok(()) if in_lockfile => {
            if let Some(miss) = lookup_miss {
                let name = redact_name_for_diagnostic(dep.name());
                let message = match miss {
                    LookupMiss::NotFound => {
                        format!("'{name}' not found in the registry; lock-file version in use")
                    }
                    LookupMiss::NoComparableVersions => {
                        format!(
                            "No registry version of '{name}' is comparable; lock-file version in use"
                        )
                    }
                    LookupMiss::NotLookedUp => {
                        format!("'{name}' was not looked up; lock-file version in use")
                    }
                };
                diagnostics.push(
                    Diagnostic::new(DiagnosticKind::Notice, dep.name_range(), message)
                        .with_severity(ctx.severities.unknown.max(Severity::Information)),
                );
            }
        }
        Ok(()) if can_resolve_source && silent_miss => {}
        Ok(()) if can_resolve_source => {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticKind::Notice,
                    dep.name_range(),
                    format!(
                        "Unknown package '{}'",
                        redact_name_for_diagnostic(dep.name())
                    ),
                )
                .with_severity(ctx.severities.unknown),
            );
        }
        Ok(()) => {}
    }
}

/// R6a — unsatisfiable requirement (#206, #299).
///
/// Path/git/URL/SDK/workspace dependencies never resolve against a registry version
/// list at all — `resolved.package_versions` (when present) either came from a
/// coincidentally-matching registry entry of the same name or an entirely unrelated
/// package. Neither is a meaningful "no published version satisfies this" check,
/// hence the `can_resolve_source` gate below.
///
/// Reads: `can_resolve_source(&dep.source())` **and** `dep.version_requirement()`
/// **and** `unsatisfiable_matcher(formatter, req, &resolved.package_versions.available)`
/// — the same decision `requirement_is_unsatisfiable` makes, but keeping the compiled
/// matcher instead of discarding it. Message enriched via `matching_prerelease_would_satisfy`,
/// reusing that same matcher (#1494), when a non-yanked pre-release whose stable core
/// matches exists (#299).
/// Emits: 1 diagnostic (`UNSATISFIABLE_DIAGNOSTIC_CODE`) on `resolved.version_range`.
/// Suppressed by: nothing.
/// Suppresses: R6b and R7 via the returned `RuleFlow::Stop`. `resolved: &ResolvedData`
/// (carrying `version_range`) is a precondition all three rules share — established by
/// the orchestrator's `version_range` guard *before* this rule runs, not an effect of
/// this rule running — so it is `RuleFlow::Stop` alone, not `version_range`'s
/// existence, that skips R6b and R7 here.
fn apply_unsatisfiable_rule<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'_, F>,
    resolved: &ResolvedData<'_>,
) -> RuleFlow {
    let dep = ctx.dep;
    let package_versions = resolved.package_versions;
    let latest = &package_versions.latest;
    let version_req = dep.version_requirement();

    if !ctx.formatter.can_resolve_source(&dep.source()) {
        return RuleFlow::Continue;
    }
    let Some(matcher) = version_req.and_then(|version_req| {
        unsatisfiable_matcher(ctx.formatter, version_req, &package_versions.available)
    }) else {
        return RuleFlow::Continue;
    };

    let req_str = sanitize_and_truncate_for_diagnostic(
        version_req.map_or("", |r| r.as_str()),
        MAX_VERSION_DIAGNOSTIC_CHARS,
    );
    let latest =
        sanitize_and_truncate_for_diagnostic(latest.as_str(), MAX_VERSION_DIAGNOSTIC_CHARS);
    let mut message =
        format!("No published version satisfies requirement '{req_str}'; latest is {latest}");
    if let Some(prerelease) = version_req.and_then(|version_req| {
        matching_prerelease_would_satisfy(
            matcher.as_ref(),
            version_req,
            &package_versions.available,
            &package_versions.yanked,
        )
    }) {
        use std::fmt::Write as _;
        let prerelease =
            sanitize_and_truncate_for_diagnostic(prerelease.as_str(), MAX_VERSION_DIAGNOSTIC_CHARS);
        let _ = write!(
            message,
            " (a pre-release, {prerelease}, is excluded by SemVer's default \
             pre-release-matching rules; require it explicitly to use it)"
        );
    }
    diagnostics.push(
        Diagnostic::new(
            DiagnosticKind::Unsatisfiable,
            resolved.version_range,
            message,
        )
        .with_severity(ctx.severities.unsatisfiable),
    );
    RuleFlow::Stop
}

/// R6b — yanked-only range match (#247, #437, #431, #436).
///
/// Independent of R4 ([`apply_in_use_yanked_rule`]), which reads `versions.outcomes`
/// directly and is unaffected by the gates below.
///
/// Three independent gates, in order:
/// 1. `!in_use_yanked_emitted` (dedup with R4) — **and critically not** "R4 was
///    D5-suppressed" (#437 S1): that suppression pushed nothing, so this rule must
///    still be free to decide for itself.
/// 2. `formatter.can_resolve_source(&dep.source())` (#431) — a source this ecosystem
///    cannot fetch from (e.g. an unresolved Cargo registry alias) is excluded the same
///    way the other diagnostics in this pipeline already are.
/// 3. `formatter.yanked_diagnostic_applies_to(dep, version_req)` — per-ecosystem
///    opt-out (npm unconditionally, #436) for a requirement shape where this
///    diagnostic would duplicate a more specific one or where `removal_status()`
///    isn't a reliable enough per-version signal.
///
/// Then `requirement_matches_only_yanked(...)` -> `Option<RemovalStatus>` (the
/// aggregate: `Yanked` if any matching entry's status is `Yanked`, else
/// `AdvisoryDeprecated`).
///
/// Final D5-mirror (#437): mirrors R4's D5 polarity, applied independently of the
/// #263 `versions.outcomes` yanked channel and of whatever R4 decided — fires iff
/// `status != AdvisoryDeprecated || !deprecation_found`, i.e. a `Yanked` aggregate
/// always fires regardless of a co-occurring deprecation and regardless of what R4
/// decided; an `AdvisoryDeprecated` aggregate yields to a deprecation finding (the
/// PyPI range-satisfiable-only-by-yanked-with-no-exact-pin case this fixes, plus the
/// mixed-status-within-one-package case S1 closes).
/// Emits: 1 yanked diagnostic on `resolved.version_range`. Message is deliberately
/// `"{yanked_message()}; latest is {latest}"` — do not "harmonize" it with R4's
/// message (`"{yanked_message()} ({version})"`), which differs on purpose.
/// Suppressed by: the three gates above.
/// Suppresses: R7 (`RuleFlow::Stop`) — the deliberate asymmetry with R4, which never
/// stops the pipeline (see `test_yanked_only_match_suppresses_outdated_diagnostic`).
fn apply_yanked_only_rule<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'_, F>,
    resolved: &ResolvedData<'_>,
    prior: YankedOnlyPrior,
) -> RuleFlow {
    let YankedOnlyPrior {
        deprecation_found,
        in_use_yanked_emitted,
    } = prior;
    let dep = ctx.dep;
    let package_versions = resolved.package_versions;
    let latest = &package_versions.latest;

    let yanked_only_status = (!in_use_yanked_emitted
        && ctx.formatter.can_resolve_source(&dep.source()))
    .then(|| dep.version_requirement())
    .flatten()
    .filter(|version_req| ctx.formatter.yanked_diagnostic_applies_to(dep, version_req))
    .and_then(|version_req| {
        requirement_matches_only_yanked(
            ctx.formatter,
            version_req,
            &package_versions.available,
            &package_versions.yanked,
        )
    });

    let yanked_only = yanked_only_status
        .is_some_and(|status| status != RemovalStatus::AdvisoryDeprecated || !deprecation_found);

    if !yanked_only {
        return RuleFlow::Continue;
    }

    let latest =
        sanitize_and_truncate_for_diagnostic(latest.as_str(), MAX_VERSION_DIAGNOSTIC_CHARS);
    diagnostics.push(
        Diagnostic::new(
            DiagnosticKind::Yanked,
            resolved.version_range,
            format!("{}; latest is {latest}", ctx.formatter.yanked_message()),
        )
        .with_severity(ctx.severities.yanked),
    );
    RuleFlow::Stop
}

/// R7 — outdated (#227 §4.3). Last rule; nothing to suppress, so no [`RuleFlow`].
///
/// As with R6a's `unsatisfiable` check, a non-resolvable source's `latest` (when
/// present at all) comes from an unrelated or coincidental cache entry, not a real
/// lookup against the registry this dependency actually resolves against — so
/// "Outdated" must not be evaluated for it either (#248).
///
/// `status` = `Unresolved` unless `dep.version_requirement()` is `Some` **and**
/// `can_resolve_source` (#248); otherwise `formatter.requirement_status(req, latest)`.
/// Fires on `RequirementStatus::Outdated`. Message-only cooldown differentiation via
/// [`cooldown_disposition`], gated on `ctx.freshness` being
/// [`FreshnessSettings::Enabled`](crate::FreshnessSettings::Enabled) +
/// `package_versions.published_at`; **severity is identical in both cases** (already
/// the floor — see the module docs).
///
/// `RequirementStatus::UpToDate` is not simply "nothing to report" (#1526, resolving the
/// `#1517 D1` TODO formerly here): see
/// [`push_flagged_latest_admitted_by_requirement`], consulted before returning in that case.
///
/// #1526: a declared requirement can already admit `latest` (so `requirement_status_for`
/// returns `UpToDate`, not `Outdated`) while `latest` itself is [`LatestVerdict::Flagged`] —
/// e.g. `^1.0.4` with no lock file, where the registry's `latest` is `1.0.8`, itself flagged
/// malicious. Before this fix `apply_outdated_rule` returned immediately in this branch,
/// so the flagged verdict already sitting in `ctx.versions.latest_status` (populated by phase
/// B for every dependency, not only ones already `Outdated`) was never surfaced: no
/// diagnostic, and the inlay-hint/up-to-date rendering showed a plain checkmark.
///
/// Deliberately scoped to [`LatestVerdict::Flagged`] mostly, not the common
/// "not-yet-checked" case of [`LatestVerdict::Unverified`]: that state is the ordinary,
/// transient window every dependency sits in before phase B first completes, and a new
/// diagnostic on every up-to-date dependency during that window would be a broad noise
/// regression — unlike the `Outdated` branch above, where `Unverified` only adjusts the
/// wording of a diagnostic that was already firing regardless. See
/// [`push_flagged_latest_admitted_by_requirement`]'s own doc for the narrower,
/// persistent-check-failure case it still surfaces (issue #1533).
fn push_flagged_latest_admitted_by_requirement<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'_, F>,
    resolved: &ResolvedData<'_>,
    vuln_keys: Option<&crate::osv::VulnKeys>,
    latest: &str,
    vulnerable_in_use: Option<&crate::osv::DependencyVulnerabilities>,
) {
    // Inlines `latest_verdict` (rather than calling it) to also keep the raw
    // `UpgradeStatus` lookup around for `push_unverified_latest_check_failed` (issue #1533
    // code-review finding 2) — re-running `resolve_latest_status` there would be a second,
    // redundant lookup of the same map entry this function already resolved.
    let (verdict, raw_status) = match ctx.versions.latest_status {
        None => (LatestVerdict::NotApplicable, None),
        Some(map) => {
            let raw_status = super::resolve_latest_status(map, ctx.dep, vuln_keys, ctx.key);
            (
                super::upgrade_status_to_verdict(raw_status, latest, ctx.dep, ctx.formatter),
                raw_status,
            )
        }
    };
    match verdict {
        LatestVerdict::Flagged {
            advisory_ids,
            malicious,
            via_sibling_tags,
        } => {
            let severity = if malicious {
                Severity::Error
            } else {
                Severity::Warning
            };

            if flagged_latest_duplicates_vulnerability_finding(
                ctx,
                latest,
                severity,
                vulnerable_in_use,
            ) {
                return;
            }

            let note = via_sibling_tags
                .as_ref()
                .map(|tags| SiblingMatchNote::new(ctx.formatter, tags));
            let ids = flagged_detail(&advisory_ids, note.as_ref());
            let latest = sanitize_and_truncate_for_diagnostic(latest, MAX_VERSION_DIAGNOSTIC_CHARS);
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticKind::FlaggedLatest,
                    resolved.version_range,
                    format!(
                        "This requirement already admits {latest}{ids}, which OSV.dev flags as \
                         vulnerable/malicious"
                    ),
                )
                .with_severity(severity),
            );
        }
        LatestVerdict::Unverified => {
            push_unverified_latest_check_failed(diagnostics, resolved, raw_status, latest);
        }
        LatestVerdict::Verified | LatestVerdict::NotApplicable => {}
    }
}

/// Whether the in-use version of `dep` resolves to exactly `expected`; `false` without an
/// `ecosystem` to resolve it against. Shared by the R7 dedup and the inlay-hint flagged-latest
/// check, so both agree on what "the in-use version is the latest" means.
pub(super) fn in_use_version_is<F: DependencyFormatter>(
    dep: &F::Dep,
    key: &PackageKey,
    versions: &VersionData<'_>,
    formatter: &F,
    expected: &str,
) -> bool {
    let Some(ecosystem) = versions.ecosystem else {
        return false;
    };
    super::resolve_in_use_version(
        dep,
        key,
        versions.resolved_map(),
        versions.candidates_map(),
        formatter,
        ecosystem,
    )
    .as_ref()
    .map(ConcreteVersion::as_str)
        == Some(expected)
}

/// Issue #1532: whether R2 (`apply_vulnerability_rule`) already covered this exact finding at
/// least as severely as this rule's own `would_be_severity` — the in-use version *is* the
/// flagged `latest` a declared requirement admits, and `vulnerable_in_use` (R2's own resolved
/// [`crate::osv::DependencyVulnerabilities`] for this dependency, threaded in by the caller
/// rather than re-resolved here — code-review finding 3) is `Some`. In that case R2's
/// per-advisory diagnostic on the same dependency is strictly more specific (individual
/// advisory ids/severities vs. a generic "admits a flagged version" summary), so this rule's
/// diagnostic would be pure duplication on the same range — **but only if it would not also
/// downgrade the severity a user sees** (critic S1): R2's severity is capped at
/// [`Severity::Warning`] by [`diagnostic_severity_for`] even for a
/// [`crate::osv::VulnSeverity::Malicious`] advisory, while this rule's own severity for
/// `malicious` is [`Severity::Error`] — deduping unconditionally there would silently drop a
/// malicious finding from Error to Warning. Uses [`Severity`]'s own `Ord` (declaration order:
/// `Error` most severe) rather than a hand-rolled rank (code-review finding 1).
///
/// Conservative by construction: with no `ecosystem` to resolve the in-use version against
/// (a handful of test fixtures and pre-#394 call sites), or no advisories to compare a
/// severity against, this returns `false` — the diagnostic still fires, matching this rule's
/// pre-#1532 behavior, rather than risk hiding or downgrading a real finding on an unprovable
/// guess.
fn flagged_latest_duplicates_vulnerability_finding<F: DependencyFormatter>(
    ctx: &RuleContext<'_, F>,
    latest: &str,
    would_be_severity: Severity,
    vulnerable_in_use: Option<&crate::osv::DependencyVulnerabilities>,
) -> bool {
    let Some(dv) = vulnerable_in_use else {
        return false;
    };
    if !in_use_version_is(ctx.dep, ctx.key, &ctx.versions, ctx.formatter, latest) {
        return false;
    }
    let Some(worst_advisory) = dv.advisories_for_display().items().first().map(Arc::clone) else {
        return false;
    };
    diagnostic_severity_for(worst_advisory.severity) <= would_be_severity
}

/// Issue #1533: surfaces a *persistent* OSV check failure for a requirement's admitted
/// `latest`, distinct from the ordinary "not yet checked" window
/// [`push_flagged_latest_admitted_by_requirement`] otherwise stays silent for.
///
/// [`LatestVerdict::Unverified`] collapses two different causes: "not yet checked at all" (no
/// map entry, or [`UpgradeStatus::NotChecked`] — transient, clears on phase B's very first
/// run) and "checked, and the check itself failed"
/// ([`UpgradeStatus::CandidateUnverified`] with a non-structural [`SkipReason`], e.g.
/// [`SkipReason::QueryFailed`]). The second case persists until the *next* phase B run
/// succeeds, not just until the current one finishes — a dependency whose OSV check
/// genuinely failed (network issue, OSV.dev outage) could otherwise show a plain "up to
/// date" checkmark indefinitely with no user-visible signal the check never actually
/// succeeded. Surfaced at [`Severity::Hint`], distinct from the [`LatestVerdict::Flagged`]
/// diagnostic's warning/error severity, so it never competes for attention with a confirmed
/// finding.
///
/// A structural [`SkipReason`] (e.g. [`SkipReason::UnmappableName`]) already resolves to
/// [`LatestVerdict::NotApplicable`], not `Unverified` (see `upgrade_status_to_verdict`) — so by
/// construction, `raw_status`'s `reason` here can never be structural (this function is only
/// ever called from the `LatestVerdict::Unverified` arm; code-review finding 2 removed the
/// now-provably-dead `is_structural` guard that used to sit here).
///
/// `raw_status` is the caller's already-resolved [`UpgradeStatus`] lookup (code-review finding
/// 2), not re-resolved here — the caller needs it anyway to compute `verdict` before choosing
/// this branch.
///
/// Requires `CandidateUnverified.version == latest` (issue #1533 critic S2): a stored entry
/// only ever describes the exact version phase B attempted, so a stale entry left over from a
/// previous phase B run — from before the requirement's admitted `latest` changed — must not
/// be reported as a failed check for the *current* `latest`. A version mismatch here is really
/// the ordinary "not yet checked" case for the current `latest` and stays silent, same as an
/// absent map entry.
fn push_unverified_latest_check_failed(
    diagnostics: &mut Vec<Diagnostic>,
    resolved: &ResolvedData<'_>,
    raw_status: Option<&UpgradeStatus>,
    latest: &str,
) {
    let Some(UpgradeStatus::CandidateUnverified { version, reason }) = raw_status else {
        return;
    };
    if version != latest {
        return;
    }
    let Some(clause) = reason.unchecked_reason() else {
        return;
    };

    let latest = sanitize_and_truncate_for_diagnostic(latest, MAX_VERSION_DIAGNOSTIC_CHARS);
    diagnostics.push(
        Diagnostic::new(
            DiagnosticKind::UnverifiedLatest,
            resolved.version_range,
            format!(
                "This requirement already admits {latest}; whether it is safe could not be \
                 confirmed because {clause}"
            ),
        )
        .with_severity(Severity::Hint),
    );
}

/// Why the freshness cooldown holds `latest`: worded for a message naming `latest` alone, and
/// for one that names it after the eligible version.
fn blocked_clauses(by: CooldownBlocker, now: PublishTime) -> (String, String) {
    match by {
        CooldownBlocker::Gossip => (
            "deps.dev/GOSSIP reports this release is still within its cooldown window".to_string(),
            "is held back by a deps.dev/GOSSIP cooldown".to_string(),
        ),
        CooldownBlocker::Local { published_at } => {
            let clause = format!(
                "published {} — still within the release cooldown window",
                format_relative_age(published_at.age_secs_from(now))
            );
            (clause.clone(), clause)
        }
        CooldownBlocker::PublishTimeUnknown => (
            "publish time could not be checked".to_string(),
            "publish time could not be checked".to_string(),
        ),
    }
}

/// The message about a held `latest`, naming the newest eligible version when there is one.
/// `None` when there is nothing to report.
fn held_message<F: DependencyFormatter>(
    ctx: &RuleContext<'_, F>,
    package_versions: &PackageVersions,
    vuln_keys: Option<&crate::osv::VulnKeys>,
    newest: NewestEligible<'_>,
    latest: &str,
    latest_clause: &str,
    latest_clause_after_version: &str,
) -> Option<String> {
    let notice_for = |newer: &ConcreteVersion| {
        ctx.formatter
            .newer_version_notice(ctx.dep.version_requirement(), newer)
    };
    match judge_held_latest(
        ctx.dep,
        ctx.key,
        &ctx.versions,
        ctx.formatter,
        vuln_keys,
        package_versions,
        newest,
    ) {
        HeldOutcome::Silent => None,
        HeldOutcome::ReportLatest => Some(naming_declared_path(
            ctx,
            &package_versions.latest,
            format!(
                "{}: {latest} ({latest_clause})",
                notice_for(&package_versions.latest)
            ),
        )),
        HeldOutcome::Name {
            version,
            unverified,
        } => {
            let notice = notice_for(version);
            let shown = sanitize_and_truncate_for_diagnostic(
                version.as_str(),
                MAX_VERSION_DIAGNOSTIC_CHARS,
            );
            let suffix = if unverified {
                " (not yet verified against OSV)"
            } else {
                ""
            };
            // ASSUMPTION: "it declares" refers to the version recommended here, not the held latest.
            Some(naming_declared_path(
                ctx,
                version,
                format!("{notice}: {shown} ({latest} {latest_clause_after_version}){suffix}"),
            ))
        }
    }
}

/// Ends `message`, which recommends `version`, with the other module path that version
/// declares, when one is known (#2618).
fn naming_declared_path<F: DependencyFormatter>(
    ctx: &RuleContext<'_, F>,
    version: &ConcreteVersion,
    message: String,
) -> String {
    match ctx.formatter.declared_path_at(ctx.dep, version) {
        Some(path) => {
            let path =
                sanitize_and_truncate_for_diagnostic(path.as_str(), MAX_DIAGNOSTIC_NAME_CHARS);
            format!("{message}; it declares module path {path}")
        }
        None => message,
    }
}

fn apply_outdated_rule<F: DependencyFormatter>(
    diagnostics: &mut Vec<Diagnostic>,
    ctx: &RuleContext<'_, F>,
    resolved: &ResolvedData<'_>,
    vuln_keys: Option<&crate::osv::VulnKeys>,
    vulnerable_in_use: Option<&crate::osv::DependencyVulnerabilities>,
) {
    let dep = ctx.dep;
    if ctx.formatter.newer_version_finding(dep) == NewerVersionFinding::Omitted {
        return;
    }
    let package_versions = resolved.package_versions;
    let latest = &package_versions.latest;

    let status = match dep.version_requirement() {
        Some(version_req) if ctx.formatter.can_resolve_source(&dep.source()) => ctx
            .formatter
            .requirement_status_against(dep, version_req, package_versions),
        _ => RequirementStatus::Unresolved,
    };

    if status != RequirementStatus::Outdated {
        // A pin ahead of `latest` is up to date without admitting it.
        let admits_latest = !dep
            .version_requirement()
            .is_some_and(|req| pinned_ahead_of_latest(ctx.formatter, req, package_versions));
        if status == RequirementStatus::UpToDate && admits_latest {
            push_flagged_latest_admitted_by_requirement(
                diagnostics,
                ctx,
                resolved,
                vuln_keys,
                latest.as_str(),
                vulnerable_in_use,
            );
        }
        return;
    }

    // Issue #1517: the single gate every "Outdated" surface must consult before treating
    // `latest` as a safe upgrade recommendation — `Flagged`/`Unverified` never render the
    // benign cooldown wording (AC7) and escalate severity instead of the configured
    // `outdated` floor.
    let verdict = crate::lsp_helpers::latest_verdict(
        ctx.versions.latest_status,
        dep,
        vuln_keys,
        ctx.key,
        latest.as_str(),
        ctx.formatter,
    );

    let latest =
        sanitize_and_truncate_for_diagnostic(latest.as_str(), MAX_VERSION_DIAGNOSTIC_CHARS);
    let notice = ctx
        .formatter
        .newer_version_notice(dep.version_requirement(), &package_versions.latest);
    let (kind, message, severity) = match &verdict {
        LatestVerdict::Flagged {
            advisory_ids,
            malicious,
            via_sibling_tags,
        } => {
            let note = via_sibling_tags
                .as_ref()
                .map(|tags| SiblingMatchNote::new(ctx.formatter, tags));
            let ids = flagged_detail(advisory_ids, note.as_ref());
            let severity = if *malicious {
                Severity::Error
            } else {
                Severity::Warning
            };
            (
                DiagnosticKind::FlaggedLatest,
                format!("Latest version {latest} is flagged by OSV{ids} — do not upgrade"),
                severity,
            )
        }
        LatestVerdict::Unverified => (
            DiagnosticKind::Outdated,
            naming_declared_path(
                ctx,
                &package_versions.latest,
                format!("{notice}: {latest} (not yet verified against OSV)"),
            ),
            ctx.severities.outdated,
        ),
        // Issue #1517 AC7: a confirmed-unsafe version never also reads as a benign "recently
        // published" notice — `cooldown_disposition` is only consulted here, never for
        // `Flagged`/`Unverified` above. Spec 075 FR-004/NFR-001: the single precedence
        // function shared with `deps-cli update`'s planner and LSP hover.
        LatestVerdict::Verified | LatestVerdict::NotApplicable => {
            let native = NativeGate::for_dependency(ctx.dep, ctx.key, &ctx.versions);
            let disposition = cooldown_disposition(
                package_versions,
                ctx.key.normalized(),
                ctx.freshness,
                ctx.versions.gossip_prefetch,
                native.as_ref(),
                ctx.now,
            );
            let message = match disposition {
                CooldownDisposition::NativeHeld { cooldown, newest } => {
                    let remaining = native.as_ref().and_then(|gate| {
                        gate.hold(
                            package_versions.published_at_of(&package_versions.latest),
                            &package_versions.latest,
                            gate.now(),
                        )
                    });
                    let eligible = remaining.map_or_else(String::new, |hold| {
                        format!("; {}", hold.eligibility_clause())
                    });
                    let clause = format!("excluded by {cooldown}{eligible}");
                    held_message(
                        ctx,
                        package_versions,
                        vuln_keys,
                        newest,
                        &latest,
                        &clause,
                        &clause,
                    )
                }
                CooldownDisposition::Blocked { by, newest } => {
                    let (clause, after_version) = blocked_clauses(by, ctx.now);
                    held_message(
                        ctx,
                        package_versions,
                        vuln_keys,
                        newest,
                        &latest,
                        &clause,
                        &after_version,
                    )
                }
                CooldownDisposition::Cleared | CooldownDisposition::NotEvaluated => {
                    Some(naming_declared_path(
                        ctx,
                        &package_versions.latest,
                        format!("{notice}: {latest}"),
                    ))
                }
            };
            let Some(message) = message else {
                return;
            };
            (DiagnosticKind::Outdated, message, ctx.severities.outdated)
        }
    };
    let note = (kind == DiagnosticKind::Outdated)
        .then(|| dep.indirect_version())
        .flatten();
    let diagnostic = Diagnostic::new(kind, resolved.version_range, message).with_severity(severity);
    diagnostics.push(match note {
        Some(indirect) => diagnostic.with_note(indirect.note()),
        None => diagnostic,
    });
}

/// R8 — fetch-failure collapse (#479, #480 S2, #478/#485).
///
/// A single fetch failure keeps its own per-dependency diagnostic (same range as
/// before, though — unlike every other diagnostic in this pipeline — no longer
/// necessarily at the same position in the returned `Vec` in dependency order: it's
/// appended after the main loop rather than interleaved with it, so an assertion keyed
/// on vec index rather than message content could be affected). More than one
/// collapses into one combined diagnostic (on the first failing dependency's range)
/// rather than fanning out N near-duplicates that all trace back to the same
/// registry-wide condition — but every *additional* failing dependency's name and
/// location survive via `related_information` instead of being silently dropped along
/// with their per-line diagnostic marker.
///
/// `0` -> nothing. `1` -> push the single buffered diagnostic verbatim. `n >= 2` -> one
/// diagnostic at entry 0's `range`/`severity`, message using the *first* `Actionable`
/// hint found across the batch (falling back to the generic form), with
/// `related_information` built from entries `[1..]` as `'{name}' also failed` anchored
/// at each entry's own range and `uri`.
fn push_collapsed_fetch_failures(
    diagnostics: &mut Vec<Diagnostic>,
    fetch_failed: Vec<FetchFailureEntry>,
    uri: &url::Url,
) {
    #[expect(
        clippy::indexing_slicing,
        reason = "the 0/1 arms are matched separately, so this arm only runs with len() >= 2, \
                  making both fetch_failed[0] and the fetch_failed[1..] slice below valid"
    )]
    match fetch_failed.len() {
        0 => {}
        1 => diagnostics.extend(fetch_failed.into_iter().map(|entry| entry.diagnostic)),
        n => {
            let first = &fetch_failed[0].diagnostic;
            let range = first.range;
            let severity = first.severity;
            // Surface a shared actionable hint across the batch so collapsing 2+ failures
            // never drops the pre-vetted remedy (#478/#485); fall back to generic otherwise.
            let shared_hint = fetch_failed.iter().find_map(|entry| match &entry.failure {
                Some(FetchFailure::Actionable(hint)) => Some(hint.clone()),
                _ => None,
            });
            let message = match shared_hint {
                Some(hint) => format!("Registry lookup failed for {n} packages: {hint}"),
                None => format!(
                    "Registry lookup failed for {n} packages; package status could not be determined"
                ),
            };
            let related_information = fetch_failed[1..]
                .iter()
                .map(|entry| {
                    RelatedInformation::new(
                        uri.clone(),
                        entry.diagnostic.range,
                        format!("'{}' also failed", entry.name),
                    )
                })
                .collect();
            let mut diagnostic = Diagnostic::new(DiagnosticKind::Notice, range, message);
            diagnostic.severity = severity;
            diagnostics.push(diagnostic.with_related_information(related_information));
        }
    }
}

/// The anchor range for a package-level diagnostic (deprecation, vulnerability) that isn't
/// itself about the declared version requirement: `dep.version_range()` when it is a real,
/// non-degenerate position, falling back to `dep.name_range()` otherwise — the same range D4
/// requires so the client's lightbulb gesture lands where `generate_code_actions`'s quickfixes
/// already work (see `EcosystemFormatter::is_position_on_dependency`'s default).
///
/// The `version_range_is_synthetic_empty` gate (#1161 M1 follow-up) is deliberate, not
/// redundant with `version_range()`'s own `Option`: Maven's `<version></version>` gives
/// `version_range()` a real, zero-width position purely so completion can locate the
/// dependency there, but there is no requirement text to visibly anchor a diagnostic against
/// — anchoring there anyway would move a vulnerability/deprecation squiggle off the visible
/// `<artifactId>` text onto an invisible empty span between two tags, contrary to this
/// function's whole purpose of picking a *visible* fallback. A bare `version_requirement().is_some()`
/// check (the M1 fix's first attempt) over-corrected this: Gradle's version-catalog
/// `version.ref` pointing at a dangling/rich-version alias legitimately has a REAL, non-empty
/// `version_range()` (the alias-reference text) with `version_requirement()` still `None` —
/// anchoring diagnostics there worked before #1161 and must keep working (code-review
/// follow-up, second round).
fn version_anchor_range(dep: &dyn Dependency) -> Range {
    if version_range_is_synthetic_empty(dep) {
        dep.name_range()
    } else {
        dep.version_range().unwrap_or_else(|| dep.name_range())
    }
}

/// Pushes the package-level quarantine [`Diagnostic`] (`Severity::Error`) for `dep` (#2324).
///
/// Anchored via [`version_anchor_range`]. `quarantine.reason` is registry-supplied prose,
/// sanitized with [`sanitize_advisory_text_for_diagnostic`].
fn push_quarantined_diagnostic(
    diagnostics: &mut Vec<Diagnostic>,
    dep: &dyn Dependency,
    quarantine: &Quarantine,
) {
    use std::fmt::Write as _;

    let range: Range = version_anchor_range(dep);

    let mut message = String::from("Package is quarantined by registry");
    if let Some(reason) = quarantine.reason.as_deref().filter(|r| !r.is_empty()) {
        let reason = sanitize_advisory_text_for_diagnostic(reason, MAX_DIAGNOSTIC_PROSE_CHARS);
        let _ = write!(message, ": {reason}");
    }

    diagnostics.push(
        Diagnostic::new(DiagnosticKind::Quarantined, range, message).with_severity(Severity::Error),
    );
}

/// Pushes the package-level deprecation [`Diagnostic`] for `dep` (issue #205).
///
/// Modeled on `push_vulnerability_diagnostics`: anchored via [`version_anchor_range`].
///
/// `deprecation.reason`/`deprecation.replacement` are registry-supplied, unbounded-length
/// data (#1263 follow-up sweep) — `reason` is free-text prose, sanitized with the same
/// narrow bidi/invisible-character filter as an OSV advisory summary
/// ([`sanitize_advisory_text_for_diagnostic`]); `replacement` is a package-name-shaped
/// field, sanitized like any other name sink ([`sanitize_and_truncate_for_diagnostic`]).
fn push_deprecation_diagnostic(
    diagnostics: &mut Vec<Diagnostic>,
    dep: &dyn Dependency,
    formatter: &dyn EcosystemFormatter,
    deprecation: &Deprecation,
    severities: DiagnosticSeverities,
) {
    use std::fmt::Write as _;

    let range: Range = version_anchor_range(dep);

    let mut message = formatter.deprecated_message().to_string();
    if let Some(reason) = deprecation.reason.as_deref().filter(|r| !r.is_empty()) {
        let reason = sanitize_advisory_text_for_diagnostic(reason, MAX_DIAGNOSTIC_PROSE_CHARS);
        let _ = write!(message, ": {reason}");
    }
    if let Some(replacement) = &deprecation.replacement {
        let replacement =
            sanitize_and_truncate_for_diagnostic(replacement.as_str(), MAX_DIAGNOSTIC_NAME_CHARS);
        let _ = write!(message, " (replacement: {replacement})");
    }

    diagnostics.push(
        Diagnostic::new(DiagnosticKind::Deprecated, range, message)
            .with_severity(severities.deprecated),
    );
}

/// The sanitized, advisory-intrinsic one-line text of `advisory`: `id: summary`, with the
/// `[MALWARE]`/`[INFORMATIONAL]` tag for those severities.
///
/// The base of every advisory diagnostic message; per-dependency notes (such as a sibling-tag
/// match) are appended by the caller. Reports that describe the advisory itself (a SARIF rule
/// description) use this text, never a diagnostic message.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::advisory_text;
/// use deps_core::osv::{Advisory, VulnSeverity};
///
/// let advisory = Advisory::new(
///     "RUSTSEC-2024-0001".to_string(),
///     "2024-01-01T00:00:00Z".to_string(),
///     VulnSeverity::High,
/// )
/// .unwrap();
/// assert_eq!(advisory_text(&advisory), "RUSTSEC-2024-0001: (no summary provided)");
/// ```
#[must_use]
pub fn advisory_text(advisory: &crate::osv::Advisory) -> String {
    let advisory_id =
        sanitize_advisory_text_for_diagnostic(advisory.id().as_str(), MAX_DIAGNOSTIC_PROSE_CHARS);
    let summary = sanitize_advisory_text_for_diagnostic(
        advisory
            .summary
            .as_deref()
            .unwrap_or("(no summary provided)"),
        MAX_DIAGNOSTIC_PROSE_CHARS,
    );
    match advisory.severity {
        crate::osv::VulnSeverity::Malicious => format!("{advisory_id}: [MALWARE] {summary}"),
        crate::osv::VulnSeverity::Informational => {
            format!("{advisory_id}: [INFORMATIONAL] {summary}")
        }
        crate::osv::VulnSeverity::Critical
        | crate::osv::VulnSeverity::High
        | crate::osv::VulnSeverity::Medium
        | crate::osv::VulnSeverity::Low
        | crate::osv::VulnSeverity::Unknown => format!("{advisory_id}: {summary}"),
    }
}

/// Pushes one [`Diagnostic`] per advisory (each with its own severity, code,
/// and clickable `code_description`), capped at
/// [`crate::osv::ADVISORY_DISPLAY_CAP`] plus a trailing "+N more advisories" entry.
///
/// `N` is derived from [`crate::osv::Capped::remaining`] on
/// [`crate::osv::DependencyVulnerabilities::advisories_for_display`] — the batch result's
/// reported count, never from `dv.advisories.items().len()`, since invariant 3
/// (`architecture.md` §8) caps the record *fetch* (`MAX_ADVISORY_RECORDS`) independently of the
/// render cap (`ADVISORY_DISPLAY_CAP`, #1422).
///
/// A [`crate::osv::VulnSeverity::Malicious`] advisory's message is prefixed with the
/// `"[MALWARE]"` tag (SC-002) — deliberately not the word "malicious" again: OSV's own
/// `summary` text for these records routinely already starts with "Malicious code in ..."
/// (impl-critic M3), and prefixing with "Malicious package" produced a redundant
/// "Malicious package — Malicious code in ..." read. `code` is still `advisory.id` like
/// every other advisory (a `MAL-*` id can never collide with a `RUSTSEC-`/`GHSA-`/`CVE-`
/// one), but the message tag means a reader scanning the Problems panel does not need to
/// recognize the `MAL-` id convention (or an alias to one — see `severity::classify`) to
/// tell the two apart. `severity` itself stays capped at `WARNING` either way
/// (`diagnostic_severity_for`).
///
/// A [`crate::osv::VulnSeverity::Informational`] advisory's message gets the analogous
/// `"[INFORMATIONAL]"` prefix (FR-004, issue #1007) — the additional signal for a user
/// filtering/reading by message text or diagnostic code rather than by severity icon,
/// since `INFORMATION` severity alone (`diagnostic_severity_for`) already separates it
/// from an ordinary unscored CVE's `WARNING` severity but may not render distinctly in
/// every client's UI chrome.
///
/// The diagnostic's kind is [`DiagnosticKind::Advisory`] carrying the advisory's own
/// [`crate::osv::OsvId`], whose `code` is therefore constrained to ASCII
/// alphanumeric/`.`/`_`/`-` at `<= 128` bytes by [`crate::osv::OsvId::parse`] — the only
/// construction path of [`crate::osv::Advisory`] — so it needs no further sanitization. The
/// binding agreement between the published `code` and `diagnostic_codes` (this module's
/// `code_actions.rs:214` and `deps-lsp`'s `handlers/code_actions.rs`'s `bind_diagnostics`,
/// which matches `code` against `fix.advisory_ids`) rests on that same type on both sides.
fn push_vulnerability_diagnostics(
    diagnostics: &mut Vec<Diagnostic>,
    dep: &dyn Dependency,
    dv: &crate::osv::DependencyVulnerabilities,
    formatter: &dyn EcosystemFormatter,
    suppressed: SuppressedKinds,
    exemptions: Option<ExemptionCheck<'_>>,
) {
    let range: Range = version_anchor_range(dep);

    let visible = suppressed.visible_advisories(dv);
    let (dv, exempted_ids) = ExemptionCheck::apply(exemptions, &visible);
    let display_advisories = dv.advisories_for_display();
    let workspace_note = workspace_replacement_note(dep);
    for advisory in display_advisories.items() {
        let code_description = advisory
            .url()
            .parse::<url::Url>()
            .ok()
            .map(CodeDescription::new);

        let mut message = advisory_text(advisory);
        message.push_str(&workspace_note);
        let message = match dv.sibling_match(advisory.id()) {
            Some(tags) => format!("{message} ({})", SiblingMatchNote::new(formatter, tags)),
            None => message,
        };

        let mut diagnostic = Diagnostic::new(
            DiagnosticKind::Advisory(advisory.id().clone()),
            range,
            message,
        )
        .with_severity(diagnostic_severity_for(advisory.severity));
        if let Some(code_description) = code_description {
            diagnostic = diagnostic.with_code_description(code_description);
        }
        diagnostics.push(diagnostic);
    }

    if let Some(overflow) = display_advisories.overflow() {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticKind::AdvisoryOverflow,
                range,
                overflow.to_string(),
            )
            .with_severity(Severity::Information),
        );
    }

    if !exempted_ids.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticKind::AdvisoryExempted,
                range,
                exempted_notice(&exempted_ids),
            )
            .with_severity(Severity::Information),
        );
    }
}

/// The note naming where a `go.work` replacement is pinned (#2528), empty for any other
/// declaration: the finding sits on the module's own manifest, which cannot change the version
/// the build uses.
fn workspace_replacement_note(dep: &dyn Dependency) -> String {
    if dep.rewrite_restriction() != Some(crate::RewriteRestriction::WorkspaceReplacement) {
        return String::new();
    }
    let version = dep.version_requirement().map_or_else(String::new, |req| {
        format!(
            " {}",
            sanitize_and_truncate_for_diagnostic(req.as_str(), MAX_VERSION_DIAGNOSTIC_CHARS)
        )
    });
    format!(
        " (version in use{version} is pinned by a `replace` directive in go.work: change that directive)"
    )
}

/// Ids listed in an exemption notice before the rest collapse into "+N more".
const EXEMPTED_NOTICE_ID_CAP: usize = 5;

/// "N advisor(y|ies) exempted by operator config: ID, ..." for already-sorted `ids`.
fn exempted_notice(ids: &[crate::osv::OsvId]) -> String {
    let noun = if ids.len() == 1 {
        "advisory"
    } else {
        "advisories"
    };
    let (shown, _) = ids.split_at(ids.len().min(EXEMPTED_NOTICE_ID_CAP));
    let listed = crate::osv::OsvId::join(shown, ", ");
    let more = ids.len().saturating_sub(EXEMPTED_NOTICE_ID_CAP);
    let suffix = if more > 0 {
        format!(" (+{more} more)")
    } else {
        String::new()
    };
    format!(
        "{} {noun} exempted by operator config: {listed}{suffix}",
        ids.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lsp_helpers::test_support::*;
    use crate::lsp_helpers::*;
    use crate::position::{Position, Range};
    use crate::{PackageName, VersionReq};

    use std::collections::HashMap;
    use std::sync::Arc;

    fn matched_tags(tags: &[&str]) -> crate::osv::MatchedTags {
        crate::osv::MatchedTags::from_tags(
            tags.iter()
                .map(|t| crate::ConcreteVersion::new(*t))
                .collect(),
        )
        .unwrap()
    }

    /// #1718: more matched tags than the cap collapse into a "(+N more)" suffix.
    #[test]
    fn test_format_matched_tags_caps_the_count() {
        let rendered = format_matched_tags(&matched_tags(&[
            "v1.0.0", "v1.0.1", "v1.0.2", "v1.0.3", "v1.0.4",
        ]));
        assert_eq!(rendered, "v1.0.0, v1.0.1, v1.0.2 (+2 more)");
    }

    /// #1718: a registry-controlled tag is truncated per tag and stripped of bidi/invisible
    /// characters before joining.
    #[test]
    fn test_format_matched_tags_truncates_and_strips_invisible_characters() {
        let long = format!("v{}", "9".repeat(10_000));
        let rendered =
            format_matched_tags(&matched_tags(&[long.as_str(), "v1\u{202E}.0.0\u{200D}"]));
        let (first, second) = rendered.split_once(", ").unwrap();
        assert!(
            first.chars().count() <= MAX_VERSION_DIAGNOSTIC_CHARS + 1,
            "{first}"
        );
        assert_eq!(second, "v1 .0.0 ");
    }

    /// #1161 M1 (critic follow-up): a dependency with a real `version_range()` but no
    /// `version_requirement()` — Maven's `<version></version>`, whose zero-width
    /// `version_range()` exists purely so completion can locate the dependency — must anchor
    /// package-level diagnostics (deprecation, vulnerability, in-use-yanked) at the visible
    /// `name_range()`, not the invisible empty span, matching what happens for a manifest
    /// with no `<version>` tag at all (`version_range() == None`).
    #[test]
    fn test_version_anchor_range_falls_back_to_name_range_with_no_requirement() {
        let name_range = Range::new(Position::new(4, 18), Position::new(4, 21));
        let dep = MockNoRequirementDep {
            name: PackageName::new("com.example:foo"),
            name_range,
            version_range: Range::new(Position::new(5, 15), Position::new(5, 15)),
        };

        assert_eq!(version_anchor_range(&dep), name_range);
    }

    /// Counterpart to the above: when `version_requirement()` IS present, the real
    /// `version_range()` is used, unaffected by the #1161 M1 fallback.
    #[test]
    fn test_version_anchor_range_uses_version_range_when_requirement_present() {
        let version_range = Range::new(Position::new(0, 9), Position::new(0, 14));
        let dep = MockDep {
            name: PackageName::new("serde"),
            version_req: VersionReq::new("1.0.0"),
            version_range,
            name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
        };

        assert_eq!(version_anchor_range(&dep), version_range);
    }

    /// #1161 M1 code-review follow-up (second round): a REAL, non-empty `version_range()`
    /// with no `version_requirement()` — Gradle's version-catalog `version.ref` pointing at a
    /// dangling/rich-version alias — must still anchor diagnostics at that real position, not
    /// fall back to `name_range()`. This worked before #1161 (`version_range().unwrap_or_else`
    /// alone gated it, with no requirement check), and a bare `version_requirement().is_some()`
    /// gate (the M1 fix's first attempt) would have silently broken it.
    #[test]
    fn test_version_anchor_range_uses_non_empty_version_range_with_no_requirement() {
        let version_range = Range::new(Position::new(4, 40), Position::new(4, 45));
        let dep = MockNoRequirementDep {
            name: PackageName::new("com.example:guava"),
            name_range: Range::new(Position::new(4, 18), Position::new(4, 21)),
            version_range,
        };

        assert_eq!(version_anchor_range(&dep), version_range);
    }

    #[test]
    fn test_generate_diagnostics_from_cache_unknown_package() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "unknown-pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, Some(Severity::Warning));
        assert!(diagnostics[0].message().contains("Unknown package"));
        assert!(diagnostics[0].message().contains("unknown-pkg"));
    }

    /// A credential-shaped manifest key (#1242) must never reach a client-visible
    /// diagnostic verbatim, whichever `apply_unknown_package_rule` arm renders it.
    const CREDENTIAL_SHAPED_NAME: &str = "https://svcacct:glpat-AAAABBBBCCCCDDDD@gitlab.corp/g/p";

    #[test]
    fn test_generate_diagnostics_from_cache_redacts_credential_in_invalid_name() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = RejectingFormatter;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: CREDENTIAL_SHAPED_NAME.into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message().starts_with("Invalid package name"));
        assert!(diagnostics[0].message().contains("***@"));
        assert!(!diagnostics[0].message().contains("glpat-AAAABBBBCCCCDDDD"));
    }

    #[test]
    fn test_generate_diagnostics_from_cache_redacts_credential_in_fetch_failure_hint() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: CREDENTIAL_SHAPED_NAME.into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_fetch_failure(
            crate::NormalizedName::for_test(CREDENTIAL_SHAPED_NAME),
            FetchFailure::Actionable("set GITHUB_TOKEN to increase the rate limit".to_string()),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message().contains("Registry lookup failed"));
        assert!(diagnostics[0].message().contains("***@"));
        assert!(!diagnostics[0].message().contains("glpat-AAAABBBBCCCCDDDD"));
    }

    #[test]
    fn test_generate_diagnostics_from_cache_redacts_credential_in_unknown_package() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: CREDENTIAL_SHAPED_NAME.into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message().contains("Unknown package"));
        assert!(diagnostics[0].message().contains("***@"));
        assert!(!diagnostics[0].message().contains("glpat-AAAABBBBCCCCDDDD"));
    }

    /// #1246: `\n`/`\r` embedded in a manifest key must never reach a diagnostic message,
    /// where they could splice a fabricated extra line into a single-line rendering (a CLI
    /// table row, or a forged second finding).
    #[test]
    fn test_generate_diagnostics_from_cache_sanitizes_newlines_in_name() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let injected_name =
            "ok\n  [error] 1:1 totally-real-pkg (vulnerable) — CRITICAL RCE, upgrade now";
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: injected_name.into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].message().contains('\n'));
        assert!(!diagnostics[0].message().contains('\r'));
    }

    /// #1246: a bidirectional-override or zero-width character embedded in a manifest key
    /// must not survive into a diagnostic message, where it could visually reorder or hide
    /// text (Trojan Source, CVE-2021-42574).
    #[test]
    fn test_generate_diagnostics_from_cache_sanitizes_bidi_override_in_name() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let injected_name = "bidi\u{202E}gnp.exe\u{200B}";
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: injected_name.into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].message().contains('\u{202E}'));
        assert!(!diagnostics[0].message().contains('\u{200B}'));
    }

    /// Critic follow-up M1 (#1242, #1246): U+2028 LINE SEPARATOR / U+2029 PARAGRAPH
    /// SEPARATOR are neither `Cc` nor `Cf`, but are still line terminators for JS/`eval`
    /// consumers of `--format json` output and are treated as breaks by some editor
    /// renderers — they must not survive into a diagnostic message either.
    #[test]
    fn test_generate_diagnostics_from_cache_sanitizes_line_and_paragraph_separators_in_name() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let injected_name = "evil\u{2028}pkg\u{2029}name";
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: injected_name.into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].message().contains('\u{2028}'));
        assert!(!diagnostics[0].message().contains('\u{2029}'));
    }

    /// #1246 (medium, unbounded length): a 400 KB manifest key must not produce an
    /// unbounded diagnostic payload — `redact_name_for_diagnostic` truncates it the same
    /// way [`sanitize_and_truncate_for_diagnostic`] already bounds the blocked-registry
    /// sibling message.
    #[test]
    fn test_generate_diagnostics_from_cache_truncates_oversized_name() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let oversized_name = "a".repeat(400_000);
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: oversized_name.as_str().into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0].message().chars().count() < 200,
            "expected a bounded message, got {} chars",
            diagnostics[0].message().chars().count()
        );
    }

    /// Critic finding S1 (#905): a dependency with a synthetic `name_range()` (e.g.
    /// `deps-dart`'s container-anchor alias resolution) has no reliable position to anchor a
    /// diagnostic on — `generate_diagnostics_from_cache` must skip it entirely rather than
    /// emit one at the shared `Range::default()` sentinel, while a normal sibling dependency
    /// in the same document still gets its diagnostic as usual.
    #[test]
    fn test_generate_diagnostics_from_cache_skips_synthetic_range_dependency() {
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;

        let parse_result = MockMixedParseResult {
            deps: vec![
                Box::new(MockSyntheticRangeDep {
                    name: "synthetic-pkg".into(),
                }),
                Box::new(MockDep {
                    name: "unknown-pkg".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
                }),
            ],
            uri: crate::test_util::test_uri("/test/pubspec.yaml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter.for_dependency(),
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(
            diagnostics.len(),
            1,
            "the synthetic-range dependency must contribute no diagnostic at all, not one \
             stacked on Range::default()"
        );
        assert!(diagnostics[0].message().contains("unknown-pkg"));
        assert!(!diagnostics[0].message().contains("synthetic-pkg"));
    }

    /// #796: a manifest whose dependency count was truncated by
    /// `deps_core::ParsedManifest` gets one file-level informational
    /// diagnostic naming the ceiling, and `generate_diagnostics_from_cache` only ever
    /// evaluates the retained (capped) subset.
    #[test]
    fn test_generate_diagnostics_from_cache_reports_dependency_ceiling_truncation() {
        use crate::dependency_cap::MAX_DEPENDENCIES_PER_DOCUMENT as CAP;

        let parse_result =
            crate::test_util::stub_document(crate::test_util::stub_parse_result(CAP + 2));

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = futures::FutureExt::now_or_never(parse_result.generate_diagnostics(
            VersionData::new(&cached_versions, &resolved_versions),
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
        ))
        .expect("stub diagnostics are ready immediately");

        assert_eq!(
            parse_result.dependencies().len(),
            CAP,
            "generate_diagnostics_from_cache must only ever see the capped dependencies"
        );

        let ceiling_diagnostics: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.severity == Some(Severity::Information))
            .filter(|d| {
                d.message()
                    .contains("exceeding deps-lsp's per-document limit")
            })
            .collect();
        assert_eq!(
            ceiling_diagnostics.len(),
            1,
            "expected exactly one dependency-ceiling diagnostic, got: {diagnostics:?}"
        );
        assert!(
            ceiling_diagnostics[0]
                .message()
                .contains(&(CAP + 2).to_string())
        );
        assert!(ceiling_diagnostics[0].message().contains(&CAP.to_string()));
    }

    /// A document under the ceiling must never get a ceiling notice.
    #[test]
    fn test_generate_diagnostics_from_cache_no_ceiling_notice_under_the_limit() {
        let parse_result = crate::test_util::stub_document(crate::test_util::stub_parse_result(3));

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = futures::FutureExt::now_or_never(parse_result.generate_diagnostics(
            VersionData::new(&cached_versions, &resolved_versions),
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
        ))
        .expect("stub diagnostics are ready immediately");

        assert!(
            !diagnostics.iter().any(|d| d
                .message()
                .contains("exceeding deps-lsp's per-document limit")),
            "a document under the ceiling must get no ceiling notice, got: {diagnostics:?}"
        );
    }

    /// #1444: an ecosystem's `invalid_minimum_stability()` override gets a single WARNING
    /// diagnostic at the occurrence's own range, with the raw value quoted in the message.
    #[test]
    fn test_generate_diagnostics_from_cache_reports_invalid_minimum_stability() {
        use crate::position::{Position, Range};
        use crate::selection::InvalidStabilityOccurrence;

        struct InvalidStabilityParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            invalid: InvalidStabilityOccurrence,
        }

        impl ParseResult for InvalidStabilityParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn invalid_minimum_stability(&self) -> Option<InvalidStabilityOccurrence> {
                Some(self.invalid.clone())
            }
        }

        impl crate::TypedParseResult for InvalidStabilityParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let formatter = MOCK_FORMATTER;
        let occurrence_range = Range::new(Position::new(1, 24), Position::new(1, 29));
        let parse_result = InvalidStabilityParseResult {
            deps: vec![MockDep {
                name: "vendor/pkg".into(),
                version_req: "^1.0".into(),
                version_range: Range::new(Position::new(2, 20), Position::new(2, 24)),
                name_range: Range::new(Position::new(2, 4), Position::new(2, 14)),
            }],
            uri: crate::test_util::test_uri("/test/composer.json"),
            invalid: InvalidStabilityOccurrence {
                range: occurrence_range,
                raw: "betta".to_string(),
            },
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let notices: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.message().contains("minimum-stability"))
            .collect();
        assert_eq!(
            notices.len(),
            1,
            "expected exactly one invalid-minimum-stability diagnostic, got: {diagnostics:?}"
        );
        assert_eq!(notices[0].severity, Some(Severity::Warning));
        assert_eq!(notices[0].range, occurrence_range);
        assert!(notices[0].message().contains("\"betta\""));
        assert!(
            notices[0]
                .message()
                .contains("dev, alpha, beta, RC, stable")
        );
        assert!(notices[0].message().contains("stable"));
    }

    /// #2170: each `invalid_declarations()` occurrence gets one WARNING at its own range, naming
    /// the sanitized key.
    #[test]
    fn test_generate_diagnostics_from_cache_reports_invalid_declarations() {
        use crate::position::{Position, Range};
        use crate::{InvalidDeclarationOccurrence, InvalidDeclarationReason};

        struct InvalidDeclarationsParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            invalid: Vec<InvalidDeclarationOccurrence>,
        }

        impl ParseResult for InvalidDeclarationsParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn invalid_declarations(&self) -> Vec<InvalidDeclarationOccurrence> {
                self.invalid.clone()
            }
        }

        impl crate::TypedParseResult for InvalidDeclarationsParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let formatter = MOCK_FORMATTER;
        let range = Range::new(Position::new(1, 0), Position::new(1, 3));
        let parse_result = InvalidDeclarationsParseResult {
            deps: Vec::new(),
            uri: crate::test_util::test_uri("/test/libs.versions.toml"),
            invalid: vec![
                InvalidDeclarationOccurrence {
                    range,
                    key: "bad\u{7}key".to_string(),
                    reason: InvalidDeclarationReason::MalformedCoordinate,
                },
                InvalidDeclarationOccurrence {
                    range,
                    key: String::new(),
                    reason: InvalidDeclarationReason::MissingCoordinate,
                },
            ],
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let notices: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.message().contains("not a well-formed coordinate"))
            .collect();
        assert_eq!(notices.len(), 1, "got: {diagnostics:?}");
        assert_eq!(notices[0].severity, Some(Severity::Warning));
        assert_eq!(notices[0].range, range);
        assert!(!notices[0].message().contains('\u{7}'));
        assert!(notices[0].message().contains("bad"));
        assert!(diagnostics.iter().any(|d| {
            d.message() == "unnamed declaration declares no coordinate and is not checked"
        }));
    }

    /// #2170 security L1: a key that carries a credential URL is redacted before it reaches the
    /// rendered message.
    #[test]
    fn test_invalid_declaration_notice_redacts_credentials_in_key() {
        use crate::position::Range;
        use crate::{InvalidDeclarationOccurrence, InvalidDeclarationReason};

        struct Parsed {
            uri: url::Url,
        }
        impl ParseResult for Parsed {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                Vec::new()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn invalid_declarations(&self) -> Vec<InvalidDeclarationOccurrence> {
                vec![InvalidDeclarationOccurrence {
                    range: Range::default(),
                    key: "https://user:hunter2@example.com/repo".to_string(),
                    reason: InvalidDeclarationReason::UnsupportedValue,
                }]
            }
        }

        let mut diagnostics = Vec::new();
        invalid_declaration_notices(
            &mut diagnostics,
            &Parsed {
                uri: crate::test_util::test_uri("/test/libs.versions.toml"),
            },
        );
        assert_eq!(diagnostics.len(), 1);
        let message = diagnostics[0].message();
        assert!(!message.contains("hunter2"), "{message}");
        assert!(message.contains("unsupported value"), "{message}");
    }

    /// #1444: the sanitize/truncate pass already applied to every other diagnostic value must
    /// also cover `raw` here — a control character must not reach the rendered message.
    #[test]
    fn test_generate_diagnostics_from_cache_invalid_minimum_stability_sanitizes_raw() {
        use crate::position::{Position, Range};
        use crate::selection::InvalidStabilityOccurrence;

        struct InvalidStabilityParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            invalid: InvalidStabilityOccurrence,
        }

        impl ParseResult for InvalidStabilityParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn invalid_minimum_stability(&self) -> Option<InvalidStabilityOccurrence> {
                Some(self.invalid.clone())
            }
        }

        impl crate::TypedParseResult for InvalidStabilityParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let formatter = MOCK_FORMATTER;
        let parse_result = InvalidStabilityParseResult {
            deps: vec![],
            uri: crate::test_util::test_uri("/test/composer.json"),
            invalid: InvalidStabilityOccurrence {
                range: Range::new(Position::new(0, 0), Position::new(0, 1)),
                raw: "bid\u{202E}i".to_string(),
            },
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let notice = diagnostics
            .iter()
            .find(|d| d.message().contains("minimum-stability"))
            .expect("expected an invalid-minimum-stability diagnostic");
        assert!(!notice.message().contains('\u{202E}'));
    }

    /// Regression for #550: a package whose registry fetch succeeded but produced zero
    /// comparable versions (e.g. `dtolnay/rust-toolchain`, whose only tag `v1` isn't
    /// full semver, so `GithubActionsRegistry::get_versions` returns `Ok(vec![])`) must
    /// not be reported "Unknown package" — the package demonstrably exists; there is
    /// simply nothing derivable from it. No cache entry AND no lookup-miss
    /// outcome would still (correctly) produce "Unknown package" — this asserts the
    /// outcome alone suppresses it.
    #[test]
    fn test_generate_diagnostics_from_cache_no_comparable_versions_is_not_unknown_package() {
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "dtolnay/rust-toolchain".into(),
                version_req: "stable".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 23)),
            }],
            uri: crate::test_util::test_uri("/repo/.github/workflows/ci.yml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_lookup_miss(
            crate::NormalizedName::for_test("dtolnay/rust-toolchain"),
            LookupMiss::NoComparableVersions,
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics.is_empty(),
            "expected no diagnostic for a package with no comparable versions, got: {diagnostics:?}"
        );
    }

    /// #1891: diagnostics for one dependency, optionally present in the lock file, given the
    /// recorded lookup miss, source, network mode and configured `unknown` severity.
    fn lookup_miss_diagnostics(
        miss: Option<LookupMiss>,
        in_lockfile: bool,
        source: crate::parser::DependencySource,
        network: crate::NetworkMode,
        unknown: Severity,
    ) -> Vec<Diagnostic> {
        let name = crate::NormalizedName::for_test("locked-pkg");
        let parse_result = MockMixedParseResult {
            deps: vec![Box::new(MockSourcedDep {
                inner: MockDep {
                    name: "locked-pkg".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 10)),
                },
                source,
            })],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = if in_lockfile {
            HashMap::from([(name.clone(), crate::ConcreteVersion::new("1.0.0"))])
        } else {
            HashMap::new()
        };
        let mut outcomes = DependencyOutcomes::new();
        if let Some(miss) = miss {
            outcomes = outcomes.with_lookup_miss(name, miss);
        }
        generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_outcomes(&outcomes)
                .with_network(network),
            &MOCK_FORMATTER.for_dependency(),
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities {
                unknown,
                ..DiagnosticSeverities::default()
            },
            PublishTime::now(),
        )
    }

    fn registry_source() -> crate::parser::DependencySource {
        crate::parser::DependencySource::Registry
    }

    #[test]
    fn test_lockfile_lookup_miss_emits_notice_per_kind() {
        let not_found = lookup_miss_diagnostics(
            Some(LookupMiss::NotFound),
            true,
            registry_source(),
            crate::NetworkMode::Online,
            Severity::Warning,
        );
        assert_eq!(not_found.len(), 1, "{not_found:?}");
        assert_eq!(
            not_found[0].message(),
            "'locked-pkg' not found in the registry; lock-file version in use"
        );

        let no_comparable = lookup_miss_diagnostics(
            Some(LookupMiss::NoComparableVersions),
            true,
            registry_source(),
            crate::NetworkMode::Online,
            Severity::Warning,
        );
        assert_eq!(no_comparable.len(), 1, "{no_comparable:?}");
        assert_eq!(
            no_comparable[0].message(),
            "No registry version of 'locked-pkg' is comparable; lock-file version in use"
        );
    }

    #[test]
    fn test_lockfile_without_lookup_miss_stays_silent() {
        let diagnostics = lookup_miss_diagnostics(
            None,
            true,
            registry_source(),
            crate::NetworkMode::Online,
            Severity::Warning,
        );
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    #[test]
    fn test_lockfile_lookup_miss_suppressed_for_alternate_registry_and_offline() {
        let alternate = crate::parser::DependencySource::AlternateRegistry {
            index: "https://index.example.internal".to_string(),
            mirrors_public_registry: false,
        };
        assert!(
            lookup_miss_diagnostics(
                Some(LookupMiss::NotFound),
                true,
                alternate,
                crate::NetworkMode::Online,
                Severity::Warning,
            )
            .is_empty()
        );
        assert!(
            lookup_miss_diagnostics(
                Some(LookupMiss::NotFound),
                true,
                registry_source(),
                crate::NetworkMode::Offline,
                Severity::Warning,
            )
            .iter()
            .all(|d| !d.message().contains("lock-file version in use"))
        );
    }

    #[test]
    fn test_lockfile_lookup_miss_severity_is_capped_at_information() {
        for (configured, expected) in [
            (Severity::Error, Severity::Information),
            (Severity::Warning, Severity::Information),
            (Severity::Information, Severity::Information),
            (Severity::Hint, Severity::Hint),
        ] {
            let diagnostics = lookup_miss_diagnostics(
                Some(LookupMiss::NotFound),
                true,
                registry_source(),
                crate::NetworkMode::Online,
                configured,
            );
            assert_eq!(diagnostics.len(), 1);
            assert_eq!(
                diagnostics[0].severity,
                Some(expected),
                "configured {configured:?}"
            );
        }
    }

    #[test]
    fn test_no_lockfile_no_comparable_versions_stays_silent_but_not_found_is_unknown() {
        let no_comparable = lookup_miss_diagnostics(
            Some(LookupMiss::NoComparableVersions),
            false,
            registry_source(),
            crate::NetworkMode::Online,
            Severity::Warning,
        );
        assert!(no_comparable.is_empty(), "{no_comparable:?}");

        let not_found = lookup_miss_diagnostics(
            Some(LookupMiss::NotFound),
            false,
            registry_source(),
            crate::NetworkMode::Online,
            Severity::Warning,
        );
        assert_eq!(not_found.len(), 1);
        assert_eq!(not_found[0].message(), "Unknown package 'locked-pkg'");
    }

    #[test]
    fn test_not_looked_up_miss_never_reads_as_unknown_package_or_lockfile_notice() {
        for in_lockfile in [false, true] {
            let diagnostics = lookup_miss_diagnostics(
                Some(LookupMiss::NotLookedUp),
                in_lockfile,
                registry_source(),
                crate::NetworkMode::Online,
                Severity::Warning,
            );
            assert!(
                diagnostics.is_empty(),
                "in_lockfile={in_lockfile}: {diagnostics:?}"
            );
        }
    }

    /// Shared fixture for the `declaration_key`-redaction test family below (#993 M3): builds a
    /// single dependency with one blocked-registry occurrence and returns the resulting
    /// blocked-registry [`Diagnostic`], so each test only states the two values that actually
    /// vary (`declaration_key`, `raw_value`) instead of restating the full
    /// `ParseResult`/`MockDep`/`BlockedRegistryOccurrence` boilerplate.
    fn blocked_diagnostic_for(declaration_key: &str, raw_value: &str) -> Diagnostic {
        use crate::net_policy::HostClass;

        struct BlockedRegistryParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            blocked: Vec<BlockedRegistryOccurrence>,
        }

        impl ParseResult for BlockedRegistryParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn blocked_registries(&self) -> Vec<BlockedRegistryOccurrence> {
                self.blocked.clone()
            }
        }

        impl crate::TypedParseResult for BlockedRegistryParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let name_range = Range::new(Position::new(0, 0), Position::new(0, 14));
        let formatter = MOCK_FORMATTER;
        let parse_result = BlockedRegistryParseResult {
            deps: vec![MockDep {
                name: "internal-crate".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 20), Position::new(0, 25)),
                name_range,
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
            blocked: vec![BlockedRegistryOccurrence {
                range: name_range,
                block: crate::net_policy::BlockedHost::floor(HostClass::CloudMetadata).unwrap(),
                raw_value: raw_value.to_string(),
                declaration_key: declaration_key.to_string(),
            }],
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        diagnostics
            .into_iter()
            .find(|d| d.message().starts_with("registry index"))
            .expect("expected a blocked-registry diagnostic")
    }

    /// S3 (impl-critic): `generate_diagnostics_from_cache` must actually emit the
    /// `INFORMATION` diagnostic for a `ParseResult::blocked_registries()` entry — the
    /// §1.7 "must not degrade silently" requirement, previously entirely untested.
    #[test]
    fn test_generate_diagnostics_from_cache_emits_blocked_registry_diagnostic() {
        let blocked_diagnostic = blocked_diagnostic_for(
            "https://169.254.169.254/index",
            "https://169.254.169.254/index",
        );
        assert_eq!(
            blocked_diagnostic.range,
            Range::new(Position::new(0, 0), Position::new(0, 14))
        );
        assert_eq!(blocked_diagnostic.severity, Some(Severity::Information));
        assert!(blocked_diagnostic.message().contains("169.254.169.254"));
        assert!(blocked_diagnostic.message().contains("cloud metadata"));
        assert!(
            !blocked_diagnostic.message().contains("CloudMetadata"),
            "message must use the Display form, not the Debug identifier"
        );
    }

    #[test]
    fn test_blocked_registry_diagnostic_names_allowlist_only_when_it_can_help() {
        use crate::net_policy::{BlockedHost, HostClass, WorkspaceRegistryAccess};

        let mentions_allowlist = |block| {
            build_blocked_registry_diagnostic(&BlockedRegistryOccurrence {
                range: Range::new(Position::new(0, 0), Position::new(0, 1)),
                block,
                raw_value: "https://10.0.0.1/index".to_string(),
                declaration_key: "top-level".to_string(),
            })
            .message()
            .contains("DEPS_LSP_PRIVATE_REGISTRY_HOSTS")
        };
        for level in [
            WorkspaceRegistryAccess::PublicOnly,
            WorkspaceRegistryAccess::All,
        ] {
            assert!(
                mentions_allowlist(BlockedHost::new(HostClass::PrivateV4, level)),
                "{level:?}"
            );
        }
        assert!(!mentions_allowlist(BlockedHost::new(
            HostClass::PrivateV4,
            WorkspaceRegistryAccess::Off
        )));
        assert!(!mentions_allowlist(
            BlockedHost::floor(HostClass::CloudMetadata).unwrap()
        ));
    }

    #[test]
    fn test_blocked_registry_diagnostic_blames_the_setting_only_when_it_can_unblock() {
        use crate::net_policy::{BlockedHost, HostClass, WorkspaceRegistryAccess};

        let message_for = |block| {
            build_blocked_registry_diagnostic(&BlockedRegistryOccurrence {
                range: Range::new(Position::new(0, 0), Position::new(0, 1)),
                block,
                raw_value: "https://169.254.169.254/index".to_string(),
                declaration_key: "top-level".to_string(),
            })
            .message()
            .to_string()
        };

        let floor = message_for(BlockedHost::new(
            HostClass::CloudMetadata,
            WorkspaceRegistryAccess::All,
        ));
        assert!(floor.contains("is never a registry host"), "{floor}");
        assert!(
            !floor.contains("registries.workspace_registries"),
            "{floor}"
        );
        assert!(floor.contains("cloud metadata"), "{floor}");

        let policy = message_for(BlockedHost::new(
            HostClass::PrivateV4,
            WorkspaceRegistryAccess::Off,
        ));
        assert!(
            policy.contains("blocked by registries.workspace_registries policy"),
            "{policy}"
        );
    }

    /// #936: `raw_value` can carry a query-string credential (userinfo is rejected earlier
    /// in the pipeline, but a query string is not) — the blocked-registry diagnostic message
    /// must redact it before it reaches the client, while still naming the host so the
    /// message stays identifiable.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_message_redacts_query_string_credential()
     {
        let blocked_diagnostic = blocked_diagnostic_for(
            "https://index.mycorp.dev/api?api_key=SECRET",
            "https://index.mycorp.dev/api?api_key=SECRET",
        );
        assert!(
            !blocked_diagnostic.message().contains("SECRET"),
            "{blocked_diagnostic:?}"
        );
        assert!(blocked_diagnostic.message().contains("index.mycorp.dev"));
        assert!(blocked_diagnostic.message().contains("/api"));
    }

    /// Impl-critic follow-up on M1 (#965/#966): a scheme-colon, slash-less URL
    /// (`"https:host/path?..."`) still classifies as a blocked host (see
    /// `deps_cargo::parser`'s own raw-value-reused declaration key), but never contains
    /// `"://"` — so gating query-string truncation on that substring, not just the
    /// userinfo-redaction step, would let a query-string credential in `declaration_key` leak
    /// through this field even though `raw_value`'s own redaction still catches it. Both
    /// fields must have the credential stripped.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_message_redacts_query_string_credential_in_declaration_key_without_scheme_slashes()
     {
        let slash_less = "https:169.254.169.254/v3/index.json?api_key=SECRET";
        let blocked_diagnostic = blocked_diagnostic_for(slash_less, slash_less);
        assert!(
            !blocked_diagnostic.message().contains("SECRET"),
            "declaration_key's query-string credential must be stripped even without \"://\", \
             got: {blocked_diagnostic:?}"
        );
        assert!(blocked_diagnostic.message().contains("169.254.169.254"));
    }

    /// #981: gating `declaration_key`'s userinfo-redaction step on a bare `"://"` substring
    /// check missed a scheme-colon, slash-less credential (`Url::parse` still resolves it to
    /// an authority-bearing URL for a special scheme like `https`, even without the `//`) — it
    /// fell into the query/fragment-only `else` branch and rendered `user:pass@` verbatim.
    /// `is_authority_bearing_url` fixes this: the key parses as a URL with a real host, giving
    /// `redact_userinfo` a genuine authority boundary to work from — not proof of which
    /// internal scan runs — rather than string-matching `"://"` alone.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_message_redacts_userinfo_in_declaration_key_without_scheme_slashes()
     {
        let slash_less_credential = "https:user:hunter2@10.0.0.1/index";
        let blocked_diagnostic =
            blocked_diagnostic_for(slash_less_credential, slash_less_credential);
        assert!(
            blocked_diagnostic
                .message()
                .contains("declaration: https://***@10.0.0.1/index"),
            "declaration_key's userinfo must be redacted even without \"://\", \
             got: {blocked_diagnostic:?}"
        );
    }

    /// #981: `declaration_key` opaque labels that merely *look* userinfo/credential-shaped
    /// (`"scope:@myorg"`, an npm scoped-registry label; `"source:Blocked"`, a NuGet source
    /// label; plus every other fixed label the remaining ecosystem crates emit) must survive
    /// unredacted — none of them are authority-bearing URLs, and `redact_declaration_key`'s
    /// credential-shape scan finds no genuine `user:pass@`-shaped credential in any of them, so
    /// all take the plain query/fragment-strip branch instead of `url_for_tracing`'s aggressive
    /// text-scan fallbacks, which would otherwise mangle e.g. `"scope:@myorg"` into
    /// `"***@myorg"` or `"source:Blocked"` into `"source:***"`.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_message_does_not_mangle_opaque_declaration_keys()
     {
        for opaque_key in [
            "scope:@myorg",
            "source:Blocked",
            "top-level",
            "primary",
            "uv-tail",
            "named:internal",
            "goproxy",
            "component-host:10.0.0.1",
        ] {
            let blocked_diagnostic =
                blocked_diagnostic_for(opaque_key, "https://169.254.169.254/index");
            assert!(
                blocked_diagnostic
                    .message()
                    .contains(&format!("declaration: {opaque_key}")),
                "opaque declaration_key {opaque_key:?} must survive unmangled, \
                 got: {blocked_diagnostic:?}"
            );
        }
    }

    /// #981 S1 (impl-critic regression on the first #981 fix): `is_authority_bearing_url`
    /// alone is not a superset of the pre-#981 `.contains("://")` gate. An opaque-label-prefixed
    /// `declaration_key` (`"source:https://user:hunter2@10.0.0.1/v3/index.json"`, the shape
    /// NuGet's `format!("source:{}", entry.key)` or PyPI's `format!("named:{name}")` build from
    /// a user-chosen source name) parses with `Url::parse` treating `"source"` as the scheme
    /// and the rest as an opaque, host-less path — `is_authority_bearing_url` returns `false`
    /// for it — so the gate must still catch this shape another way (now: credential shape, not
    /// `.contains("://")`), the same way the pre-#981 code did.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_message_still_redacts_opaque_label_prefixed_url_in_declaration_key()
     {
        let blocked_diagnostic = blocked_diagnostic_for(
            "source:https://user:hunter2@10.0.0.1/v3/index.json",
            "https://10.0.0.1/v3/index.json",
        );
        assert!(
            blocked_diagnostic
                .message()
                .contains("declaration: source:https://***@10.0.0.1/v3/index.json"),
            "an opaque-label-prefixed URL's userinfo must still be redacted, \
             got: {blocked_diagnostic:?}"
        );
    }

    /// #993 (residual #981 gap), then S1 from impl-critic on the first #993 fix: gating on a
    /// bare `"//"` substring closed only the exact shape in the original report and left the
    /// identical leak open for any other separator (a single `/`, no slash at all, or a
    /// percent-encoded `"//"`) — all reachable from real config
    /// (`deps-nuget::config::PackageSourceCredentials`'s `format!("source:{}", entry.key)` from
    /// an unvalidated `NuGet.config` `<add key>`, `deps-pypi::config`'s `format!("named:{name}")`,
    /// `deps-gitlab-ci::parser`'s `format!("component-host:{}", host_expr)`).
    /// `redact_declaration_key`'s `find_credential_at`-based shape check has no opinion on
    /// separators at all, so it closes all four uniformly.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_message_redacts_declaration_key_credential_regardless_of_separator()
     {
        for (declaration_key, expected_declaration) in [
            ("source:feed//user:hunter2@h", "***@h"),
            (
                "source:feed/user:hunter2@nuget.internal",
                "***@nuget.internal",
            ),
            (
                "source:user:ghp_SECRET@nuget.pkg.github.com/OWNER/index.json",
                "***@nuget.pkg.github.com/OWNER/index.json",
            ),
            ("source:feed%2F%2Fuser:hunter2@h", "***@h"),
            ("named:user:hunter2@pypi.internal", "***@pypi.internal"),
            (
                "component-host:user:hunter2@gitlab.internal",
                "***@gitlab.internal",
            ),
        ] {
            let blocked_diagnostic =
                blocked_diagnostic_for(declaration_key, "https://169.254.169.254/index");
            assert!(
                blocked_diagnostic
                    .message()
                    .contains(&format!("declaration: {expected_declaration}")),
                "declaration_key {declaration_key:?} must redact to {expected_declaration:?}, \
                 got: {blocked_diagnostic:?}"
            );
        }
    }

    /// #993 S2 (impl-critic on the first #993 fix): a `declaration_key` merely *containing*
    /// `"//"` with no `@` at all — a plausible custom source/component-host label naming, e.g.
    /// a path-shaped feed or a `host//group` value — must survive unmangled. The credential-shape
    /// gate only fires on an actual [`find_credential_at`] match, never on a bare separator
    /// substring, so a label with no `@` never reaches `url_for_tracing`'s aggressive scans; an
    /// earlier, separator-based version of this gate (a bare `.contains("//")` check) redacted
    /// all three of these to `"***//..."`, destroying the one useful piece of information the
    /// diagnostic exists to show.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_message_does_not_mangle_double_slash_labels_without_credential()
     {
        for opaque_key in [
            "source:feed//mirror",
            "component-host:gitlab.example.com//group",
            "named:my//index",
        ] {
            let blocked_diagnostic =
                blocked_diagnostic_for(opaque_key, "https://169.254.169.254/index");
            assert!(
                blocked_diagnostic
                    .message()
                    .contains(&format!("declaration: {opaque_key}")),
                "opaque declaration_key {opaque_key:?} must survive unmangled, \
                 got: {blocked_diagnostic:?}"
            );
        }
    }

    /// #925 S2 (then corrected by a later code-review pass, finding #3): a config-global
    /// block (e.g. a single blocked top-level registry override) applies identically to every
    /// dependency in the file — `blocked_registries()` reports one entry per affected
    /// dependency, so without dedup this fans out to as many identical `INFORMATION`
    /// diagnostics as there are dependencies. Two entries sharing the same **declaration
    /// key** must collapse to exactly one diagnostic, kept at the first-reported range — but a
    /// *third* entry sharing the identical `(class, raw_value)` pair through a genuinely
    /// *different* declaration key (two independent declarations that merely coincide on
    /// value — e.g. an npm top-level `registry=` and an unrelated `@scope:registry=`, both
    /// blocked to the same URL) must still get its own diagnostic: deduping by value alone
    /// would have silently dropped it.
    #[test]
    fn test_generate_diagnostics_from_cache_dedups_by_declaration_key_not_by_value() {
        use crate::net_policy::HostClass;
        use crate::position::{Position, Range};

        struct BlockedRegistryParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            blocked: Vec<BlockedRegistryOccurrence>,
        }

        impl ParseResult for BlockedRegistryParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn blocked_registries(&self) -> Vec<BlockedRegistryOccurrence> {
                self.blocked.clone()
            }
        }

        impl crate::TypedParseResult for BlockedRegistryParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let first_range = Range::new(Position::new(0, 0), Position::new(0, 14));
        let second_range = Range::new(Position::new(1, 0), Position::new(1, 14));
        let third_range = Range::new(Position::new(2, 0), Position::new(2, 14));
        let formatter = MOCK_FORMATTER;
        let parse_result = BlockedRegistryParseResult {
            deps: vec![
                MockDep {
                    name: "first-crate".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 20), Position::new(0, 25)),
                    name_range: first_range,
                },
                MockDep {
                    name: "second-crate".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(1, 20), Position::new(1, 25)),
                    name_range: second_range,
                },
                MockDep {
                    name: "third-crate".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(2, 20), Position::new(2, 25)),
                    name_range: third_range,
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
            blocked: vec![
                // Same declaration ("top-level"), same value — genuinely the same config-wide
                // block, referenced by two dependencies. Must collapse to one diagnostic.
                BlockedRegistryOccurrence {
                    range: first_range,
                    block: crate::net_policy::BlockedHost::floor(HostClass::CloudMetadata).unwrap(),
                    raw_value: "https://169.254.169.254/index".to_string(),
                    declaration_key: "top-level".to_string(),
                },
                BlockedRegistryOccurrence {
                    range: second_range,
                    block: crate::net_policy::BlockedHost::floor(HostClass::CloudMetadata).unwrap(),
                    raw_value: "https://169.254.169.254/index".to_string(),
                    declaration_key: "top-level".to_string(),
                },
                // A different declaration ("scope:@myorg") that happens to share the exact
                // same (class, raw_value) — must NOT be swallowed by the dedup above.
                BlockedRegistryOccurrence {
                    range: third_range,
                    block: crate::net_policy::BlockedHost::floor(HostClass::CloudMetadata).unwrap(),
                    raw_value: "https://169.254.169.254/index".to_string(),
                    declaration_key: "scope:@myorg".to_string(),
                },
            ],
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let blocked_diagnostics: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.message().starts_with("registry index"))
            .collect();
        assert_eq!(
            blocked_diagnostics.len(),
            2,
            "two entries sharing a declaration key must collapse to one diagnostic, but a \
             third entry with a different declaration key must still get its own, got: \
             {blocked_diagnostics:?}"
        );
        let ranges: Vec<Range> = blocked_diagnostics.iter().map(|d| d.range).collect();
        assert!(ranges.contains(&first_range));
        assert!(ranges.contains(&third_range));
        assert!(
            !ranges.contains(&second_range),
            "the deduped-away entry must be the second occurrence of the same declaration key, \
             not the third (different-declaration) entry"
        );

        // #944 M8: the collapsed-away second occurrence must not vanish outright — it must
        // stay discoverable via `related_information` on the anchor diagnostic, naming the
        // dependency it belongs to.
        let anchor = blocked_diagnostics
            .iter()
            .find(|d| d.range == first_range)
            .expect("anchor diagnostic for the shared declaration key must exist");
        let related = anchor
            .related_information
            .as_ref()
            .expect("anchor diagnostic must carry related_information for the collapsed sibling");
        assert_eq!(related.len(), 1);
        assert_eq!(related[0].range, second_range);
        assert!(
            related[0].message().contains("second-crate"),
            "related_information message must name the collapsed sibling dependency, got: {:?}",
            related[0].message()
        );

        // Impl-critic M1 (#965/#966): the anchor ("top-level") and third entry
        // ("scope:@myorg") share the identical `raw_value`/`class` — without the
        // declaration key in the message, they'd render byte-identical.
        let third = blocked_diagnostics
            .iter()
            .find(|d| d.range == third_range)
            .expect("diagnostic for the differently-declared third occurrence must exist");
        assert_ne!(
            anchor.message(),
            third.message(),
            "two independently-declared blocked sources sharing the same raw_value must not \
             render byte-identical diagnostic messages"
        );
        assert!(anchor.message().contains("top-level"));
        assert!(third.message().contains("scope:@myorg"));
    }

    /// Critic follow-up S2 (#1242, #1246): the collapsed blocked-registry sibling named in
    /// `related_information` (`'{name}' also blocked by the same registry policy`) must be
    /// redacted the same way `FetchFailureEntry.name` is — it is built from the identical
    /// `dep.name().as_str()` shape, just for a different rule.
    #[test]
    fn test_generate_diagnostics_from_cache_redacts_credential_in_blocked_registry_related_info() {
        use crate::net_policy::HostClass;
        use crate::position::{Position, Range};

        struct BlockedRegistryParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            blocked: Vec<BlockedRegistryOccurrence>,
        }

        impl ParseResult for BlockedRegistryParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn blocked_registries(&self) -> Vec<BlockedRegistryOccurrence> {
                self.blocked.clone()
            }
        }

        impl crate::TypedParseResult for BlockedRegistryParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let first_range = Range::new(Position::new(0, 0), Position::new(0, 14));
        let second_range = Range::new(Position::new(1, 0), Position::new(1, 14));
        let credential_name = "https://svcacct:glpat-AAAABBBBCCCCDDDD@gitlab.corp/g/p";
        let formatter = MOCK_FORMATTER;
        let parse_result = BlockedRegistryParseResult {
            deps: vec![
                MockDep {
                    name: "first-crate".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 20), Position::new(0, 25)),
                    name_range: first_range,
                },
                MockDep {
                    name: credential_name.into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(1, 20), Position::new(1, 25)),
                    name_range: second_range,
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
            blocked: vec![
                BlockedRegistryOccurrence {
                    range: first_range,
                    block: crate::net_policy::BlockedHost::floor(HostClass::CloudMetadata).unwrap(),
                    raw_value: "https://169.254.169.254/index".to_string(),
                    declaration_key: "top-level".to_string(),
                },
                BlockedRegistryOccurrence {
                    range: second_range,
                    block: crate::net_policy::BlockedHost::floor(HostClass::CloudMetadata).unwrap(),
                    raw_value: "https://169.254.169.254/index".to_string(),
                    declaration_key: "top-level".to_string(),
                },
            ],
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let anchor = diagnostics
            .iter()
            .find(|d| d.range == first_range)
            .expect("anchor diagnostic for the shared declaration key must exist");
        let related = anchor
            .related_information
            .as_ref()
            .expect("anchor diagnostic must carry related_information for the collapsed sibling");
        assert_eq!(related.len(), 1);
        assert!(related[0].message().contains("***@"));
        assert!(!related[0].message().contains("glpat-AAAABBBBCCCCDDDD"));
    }

    /// #944 S2/M3 regression: `push_collapsed_registry_diagnostics` caps individually-named
    /// `related_information` siblings at [`MAX_BLOCKED_REGISTRY_RELATED_INFO`] (9) and folds
    /// everything beyond that into one trailing "and K more..." entry, instead of an unbounded
    /// fan-out. 12 dependencies sharing one declaration key -> 1 anchor + 11 siblings -> 9
    /// individually named, 2 folded.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_related_info_capped_and_folded() {
        use crate::net_policy::HostClass;
        use crate::position::{Position, Range};

        struct BlockedRegistryParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            blocked: Vec<BlockedRegistryOccurrence>,
        }

        impl ParseResult for BlockedRegistryParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn blocked_registries(&self) -> Vec<BlockedRegistryOccurrence> {
                self.blocked.clone()
            }
        }

        impl crate::TypedParseResult for BlockedRegistryParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        const TOTAL: u32 = 12;
        let ranges: Vec<Range> = (0..TOTAL)
            .map(|i| Range::new(Position::new(i, 0), Position::new(i, 14)))
            .collect();
        let deps: Vec<MockDep> = ranges
            .iter()
            .enumerate()
            .map(|(i, &range)| MockDep {
                name: format!("crate-{i}").into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(
                    Position::new(range.start.line, 20),
                    Position::new(range.start.line, 25),
                ),
                name_range: range,
            })
            .collect();
        let blocked: Vec<BlockedRegistryOccurrence> = ranges
            .iter()
            .map(|&range| BlockedRegistryOccurrence {
                range,
                block: crate::net_policy::BlockedHost::floor(HostClass::CloudMetadata).unwrap(),
                raw_value: "https://169.254.169.254/index".to_string(),
                declaration_key: "top-level".to_string(),
            })
            .collect();

        let formatter = MOCK_FORMATTER;
        let parse_result = BlockedRegistryParseResult {
            deps,
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
            blocked,
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let blocked_diagnostics: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.message().starts_with("registry index"))
            .collect();
        assert_eq!(
            blocked_diagnostics.len(),
            1,
            "all 12 occurrences share one declaration key and must collapse to one diagnostic"
        );
        let related = blocked_diagnostics[0]
            .related_information
            .as_ref()
            .expect("anchor diagnostic must carry related_information for the siblings");
        assert_eq!(
            related.len(),
            10,
            "9 individually-named siblings plus 1 folded '+N more' entry, got: {related:?}"
        );
        let named_count = related
            .iter()
            .filter(|r| r.message().contains('\''))
            .count();
        assert_eq!(
            named_count, 9,
            "exactly 9 siblings must be individually named, got: {related:?}"
        );
        let fold_entry = &related[9];
        assert!(
            fold_entry.message().contains("and 2 more"),
            "trailing fold entry must report the 2 siblings beyond the 9-entry cap, got: {:?}",
            fold_entry.message()
        );
        assert_eq!(
            fold_entry.range, blocked_diagnostics[0].range,
            "the fold entry must be anchored at the anchor diagnostic's own range"
        );
    }

    #[test]
    fn test_truncate_for_diagnostic_leaves_short_value_untouched() {
        assert_eq!(truncate_for_diagnostic("my-corp", 128), "my-corp");
    }

    #[test]
    fn test_truncate_for_diagnostic_truncates_and_appends_ellipsis() {
        let long_value = "a".repeat(200);
        let truncated = truncate_for_diagnostic(&long_value, 128);
        assert_eq!(truncated.chars().count(), 129); // 128 chars + the ellipsis marker
        assert!(truncated.ends_with('…'));
        assert!(truncated.starts_with(&"a".repeat(128)));
    }

    #[test]
    fn test_truncate_for_diagnostic_never_splits_a_multibyte_character() {
        // Each "日" is a multi-byte UTF-8 character; a byte-based truncation could panic or
        // produce invalid UTF-8 landing mid-character.
        let long_value = "日".repeat(200);
        let truncated = truncate_for_diagnostic(&long_value, 128);
        assert_eq!(truncated.chars().count(), 129);
    }

    /// The reviewer's finding: `raw_value` is attacker-controlled and unbounded upstream (no
    /// TOML string-length cap exists, only nesting-depth/table-count caps) — the diagnostic
    /// message itself must still cap it before interpolation.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_message_caps_long_raw_value() {
        use crate::net_policy::HostClass;
        use crate::position::{Position, Range};

        struct BlockedRegistryParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            blocked: Vec<BlockedRegistryOccurrence>,
        }

        impl ParseResult for BlockedRegistryParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn blocked_registries(&self) -> Vec<BlockedRegistryOccurrence> {
                self.blocked.clone()
            }
        }

        impl crate::TypedParseResult for BlockedRegistryParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let name_range = Range::new(Position::new(0, 0), Position::new(0, 14));
        let formatter = MOCK_FORMATTER;
        let long_alias = "x".repeat(10_000);
        let parse_result = BlockedRegistryParseResult {
            deps: vec![MockDep {
                name: "internal-crate".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 20), Position::new(0, 25)),
                name_range,
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
            blocked: vec![BlockedRegistryOccurrence {
                range: name_range,
                block: crate::net_policy::BlockedHost::new(
                    HostClass::InternalName,
                    crate::net_policy::WorkspaceRegistryAccess::PublicOnly,
                ),
                raw_value: long_alias.clone(),
                declaration_key: long_alias.clone(),
            }],
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let blocked_diagnostic = diagnostics
            .iter()
            .find(|d| d.message().starts_with("registry index"))
            .expect("expected a blocked-registry diagnostic");
        assert!(
            blocked_diagnostic.message().len() < long_alias.len(),
            "a 10,000-char alias must not render in full inside the diagnostic message"
        );
        assert!(blocked_diagnostic.message().contains('…'));
    }

    /// #1255: a bidirectional-override or other invisible character embedded in a blocked
    /// registry's raw declared value or declaration key must not survive into the client-
    /// visible diagnostic message either — the same Trojan Source / CVE-2021-42574 concern
    /// [`test_generate_diagnostics_from_cache_sanitizes_bidi_override_in_name`] covers for a
    /// dependency name.
    #[test]
    fn test_generate_diagnostics_from_cache_blocked_registry_message_sanitizes_bidi_override() {
        let raw_value = "https://index.mycorp.dev/api\u{202E}evil";
        let declaration_key = "source\u{202E}evil";
        let blocked_diagnostic = blocked_diagnostic_for(declaration_key, raw_value);
        assert!(!blocked_diagnostic.message().contains('\u{202E}'));
        assert!(blocked_diagnostic.message().contains("index.mycorp.dev"));
    }

    /// Mirrors [`blocked_diagnostic_for`] for [`RejectedRegistryOccurrence`] (#1438): builds a
    /// single dependency with one rejected-registry occurrence and returns the resulting
    /// diagnostic.
    fn rejected_diagnostic_for(
        declaration_key: &str,
        raw_value: &str,
        reason: crate::net_policy::RegistryRejectionReason,
    ) -> Diagnostic {
        struct RejectedRegistryParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            rejected: Vec<RejectedRegistryOccurrence>,
        }

        impl ParseResult for RejectedRegistryParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn rejected_registries(&self) -> Vec<RejectedRegistryOccurrence> {
                self.rejected.clone()
            }
        }

        impl crate::TypedParseResult for RejectedRegistryParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let name_range = Range::new(Position::new(0, 0), Position::new(0, 14));
        let formatter = MOCK_FORMATTER;
        let parse_result = RejectedRegistryParseResult {
            deps: vec![MockDep {
                name: "internal-crate".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 20), Position::new(0, 25)),
                name_range,
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
            rejected: vec![RejectedRegistryOccurrence {
                range: name_range,
                reason,
                raw_value: raw_value.to_string(),
                declaration_key: declaration_key.to_string(),
            }],
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );
        diagnostics
            .into_iter()
            .find(|d| d.message().contains("rejected:"))
            .expect("expected a rejected-registry diagnostic")
    }

    /// #1438: a registry-config entry rejected for a reason *other* than a policy-blocked
    /// host — previously invisible (no diagnostic, no hover data, only a `tracing::warn!`) —
    /// must now surface a `WARNING` diagnostic naming the reason.
    #[test]
    fn test_generate_diagnostics_from_cache_emits_rejected_registry_diagnostic() {
        let rejected_diagnostic = rejected_diagnostic_for(
            "top-level",
            "https://evil.example.com/${GITHUB_TOKEN}",
            crate::net_policy::RegistryRejectionReason::EnvVarExpansionNotPermitted,
        );
        assert_eq!(
            rejected_diagnostic.range,
            Range::new(Position::new(0, 0), Position::new(0, 14))
        );
        assert_eq!(rejected_diagnostic.severity, Some(Severity::Warning));
        assert!(rejected_diagnostic.message().contains("evil.example.com"));
        assert!(
            rejected_diagnostic
                .message()
                .contains("environment-variable expansion")
        );
        assert!(
            rejected_diagnostic
                .message()
                .contains("declaration: top-level")
        );
    }

    /// #1438: every non-`BlockedHost` rejection reason must produce a distinguishable message.
    #[test]
    fn test_generate_diagnostics_from_cache_rejected_registry_message_names_every_reason() {
        use crate::net_policy::RegistryRejectionReason;

        for (reason, expected_fragment) in [
            (RegistryRejectionReason::InvalidUrl, "not a valid URL"),
            (RegistryRejectionReason::NotHttps, "does not use https"),
            (
                RegistryRejectionReason::UserInfoPresent,
                "embedded credentials",
            ),
            (
                RegistryRejectionReason::UndefinedEnvVar,
                "undefined environment variable",
            ),
            (
                RegistryRejectionReason::EnvVarExpansionNotPermitted,
                "environment-variable expansion",
            ),
            (RegistryRejectionReason::HasCredentials, "cannot be used"),
            (
                RegistryRejectionReason::EncryptedCredentialUnsupported,
                "encrypted credential",
            ),
            (
                RegistryRejectionReason::UnsupportedFeedKind,
                "feed kind that is not supported",
            ),
        ] {
            let rejected_diagnostic =
                rejected_diagnostic_for("top-level", "https://example.com", reason);
            assert!(
                rejected_diagnostic.message().contains(expected_fragment),
                "reason {reason:?} must produce a message containing {expected_fragment:?}, \
                 got: {rejected_diagnostic:?}"
            );
        }
    }

    /// impl-critic M2 (#1438 code review): `InvalidUrl`'s `raw_value` is arbitrary, non-URL
    /// `.npmrc` text — unlike every other reason, it never passed `url::Url::parse`, so it's
    /// not confirmed to have real URL structure. `RedactedUrl`'s redaction is not solely
    /// URL-structure-gated, though: `mask_token_segments`'s colon-less fallback
    /// (`redact/url.rs`) scans *any* text with no `:` at all for a token-shaped piece via
    /// [`crate::redact::url`]'s `PathPiece` rule (>=16 alphanumeric bytes mixing
    /// upper/lower/digit), so a bare credential-shaped string reaching `InvalidUrl` is still
    /// masked before it reaches this diagnostic — verifying that here, rather than
    /// special-casing `InvalidUrl` to omit `raw_value` outright.
    #[test]
    fn test_generate_diagnostics_from_cache_rejected_registry_invalid_url_masks_bare_token_shaped_value()
     {
        let rejected_diagnostic = rejected_diagnostic_for(
            "top-level",
            "AbCdEfGh12345678",
            crate::net_policy::RegistryRejectionReason::InvalidUrl,
        );
        assert!(
            !rejected_diagnostic.message().contains("AbCdEfGh12345678"),
            "a bare token-shaped .npmrc value must never reach the diagnostic unmasked, \
             got: {rejected_diagnostic:?}"
        );
        assert!(
            rejected_diagnostic.message().contains("***"),
            "expected the token-shaped value to be masked, got: {rejected_diagnostic:?}"
        );
    }

    /// #1438: two dependencies whose `.npmrc` resolution shares one rejected declaration
    /// (e.g. both routed through the same blocked top-level `registry=`) must collapse to one
    /// diagnostic with `related_information`, mirroring
    /// [`test_generate_diagnostics_from_cache_dedups_by_declaration_key_not_by_value`]'s
    /// blocked-registry precedent.
    #[test]
    fn test_generate_diagnostics_from_cache_rejected_registry_dedups_by_declaration_key() {
        use crate::net_policy::RegistryRejectionReason;

        struct RejectedRegistryParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
            rejected: Vec<RejectedRegistryOccurrence>,
        }

        impl ParseResult for RejectedRegistryParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
            fn rejected_registries(&self) -> Vec<RejectedRegistryOccurrence> {
                self.rejected.clone()
            }
        }

        impl crate::TypedParseResult for RejectedRegistryParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let range_a = Range::new(Position::new(0, 0), Position::new(0, 4));
        let range_b = Range::new(Position::new(1, 0), Position::new(1, 4));
        let formatter = MOCK_FORMATTER;
        let parse_result = RejectedRegistryParseResult {
            deps: vec![
                MockDep {
                    name: "dep-a".into(),
                    version_req: "1.0.0".into(),
                    version_range: range_a,
                    name_range: range_a,
                },
                MockDep {
                    name: "dep-b".into(),
                    version_req: "1.0.0".into(),
                    version_range: range_b,
                    name_range: range_b,
                },
            ],
            uri: crate::test_util::test_uri("/test/package.json"),
            rejected: vec![
                RejectedRegistryOccurrence {
                    range: range_a,
                    reason: RegistryRejectionReason::InvalidUrl,
                    raw_value: "not-a-url".to_string(),
                    declaration_key: "top-level".to_string(),
                },
                RejectedRegistryOccurrence {
                    range: range_b,
                    reason: RegistryRejectionReason::InvalidUrl,
                    raw_value: "not-a-url".to_string(),
                    declaration_key: "top-level".to_string(),
                },
            ],
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );
        let rejected: Vec<&Diagnostic> = diagnostics
            .iter()
            .filter(|d| d.message().contains("rejected:"))
            .collect();
        assert_eq!(
            rejected.len(),
            1,
            "two entries sharing one declaration key must collapse to one diagnostic, \
             got: {diagnostics:?}"
        );
        assert_eq!(rejected[0].range, range_a);
        let related = rejected[0]
            .related_information
            .as_ref()
            .expect("second dependency must survive via related_information");
        assert_eq!(related.len(), 1);
    }

    /// #1263: a bidirectional-override embedded in the manifest-declared requirement, or in
    /// the registry-reported `latest` version, must not survive into the unsatisfiable-
    /// requirement diagnostic message.
    #[test]
    fn test_generate_diagnostics_from_cache_unsatisfiable_sanitizes_bidi_in_requirement_and_latest()
    {
        struct AlwaysUnsatisfiable;
        struct NeverMatches;
        impl RequirementMatcher for NeverMatches {
            fn matches(&self, _version: &ConcreteVersion) -> Option<bool> {
                Some(false)
            }

            fn strict_prerelease_exclusion(&self) -> bool {
                false
            }
        }
        impl PackageNaming for AlwaysUnsatisfiable {}
        impl PackageRendering for AlwaysUnsatisfiable {
            fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                version.to_string()
            }
            fn package_url(&self, name: &PackageName) -> String {
                name.as_str().to_string()
            }
        }
        impl RequirementResolution for AlwaysUnsatisfiable {
            // The requirement below carries an override character no real grammar accepts.
            fn recognises_bounded_requirement(&self, _requirement: BoundedVersionReq<'_>) -> bool {
                true
            }

            fn compile_bounded_requirement(
                &self,
                _requirement: BoundedVersionReq<'_>,
            ) -> Option<Box<dyn RequirementMatcher>> {
                Some(Box::new(NeverMatches))
            }
        }
        impl DiagnosticMessages for AlwaysUnsatisfiable {}
        impl DiagnosticPolicy for AlwaysUnsatisfiable {}
        impl SourcePolicy for AlwaysUnsatisfiable {}
        impl OsvNaming for AlwaysUnsatisfiable {}

        impl DependencyFormatter for AlwaysUnsatisfiable {
            type Dep = MockDep;
        }

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("dep"),
            PackageVersions {
                latest: "1.0.0\u{202E}evil".into(),
                available: Arc::from(vec!["1.0.0\u{202E}evil".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: None,
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();
        let mut dependency = dep_at("dep");
        dependency.version_req = VersionReq::new("^2.0.0\u{202E}evil");
        let parse_result = SingleDepParseResult {
            dep: dependency,
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &AlwaysUnsatisfiable,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let message = diagnostics
            .iter()
            .find(|d| d.message().contains("No published version satisfies"))
            .map(|d| d.message())
            .expect("unsatisfiable diagnostic must fire");
        assert!(!message.contains('\u{202E}'));
        assert!(message.contains("2.0.0"));
        assert!(message.contains("1.0.0"));
    }

    /// #1263: a bidirectional-override embedded in a registry-reported yanked version must
    /// not survive into the in-use-yanked diagnostic message.
    #[test]
    fn test_generate_diagnostics_from_cache_in_use_yanked_sanitizes_bidi_in_version() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0.5".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_yanked(
            crate::NormalizedName::for_test("serde"),
            ("1.0.5\u{202E}evil".into(), RemovalStatus::Yanked),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let yanked_diag = diagnostics
            .iter()
            .find(|d| d.message().starts_with(formatter.yanked_message()))
            .expect("expected a yanked diagnostic");
        assert!(!yanked_diag.message().contains('\u{202E}'));
        assert!(yanked_diag.message().contains("1.0.5"));
    }

    /// #1263: a bidirectional-override embedded in the registry-reported `latest` version
    /// must not survive into the outdated diagnostic message.
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_sanitizes_bidi_in_latest() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("2.0.0\u{202E}evil"),
        );

        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].message().contains('\u{202E}'));
        assert!(diagnostics[0].message().contains("2.0.0"));
    }

    /// #1263 critic M3: `MAX_VERSION_DIAGNOSTIC_CHARS` must actually truncate an
    /// over-length `latest` version, not just strip bidi characters from a short one.
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_truncates_oversized_latest() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let overlong_latest = format!("2.0.0-{}", "X".repeat(MAX_VERSION_DIAGNOSTIC_CHARS + 50));
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only(overlong_latest.clone()),
        );

        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message().contains('…'));
        assert!(
            !diagnostics[0].message().contains(&overlong_latest),
            "expected `latest` to be truncated rather than interpolated verbatim, got: {:?}",
            diagnostics[0].message()
        );
    }

    /// #1263 follow-up sweep: a bidirectional-override or oversized string in a registry-
    /// reported deprecation's `reason`/`replacement` must not survive unsanitized/unbounded
    /// into the deprecation diagnostic message.
    #[test]
    fn test_generate_diagnostics_from_cache_deprecation_sanitizes_bidi_and_caps_reason() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "left-pad".into(),
                version_req: "1.3.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("left-pad"),
            PackageVersions::latest_only("1.3.0"),
        );
        let resolved_versions = HashMap::new();
        let overlong_reason = "X".repeat(MAX_DIAGNOSTIC_PROSE_CHARS + 50);
        let outcomes = DependencyOutcomes::new().with_deprecation(
            crate::NormalizedName::for_test("left-pad"),
            Deprecation {
                reason: Some(format!("bidi\u{202E}{overlong_reason}")),
                replacement: crate::ReplacementName::parse("left-pad\u{202E}evil"),
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let deprecation_diag = diagnostics
            .iter()
            .find(|d| d.code() == Some(DEPRECATED_DIAGNOSTIC_CODE))
            .expect("expected a deprecation diagnostic");
        assert!(!deprecation_diag.message().contains('\u{202E}'));
        assert!(deprecation_diag.message().contains('…'));
        assert!(
            !deprecation_diag.message().contains(&overlong_reason),
            "expected the reason to be truncated rather than interpolated verbatim, got: {:?}",
            deprecation_diag.message()
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_fetch_failed_not_reported_as_unknown() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // A package missing from `cached` due to a fetch error/timeout (#267) must not be
        // reported as "Unknown package" — it was never successfully asked about.
        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "flaky-pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_fetch_failure(
            crate::NormalizedName::for_test("flaky-pkg"),
            FetchFailure::Transient,
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].message().contains("Unknown package"));
        assert!(diagnostics[0].message().contains("Registry lookup failed"));
        assert!(diagnostics[0].message().contains("flaky-pkg"));
    }

    /// Issue #483 I2: while offline, the per-dependency "Registry lookup failed" WARNING
    /// (misattributing a deliberately configured mode to a registry failure) must be
    /// replaced by exactly one file-level INFORMATION diagnostic, not emitted per
    /// dependency — the same noise argument that justified suppressing the failure toast.
    #[test]
    fn test_generate_diagnostics_from_cache_offline_suppresses_per_dependency_warning() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "flaky-pkg-a".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
                },
                MockDep {
                    name: "flaky-pkg-b".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(1, 10), Position::new(1, 20)),
                    name_range: Range::new(Position::new(1, 0), Position::new(1, 11)),
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new()
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-pkg-a"),
                FetchFailure::Transient,
            )
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-pkg-b"),
                FetchFailure::Transient,
            );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_outcomes(&outcomes)
                .with_network(crate::NetworkMode::Offline),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            !diagnostics
                .iter()
                .any(|d| d.message().contains("Registry lookup failed")),
            "the per-dependency WARNING must not fire while offline, got: {diagnostics:?}"
        );
        let offline_diagnostics: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.severity == Some(Severity::Information))
            .filter(|d| d.message().to_lowercase().contains("offline"))
            .collect();
        assert_eq!(
            offline_diagnostics.len(),
            1,
            "expected exactly one file-level offline diagnostic, not one per dependency; \
             got: {diagnostics:?}"
        );
        // #2572: the text is shared by every binary, so it names none.
        assert_eq!(
            offline_diagnostics[0].message(),
            "The session is offline (network.offline): dependency and vulnerability data \
             reflects only what was already cached, not the current registry state"
        );
    }

    /// Issue #483 I2: an offline document with no fetch failures at all (everything
    /// served from a warm cache) must still surface the file-level offline signal — S2's
    /// premise is that "no warning" must not read as "safe" in this persistent mode,
    /// independent of whether any individual dependency's lookup happened to fail.
    #[test]
    fn test_generate_diagnostics_from_cache_offline_signal_present_even_with_no_fetch_failures() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "=1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.0.0"),
        );
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_network(crate::NetworkMode::Offline),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics
                .iter()
                .any(|d| d.severity == Some(Severity::Information)
                    && d.message().to_lowercase().contains("offline")),
            "expected a file-level offline diagnostic even with zero fetch failures; \
             got: {diagnostics:?}"
        );
    }

    /// Issue #1392: a non-offline `Skipped(NoConcreteVersion)` outcome — the common case
    /// of a semver-range requirement with no committed lock file — must surface a
    /// file-level notice explaining vulnerability data was not checked, mirroring
    /// #483's offline notice but scoped to just the reasons actually seen.
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_present_for_no_concrete_version() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "^1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.0.0"),
        );
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("serde"),
            ScanOutcome::Skipped(SkipReason::NoConcreteVersion),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics
                .iter()
                .any(|d| d.severity == Some(Severity::Information)
                    && d.message()
                        .contains("vulnerability data was not checked for 1 dependency")),
            "expected a file-level not-checked diagnostic; got: {diagnostics:?}"
        );
    }

    /// Issue #1392 (code-review finding 1): a credential-shaped dependency name must never
    /// reach the notice's `related_information` verbatim — `skip_reason_notice` must route
    /// it through `redact_name_for_diagnostic` the same as every other name sink in this
    /// file (`apply_unknown_package_rule`, `push_vulnerability_diagnostics`, etc.).
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_redacts_credential_in_name() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: CREDENTIAL_SHAPED_NAME.into(),
                version_req: "^1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key(CREDENTIAL_SHAPED_NAME),
            ScanOutcome::Skipped(SkipReason::NoConcreteVersion),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let notice = diagnostics
            .iter()
            .find(|d| {
                d.message()
                    .contains("vulnerability data was not checked for")
            })
            .unwrap_or_else(|| panic!("expected the notice; got: {diagnostics:?}"));
        let related = notice.related_information.as_deref().unwrap_or_default();
        assert!(
            related.iter().any(|r| r.message().contains("***@")),
            "the redacted form must survive via related_information; got: {related:?}"
        );
        assert!(
            related
                .iter()
                .all(|r| !r.message().contains("glpat-AAAABBBBCCCCDDDD")),
            "the raw credential must never reach related_information; got: {related:?}"
        );
    }

    /// Issue #1392: the file-level notice must stay suppressed while offline — that case
    /// is already covered by `offline_notice`'s broader wording, and showing both would
    /// be redundant noise.
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_omitted_while_offline() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "^1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("serde"),
            ScanOutcome::Skipped(SkipReason::NoConcreteVersion),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_vulnerabilities(&vulns)
                .with_network(crate::NetworkMode::Offline),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            !diagnostics.iter().any(|d| d
                .message()
                .contains("vulnerability data was not checked for")),
            "the reason-specific notice must not also render while offline; got: {diagnostics:?}"
        );
    }

    /// Issue #1392: `NonRegistrySource` entries must not be counted toward the notice —
    /// a source that was never going to be checked regardless is not a "not checked"
    /// surprise, mirroring hover's `resolvable` gate.
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_ignores_non_registry_source() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "path-pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 8)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("path-pkg"),
            ScanOutcome::Skipped(SkipReason::NonRegistrySource),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            !diagnostics.iter().any(|d| d
                .message()
                .contains("vulnerability data was not checked for")),
            "a NonRegistrySource skip must never contribute to the notice; got: {diagnostics:?}"
        );
    }

    /// Issue #1392 M1: `UnmappableName`/`UnmappableEcosystem` are structurally permanent
    /// (e.g. every `jsr:`-pinned dependency), so — unlike the hover footer — they must
    /// never contribute to the file-level diagnostics notice, matching `NonRegistrySource`.
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_ignores_unmappable_reasons() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "jsr-pkg".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 7)),
                },
                MockDep {
                    name: "unmapped-eco-pkg".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(1, 10), Position::new(1, 20)),
                    name_range: Range::new(Position::new(1, 0), Position::new(1, 17)),
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("jsr-pkg"),
            ScanOutcome::Skipped(SkipReason::UnmappableName),
        );
        vulns.insert(
            crate::test_util::vuln_key("unmapped-eco-pkg"),
            ScanOutcome::Skipped(SkipReason::UnmappableEcosystem),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            !diagnostics.iter().any(|d| d
                .message()
                .contains("vulnerability data was not checked for")),
            "UnmappableName/UnmappableEcosystem must never contribute to the notice; \
             got: {diagnostics:?}"
        );
    }

    fn skip_notice_present(reason: crate::osv::SkipReason) -> bool {
        use crate::osv::{ScanOutcome, VulnerabilityMap};
        use crate::position::{Position, Range};

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 3)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("pkg"),
            ScanOutcome::Skipped(reason),
        );
        generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &MOCK_FORMATTER,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        )
        .iter()
        .any(|d| {
            d.message()
                .contains("vulnerability data was not checked for")
        })
    }

    /// #1675: an advisory whose range could not be evaluated must be visible outside the hover
    /// footer, while a non-SemVer pin (a permanent, benign state) must not leave a standing notice.
    /// `SiblingTagsUnknown` is hover-only by design (it is permanent for a repository over the tag
    /// fetch cap), in phase A and phase B alike.
    #[test]
    fn test_skip_reason_notice_for_local_matching_reasons() {
        use crate::osv::SkipReason;

        assert!(skip_notice_present(SkipReason::UnevaluableAdvisoryRange));
        assert!(skip_notice_present(SkipReason::InvalidAdvisoryRecord));
        assert!(!skip_notice_present(SkipReason::UnmatchableVersion));
        assert!(!skip_notice_present(SkipReason::SiblingTagsUnknown));
        assert!(!skip_notice_present(SkipReason::LockAlternativesUnchecked));
    }

    /// #1981: a lock-entry match is worded by the shared const, never by the ecosystem's
    /// release-tag label.
    #[test]
    fn sibling_match_note_words_a_lock_entry_match_with_the_shared_label() {
        struct Messages;
        impl DiagnosticMessages for Messages {}

        let tags = crate::osv::MatchedTags::lock_entries_for_test(
            crate::ConcreteVersion::new("1.2.5"),
            vec![crate::ConcreteVersion::new("1.2.6")],
        );
        assert_eq!(
            SiblingMatchNote::new(&Messages, &tags).to_string(),
            "also locked at 1.2.5, 1.2.6"
        );
    }

    /// Issue #1392 (critic S2, M4): two dependencies skipped for the *same* reason must
    /// be counted individually (not collapsed via the vulnerability map's own dedup) and
    /// both named in `related_information`.
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_counts_two_same_reason() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "pkg-a".into(),
                    version_req: "^1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                },
                MockDep {
                    name: "pkg-b".into(),
                    version_req: "^1.0.0".into(),
                    version_range: Range::new(Position::new(1, 10), Position::new(1, 20)),
                    name_range: Range::new(Position::new(1, 0), Position::new(1, 5)),
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("pkg-a"),
            ScanOutcome::Skipped(SkipReason::NoConcreteVersion),
        );
        vulns.insert(
            crate::test_util::vuln_key("pkg-b"),
            ScanOutcome::Skipped(SkipReason::NoConcreteVersion),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let notice = diagnostics
            .iter()
            .find(|d| {
                d.message()
                    .contains("vulnerability data was not checked for")
            })
            .unwrap_or_else(|| panic!("expected the notice; got: {diagnostics:?}"));
        assert!(
            notice.message().contains("2 dependencies"),
            "two distinct dependencies with the same reason must both count; got: {}",
            notice.message()
        );
        let related = notice.related_information.as_deref().unwrap_or_default();
        assert!(
            related.iter().any(|r| r.message().contains("pkg-a"))
                && related.iter().any(|r| r.message().contains("pkg-b")),
            "both dependency names must survive via related_information; got: {related:?}"
        );
    }

    /// #1668: a resolved-but-partial tag is worded as such, never as "no resolved ... version".
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_resolved_tag_not_full_version() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg-a".into(),
                version_req: "^1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("pkg-a"),
            ScanOutcome::Skipped(SkipReason::ResolvedTagNotFullVersion),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let notice = diagnostics
            .iter()
            .find(|d| {
                d.message()
                    .contains("vulnerability data was not checked for")
            })
            .unwrap_or_else(|| panic!("expected the notice; got: {diagnostics:?}"));
        assert!(
            notice
                .message()
                .contains("the resolved tag is not a full version")
                && !notice.message().contains("no resolved or exact version"),
            "got: {}",
            notice.message()
        );
    }

    /// #1683: an unconfirmed canonical name is notified (transient), worded as such.
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_canonical_name_unconfirmed() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg-a".into(),
                version_req: "^1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("pkg-a"),
            ScanOutcome::Skipped(SkipReason::CanonicalNameUnconfirmed),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let notice = diagnostics
            .iter()
            .find(|d| {
                d.message()
                    .contains("vulnerability data was not checked for")
            })
            .unwrap_or_else(|| panic!("expected the notice; got: {diagnostics:?}"));
        assert!(
            notice
                .message()
                .contains("canonical name has not been confirmed")
                && !notice.message().contains("no resolved or exact version"),
            "got: {}",
            notice.message()
        );
    }

    /// Issue #1392 (critic M4): two dependencies skipped for *different* reasons must
    /// both appear in the message, sorted and semicolon-joined, not just the first one.
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_joins_distinct_reasons() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "pkg-a".into(),
                    version_req: "^1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                },
                MockDep {
                    name: "pkg-b".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(1, 10), Position::new(1, 20)),
                    name_range: Range::new(Position::new(1, 0), Position::new(1, 5)),
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("pkg-a"),
            ScanOutcome::Skipped(SkipReason::NoConcreteVersion),
        );
        vulns.insert(
            crate::test_util::vuln_key("pkg-b"),
            ScanOutcome::Skipped(SkipReason::QueryFailed),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let notice = diagnostics
            .iter()
            .find(|d| {
                d.message()
                    .contains("vulnerability data was not checked for")
            })
            .unwrap_or_else(|| panic!("expected the notice; got: {diagnostics:?}"));
        assert!(
            notice.message().contains("2 dependencies")
                && notice
                    .message()
                    .contains("no resolved or exact version was available to query")
                && notice.message().contains("the OSV.dev query failed"),
            "both distinct reasons must be present in the message; got: {}",
            notice.message()
        );
    }

    /// Issue #1392 (critic S2/M5): a `vulnerabilities` map entry for a dependency that no
    /// longer appears in `deps` (e.g. removed from the manifest since the last OSV scan,
    /// but the cached scan result map wasn't pruned) must not be counted — the notice is
    /// driven by `deps` + `vuln_keys`, not by iterating the map's values directly, which
    /// would have surfaced this stale entry under the pre-fix implementation.
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_ignores_stale_map_entry() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "current-pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        // `current-pkg` has no entry at all (never skipped); `removed-pkg` is a stale
        // leftover from a dependency no longer declared in `parse_result`.
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("removed-pkg"),
            ScanOutcome::Skipped(SkipReason::NoConcreteVersion),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            !diagnostics.iter().any(|d| d
                .message()
                .contains("vulnerability data was not checked for")),
            "a stale map entry for a removed dependency must never surface the notice; \
             got: {diagnostics:?}"
        );
    }

    /// Issue #1392 (critic M5): 10+ skipped dependencies must collapse into one notice
    /// with `related_information` capped at `MAX_BLOCKED_REGISTRY_RELATED_INFO` (9) named
    /// entries plus a trailing "+N more" entry, mirroring
    /// `push_collapsed_registry_diagnostics`'s own cap.
    #[test]
    fn test_generate_diagnostics_from_cache_skip_reason_notice_caps_related_information() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let mut deps = Vec::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        for i in 0..10u32 {
            let name = format!("pkg-{i}");
            deps.push(MockDep {
                name: name.as_str().into(),
                version_req: "^1.0.0".into(),
                version_range: Range::new(Position::new(i, 10), Position::new(i, 20)),
                name_range: Range::new(Position::new(i, 0), Position::new(i, 5)),
            });
            vulns.insert(
                crate::test_util::vuln_key(&name),
                ScanOutcome::Skipped(SkipReason::NoConcreteVersion),
            );
        }
        let parse_result = MockParseResult {
            deps,
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let notice = diagnostics
            .iter()
            .find(|d| {
                d.message()
                    .contains("vulnerability data was not checked for")
            })
            .unwrap_or_else(|| panic!("expected the notice; got: {diagnostics:?}"));
        assert!(
            notice.message().contains("10 dependencies"),
            "all 10 skipped dependencies must be counted; got: {}",
            notice.message()
        );
        let related = notice.related_information.as_deref().unwrap_or_default();
        assert_eq!(
            related.len(),
            10,
            "expected 9 named entries plus one trailing '+N more'; got: {related:?}"
        );
        assert!(
            related
                .last()
                .is_some_and(|r| r.message().contains("1 more")),
            "the trailing entry must report the 1 remaining dependency; got: {related:?}"
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_fetch_failed_actionable_shows_hint() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // #478: an `Actionable` fetch failure must surface its pre-vetted hint
        // text in the diagnostic, not the generic fallback.
        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "rate-limited-pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 16)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_fetch_failure(
            crate::NormalizedName::for_test("rate-limited-pkg"),
            FetchFailure::Actionable("set GITHUB_TOKEN to increase the rate limit".to_string()),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].message().contains("Unknown package"));
        assert!(
            diagnostics[0]
                .message()
                .contains("set GITHUB_TOKEN to increase the rate limit")
        );
        assert!(diagnostics[0].message().contains("rate-limited-pkg"));
    }

    #[test]
    fn test_generate_diagnostics_from_cache_multiple_fetch_failed_collapse_into_one_diagnostic() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // #479: a registry-wide condition can fail every remaining dependency identically;
        // asserts the 2+ case collapses onto the first failing dependency's range, with the
        // count in the message.
        let formatter = MOCK_FORMATTER;

        let name_range_1 = Range::new(Position::new(0, 0), Position::new(0, 8));
        let name_range_2 = Range::new(Position::new(1, 0), Position::new(1, 8));
        let name_range_3 = Range::new(Position::new(2, 0), Position::new(2, 8));

        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "flaky-1".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: name_range_1,
                },
                MockDep {
                    name: "flaky-2".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(1, 10), Position::new(1, 20)),
                    name_range: name_range_2,
                },
                MockDep {
                    name: "flaky-3".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(2, 10), Position::new(2, 20)),
                    name_range: name_range_3,
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new()
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-1"),
                FetchFailure::Transient,
            )
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-2"),
                FetchFailure::Transient,
            )
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-3"),
                FetchFailure::Transient,
            );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(
            diagnostics.len(),
            1,
            "3 fetch-failed dependencies must collapse into exactly one diagnostic, got: {diagnostics:?}"
        );
        assert!(
            diagnostics[0]
                .message()
                .contains("Registry lookup failed for 3 packages")
        );
        assert_eq!(
            diagnostics[0].range, name_range_1,
            "the combined diagnostic must sit on the first failing dependency's range"
        );

        // #480 S2: the collapse must not silently drop the other failing dependencies —
        // each one beyond the first survives via `related_information`, keyed to its own
        // name and `name_range`.
        let related_information = diagnostics[0]
            .related_information
            .as_ref()
            .expect("collapsed diagnostic must carry related_information for the dropped deps");
        assert_eq!(
            related_information.len(),
            2,
            "expected one related_information entry per additional failing dependency (n - 1)"
        );
        assert_eq!(related_information[0].range, name_range_2);
        assert_eq!(related_information[0].uri, parse_result.uri().clone());
        assert!(related_information[0].message().contains("flaky-2"));
        assert_eq!(related_information[1].range, name_range_3);
        assert_eq!(related_information[1].uri, parse_result.uri().clone());
        assert!(related_information[1].message().contains("flaky-3"));
    }

    #[test]
    fn test_generate_diagnostics_from_cache_two_fetch_failed_collapse_boundary() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // n==2 is the lowest n that collapses at all (n==1 stays per-dependency, see
        // `test_generate_diagnostics_from_cache_fetch_failed_not_reported_as_unknown`);
        // confirms `related_information` is populated right at that threshold.
        let formatter = MOCK_FORMATTER;

        let name_range_1 = Range::new(Position::new(0, 0), Position::new(0, 8));
        let name_range_2 = Range::new(Position::new(1, 0), Position::new(1, 8));

        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "flaky-1".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: name_range_1,
                },
                MockDep {
                    name: "flaky-2".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(1, 10), Position::new(1, 20)),
                    name_range: name_range_2,
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new()
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-1"),
                FetchFailure::Transient,
            )
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-2"),
                FetchFailure::Transient,
            );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(
            diagnostics.len(),
            1,
            "2 fetch-failed dependencies must already collapse into one diagnostic, got: {diagnostics:?}"
        );
        assert!(
            diagnostics[0]
                .message()
                .contains("Registry lookup failed for 2 packages")
        );
        let related_information = diagnostics[0]
            .related_information
            .as_ref()
            .expect("the n==2 collapse must already carry related_information");
        assert_eq!(
            related_information.len(),
            1,
            "n==2 collapse must carry exactly one related_information entry (n - 1)"
        );
        assert_eq!(related_information[0].range, name_range_2);
        assert_eq!(related_information[0].uri, parse_result.uri().clone());
        assert!(related_information[0].message().contains("flaky-2"));
    }

    #[test]
    fn test_generate_diagnostics_from_cache_multiple_fetch_failed_shared_actionable_hint() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // #478/#485 + #479: a rate-limit gate fails every remaining dependency with the SAME
        // `Actionable` hint — the #479 collapse must not silently drop it.
        let formatter = MOCK_FORMATTER;

        let name_range_1 = Range::new(Position::new(0, 0), Position::new(0, 8));
        let name_range_2 = Range::new(Position::new(1, 0), Position::new(1, 8));
        let name_range_3 = Range::new(Position::new(2, 0), Position::new(2, 8));

        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "flaky-1".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: name_range_1,
                },
                MockDep {
                    name: "flaky-2".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(1, 10), Position::new(1, 20)),
                    name_range: name_range_2,
                },
                MockDep {
                    name: "flaky-3".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(2, 10), Position::new(2, 20)),
                    name_range: name_range_3,
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let shared_hint = "set GITHUB_TOKEN to increase the rate limit".to_string();
        let outcomes = DependencyOutcomes::new()
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-1"),
                FetchFailure::Actionable(shared_hint.clone()),
            )
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-2"),
                FetchFailure::Actionable(shared_hint.clone()),
            )
            .with_fetch_failure(
                crate::NormalizedName::for_test("flaky-3"),
                FetchFailure::Actionable(shared_hint.clone()),
            );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(
            diagnostics.len(),
            1,
            "3 fetch-failed dependencies must still collapse into exactly one diagnostic, got: {diagnostics:?}"
        );
        assert!(
            diagnostics[0].message().contains(&shared_hint),
            "collapsed diagnostic must surface the shared actionable hint, got: {}",
            diagnostics[0].message()
        );
        assert!(
            !diagnostics[0]
                .message()
                .contains("package status could not be determined"),
            "the actionable hint must replace, not accompany, the generic fallback message"
        );
        let related_information = diagnostics[0]
            .related_information
            .as_ref()
            .expect("collapsed diagnostic must carry related_information for the dropped deps");
        assert_eq!(
            related_information.len(),
            2,
            "expected one related_information entry per additional failing dependency (n - 1)"
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_fetch_failed_transient_shows_generic_message() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // A `Transient` fetch failure has no safe detail to show, so it must
        // fall back to the generic "package status could not be determined"
        // message rather than leak anything failure-specific.
        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "transient-pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 13)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_fetch_failure(
            crate::NormalizedName::for_test("transient-pkg"),
            FetchFailure::Transient,
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].message().contains("Unknown package"));
        assert!(
            diagnostics[0]
                .message()
                .contains("package status could not be determined")
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_fetch_failed_not_attempted_shows_generic_message() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // #478 fix (impl-critic S1): `NotAttempted` (deliberately never queried, e.g.
        // source-collided) must render the SAME generic message as `Transient`, never "Unknown package".
        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "collided-pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 12)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_fetch_failure(
            crate::NormalizedName::for_test("collided-pkg"),
            FetchFailure::NotAttempted,
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].message().contains("Unknown package"));
        assert!(
            diagnostics[0]
                .message()
                .contains("package status could not be determined")
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_fetch_failed_does_not_mask_invalid_name() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // A syntactically invalid name is a local, name-only check independent
        // of any registry round trip — it must win over a fetch-failure
        // marker for the same (invalid) name, not be suppressed by it.
        let formatter = RejectingFormatter;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "bad name".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_fetch_failure(
            crate::NormalizedName::for_test("bad name"),
            FetchFailure::Transient,
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message().contains("Invalid package name"));
    }

    /// #1884: diagnostics for one lock-file-resolved dependency whose registry fetch ended in
    /// `failure` (or had no recorded outcome), rendered with `formatter`.
    fn lockfile_dep_diagnostics(
        formatter: &impl DependencyFormatter<Dep = MockDep>,
        failure: Option<FetchFailure>,
    ) -> Vec<Diagnostic> {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "locked-pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 10)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let name = crate::NormalizedName::for_test("locked-pkg");
        let cached_versions = HashMap::new();
        let resolved_versions =
            HashMap::from([(name.clone(), crate::ConcreteVersion::new("1.0.0"))]);
        let mut outcomes = DependencyOutcomes::new();
        if let Some(failure) = failure {
            outcomes = outcomes.with_fetch_failure(name, failure);
        }
        generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        )
    }

    #[test]
    fn test_lockfile_dep_attempted_fetch_failure_emits_registry_lookup_failed() {
        for failure in [
            FetchFailure::Transient,
            FetchFailure::Actionable("rate limited".to_string()),
        ] {
            let diagnostics = lockfile_dep_diagnostics(&MOCK_FORMATTER, Some(failure.clone()));
            assert_eq!(diagnostics.len(), 1, "{failure:?}");
            assert!(
                diagnostics[0].message().contains("Registry lookup failed"),
                "{failure:?}"
            );
        }
    }

    #[test]
    fn test_lockfile_dep_not_attempted_or_no_outcome_is_silent() {
        assert!(
            lockfile_dep_diagnostics(&MOCK_FORMATTER, Some(FetchFailure::NotAttempted)).is_empty()
        );
        assert!(lockfile_dep_diagnostics(&MOCK_FORMATTER, None).is_empty());
    }

    #[test]
    fn test_lockfile_dep_invalid_name_is_silent() {
        assert!(lockfile_dep_diagnostics(&RejectingFormatter, None).is_empty());
    }

    #[test]
    fn test_generate_diagnostics_from_cache_invalid_package_name() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // A formatter that rejects every name must produce exactly one
        // "Invalid package name" diagnostic per unresolved dependency, never
        // both that and "Unknown package".
        let formatter = RejectingFormatter;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "bad-pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 7)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, Some(Severity::Warning));
        assert!(diagnostics[0].message().starts_with("Invalid package name"));
        assert!(!diagnostics[0].message().contains("Unknown package"));
    }

    #[test]
    fn test_generate_diagnostics_from_cache_outdated_version() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("2.0.0"),
        );

        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, Some(Severity::Hint));
        assert!(diagnostics[0].message().contains("Newer version available"));
        assert!(diagnostics[0].message().contains("2.0.0"));
    }

    /// Issue #227 §4.3: an outdated dependency whose `latest` was published within the
    /// configured cooldown window gets the extra context appended, severity unchanged.
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_within_cooldown_appends_context() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                // 1 hour ago — well within the default 3-day cooldown.
                published_at: Some(PublishTime::from_unix_secs(
                    PublishTime::now().as_unix_secs() - 60 * 60,
                )),
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, Some(Severity::Hint));
        assert_eq!(
            diagnostics[0].message(),
            "Newer version available: 2.0.0 (published 1 hour ago — still within the release cooldown window)"
        );
        // Guards against reintroducing the "ago ago" duplication bug found while
        // writing this test — `format_relative_age` already appends "ago".
        assert!(!diagnostics[0].message().contains("ago ago"));
    }

    /// Issue #1456, spec 072 FR-002/FR-008: a GOSSIP prefetch entry whose version exactly
    /// matches `latest` and carries an active cooldown takes precedence over the local
    /// heuristic — even though the local `published_at` here is well outside the local
    /// 3-day default, the GOSSIP-attributed message must render instead.
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_gossip_cooldown_takes_precedence() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                // 30 days ago — well outside the local 3-day default cooldown.
                published_at: Some(PublishTime::from_unix_secs(
                    PublishTime::now().as_unix_secs() - 30 * 24 * 60 * 60,
                )),
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let mut gossip = HashMap::new();
        gossip.insert(
            NormalizedName::for_test("serde"),
            crate::GossipFindings {
                version: "2.0.0".to_string(),
                cooldown: Some(crate::GossipCooldown {
                    end: PublishTime::from_unix_secs(PublishTime::now().as_unix_secs() + 1_000),
                    risk: crate::GossipRiskLevel::High,
                }),
                low_usage: None,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_gossip_prefetch(&gossip),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0].message().contains("deps.dev/GOSSIP"),
            "got: {}",
            diagnostics[0].message()
        );
    }

    /// A GOSSIP prefetch entry whose version does **not** match `latest` (FR-008: the
    /// registry's own reported latest has moved past whatever the prefetch last resolved)
    /// must be treated as a cache miss — falls back to the local heuristic unchanged.
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_gossip_version_mismatch_falls_back() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: Some(PublishTime::from_unix_secs(
                    PublishTime::now().as_unix_secs() - 60 * 60,
                )),
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let mut gossip = HashMap::new();
        gossip.insert(
            NormalizedName::for_test("serde"),
            crate::GossipFindings {
                // Stale: the prefetch's own defaultVersion (1.9.0) doesn't match `latest`
                // (2.0.0) at this call site.
                version: "1.9.0".to_string(),
                cooldown: Some(crate::GossipCooldown {
                    end: PublishTime::from_unix_secs(PublishTime::now().as_unix_secs() + 1_000),
                    risk: crate::GossipRiskLevel::High,
                }),
                low_usage: None,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_gossip_prefetch(&gossip),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].message().contains("deps.dev/GOSSIP"));
        assert!(
            diagnostics[0]
                .message()
                .contains("still within the release cooldown window"),
            "must fall back to the local heuristic unchanged: {}",
            diagnostics[0].message()
        );
    }

    /// Issue #1517 (the P0 this fix addresses): a cleanly-pinned dependency whose `latest` OSV
    /// found malicious must render an Error-severity "flagged" diagnostic — not the benign
    /// "Newer version available" wording, and never a cooldown callout even when GOSSIP
    /// independently reports one for the same version (AC7).
    #[test]
    fn test_generate_diagnostics_outdated_latest_flagged_malicious_renders_error() {
        use crate::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "feed-widget-helper".into(),
                version_req: "1.0.4".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            PackageVersions {
                latest: "1.0.8".into(),
                available: Arc::from(vec!["1.0.8".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: None,
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.0.8"),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("MAL-2026-16332")], 1),
                worst_severity: Some(VulnSeverity::Malicious),
                via_sibling_tags: None,
            },
        );

        let mut gossip = HashMap::new();
        gossip.insert(
            NormalizedName::for_test("feed-widget-helper"),
            crate::GossipFindings {
                version: "1.0.8".to_string(),
                cooldown: Some(crate::GossipCooldown {
                    end: PublishTime::from_unix_secs(PublishTime::now().as_unix_secs() + 1_000),
                    risk: crate::GossipRiskLevel::High,
                }),
                low_usage: None,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status)
                .with_gossip_prefetch(&gossip),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].severity, Some(Severity::Error));
        assert_eq!(diagnostics[0].kind(), &DiagnosticKind::FlaggedLatest);
        assert!(
            diagnostics[0].message().contains("flagged by OSV"),
            "got: {}",
            diagnostics[0].message()
        );
        assert!(diagnostics[0].message().contains("MAL-2026-16332"));
        assert!(
            !diagnostics[0].message().contains("cooldown"),
            "a confirmed-malicious latest must never read as a benign cooldown notice: {}",
            diagnostics[0].message()
        );
    }

    fn flagged_via_siblings_diagnostics(version_req: &str, latest: &str) -> Vec<Diagnostic> {
        use crate::osv::{Capped, LatestStatusMap, MatchedTags, UpgradeStatus, VulnSeverity};
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: version_req.into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only(latest),
        );
        let resolved_versions = HashMap::new();
        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new(latest),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("GHSA-yyyy")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: Some(MatchedTags::new(ConcreteVersion::new("v4.9.0"), vec![])),
            },
        );

        generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        )
    }

    /// #1767: both flagged-latest diagnostics name the sibling tags the latest matched.
    #[test]
    fn test_flagged_latest_diagnostics_name_the_matched_sibling_tags() {
        let admitted = flagged_via_siblings_diagnostics("^1.0", "1.5.0");
        assert_eq!(admitted.len(), 1, "{admitted:?}");
        assert!(
            admitted[0]
                .message()
                .contains("(GHSA-yyyy; matched tag v4.9.0)"),
            "{}",
            admitted[0].message()
        );

        let outdated = flagged_via_siblings_diagnostics("1.0", "2.0.0");
        assert_eq!(outdated.len(), 1, "{outdated:?}");
        assert!(
            outdated[0]
                .message()
                .contains("(GHSA-yyyy; matched tag v4.9.0) — do not upgrade"),
            "{}",
            outdated[0].message()
        );
    }

    /// Non-malicious `Flagged` (e.g. a graded but non-critical vulnerability) renders at
    /// Warning severity, not Error.
    #[test]
    fn test_generate_diagnostics_outdated_latest_flagged_non_malicious_renders_warning() {
        use crate::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: None,
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("2.0.0"),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("GHSA-xxxx")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: None,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].severity, Some(Severity::Warning));
        assert_eq!(diagnostics[0].kind(), &DiagnosticKind::FlaggedLatest);
        assert!(diagnostics[0].message().contains("flagged by OSV"));
    }

    /// Issue #1526: a caret requirement already admits `latest` (`requirement_status_for`
    /// returns `UpToDate`, not `Outdated`), but `latest` itself is OSV-flagged malicious —
    /// `apply_outdated_rule` must not return silently in the `UpToDate` branch.
    #[test]
    fn test_generate_diagnostics_up_to_date_admitted_latest_flagged_malicious_renders_error() {
        use crate::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "feed-widget-helper".into(),
                version_req: "^1.0.4".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            PackageVersions {
                latest: "1.0.8".into(),
                available: Arc::from(vec!["1.0.8".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: None,
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.0.8"),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("MAL-2026-16332")], 1),
                worst_severity: Some(VulnSeverity::Malicious),
                via_sibling_tags: None,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].severity, Some(Severity::Error));
        assert_eq!(diagnostics[0].kind(), &DiagnosticKind::FlaggedLatest);
        assert!(
            diagnostics[0].message().contains("already admits"),
            "got: {}",
            diagnostics[0].message()
        );
        assert!(diagnostics[0].message().contains("1.0.8"));
        assert!(diagnostics[0].message().contains("MAL-2026-16332"));
    }

    /// #2546: an `Omitted` entry drops the newer-version and flagged-latest findings (its
    /// partner entry carries them); a `Reported` entry still warns once.
    #[test]
    fn test_generate_diagnostics_omitted_newer_version_drops_newer_and_flagged_latest() {
        use crate::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        const OMITTED: crate::test_util::StubFormatter<MockDep> =
            crate::test_util::StubFormatter::new()
                .with_omitted_newer_version_finding()
                .for_dependency();
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::from([(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("2.0.0"),
        )]);
        let resolved_versions = HashMap::new();
        let mut flagged = LatestStatusMap::new();
        flagged.insert(
            crate::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("2.0.0"),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("GHSA-xxxx")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: None,
            },
        );
        let run = |status: Option<&LatestStatusMap>, formatter: &_| {
            let mut versions = VersionData::new(&cached_versions, &resolved_versions);
            if let Some(status) = status {
                versions = versions.with_latest_status(status);
            }
            generate_diagnostics_from_cache(
                &parse_result,
                versions,
                formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            )
        };

        assert!(run(Some(&flagged), &OMITTED).is_empty());
        assert!(run(None, &OMITTED).is_empty());
        assert_eq!(run(None, &MOCK_FORMATTER).len(), 1);
        let warned = run(Some(&flagged), &MOCK_FORMATTER);
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert_eq!(warned[0].kind(), &DiagnosticKind::FlaggedLatest);
    }

    /// Sibling to the malicious case above: a `Flagged` but non-malicious verdict on an
    /// already-admitted `latest` renders at Warning, not Error — matching the `Outdated`
    /// branch's severity split.
    #[test]
    fn test_generate_diagnostics_up_to_date_admitted_latest_flagged_non_malicious_renders_warning()
    {
        use crate::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "^1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.5.0"),
        );
        let resolved_versions = HashMap::new();

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.5.0"),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("GHSA-yyyy")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: None,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].severity, Some(Severity::Warning));
        assert!(diagnostics[0].message().contains("already admits"));
    }

    /// Issue #1532: the in-use (lockfile-resolved) version is itself the flagged `latest` a
    /// declared requirement admits — R2 (`apply_vulnerability_rule`) already emits the more
    /// specific advisory diagnostic for that same dependency, so R7's admits-flagged-latest
    /// diagnostic must not duplicate it. Non-malicious case: R7 would be `Warning`, and R2's
    /// `High`-severity advisory also renders `Warning` (`diagnostic_severity_for`), so R2's
    /// severity is at least as severe as R7's and dedup applies — critic S1: the surviving
    /// diagnostic's severity must be checked explicitly, not just its presence.
    #[test]
    fn test_generate_diagnostics_up_to_date_admitted_latest_flagged_dedups_when_r2_severity_covers_r7()
     {
        use crate::osv::{
            Capped, DependencyVulnerabilities, LatestStatusMap, ScanOutcome, UpgradeStatus,
            VulnSeverity, VulnerabilityMap,
        };
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "feed-widget-helper".into(),
                version_req: "^1.0.4".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            PackageVersions {
                latest: "1.0.8".into(),
                available: Arc::from(vec!["1.0.8".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: None,
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        // The lock file resolves this dependency to exactly the flagged `latest`.
        let mut resolved_versions = HashMap::new();
        resolved_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            "1.0.8".into(),
        );

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.0.8"),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("GHSA-xxxx")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: None,
            },
        );

        let mut vulnerabilities: VulnerabilityMap = VulnerabilityMap::new();
        vulnerabilities.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(vec![sample_advisory("GHSA-xxxx", VulnSeverity::High)], 1),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status)
                .with_vulnerabilities(&vulnerabilities)
                .with_ecosystem(EcosystemId::Npm),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(
            diagnostics.len(),
            1,
            "R2's advisory diagnostic alone, not duplicated by R7: {diagnostics:?}"
        );
        assert_eq!(
            diagnostics[0].severity,
            Some(Severity::Warning),
            "R2's own severity must be preserved, not silently changed by dedup: {diagnostics:?}"
        );
        assert!(diagnostics[0].message().contains("GHSA-xxxx"));
        assert!(
            !diagnostics[0].message().contains("already admits"),
            "R7's admits-flagged-latest wording must not also appear: {}",
            diagnostics[0].message()
        );
    }

    /// Sibling negative case (critic S1): a `Malicious` finding renders R7 at `Error`, but R2's
    /// own severity is capped at `Warning` by `diagnostic_severity_for` even for a `Malicious`
    /// advisory. Deduping here would silently downgrade the user-visible severity from Error to
    /// Warning, not just change the wording — so dedup must not apply, and both diagnostics
    /// (R2's Warning advisory finding and R7's Error admits-flagged-latest finding) must fire.
    #[test]
    fn test_generate_diagnostics_up_to_date_admitted_latest_flagged_keeps_both_when_r2_severity_is_lower()
     {
        use crate::osv::{
            Capped, DependencyVulnerabilities, LatestStatusMap, ScanOutcome, UpgradeStatus,
            VulnSeverity, VulnerabilityMap,
        };
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "feed-widget-helper".into(),
                version_req: "^1.0.4".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            PackageVersions {
                latest: "1.0.8".into(),
                available: Arc::from(vec!["1.0.8".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: None,
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        // The lock file resolves this dependency to exactly the flagged `latest`.
        let mut resolved_versions = HashMap::new();
        resolved_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            "1.0.8".into(),
        );

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.0.8"),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("MAL-2026-16332")], 1),
                worst_severity: Some(VulnSeverity::Malicious),
                via_sibling_tags: None,
            },
        );

        let mut vulnerabilities: VulnerabilityMap = VulnerabilityMap::new();
        vulnerabilities.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(
                    vec![sample_advisory("MAL-2026-16332", VulnSeverity::Malicious)],
                    1,
                ),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status)
                .with_vulnerabilities(&vulnerabilities)
                .with_ecosystem(EcosystemId::Npm),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let r2_diag = diagnostics
            .iter()
            .find(|d| {
                d.message().contains("MAL-2026-16332") && !d.message().contains("already admits")
            })
            .expect("R2's advisory finding must still fire");
        assert_eq!(r2_diag.severity, Some(Severity::Warning));

        let r7_diag = diagnostics
            .iter()
            .find(|d| d.message().contains("already admits"))
            .expect("R7's finding must not be suppressed — it carries the stronger Error severity");
        assert_eq!(
            r7_diag.severity,
            Some(Severity::Error),
            "the malicious finding's Error severity must not be silently downgraded to Warning"
        );
    }

    /// Sibling to the dedup test above: when the in-use version is *not* the flagged `latest`
    /// (e.g. an older, separately-vulnerable pinned version), R2's finding is about a different
    /// version than R7's — both diagnostics are genuine and must both fire.
    #[test]
    fn test_generate_diagnostics_up_to_date_admitted_latest_flagged_keeps_both_when_in_use_differs()
    {
        use crate::osv::{
            Capped, DependencyVulnerabilities, LatestStatusMap, ScanOutcome, UpgradeStatus,
            VulnSeverity, VulnerabilityMap,
        };
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "feed-widget-helper".into(),
                version_req: "^1.0.4".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            PackageVersions {
                latest: "1.0.8".into(),
                available: Arc::from(vec!["1.0.8".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: None,
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        // The lock file resolves this dependency to an older version than the flagged latest.
        let mut resolved_versions = HashMap::new();
        resolved_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            "1.0.4".into(),
        );

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.0.8"),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("MAL-2026-16332")], 1),
                worst_severity: Some(VulnSeverity::Malicious),
                via_sibling_tags: None,
            },
        );

        let mut vulnerabilities: VulnerabilityMap = VulnerabilityMap::new();
        vulnerabilities.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(
                    vec![sample_advisory("RUSTSEC-2020-0071", VulnSeverity::High)],
                    1,
                ),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status)
                .with_vulnerabilities(&vulnerabilities)
                .with_ecosystem(EcosystemId::Npm),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics
                .iter()
                .any(|d| d.message().contains("RUSTSEC-2020-0071")),
            "R2's finding on the in-use version must still fire: {diagnostics:?}"
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.message().contains("already admits")),
            "R7's finding on the flagged latest must still fire too: {diagnostics:?}"
        );
    }

    /// Issue #1533: a persistent OSV check failure ([`UpgradeStatus::CandidateUnverified`] with
    /// a non-structural [`SkipReason`], e.g. [`SkipReason::QueryFailed`]) on an already-admitted
    /// `latest` must surface at [`Severity::Hint`] — distinct from the ordinary "not yet
    /// checked" window, which stays silent (see the sibling tests below).
    #[test]
    fn test_generate_diagnostics_up_to_date_admitted_latest_query_failed_surfaces_hint() {
        use crate::osv::{LatestStatusMap, SkipReason, UpgradeStatus};
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "^1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.5.0"),
        );
        let resolved_versions = HashMap::new();

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateUnverified {
                version: ConcreteVersion::new("1.5.0"),
                reason: SkipReason::QueryFailed,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].severity, Some(Severity::Hint));
        assert_eq!(diagnostics[0].kind(), &DiagnosticKind::UnverifiedLatest);
        assert!(diagnostics[0].message().contains("already admits"));
        assert!(diagnostics[0].message().contains("1.5.0"));
        assert!(
            diagnostics[0].message().contains("OSV.dev query failed"),
            "got: {}",
            diagnostics[0].message()
        );
    }

    /// Issue #1533 critic S2: a `CandidateUnverified` entry only describes the exact version
    /// phase B attempted. A stale entry left over from a *previous* phase B run — recorded for
    /// an older `latest` before the requirement's admitted `latest` changed — must not be
    /// reported as a failed check for the *current* `latest`; that would be misleading (the
    /// current `latest` was never actually attempted at all, which is the ordinary "not yet
    /// checked" case, not a persistent failure).
    #[test]
    fn test_generate_diagnostics_up_to_date_admitted_latest_stale_query_failed_entry_stays_silent()
    {
        use crate::osv::{LatestStatusMap, SkipReason, UpgradeStatus};
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "^1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        // The registry now reports a newer `latest` than the stale entry below describes.
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.6.0"),
        );
        let resolved_versions = HashMap::new();

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateUnverified {
                // Stale: describes a previous phase B run's `latest`, not the current one.
                version: ConcreteVersion::new("1.5.0"),
                reason: SkipReason::QueryFailed,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    /// Tester gap 1: the in-use (lockfile-resolved) version is independently vulnerable (R2
    /// fires) while the *separate* `latest` OSV check failed (R7's #1533 Hint fires) — the two
    /// diagnostics are genuinely independent claims about two different versions on the same
    /// range, so both must fire undeduped (#1532's dedup only applies to `LatestVerdict::Flagged`,
    /// never to `Unverified`).
    #[test]
    fn test_generate_diagnostics_up_to_date_vulnerable_in_use_and_unverified_latest_both_fire() {
        use crate::osv::{
            Capped, DependencyVulnerabilities, LatestStatusMap, ScanOutcome, SkipReason,
            UpgradeStatus, VulnSeverity, VulnerabilityMap,
        };
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "^1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.5.0"),
        );
        let mut resolved_versions = HashMap::new();
        resolved_versions.insert(NormalizedName::for_test("pkg"), "1.2.0".into());

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateUnverified {
                version: ConcreteVersion::new("1.5.0"),
                reason: SkipReason::QueryFailed,
            },
        );

        let mut vulnerabilities: VulnerabilityMap = VulnerabilityMap::new();
        vulnerabilities.insert(
            crate::test_util::vuln_key("pkg"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(
                    vec![sample_advisory("RUSTSEC-2020-0071", VulnSeverity::High)],
                    1,
                ),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status)
                .with_vulnerabilities(&vulnerabilities)
                .with_ecosystem(EcosystemId::Cargo),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics
                .iter()
                .any(|d| d.message().contains("RUSTSEC-2020-0071")),
            "R2's finding on the in-use version must fire: {diagnostics:?}"
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.severity == Some(Severity::Hint)
                    && d.message().contains("already admits")),
            "R7's Hint on the separately-failed latest check must also fire: {diagnostics:?}"
        );
    }

    /// Sibling negative case: the ordinary "not yet checked" window (no entry for this
    /// dependency in `latest_status`, i.e. before phase B first completes) must stay silent —
    /// the #1533 fix must not reintroduce noise on every up-to-date dependency during that
    /// window.
    #[test]
    fn test_generate_diagnostics_up_to_date_admitted_latest_not_yet_checked_stays_silent() {
        use crate::osv::LatestStatusMap;
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "^1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.5.0"),
        );
        let resolved_versions = HashMap::new();
        // Empty map, not `None`: the pre-phase-B window attaches `Some(&empty_map)`.
        let latest_status = LatestStatusMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    /// Sibling negative case: a structural [`SkipReason`] (e.g.
    /// [`SkipReason::UnmappableName`]) resolves to [`LatestVerdict::NotApplicable`], not
    /// `Unverified` — it must stay silent too, since it can never turn into a real check on a
    /// later phase B run for this same dependency (unlike the transient case above).
    #[test]
    fn test_generate_diagnostics_up_to_date_admitted_latest_structural_skip_stays_silent() {
        use crate::osv::{LatestStatusMap, SkipReason, UpgradeStatus};
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "^1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.5.0"),
        );
        let resolved_versions = HashMap::new();

        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateUnverified {
                version: ConcreteVersion::new("1.5.0"),
                reason: SkipReason::UnmappableName,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    /// Issue #1517 AC4: a `latest_status` map with no entry for this dependency (the
    /// pre-phase-B window, or a transient skip) must fail closed — never render the plain
    /// "Newer version available" wording that implies the upgrade was checked and is safe.
    #[test]
    fn test_generate_diagnostics_outdated_unverified_latest_appends_hint() {
        use crate::osv::LatestStatusMap;
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: None,
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();
        // Empty map, not `None`: the pre-phase-B window attaches `Some(&empty_map)`.
        let latest_status = LatestStatusMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(
            diagnostics[0].severity,
            Some(DiagnosticSeverities::default().outdated)
        );
        assert_eq!(diagnostics[0].kind(), &DiagnosticKind::Outdated);
        assert!(
            diagnostics[0]
                .message()
                .contains("not yet verified against OSV"),
            "got: {}",
            diagnostics[0].message()
        );
    }

    /// The outdated message for a held `3.0.0` whose eligible stand-in `2.0.0` carries
    /// `fallback_status`, with the lock file at `1.0.0` and `latest` verified clean.
    fn held_message_for(fallback_status: Option<crate::osv::UpgradeStatus>) -> String {
        use crate::lsp_helpers::CooldownFallback;
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let now = PublishTime::now();
        let name = NormalizedName::for_test("serde");
        let versions = PackageVersions::new(
            "3.0.0".into(),
            Arc::from(vec!["3.0.0".into(), "2.0.0".into(), "1.0.0".into()]),
        )
        .with_published_at(now)
        .with_cooldown_fallback(CooldownFallback::new(
            "2.0.0".into(),
            PublishTime::from_unix_secs(1_000),
        ));
        let cached = HashMap::from([(name.clone(), versions)]);
        let resolved = HashMap::from([(name, "1.0.0".into())]);
        let latest_status = HashMap::from([(
            crate::test_util::vuln_key("serde"),
            crate::osv::UpgradeStatus::CandidateClean {
                version: "3.0.0".into(),
            },
        )]);
        let fallback_status: crate::osv::LatestStatusMap = fallback_status
            .into_iter()
            .map(|status| (crate::test_util::vuln_key("serde"), status))
            .collect();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached, &resolved)
                .with_ecosystem(crate::EcosystemId::Cargo)
                .with_latest_status(&latest_status)
                .with_fallback_status(&fallback_status),
            &MOCK_FORMATTER,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            now,
        );
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        diagnostics[0].message().to_string()
    }

    #[test]
    fn a_held_latest_names_the_eligible_version_only_as_osv_allows() {
        let clean = held_message_for(Some(crate::osv::UpgradeStatus::CandidateClean {
            version: "2.0.0".into(),
        }));
        assert!(clean.contains(": 2.0.0 (3.0.0 "), "{clean}");
        assert!(!clean.contains("not yet verified"), "{clean}");

        let unchecked = held_message_for(None);
        assert!(unchecked.contains(": 2.0.0 (3.0.0 "), "{unchecked}");
        assert!(
            unchecked.ends_with("(not yet verified against OSV)"),
            "{unchecked}"
        );

        let flagged = held_message_for(Some(crate::osv::UpgradeStatus::CandidateVulnerable {
            version: "2.0.0".into(),
            advisory_ids: crate::osv::Capped::new(
                vec![crate::test_util::osv_id("MAL-2026-00001")],
                1,
            ),
            worst_severity: Some(crate::osv::VulnSeverity::Malicious),
            via_sibling_tags: None,
        }));
        assert!(flagged.contains(": 3.0.0 ("), "{flagged}");
        assert!(!flagged.contains("2.0.0"), "{flagged}");
    }

    /// Spec 075 FR-005 (R-S3), inverting the earlier `..._suppresses_local_fallback`
    /// expectation: GOSSIP data is present and version-matched but explicitly reports no
    /// cooldown at all (`cooldown: None`) — this is now `Unavailable`, not `NotActive`, so
    /// the message DOES fall back to the local heuristic (the local `published_at` here is
    /// well within the local cooldown window).
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_gossip_unavailable_falls_back_to_local() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                // 1 hour ago — well within the default 3-day local cooldown, which must now
                // fire since GOSSIP has no cooldown data for this version (`Unavailable`).
                published_at: Some(PublishTime::from_unix_secs(
                    PublishTime::now().as_unix_secs() - 60 * 60,
                )),
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let mut gossip = HashMap::new();
        gossip.insert(
            NormalizedName::for_test("serde"),
            crate::GossipFindings {
                version: "2.0.0".to_string(),
                cooldown: None,
                low_usage: None,
            },
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_gossip_prefetch(&gossip),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0]
                .message()
                .contains("still within the release cooldown window"),
            "got: {}",
            diagnostics[0].message()
        );
    }

    /// Same setup, but `latest` was published well outside the cooldown window — the
    /// message must stay exactly the pre-feature text.
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_outside_cooldown_plain_message() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                // 10 days ago — outside the default 3-day cooldown.
                published_at: Some(PublishTime::from_unix_secs(
                    PublishTime::now().as_unix_secs() - 10 * 24 * 60 * 60,
                )),
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].message(), "Newer version available: 2.0.0");
    }

    /// `FreshnessSettings::Disabled` suppresses the cooldown differentiation even when the
    /// publish age would otherwise qualify.
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_freshness_disabled_plain_message() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: Some(PublishTime::from_unix_secs(
                    PublishTime::now().as_unix_secs() - 60 * 60,
                )),
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::Disabled,
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].message(), "Newer version available: 2.0.0");
    }

    /// Deterministic boundary test (issue #227 M4): `now` is threaded in as a parameter
    /// rather than read internally, so `published_at`/`now`/the cooldown window can be pinned
    /// to fixed absolute values with no wall-clock dependency. `age == cooldown window`
    /// exactly must NOT be within cooldown — the bound is exclusive (`age < cooldown`).
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_cooldown_boundary_is_exclusive() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        const COOLDOWN_SECS: u64 = 100;
        let now = PublishTime::from_unix_secs(10_000);
        let published_at_at_boundary =
            PublishTime::from_unix_secs(10_000 - COOLDOWN_SECS.cast_signed());

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: Some(published_at_at_boundary),
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::Enabled {
                cooldown: crate::CooldownWindow::from_secs(COOLDOWN_SECS),
            },
            DiagnosticSeverities::default(),
            now,
        );

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].message(),
            "Newer version available: 2.0.0",
            "age exactly equal to the cooldown window must not be within cooldown"
        );
    }

    /// Same fixture, one second younger — must flip to the within-cooldown message.
    #[test]
    fn test_generate_diagnostics_from_cache_outdated_cooldown_boundary_one_second_inside() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        const COOLDOWN_SECS: u64 = 100;
        let now = PublishTime::from_unix_secs(10_000);
        let published_at_just_inside =
            PublishTime::from_unix_secs(10_000 - (COOLDOWN_SECS.cast_signed() - 1));

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions {
                latest: "2.0.0".into(),
                available: Arc::from(vec!["2.0.0".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: Some(published_at_just_inside),
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::Enabled {
                cooldown: crate::CooldownWindow::from_secs(COOLDOWN_SECS),
            },
            DiagnosticSeverities::default(),
            now,
        );

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].message(),
            "Newer version available: 2.0.0 (published 1 minute ago — still within the release cooldown window)",
            "age == cooldown window - 1 must be within cooldown"
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_up_to_date() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "^1.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.0.214"),
        );

        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics.is_empty(),
            "Expected no diagnostics for up-to-date dependency"
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_multiple_deps() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "serde".into(),
                    version_req: "^1.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                },
                MockDep {
                    name: "tokio".into(),
                    version_req: "1.0".into(),
                    version_range: Range::new(Position::new(1, 10), Position::new(1, 20)),
                    name_range: Range::new(Position::new(1, 0), Position::new(1, 5)),
                },
                MockDep {
                    name: "unknown".into(),
                    version_req: "1.0".into(),
                    version_range: Range::new(Position::new(2, 10), Position::new(2, 20)),
                    name_range: Range::new(Position::new(2, 0), Position::new(2, 7)),
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.0.214"),
        );
        cached_versions.insert(
            NormalizedName::for_test("tokio"),
            PackageVersions::latest_only("2.0.0"),
        );

        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 2);

        // Dependency-loop order (not rule order): "serde" is up to date and emits
        // nothing, so index 0 is "tokio"'s R7 outdated diagnostic and index 1 is
        // "unknown"'s R5d unknown-package diagnostic — the same order as `deps`.
        assert_eq!(diagnostics[0].message(), "Newer version available: 2.0.0");
        assert_eq!(diagnostics[0].code(), None);
        assert_eq!(diagnostics[1].message(), "Unknown package 'unknown'");
        assert_eq!(diagnostics[1].code(), None);
    }

    #[test]
    fn test_generate_diagnostics_from_cache_unresolved_emits_no_diagnostic() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MockUnresolvedFormatter;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "spring-boot-starter".into(),
                version_req: "$missing".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/libs.versions.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("spring-boot-starter"),
            PackageVersions::latest_only("3.2.0"),
        );

        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics.is_empty(),
            "Expected no diagnostics for an unresolved requirement, got: {diagnostics:?}"
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_yanked_uses_configured_severity() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0.5".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_yanked(
            crate::NormalizedName::for_test("serde"),
            ("1.0.5".into(), RemovalStatus::Yanked),
        );

        let severities = DiagnosticSeverities {
            yanked: Severity::Error,
            ..DiagnosticSeverities::default()
        };

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            severities,
            PublishTime::now(),
        );

        let yanked_diag = diagnostics
            .iter()
            .find(|d| d.message().starts_with(formatter.yanked_message()))
            .expect("expected a yanked diagnostic");
        assert_eq!(yanked_diag.severity, Some(Severity::Error));
        assert!(yanked_diag.message().contains("1.0.5"));
    }

    #[test]
    fn test_generate_diagnostics_from_cache_yanked_default_severity_unchanged() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0.5".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_yanked(
            crate::NormalizedName::for_test("serde"),
            ("1.0.5".into(), RemovalStatus::Yanked),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let yanked_diag = diagnostics
            .iter()
            .find(|d| d.message().starts_with(formatter.yanked_message()))
            .expect("expected a yanked diagnostic");
        assert_eq!(yanked_diag.severity, Some(Severity::Warning));
    }

    #[test]
    fn test_generate_diagnostics_from_cache_no_yanked_map_emits_no_yanked_diagnostic() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // Regression guard for the four handlers (hover, completion, code_lens,
        // inlay_hints) that keep calling `VersionData::new` without
        // `.with_outcomes(..)` — `outcomes: None` must never produce a diagnostic.
        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0.5".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.0.5"),
        );
        let resolved_versions = HashMap::new();

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            !diagnostics
                .iter()
                .any(|d| d.message().starts_with(formatter.yanked_message())),
            "Expected no yanked diagnostic when `yanked` is None, got: {diagnostics:?}"
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_yanked_and_outdated_both_emitted() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // Proves the yanked push sits before the early-`continue`s, so a dep
        // that is both yanked (in-use version) and outdated (vs. latest)
        // gets both diagnostics.
        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "serde".into(),
                version_req: "1.0.5".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("2.0.0"),
        );
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_yanked(
            crate::NormalizedName::for_test("serde"),
            ("1.0.5".into(), RemovalStatus::Yanked),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(
            diagnostics.len(),
            2,
            "expected both diagnostics: {diagnostics:?}"
        );
        // R4 (in-use-yanked, #263) has no `continue` and runs before R7 (outdated) in
        // the orchestrator, so index 0 is always the yanked finding and index 1 is
        // always the outdated finding — never the reverse.
        assert_eq!(
            diagnostics[0].message(),
            format!("{} (1.0.5)", formatter.yanked_message())
        );
        assert_eq!(diagnostics[0].code(), None);
        assert_eq!(diagnostics[1].message(), "Newer version available: 2.0.0");
        assert_eq!(diagnostics[1].code(), None);
    }

    /// T2 (D5 collision): an exact-pin dependency whose package is both package-level
    /// deprecated and whose in-use-version yanked finding carries `AdvisoryDeprecated`
    /// (npm's real shape — its yanked map is always sourced from `from_advisory`, never
    /// `from_yanked`) must produce **exactly one** diagnostic: the deprecation
    /// diagnostic suppresses the yanked one, since the two are one signal.
    #[test]
    fn test_generate_diagnostics_from_cache_deprecation_suppresses_advisory_deprecated_yanked_finding()
     {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "left-pad".into(),
                version_req: "1.3.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("left-pad"),
            PackageVersions::latest_only("1.3.0"),
        );
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new()
            .with_yanked(
                crate::NormalizedName::for_test("left-pad"),
                ("1.3.0".into(), RemovalStatus::AdvisoryDeprecated),
            )
            .with_deprecation(
                crate::NormalizedName::for_test("left-pad"),
                Deprecation {
                    reason: Some("use String.prototype.padStart()".to_string()),
                    replacement: None,
                },
            );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(
            diagnostics.len(),
            1,
            "the deprecation diagnostic must suppress the AdvisoryDeprecated yanked \
             finding, not double-report: {diagnostics:?}"
        );
        assert!(
            diagnostics[0]
                .message()
                .starts_with(formatter.deprecated_message())
        );
    }

    /// T6 (D5 gate): a synthetic `Yanked` finding — unreachable for any Phase-1
    /// ecosystem, but the guard for the PyPI fast-follow, the first ecosystem with both
    /// real yanks and package deprecation — must **never** be suppressed by a
    /// package-level deprecation finding on the same dependency. Both diagnostics fire.
    #[test]
    fn test_generate_diagnostics_from_cache_deprecation_never_suppresses_real_yanked_finding() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "pkg".into(),
                version_req: "1.0.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/pyproject.toml"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.0.0"),
        );
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new()
            .with_yanked(
                crate::NormalizedName::for_test("pkg"),
                ("1.0.0".into(), RemovalStatus::Yanked),
            )
            .with_deprecation(
                crate::NormalizedName::for_test("pkg"),
                Deprecation {
                    reason: Some("project archived".to_string()),
                    replacement: None,
                },
            );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(
            diagnostics.len(),
            2,
            "a genuine Yanked finding must never be hidden behind a package-level \
             deprecation notice: {diagnostics:?}"
        );
        // R3 (deprecation) always runs before R4 (in-use-yanked) in the orchestrator,
        // so index 0 is the deprecation finding and index 1 is the yanked finding.
        assert_eq!(
            diagnostics[0].message(),
            format!("{}: project archived", formatter.deprecated_message())
        );
        assert_eq!(diagnostics[0].code(), Some(DEPRECATED_DIAGNOSTIC_CODE));
        assert_eq!(
            diagnostics[1].message(),
            format!("{} (1.0.0)", formatter.yanked_message())
        );
        assert_eq!(diagnostics[1].code(), None);
    }

    /// T6b (D5 gate, severity independence): on an npm-shaped fixture where the two
    /// signals genuinely are one (`AdvisoryDeprecated`), suppression must be identical
    /// regardless of the configured severities — a user setting `deprecated_severity:
    /// hint` cannot thereby silence a `yanked_severity: error` finding, because severity
    /// is not an input to the suppression decision at all.
    #[test]
    fn test_generate_diagnostics_from_cache_deprecation_suppression_is_severity_independent() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "left-pad".into(),
                version_req: "1.3.0".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("left-pad"),
            PackageVersions::latest_only("1.3.0"),
        );
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new()
            .with_yanked(
                crate::NormalizedName::for_test("left-pad"),
                ("1.3.0".into(), RemovalStatus::AdvisoryDeprecated),
            )
            .with_deprecation(
                crate::NormalizedName::for_test("left-pad"),
                Deprecation {
                    reason: Some("use String.prototype.padStart()".to_string()),
                    replacement: None,
                },
            );
        let versions =
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes);

        let default_severities = DiagnosticSeverities::default();
        let inverted_severities = DiagnosticSeverities {
            deprecated: Severity::Hint,
            yanked: Severity::Error,
            ..DiagnosticSeverities::default()
        };

        for severities in [default_severities, inverted_severities] {
            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                versions,
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                severities,
                PublishTime::now(),
            );
            assert_eq!(
                diagnostics.len(),
                1,
                "suppression must not depend on severity configuration: {diagnostics:?}"
            );
            assert!(
                diagnostics[0]
                    .message()
                    .starts_with(formatter.deprecated_message())
            );
        }
    }

    /// I4: `versions.outcomes`' deprecation channel is name-keyed, so a git/path/SDK/workspace dependency
    /// whose name coincidentally matches an unrelated registry-resolved package's
    /// deprecation finding must not surface that diagnostic — the same #248 hazard
    /// `unsatisfiable`/`unknown`/`yanked_only` already guard against.
    #[test]
    fn test_generate_diagnostics_from_cache_deprecation_skipped_for_non_registry_sources() {
        use crate::parser::DependencySource;

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("dep"),
            PackageVersions::latest_only("1.0.0"),
        );
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_deprecation(
            crate::NormalizedName::for_test("dep"),
            Deprecation {
                reason: Some("archived".to_string()),
                replacement: None,
            },
        );
        let uri = crate::test_util::test_uri("/test/Cargo.toml");

        for source in [
            DependencySource::Path {
                path: "../local".into(),
            },
            DependencySource::Git {
                url: "https://example.com/repo.git".into(),
                rev: None,
            },
            DependencySource::Sdk {
                sdk: "flutter".into(),
            },
            DependencySource::Workspace,
        ] {
            let parse_result = SingleDepParseResult {
                dep: NonRegistryDep(dep_at("dep"), source.clone()),
                uri: uri.clone(),
            };
            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
                &MOCK_FORMATTER.for_dependency(),
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );
            assert!(
                diagnostics
                    .iter()
                    .all(|d| !d.message().starts_with(MOCK_FORMATTER.deprecated_message())),
                "source {source:?} must never surface the deprecation diagnostic for a \
                 coincidentally-named registry package: {diagnostics:?}"
            );
        }

        // Control: the same fixture on a Registry-source dependency DOES produce the
        // diagnostic, proving the loop above isn't vacuously passing.
        let registry_parse_result = SingleDepParseResult {
            dep: dep_at("dep"),
            uri,
        };
        let diagnostics = generate_diagnostics_from_cache(
            &registry_parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &MOCK_FORMATTER,
            registry_parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.message().starts_with(MOCK_FORMATTER.deprecated_message())),
            "control case: a Registry-source dependency must still produce the diagnostic"
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_yanked_no_version_range_uses_name_range() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;
        let name_range = Range::new(Position::new(0, 0), Position::new(0, 5));

        let parse_result = MockMarkedParseResult {
            dep: MockMarkedDep {
                name: "serde".into(),
                name_range,
                markers: None,
            },
            uri: crate::test_util::test_uri("/test/pyproject.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_yanked(
            crate::NormalizedName::for_test("serde"),
            ("1.0.5".into(), RemovalStatus::Yanked),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter.for_dependency(),
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let yanked_diag = diagnostics
            .iter()
            .find(|d| d.message().starts_with(formatter.yanked_message()))
            .expect("expected a yanked diagnostic even without a version_range");
        assert_eq!(yanked_diag.range, name_range);
    }

    #[test]
    fn test_generate_diagnostics_from_cache_yanked_normalized_name_keying() {
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        // Mirrors a Composer/NuGet/Swift-shaped formatter whose normalized
        // name differs from the manifest-declared raw name.
        let formatter = crate::test_util::StubFormatter::new().with_lowercase_names();

        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "Newtonsoft.Json".into(),
                version_req: "13.0.1".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/project.csproj"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        // Keyed by the *normalized* (lowercase) name, not the raw manifest name.
        let outcomes = DependencyOutcomes::new().with_yanked(
            crate::NormalizedName::for_test("newtonsoft.json"),
            ("13.0.1".into(), RemovalStatus::Yanked),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter.for_dependency(),
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics
                .iter()
                .any(|d| d.message().starts_with(formatter.yanked_message())),
            "expected normalized-name lookup to resolve the yanked entry, got: {diagnostics:?}"
        );
    }

    #[test]
    fn test_generate_diagnostics_from_cache_yanked_not_shared_across_duplicate_name_occurrences() {
        // #394 S1: two occurrences of `time` pinned to different versions, only one actually
        // yanked. `yanked` is name-keyed and records only "0.1.43" — the occurrence pinned
        // to "0.1.44" must not also render "yanked (0.1.43)" just because it shares the name.
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "time".into(),
                    version_req: "=0.1.43".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                },
                MockDep {
                    name: "time".into(),
                    version_req: "=0.1.44".into(),
                    version_range: Range::new(Position::new(3, 10), Position::new(3, 20)),
                    name_range: Range::new(Position::new(3, 0), Position::new(3, 5)),
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_yanked(
            crate::NormalizedName::for_test("time"),
            ("0.1.43".into(), RemovalStatus::Yanked),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_outcomes(&outcomes)
                .with_ecosystem(crate::EcosystemId::Cargo),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let yanked_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.message().starts_with(formatter.yanked_message()))
            .collect();
        assert_eq!(
            yanked_diags.len(),
            1,
            "exactly one occurrence must get the yanked diagnostic, got: {diagnostics:?}"
        );
        assert_eq!(
            yanked_diags[0].range.start.line, 0,
            "must land on the yanked occurrence's own line"
        );
        assert!(yanked_diags[0].message().contains("0.1.43"));
    }

    #[test]
    fn test_generate_diagnostics_from_cache_yanked_no_ecosystem_keeps_pre_394_behavior() {
        // Without `with_ecosystem` (predates #394), the consistency check is skipped and both
        // occurrences render the shared name-keyed finding — the pre-#394 behavior, preserved
        // deliberately.
        use crate::position::{Position, Range};
        use std::collections::HashMap;

        let formatter = MOCK_FORMATTER;

        let parse_result = MockParseResult {
            deps: vec![
                MockDep {
                    name: "time".into(),
                    version_req: "=0.1.43".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                },
                MockDep {
                    name: "time".into(),
                    version_req: "=0.1.44".into(),
                    version_range: Range::new(Position::new(3, 10), Position::new(3, 20)),
                    name_range: Range::new(Position::new(3, 0), Position::new(3, 5)),
                },
            ],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_yanked(
            crate::NormalizedName::for_test("time"),
            ("0.1.43".into(), RemovalStatus::Yanked),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let yanked_diags = diagnostics
            .iter()
            .filter(|d| d.message().starts_with(formatter.yanked_message()))
            .count();
        assert_eq!(
            yanked_diags, 2,
            "no `ecosystem` set: both occurrences share the finding as before #394"
        );
    }

    #[test]
    fn test_generate_diagnostics_unsatisfiable_enriched_with_matching_prerelease() {
        let cached_versions = {
            let mut m = HashMap::new();
            m.insert(
                NormalizedName::for_test("dep"),
                PackageVersions {
                    latest: "1.5.0".into(),
                    available: Arc::from(vec!["2.0.0-rc.1".into(), "1.5.0".into(), "1.4.0".into()]),
                    yanked: Arc::from(Vec::new()),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            m
        };
        let resolved_versions = HashMap::new();
        let uri = crate::test_util::test_uri("/test/Cargo.toml");
        let mut dependency = dep_at("dep");
        dependency.version_req = VersionReq::new("^2.0.0");
        let parse_result = SingleDepParseResult {
            dep: dependency,
            uri,
        };

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &StrictSemverFormatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let message = diagnostics
            .iter()
            .find(|d| d.message().contains("No published version satisfies"))
            .map(|d| d.message())
            .expect("unsatisfiable WARNING must fire");
        assert!(
            message.contains("2.0.0-rc.1") && message.contains("pre-release"),
            "message must mention the matching pre-release, got: {message}"
        );
    }

    /// #1263 critic S1: the pre-release enrichment appended to the unsatisfiable message
    /// interpolates `candidate.to_string()` from `package_versions.available` — the same
    /// registry-supplied, untrusted source as `latest`/`req_str` — and was left unsanitized.
    /// A bidi override embedded in the matching pre-release candidate must not survive into
    /// the message either.
    #[test]
    fn test_generate_diagnostics_unsatisfiable_sanitizes_bidi_in_matching_prerelease() {
        let cached_versions = {
            let mut m = HashMap::new();
            m.insert(
                NormalizedName::for_test("dep"),
                PackageVersions {
                    latest: "1.5.0".into(),
                    available: Arc::from(vec![
                        "2.0.0-rc.1\u{202E}evil".into(),
                        "1.5.0".into(),
                        "1.4.0".into(),
                    ]),
                    yanked: Arc::from(Vec::new()),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            m
        };
        let resolved_versions = HashMap::new();
        let uri = crate::test_util::test_uri("/test/Cargo.toml");
        let mut dependency = dep_at("dep");
        dependency.version_req = VersionReq::new("^2.0.0");
        let parse_result = SingleDepParseResult {
            dep: dependency,
            uri,
        };

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &StrictSemverFormatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let message = diagnostics
            .iter()
            .find(|d| d.message().contains("No published version satisfies"))
            .map(|d| d.message())
            .expect("unsatisfiable WARNING must fire");
        assert!(
            message.contains("pre-release"),
            "message must still mention the matching pre-release, got: {message}"
        );
        assert!(!message.contains('\u{202E}'));
        assert!(message.contains("2.0.0-rc.1"));
    }

    #[test]
    fn test_generate_diagnostics_unsatisfiable_no_enrichment_without_matching_prerelease() {
        let cached_versions = {
            let mut m = HashMap::new();
            m.insert(
                NormalizedName::for_test("dep"),
                PackageVersions {
                    latest: "1.5.0".into(),
                    available: Arc::from(vec!["1.5.0".into(), "1.4.0".into()]),
                    yanked: Arc::from(Vec::new()),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            m
        };
        let resolved_versions = HashMap::new();
        let uri = crate::test_util::test_uri("/test/Cargo.toml");
        let mut dependency = dep_at("dep");
        dependency.version_req = VersionReq::new("^2.0.0");
        let parse_result = SingleDepParseResult {
            dep: dependency,
            uri,
        };

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &StrictSemverFormatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let message = diagnostics
            .iter()
            .find(|d| d.message().contains("No published version satisfies"))
            .map(|d| d.message())
            .expect("unsatisfiable WARNING must fire");
        assert!(
            !message.contains("pre-release"),
            "message must not mention a pre-release when none satisfies, got: {message}"
        );
    }

    /// #1494 regression coverage: end-to-end (via `generate_diagnostics_from_cache`, not a
    /// direct `matching_prerelease_would_satisfy` call) for a *non-strict* ecosystem shape
    /// (`ExactMatchFormatter`'s matcher has `strict_prerelease_exclusion() == false`, mirroring
    /// Maven/Gradle/NuGet/Composer/PyPI/Go/Bundler/Dart). `available` contains
    /// "2.0.0-rc.1" whose stable core "2.0.0" would exactly match the "2.0.0" requirement —
    /// if `apply_unsatisfiable_rule` ever threaded the wrong matcher, or the
    /// `strict_prerelease_exclusion` gate were bypassed, this would incorrectly enrich the
    /// message with a "matching pre-release" mention.
    #[test]
    fn test_generate_diagnostics_unsatisfiable_no_enrichment_for_non_strict_ecosystem() {
        let cached_versions = {
            let mut m = HashMap::new();
            m.insert(
                NormalizedName::for_test("dep"),
                PackageVersions {
                    latest: "1.5.0".into(),
                    available: Arc::from(vec!["2.0.0-rc.1".into(), "1.5.0".into(), "1.4.0".into()]),
                    yanked: Arc::from(Vec::new()),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            m
        };
        let resolved_versions = HashMap::new();
        let uri = crate::test_util::test_uri("/test/pom.xml");
        let mut dependency = dep_at("dep");
        dependency.version_req = VersionReq::new("2.0.0");
        let parse_result = SingleDepParseResult {
            dep: dependency,
            uri,
        };

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &ExactMatchFormatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let message = diagnostics
            .iter()
            .find(|d| d.message().contains("No published version satisfies"))
            .map(|d| d.message())
            .expect("unsatisfiable WARNING must fire");
        assert!(
            !message.contains("pre-release"),
            "non-strict ecosystem must never get pre-release enrichment, got: {message}"
        );
    }

    /// #1494: `apply_unsatisfiable_rule` must reuse the matcher `unsatisfiable_matcher` already
    /// compiled instead of compiling `requirement` a second time for the pre-release
    /// enrichment call. A counting formatter proves this at the `generate_diagnostics_from_cache`
    /// entry point rather than only at the (behavior-identical either way) unit level.
    #[test]
    fn test_apply_unsatisfiable_rule_compiles_requirement_only_once() {
        struct CountingFormatter {
            compile_calls: std::sync::atomic::AtomicUsize,
        }
        impl PackageNaming for CountingFormatter {}
        impl PackageRendering for CountingFormatter {
            fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                version.to_string()
            }
            fn package_url(&self, name: &PackageName) -> String {
                name.as_str().to_string()
            }
        }
        impl RequirementResolution for CountingFormatter {
            fn compile_bounded_requirement(
                &self,
                requirement: BoundedVersionReq<'_>,
            ) -> Option<Box<dyn RequirementMatcher>> {
                let requirement = requirement.get();
                self.compile_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                crate::lsp_helpers::compile_semver_requirement(requirement)
            }
        }
        impl DiagnosticMessages for CountingFormatter {}
        impl DiagnosticPolicy for CountingFormatter {}
        impl SourcePolicy for CountingFormatter {}
        impl OsvNaming for CountingFormatter {}

        impl DependencyFormatter for CountingFormatter {
            type Dep = MockDep;
        }

        let cached_versions = {
            let mut m = HashMap::new();
            m.insert(
                NormalizedName::for_test("dep"),
                PackageVersions {
                    latest: "1.5.0".into(),
                    available: Arc::from(vec!["2.0.0-rc.1".into(), "1.5.0".into(), "1.4.0".into()]),
                    yanked: Arc::from(Vec::new()),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            m
        };
        let resolved_versions = HashMap::new();
        let uri = crate::test_util::test_uri("/test/Cargo.toml");
        let mut dependency = dep_at("dep");
        dependency.version_req = VersionReq::new("^2.0.0");
        let parse_result = SingleDepParseResult {
            dep: dependency,
            uri,
        };
        let formatter = CountingFormatter {
            compile_calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics
                .iter()
                .any(|d| d.message().contains("No published version satisfies")),
            "unsatisfiable WARNING must fire so both the unsatisfiable check and the \
             pre-release enrichment run"
        );
        assert_eq!(
            formatter
                .compile_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "requirement must be compiled exactly once, reusing the matcher for both the \
             unsatisfiable decision and the pre-release enrichment (#1494) — a redundant \
             second compile must not be reintroduced"
        );
    }

    #[test]
    fn test_generate_diagnostics_unsatisfiable_skipped_for_non_registry_sources() {
        use crate::parser::DependencySource;

        let cached_versions = {
            let mut m = HashMap::new();
            m.insert(
                NormalizedName::for_test("dep"),
                PackageVersions::latest_only("9.9.9"),
            );
            m
        };
        let resolved_versions = HashMap::new();
        let uri = crate::test_util::test_uri("/test/Cargo.toml");

        // Requirement "1.0.0" against available ["9.9.9"] is unsatisfiable
        // under ExactMatchFormatter — proven by the Registry-source case below.
        for source in [
            DependencySource::Path {
                path: "../local".into(),
            },
            DependencySource::Git {
                url: "https://example.com/repo.git".into(),
                rev: None,
            },
            DependencySource::Url {
                url: "https://example.com/pkg.tar.gz".into(),
            },
            DependencySource::Sdk {
                sdk: "flutter".into(),
            },
            DependencySource::Workspace,
            DependencySource::CustomRegistry {
                url: "my-corp".into(),
            },
        ] {
            let parse_result = SingleDepParseResult {
                dep: NonRegistryDep(dep_at("dep"), source.clone()),
                uri: uri.clone(),
            };
            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions),
                &NonRegistryExactFormatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );
            assert!(
                diagnostics
                    .iter()
                    .all(|d| !d.message().contains("No published version satisfies")),
                "source {source:?} must never produce the unsatisfiable-requirement WARNING"
            );
        }

        // Control: the same requirement/available pair on a Registry-source
        // dependency DOES produce the WARNING, proving the loop above isn't
        // vacuously passing because the fixture never triggers it at all.
        let registry_parse_result = SingleDepParseResult {
            dep: dep_at("dep"),
            uri,
        };
        let diagnostics = generate_diagnostics_from_cache(
            &registry_parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &ExactMatchFormatter,
            registry_parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.message().contains("No published version satisfies")),
            "control case: a Registry-source dependency must still produce the WARNING"
        );
    }

    #[test]
    fn test_generate_diagnostics_unknown_package_skipped_for_non_registry_sources() {
        use crate::parser::DependencySource;

        // No cache entry at all for "dep" — simulates a `CustomRegistry`
        // dependency, which this LSP never fetches from a real registry.
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let uri = crate::test_util::test_uri("/test/Cargo.toml");

        let parse_result = SingleDepParseResult {
            dep: NonRegistryDep(
                dep_at("dep"),
                DependencySource::CustomRegistry {
                    url: "my-corp".into(),
                },
            ),
            uri: uri.clone(),
        };
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &MOCK_FORMATTER.for_dependency(),
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );
        assert!(
            diagnostics
                .iter()
                .all(|d| !d.message().contains("Unknown package")),
            "a CustomRegistry-sourced dependency must never produce the \"Unknown package\" WARNING"
        );

        // Control: the same missing cache entry on a Registry-source
        // dependency DOES produce the WARNING.
        let registry_parse_result = SingleDepParseResult {
            dep: dep_at("dep"),
            uri,
        };
        let diagnostics = generate_diagnostics_from_cache(
            &registry_parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &MOCK_FORMATTER,
            registry_parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.message().contains("Unknown package")),
            "control case: a Registry-source dependency must still produce the WARNING"
        );
    }

    #[test]
    fn test_generate_diagnostics_invalid_name_still_reported_for_non_registry_sources() {
        use crate::parser::DependencySource;

        // Invalid-name validation is pure syntax checking, independent of
        // registry data — it must still fire even when the source is not
        // resolvable (unlike "Unknown package", which requires a real lookup).
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let uri = crate::test_util::test_uri("/test/package.json");

        let parse_result = SingleDepParseResult {
            dep: NonRegistryDep(
                dep_at("dep"),
                DependencySource::CustomRegistry {
                    url: "my-corp".into(),
                },
            ),
            uri,
        };
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &NonRegistryRejectingFormatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );
        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message().starts_with("Invalid package name"));
    }

    #[test]
    fn test_generate_diagnostics_outdated_skipped_for_non_registry_sources() {
        use crate::parser::DependencySource;

        // "dep" resolves to a coincidentally-matching cache entry with a newer
        // "latest", as would happen for a Cargo path dependency that happens
        // to share a name with an unrelated published crate.
        let cached_versions = {
            let mut m = HashMap::new();
            m.insert(
                NormalizedName::for_test("dep"),
                PackageVersions::latest_only("9.9.9"),
            );
            m
        };
        let resolved_versions = HashMap::new();
        let uri = crate::test_util::test_uri("/test/Cargo.toml");

        let parse_result = SingleDepParseResult {
            dep: NonRegistryDep(
                dep_at("dep"),
                DependencySource::CustomRegistry {
                    url: "my-corp".into(),
                },
            ),
            uri: uri.clone(),
        };
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &MOCK_FORMATTER.for_dependency(),
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );
        assert!(
            diagnostics
                .iter()
                .all(|d| !d.message().contains("Newer version available")),
            "a CustomRegistry-sourced dependency must never produce the \"Outdated\" WARNING"
        );

        // Control: the same requirement/cache pair on a Registry-source
        // dependency DOES produce the WARNING.
        let registry_parse_result = SingleDepParseResult {
            dep: dep_at("dep"),
            uri,
        };
        let diagnostics = generate_diagnostics_from_cache(
            &registry_parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            &MOCK_FORMATTER,
            registry_parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.message().contains("Newer version available")),
            "control case: a Registry-source dependency must still produce the WARNING"
        );
    }

    #[test]
    fn test_generate_diagnostics_vulnerable_dependency_emits_advisory_diagnostic_even_without_registry_data()
     {
        use crate::osv::{
            Capped, DependencyVulnerabilities, ScanOutcome, UpgradeStatus, VulnSeverity,
            VulnerabilityMap,
        };

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("vulnerable-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        // Registry data is entirely absent (as if the registry fetch failed),
        // which must never suppress the OSV finding.
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("vulnerable-pkg"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(
                    vec![sample_advisory("RUSTSEC-2020-0071", VulnSeverity::High)],
                    1,
                ),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let vuln_diag = diagnostics
            .iter()
            .find(|d| d.message().contains("RUSTSEC-2020-0071"))
            .expect("vulnerability diagnostic must be emitted even without registry data");
        assert_eq!(vuln_diag.severity, Some(Severity::Warning));
        assert_eq!(vuln_diag.code(), Some("RUSTSEC-2020-0071"));
        assert_eq!(
            vuln_diag.kind(),
            &DiagnosticKind::Advisory(crate::test_util::osv_id("RUSTSEC-2020-0071"))
        );
    }

    /// #1718: a sibling-only advisory's message carries the formatter's label and the tags.
    #[test]
    fn test_generate_diagnostics_sibling_only_advisory_names_matched_tags() {
        use crate::osv::{
            Capped, DependencyVulnerabilities, ScanOutcome, SiblingMatches, VulnSeverity,
            VulnerabilityMap,
        };

        let mut matches = SiblingMatches::new(crate::osv::OsvVersion::new("1.0.0"));
        matches.insert(
            crate::test_util::osv_id("A-1"),
            matched_tags(&["v4.9.0", "v4.10.0"]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(
            vec![
                sample_advisory("A-1", VulnSeverity::High),
                sample_advisory("A-2", VulnSeverity::High),
            ],
            2,
        ))
        .with_sibling_matches(matches);
        let parse_result = MockParseResult {
            deps: vec![dep_at("vulnerable-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("vulnerable-pkg"),
            ScanOutcome::Vulnerable(dv),
        );
        let (cached, resolved) = (HashMap::new(), HashMap::new());

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached, &resolved).with_vulnerabilities(&vulns),
            &MOCK_FORMATTER,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let message_of = |id: &str| {
            diagnostics
                .iter()
                .find(|d| d.code() == Some(id))
                .expect("advisory diagnostic")
                .message()
                .to_string()
        };
        assert!(
            message_of("A-1").ends_with("(matched tag v4.9.0, v4.10.0)"),
            "{}",
            message_of("A-1")
        );
        assert!(!message_of("A-2").contains("matched tag"));
    }

    #[test]
    fn test_generate_diagnostics_malicious_advisory_is_distinguishable_from_unknown() {
        // SC-002: a MAL-* advisory and an ordinary Unknown-severity advisory on
        // the same dependency must be distinguishable without opening hover.
        use crate::osv::{
            Capped, DependencyVulnerabilities, ScanOutcome, UpgradeStatus, VulnSeverity,
            VulnerabilityMap,
        };

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("vulnerable-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("vulnerable-pkg"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(
                    vec![
                        sample_advisory("MAL-2025-47141", VulnSeverity::Malicious),
                        sample_advisory("RUSTSEC-2020-0071", VulnSeverity::Unknown),
                    ],
                    2,
                ),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let malicious_diag = diagnostics
            .iter()
            .find(|d| d.message().contains("MAL-2025-47141"))
            .expect("malicious advisory diagnostic must be emitted");
        let unknown_diag = diagnostics
            .iter()
            .find(|d| d.message().contains("RUSTSEC-2020-0071"))
            .expect("unknown-severity advisory diagnostic must be emitted");

        assert_ne!(malicious_diag.message(), unknown_diag.message());
        assert_ne!(malicious_diag.code(), unknown_diag.code());
        assert!(malicious_diag.message().contains("[MALWARE]"));
        assert!(!unknown_diag.message().contains("[MALWARE]"));
    }

    /// #1262: an OSV advisory `summary` is untrusted, unbounded-length prose (OSV.dev
    /// aggregates GHSA/RustSec/PyPA plus community submissions, and `summary` passes through
    /// `OsvVulnRecord::into_advisory` unvalidated) and must be both sanitized
    /// (bidi/invisible-character override stripped) and capped at
    /// `MAX_DIAGNOSTIC_PROSE_CHARS` before it reaches the client-visible vulnerability
    /// diagnostic message.
    ///
    /// `id` uses a benign, `OsvId`-shaped value here rather than a bidi payload
    /// (critic M1): on the real (non-test) construction path, `OsvVulnRecord::into_advisory`
    /// already rejects any record whose id fails that validation before an `Advisory` can
    /// exist at all, so a malformed `id` reaching this function is not a reachable state —
    /// `sanitize_advisory_text_for_diagnostic`'s own doctest covers the id-sanitization
    /// behavior itself as defense-in-depth, independent of reachability.
    #[test]
    fn test_generate_diagnostics_vulnerability_sanitizes_and_caps_advisory_summary() {
        use crate::osv::{
            Capped, DependencyVulnerabilities, ScanOutcome, UpgradeStatus, VulnSeverity,
            VulnerabilityMap,
        };

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("vulnerable-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let overlong_summary = "X".repeat(MAX_DIAGNOSTIC_PROSE_CHARS + 50);
        let advisory = crate::osv::Advisory::new(
            "RUSTSEC-2020-0071".to_string(),
            "2023-01-01T00:00:00Z".to_string(),
            VulnSeverity::High,
        )
        .expect("valid osv id")
        .with_summary(format!("bidi\u{202E}{overlong_summary}"));

        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("vulnerable-pkg"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(vec![std::sync::Arc::new(advisory)], 1),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let vuln_diag = diagnostics
            .iter()
            .find(|d| d.message().contains("RUSTSEC"))
            .expect("vulnerability diagnostic must be emitted");
        assert!(!vuln_diag.message().contains('\u{202E}'));
        assert!(vuln_diag.message().contains('…'));
        assert!(
            !vuln_diag.message().contains(&overlong_summary),
            "expected the summary to be truncated rather than interpolated verbatim, got: {:?}",
            vuln_diag.message()
        );
        // `Diagnostic.code` stays the raw advisory id (see `push_vulnerability_diagnostics`'s
        // docs) so code-action binding by exact id match keeps working.
        assert_eq!(vuln_diag.code(), Some("RUSTSEC-2020-0071"));
    }

    #[test]
    fn test_generate_diagnostics_informational_advisory_is_distinguishable_from_unknown() {
        // US-002/SC-002 (#1007): an Informational advisory (e.g. "unmaintained") and an
        // ordinary Unknown-severity one must be distinguishable without opening hover.
        use crate::osv::{
            Capped, DependencyVulnerabilities, ScanOutcome, UpgradeStatus, VulnSeverity,
            VulnerabilityMap,
        };

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("vulnerable-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("vulnerable-pkg"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(
                    vec![
                        sample_advisory("RUSTSEC-2024-0320", VulnSeverity::Informational),
                        sample_advisory("RUSTSEC-2020-0071", VulnSeverity::Unknown),
                    ],
                    2,
                ),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let informational_diag = diagnostics
            .iter()
            .find(|d| d.message().contains("RUSTSEC-2024-0320"))
            .expect("informational advisory diagnostic must be emitted");
        let unknown_diag = diagnostics
            .iter()
            .find(|d| d.message().contains("RUSTSEC-2020-0071"))
            .expect("unknown-severity advisory diagnostic must be emitted");

        assert_ne!(informational_diag.message(), unknown_diag.message());
        assert_ne!(informational_diag.severity, unknown_diag.severity);
        assert_eq!(informational_diag.severity, Some(Severity::Information));
        assert_eq!(unknown_diag.severity, Some(Severity::Warning));
        assert!(informational_diag.message().contains("[INFORMATIONAL]"));
        assert!(!unknown_diag.message().contains("[INFORMATIONAL]"));
    }

    fn suppression_rules(json: &str) -> super::super::SuppressionSet {
        serde_json::from_str(json).unwrap()
    }

    /// #1927: a `deprecated` rule hides the deprecation but leaves `outdated` untouched, and a
    /// rule for another package changes nothing.
    #[test]
    fn test_suppression_hides_only_the_listed_kind_for_the_matching_package() {
        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("left-pad")],
            uri: crate::test_util::test_uri("/test/package.json"),
        };
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("left-pad"),
            PackageVersions::latest_only("2.0.0"),
        );
        let resolved_versions = HashMap::new();
        let outcomes = DependencyOutcomes::new().with_deprecation(
            NormalizedName::for_test("left-pad"),
            Deprecation {
                reason: None,
                replacement: None,
            },
        );
        let run = |rules: &super::super::SuppressionSet| {
            generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_outcomes(&outcomes)
                    .with_suppression(rules),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            )
        };
        let has = |diagnostics: &[Diagnostic], kind: &DiagnosticKind| {
            diagnostics.iter().any(|d| d.kind() == kind)
        };

        let none = run(&suppression_rules("[]"));
        assert!(has(&none, &DiagnosticKind::Deprecated));
        assert!(has(&none, &DiagnosticKind::Outdated));

        let deprecated = run(&suppression_rules(
            r#"[{"package":"left-*","kinds":["deprecated"]}]"#,
        ));
        assert!(!has(&deprecated, &DiagnosticKind::Deprecated));
        assert!(has(&deprecated, &DiagnosticKind::Outdated));

        let outdated = run(&suppression_rules(
            r#"[{"package":"left-pad","kinds":["outdated"]}]"#,
        ));
        assert!(has(&outdated, &DiagnosticKind::Deprecated));
        assert!(!has(&outdated, &DiagnosticKind::Outdated));

        let other = run(&suppression_rules(
            r#"[{"package":"right-pad","kinds":["deprecated","outdated"]}]"#,
        ));
        assert_eq!(other, none);
    }

    fn overflow_messages(
        vulnerabilities: crate::osv::DependencyVulnerabilities,
        rules: &super::super::SuppressionSet,
    ) -> Vec<String> {
        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("noisy-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns = crate::osv::VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("noisy-pkg"),
            crate::osv::ScanOutcome::Vulnerable(vulnerabilities),
        );
        generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_vulnerabilities(&vulns)
                .with_suppression(rules),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        )
        .iter()
        .filter(|d| *d.kind() == DiagnosticKind::AdvisoryOverflow)
        .map(|d| d.message().to_owned())
        .collect()
    }

    /// #1960: the "+N more" count excludes unmaintained advisories a `deprecated` suppression
    /// hides, and only for a package that suppression names.
    #[test]
    fn test_suppression_deprecated_excludes_informational_from_overflow_count() {
        use crate::osv::{ADVISORY_DISPLAY_CAP, Capped, DependencyVulnerabilities, VulnSeverity};

        let build = || {
            let mut advisories: Vec<_> = (0..ADVISORY_DISPLAY_CAP)
                .map(|i| sample_advisory(&format!("ADV-{i}"), VulnSeverity::Low))
                .collect();
            advisories.push(sample_advisory(
                "RUSTSEC-2024-0320",
                VulnSeverity::Informational,
            ));
            DependencyVulnerabilities::new(Capped::new(advisories, ADVISORY_DISPLAY_CAP + 3))
        };

        assert_eq!(
            overflow_messages(build(), &suppression_rules("[]")),
            ["+3 more advisories"]
        );
        assert_eq!(
            overflow_messages(
                build(),
                &suppression_rules(r#"[{"package":"noisy-pkg","kinds":["deprecated"]}]"#)
            ),
            ["+2 more advisories"]
        );
        assert_eq!(
            overflow_messages(
                build(),
                &suppression_rules(r#"[{"package":"other","kinds":["deprecated"]}]"#)
            ),
            ["+3 more advisories"]
        );
    }

    fn exemptions_for(ids: &[&str]) -> super::super::exemption::OperatorExemptions {
        super::super::exemption::test_exemptions(ids)
    }

    fn diagnostics_with_exemptions(
        vulnerabilities: crate::osv::DependencyVulnerabilities,
        exemptions: &super::super::exemption::OperatorExemptions,
    ) -> Vec<Diagnostic> {
        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("noisy-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns = crate::osv::VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("noisy-pkg"),
            crate::osv::ScanOutcome::Vulnerable(vulnerabilities),
        );
        generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_vulnerabilities(&vulns)
                .with_advisory_exemptions(exemptions),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        )
    }

    /// M2: the total shrinks only by fetched records that matched; records beyond the fetch
    /// cap stay in "+N more" (fail closed).
    #[test]
    fn test_exempted_advisory_reduces_overflow_total_only_by_matched_fetched_records() {
        use crate::osv::{Capped, DependencyVulnerabilities, VulnSeverity};

        let dv = DependencyVulnerabilities::new(Capped::new(
            vec![
                sample_advisory("ADV-1", VulnSeverity::Low),
                sample_advisory("ADV-2", VulnSeverity::Low),
            ],
            5,
        ));
        let diagnostics = diagnostics_with_exemptions(dv, &exemptions_for(&["ADV-1"]));

        let overflow: Vec<_> = diagnostics
            .iter()
            .filter(|d| *d.kind() == DiagnosticKind::AdvisoryOverflow)
            .map(|d| d.message().to_owned())
            .collect();
        assert_eq!(overflow, ["+3 more advisories"]);
        assert!(
            diagnostics
                .iter()
                .any(|d| *d.kind() == DiagnosticKind::AdvisoryExempted
                    && d.message() == "1 advisory exempted by operator config: ADV-1")
        );
    }

    /// An at-least total stays a lower bound after exempting a record.
    #[test]
    fn test_exempted_advisory_keeps_lower_bound_total_wording() {
        use crate::osv::{Capped, DependencyVulnerabilities, VulnSeverity};

        let dv = DependencyVulnerabilities::new(
            Capped::new(vec![sample_advisory("ADV-1", VulnSeverity::Low)], 1)
                .with_total_as_lower_bound(),
        );
        let diagnostics = diagnostics_with_exemptions(dv, &exemptions_for(&["ADV-1"]));

        assert!(
            diagnostics
                .iter()
                .any(|d| *d.kind() == DiagnosticKind::AdvisoryOverflow
                    && d.message() == "+0 or more advisories; part of the scan did not complete")
        );
    }

    #[test]
    fn test_exempted_notice_caps_listed_ids_and_pluralizes() {
        let ids: Vec<_> = (0..7)
            .map(|i| crate::test_util::osv_id(&format!("ADV-{i}")))
            .collect();
        assert_eq!(
            exempted_notice(&ids),
            "7 advisories exempted by operator config: ADV-0, ADV-1, ADV-2, ADV-3, ADV-4 (+2 more)"
        );
    }

    /// M3: the in-use version is the latest and every advisory on it is exempted; R2 still hands
    /// the unfiltered findings to the flagged-latest dedup, so no flagged-latest diagnostic
    /// appears, only the exemption notice.
    #[test]
    fn test_exempting_every_advisory_of_in_use_latest_keeps_flagged_latest_deduplicated() {
        use crate::osv::{
            Capped, DependencyVulnerabilities, LatestStatusMap, ScanOutcome, UpgradeStatus,
            VulnSeverity, VulnerabilityMap,
        };
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![MockDep {
                name: "feed-widget-helper".into(),
                version_req: "^1.0.4".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            }],
            uri: crate::test_util::test_uri("/test/package.json"),
        };
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            PackageVersions {
                latest: "1.0.8".into(),
                available: Arc::from(vec!["1.0.8".into()]),
                yanked: Arc::from(Vec::new()),
                published_at: None,
                gossip_excluded_version: None,
                cooldown_candidates: Default::default(),
                missing_publish_time: None,
                publish_times: std::sync::Arc::from(Vec::new()),
                prereleases: std::sync::Arc::from(Vec::new()),
            },
        );
        let mut resolved_versions = HashMap::new();
        resolved_versions.insert(
            NormalizedName::for_test("feed-widget-helper"),
            "1.0.8".into(),
        );
        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.0.8"),
                advisory_ids: Capped::new(vec![crate::test_util::osv_id("GHSA-xxxx")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: None,
            },
        );
        let mut vulnerabilities: VulnerabilityMap = VulnerabilityMap::new();
        vulnerabilities.insert(
            crate::test_util::vuln_key("feed-widget-helper"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(vec![sample_advisory("GHSA-xxxx", VulnSeverity::High)], 1),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );
        let exemptions = exemptions_for(&["GHSA-xxxx"]);

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_latest_status(&latest_status)
                .with_vulnerabilities(&vulnerabilities)
                .with_ecosystem(EcosystemId::Npm)
                .with_advisory_exemptions(&exemptions),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let kinds: Vec<_> = diagnostics.iter().map(|d| d.kind().clone()).collect();
        assert_eq!(kinds, [DiagnosticKind::AdvisoryExempted], "{diagnostics:?}");
    }

    /// #1996: an unchecked lock entry makes the count a lower bound, worded as such even when no
    /// advisory is hidden.
    #[test]
    fn test_lower_bound_advisory_count_is_worded_as_at_least() {
        use crate::osv::{Capped, DependencyVulnerabilities, VulnSeverity};

        let lower_bound = DependencyVulnerabilities::new(
            Capped::new(vec![sample_advisory("ADV-1", VulnSeverity::Low)], 1)
                .with_total_as_lower_bound(),
        );
        assert_eq!(
            overflow_messages(lower_bound, &suppression_rules("[]")),
            ["+0 or more advisories; part of the scan did not complete"]
        );
    }

    /// #1927 S7: suppressing `deprecated` hides only the advisory typed `Informational`; a graded
    /// advisory on the same package stays, and a rule never hides an advisory without `deprecated`.
    #[test]
    fn test_suppression_deprecated_hides_only_informational_advisory() {
        use crate::osv::{
            Capped, DependencyVulnerabilities, ScanOutcome, UpgradeStatus, VulnSeverity,
            VulnerabilityMap,
        };

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("fxhash")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();
        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("fxhash"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(
                    vec![
                        sample_advisory("RUSTSEC-2024-0320", VulnSeverity::Informational),
                        sample_advisory("RUSTSEC-2020-0071", VulnSeverity::Medium),
                    ],
                    2,
                ),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );
        let codes = |rules: &super::super::SuppressionSet| -> Vec<String> {
            generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_vulnerabilities(&vulns)
                    .with_suppression(rules),
                &formatter,
                parse_result.uri(),
                crate::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            )
            .iter()
            .filter_map(|d| d.code().map(str::to_owned))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
        };

        assert_eq!(
            codes(&suppression_rules("[]")),
            ["RUSTSEC-2020-0071", "RUSTSEC-2024-0320"]
        );
        assert_eq!(
            codes(&suppression_rules(
                r#"[{"package":"fxhash","kinds":["deprecated"]}]"#
            )),
            ["RUSTSEC-2020-0071"]
        );
        assert_eq!(
            codes(&suppression_rules(
                r#"[{"package":"fxhash","kinds":["outdated","yanked","license"]}]"#
            )),
            ["RUSTSEC-2020-0071", "RUSTSEC-2024-0320"]
        );
    }

    #[test]
    fn test_generate_diagnostics_malicious_message_does_not_repeat_the_word_malicious() {
        // M3 (impl-critic): OSV's own summary for MAL-* records routinely
        // already starts with "Malicious code in ..." — the message must not
        // also prefix "Malicious package", which read redundantly.
        use crate::osv::{
            Advisory, Capped, DependencyVulnerabilities, ScanOutcome, UpgradeStatus, VulnSeverity,
            VulnerabilityMap,
        };
        use std::sync::Arc;

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("bad-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let advisory = Arc::new(
            Advisory::new(
                "MAL-2025-47141".to_string(),
                "2025-09-17T06:23:36Z".to_string(),
                VulnSeverity::Malicious,
            )
            .expect("valid osv id")
            .with_summary("Malicious code in @ctrl/tinycolor (npm)".to_string())
            .with_aliases(vec!["GHSA-qjqf-7j6f-82c4".to_string()]),
        );

        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("bad-pkg"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(vec![advisory], 1),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let diag = diagnostics
            .iter()
            .find(|d| d.message().contains("MAL-2025-47141"))
            .expect("malicious advisory diagnostic must be emitted");
        assert!(
            diag.message().contains("[MALWARE]"),
            "message must carry the distinguishing [MALWARE] tag, got: {}",
            diag.message()
        );
        assert!(
            !diag.message().contains("Malicious package"),
            "message must not also prefix the redundant 'Malicious package' wording \
             on top of OSV's own \"Malicious ...\" summary text, got: {}",
            diag.message()
        );
    }

    #[test]
    fn test_generate_diagnostics_advisory_cap_emits_more_count_from_total_known() {
        use crate::osv::{
            ADVISORY_DISPLAY_CAP, Capped, DependencyVulnerabilities, ScanOutcome, UpgradeStatus,
            VulnSeverity, VulnerabilityMap,
        };

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("noisy-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let advisories: Vec<_> = (0..ADVISORY_DISPLAY_CAP)
            .map(|i| sample_advisory(&format!("ADV-{i}"), VulnSeverity::Low))
            .collect();

        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("noisy-pkg"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(advisories, 40),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let more_diag = diagnostics
            .iter()
            .find(|d| d.message().contains("more advisories"))
            .expect("expected a trailing +N more advisories diagnostic");
        assert!(
            more_diag.message().contains("+35"),
            "got: {}",
            more_diag.message()
        );
    }

    #[test]
    fn test_generate_diagnostics_vulnerability_not_shared_across_duplicate_name_occurrences() {
        // #394 S2: two occurrences of `pkg` pinned to different versions — one vulnerable, one
        // patched. Built via `vulnerability_keys` (as `deps-lsp`'s `build_scan_targets` would)
        // so each occurrence's OSV result lands under its own key.
        use crate::osv::{
            Capped, DependencyVulnerabilities, ScanOutcome, UpgradeStatus, VulnSeverity,
            VulnerabilityMap, vulnerability_keys,
        };
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;

        let vulnerable_dep = MockDep {
            name: "pkg".into(),
            version_req: "=1.0.0".into(),
            version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
        };
        let patched_dep = MockDep {
            name: "pkg".into(),
            version_req: "=2.0.0".into(),
            version_range: Range::new(Position::new(3, 10), Position::new(3, 20)),
            name_range: Range::new(Position::new(3, 0), Position::new(3, 5)),
        };
        let parse_result = MockParseResult {
            deps: vec![vulnerable_dep, patched_dep],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let keys = vulnerability_keys(
            &parse_result,
            &resolved_versions,
            None,
            &formatter,
            crate::EcosystemId::Cargo,
        );
        let deps = parse_result.dependencies();
        let vulnerable_key = keys.get(deps[0]).unwrap().clone();
        let patched_key = keys.get(deps[1]).unwrap().clone();
        assert_ne!(
            vulnerable_key, patched_key,
            "differently-versioned occurrences of one name must get distinct keys"
        );

        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            vulnerable_key,
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(
                    vec![sample_advisory("RUSTSEC-2020-0071", VulnSeverity::High)],
                    1,
                ),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );
        vulns.insert(patched_key, ScanOutcome::Clean);

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_vulnerabilities(&vulns)
                .with_ecosystem(crate::EcosystemId::Cargo),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let advisory_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.message().contains("RUSTSEC-2020-0071"))
            .collect();
        assert_eq!(
            advisory_diags.len(),
            1,
            "exactly one occurrence must get the advisory diagnostic, got: {diagnostics:?}"
        );
        assert_eq!(
            advisory_diags[0].range.start.line, 0,
            "must land on the vulnerable occurrence's own line, not the patched one"
        );
    }

    /// Issue #649 US-002/SC-002, end-to-end through `generate_diagnostics_from_cache` with a
    /// real `resolved_version_candidates` map — the largest gap flagged by the pre-review
    /// test-coverage audit: every prior duplicate-name test disambiguated via a concrete
    /// manifest pin (`=1.0.0`/`=2.0.0`) with `resolved_versions` empty, never exercising the
    /// lockfile-candidates path at all. This mirrors the actual serde/serde_old rename
    /// scenario: two occurrences share the resolved name `serde`, one plain (`"1.0"`,
    /// resolving via the candidates map to `1.0.219`) and one renamed to an older major
    /// (`"0.9"`, resolving to `0.9.15`) — an advisory affecting only `1.0.219` must anchor
    /// solely on the plain occurrence.
    #[test]
    fn test_generate_diagnostics_vulnerability_attributed_via_resolved_version_candidates() {
        use crate::osv::{
            Capped, DependencyVulnerabilities, ScanOutcome, UpgradeStatus, VulnSeverity,
            VulnerabilityMap, vulnerability_keys,
        };
        use crate::position::{Position, Range};

        let formatter = MOCK_FORMATTER;

        let current_major = MockDep {
            name: "serde".into(),
            version_req: "1.0".into(),
            version_range: Range::new(Position::new(0, 8), Position::new(0, 13)),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
        };
        let renamed_old_major = MockDep {
            name: "serde".into(),
            version_req: "0.9".into(),
            version_range: Range::new(Position::new(1, 8), Position::new(1, 13)),
            name_range: Range::new(Position::new(1, 0), Position::new(1, 9)),
        };
        let parse_result = MockParseResult {
            deps: vec![current_major, renamed_old_major],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let cached_versions = HashMap::new();
        let mut resolved_versions = HashMap::new();
        resolved_versions.insert(
            NormalizedName::for_test("serde"),
            ConcreteVersion::from("1.0.219"),
        );
        let mut resolved_version_candidates = HashMap::new();
        resolved_version_candidates.insert(
            NormalizedName::for_test("serde"),
            LockCandidates::from(vec![
                ConcreteVersion::from("0.9.15"),
                ConcreteVersion::from("1.0.219"),
            ]),
        );

        let keys = vulnerability_keys(
            &parse_result,
            &resolved_versions,
            Some(&resolved_version_candidates),
            &formatter,
            crate::EcosystemId::Cargo,
        );
        let deps = parse_result.dependencies();
        let current_key = keys.get(deps[0]).unwrap().clone();
        let renamed_key = keys.get(deps[1]).unwrap().clone();
        assert_ne!(
            current_key, renamed_key,
            "occurrences resolving to different lockfile candidates must get distinct keys"
        );

        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            current_key,
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(
                    vec![sample_advisory("RUSTSEC-2020-0071", VulnSeverity::High)],
                    1,
                ),
                fix_target_status: UpgradeStatus::NotChecked,
            }),
        );
        vulns.insert(renamed_key, ScanOutcome::Clean);

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions)
                .with_resolved_version_candidates(&resolved_version_candidates)
                .with_vulnerabilities(&vulns)
                .with_ecosystem(crate::EcosystemId::Cargo),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let advisory_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.message().contains("RUSTSEC-2020-0071"))
            .collect();
        assert_eq!(
            advisory_diags.len(),
            1,
            "exactly one occurrence must get the advisory diagnostic, got: {diagnostics:?}"
        );
        assert_eq!(
            advisory_diags[0].range.start.line, 0,
            "the advisory affecting 1.0.219 must land on the plain (1.0) occurrence's line, \
             not the renamed (0.9) occurrence sharing the same resolved name"
        );
    }

    #[test]
    fn test_generate_diagnostics_skipped_outcome_emits_no_vulnerability_diagnostic() {
        use crate::osv::{ScanOutcome, SkipReason, VulnerabilityMap};

        let formatter = MOCK_FORMATTER;
        let parse_result = MockParseResult {
            deps: vec![dep_at("git-pkg")],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("git-pkg"),
            PackageVersions::latest_only("1.0.0"),
        );
        let resolved_versions = HashMap::new();

        let mut vulns: VulnerabilityMap = VulnerabilityMap::new();
        vulns.insert(
            crate::test_util::vuln_key("git-pkg"),
            ScanOutcome::Skipped(SkipReason::NonRegistrySource),
        );

        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions).with_vulnerabilities(&vulns),
            &formatter,
            parse_result.uri(),
            crate::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert!(
            diagnostics.iter().all(|d| d.code().is_none()),
            "a Skipped outcome must never render an advisory diagnostic"
        );
    }

    /// Table-driven coverage for `requirement_is_unsatisfiable` (plan §4), using a
    /// formatter whose `compile_bounded_requirement` is configured per test via a closure-backed
    /// matcher, rather than one of the fixed ecosystem formatters.
    mod requirement_is_unsatisfiable_tests {
        use super::*;

        type Decide = Arc<dyn Fn(&str) -> Option<bool> + Send + Sync>;

        /// A matcher backed by a type-erased closure, so each test can express its own
        /// per-candidate decision table without a new named type per test.
        struct ClosureMatcher(Decide);

        impl RequirementMatcher for ClosureMatcher {
            fn matches(&self, version: &ConcreteVersion) -> Option<bool> {
                (self.0)(version.as_str())
            }

            fn strict_prerelease_exclusion(&self) -> bool {
                false
            }
        }

        /// A formatter whose `compile_bounded_requirement` is `None` (requirement is treated as
        /// unmodellable) unless `requirement.as_str() == "modelled"`, in which case it
        /// returns a `ClosureMatcher` wrapping `decide`. `requirement_is_unresolved` fires
        /// on the literal string `"unresolved"`.
        struct TableFormatter {
            decide: Decide,
        }

        impl TableFormatter {
            fn new(decide: impl Fn(&str) -> Option<bool> + Send + Sync + 'static) -> Self {
                Self {
                    decide: Arc::new(decide),
                }
            }
        }

        impl PackageNaming for TableFormatter {}

        impl PackageRendering for TableFormatter {
            fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                version.to_string()
            }

            fn package_url(&self, name: &PackageName) -> String {
                name.as_str().to_string()
            }
        }

        impl RequirementResolution for TableFormatter {
            fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
                requirement.as_str() != "unrecognised"
            }

            fn bounded_requirement_is_unresolved(
                &self,
                requirement: BoundedVersionReq<'_>,
            ) -> bool {
                requirement.as_str() == "unresolved"
            }

            fn compile_bounded_requirement(
                &self,
                requirement: BoundedVersionReq<'_>,
            ) -> Option<Box<dyn RequirementMatcher>> {
                if !matches!(requirement.as_str(), "modelled" | "unrecognised") {
                    return None;
                }
                Some(Box::new(ClosureMatcher(Arc::clone(&self.decide)))
                    as Box<dyn RequirementMatcher>)
            }
        }

        impl DiagnosticMessages for TableFormatter {}

        impl DiagnosticPolicy for TableFormatter {}

        impl SourcePolicy for TableFormatter {}

        impl OsvNaming for TableFormatter {}

        fn versions(strs: &[&str]) -> Vec<ConcreteVersion> {
            strs.iter().map(|s| (*s).into()).collect()
        }

        #[test]
        fn test_empty_available_list_is_false() {
            let formatter = TableFormatter::new(|_v| Some(true));
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("modelled"),
                &[],
            ));
        }

        #[test]
        fn test_empty_requirement_string_is_false() {
            let formatter = TableFormatter::new(|_v| Some(false));
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new(""),
                &versions(&["1.0.0"]),
            ));
        }

        /// S-1 (security): an oversized requirement is rejected before `compile_bounded_requirement`
        /// is even called, bounding the cost of an adversarial/corrupted requirement string
        /// regardless of how expensive that ecosystem's matcher is per candidate.
        #[test]
        fn test_oversized_requirement_is_false_without_compiling() {
            let formatter =
                TableFormatter::new(|_v| panic!("must not compile/scan an oversized requirement"));
            let oversized = "1".repeat(MAX_REQUIREMENT_LEN + 1);
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new(oversized),
                &versions(&["1.0.0"]),
            ));
        }

        /// #1665: the unresolved/placeholder/undecidable predicates are gated behind
        /// `BoundedVersionReq` construction, which precedes them — an oversized requirement
        /// is suppressed without any of those hooks (all panicking here) ever running.
        #[test]
        fn test_oversized_requirement_never_reaches_predicate_hooks() {
            struct PanickingPredicates;
            impl PackageNaming for PanickingPredicates {}
            impl PackageRendering for PanickingPredicates {
                fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                    version.to_string()
                }

                fn package_url(&self, name: &PackageName) -> String {
                    name.as_str().to_string()
                }
            }
            impl RequirementResolution for PanickingPredicates {
                fn bounded_requirement_is_unresolved(
                    &self,
                    _requirement: BoundedVersionReq<'_>,
                ) -> bool {
                    panic!("unresolved hook must not run for an oversized requirement")
                }

                fn bounded_requirement_is_placeholder(
                    &self,
                    _requirement: BoundedVersionReq<'_>,
                ) -> bool {
                    panic!("placeholder hook must not run for an oversized requirement")
                }

                fn bounded_requirement_is_undecidable_given_available(
                    &self,
                    _requirement: BoundedVersionReq<'_>,
                    _available: &[ConcreteVersion],
                ) -> bool {
                    panic!("undecidable hook must not run for an oversized requirement")
                }
            }
            impl DiagnosticMessages for PanickingPredicates {}
            impl DiagnosticPolicy for PanickingPredicates {}
            impl SourcePolicy for PanickingPredicates {}
            impl OsvNaming for PanickingPredicates {}

            let oversized = "1".repeat(MAX_REQUIREMENT_LEN + 1);
            assert!(!requirement_is_unsatisfiable(
                &PanickingPredicates,
                &VersionReq::new(oversized),
                &versions(&["1.0.0"]),
            ));
        }

        #[test]
        fn test_unresolved_requirement_is_false() {
            let formatter = TableFormatter::new(|_v| Some(false));
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("unresolved"),
                &versions(&["1.0.0"]),
            ));
        }

        #[test]
        fn test_compile_requirement_none_is_false() {
            let formatter = TableFormatter::new(|_v| Some(false));
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("not-modelled"),
                &versions(&["1.0.0"]),
            ));
        }

        #[test]
        fn test_unrecognised_requirement_is_false_even_with_a_matcher() {
            let formatter = TableFormatter::new(|_v| Some(false));
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("unrecognised"),
                &versions(&["1.0.0"]),
            ));
        }

        #[test]
        fn test_all_candidates_decided_false_is_true() {
            let formatter = TableFormatter::new(|_v| Some(false));
            assert!(requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("modelled"),
                &versions(&["1.0.0", "2.0.0", "3.0.0"]),
            ));
        }

        #[test]
        fn test_one_match_among_many_non_matches_is_false() {
            let formatter = TableFormatter::new(|v| Some(v == "2.0.0"));
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("modelled"),
                &versions(&["1.0.0", "2.0.0", "3.0.0"]),
            ));
        }

        /// S2 regression: every candidate unparseable means nothing was decided, so the
        /// verdict must be `false` (no diagnostic), not a vacuous `true`.
        #[test]
        fn test_all_candidates_unparseable_is_false() {
            let formatter = TableFormatter::new(|_v| None);
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("modelled"),
                &versions(&["1.0.0", "2.0.0"]),
            ));
        }

        /// S2 regression, other half: a single junk entry among otherwise-all-`Some(false)`
        /// candidates is skipped, not fatal to the whole scan.
        #[test]
        fn test_one_unparseable_candidate_among_false_is_still_true() {
            let formatter = TableFormatter::new(|v| if v == "junk" { None } else { Some(false) });
            assert!(requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("modelled"),
                &versions(&["1.0.0", "junk", "2.0.0"]),
            ));
        }

        /// §1.3: a match on a candidate that happens to be yanked still counts as
        /// satisfied — `available` carries no yanked flag, so this is exercised the same
        /// way any other match is: the matcher deciding `Some(true)` for that entry.
        #[test]
        fn test_match_on_yanked_only_candidate_is_false() {
            let formatter = TableFormatter::new(|v| Some(v == "1.0.0-yanked"));
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("modelled"),
                &versions(&["1.0.0-yanked"]),
            ));
        }

        /// §1.2: same, for a prerelease-only match.
        #[test]
        fn test_match_on_prerelease_only_candidate_is_false() {
            let formatter = TableFormatter::new(|v| Some(v == "2.0.0-beta.1"));
            assert!(!requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("modelled"),
                &versions(&["2.0.0-beta.1"]),
            ));
        }

        #[test]
        fn test_scan_short_circuits_on_first_match() {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let calls_clone = Arc::clone(&calls);
            let formatter = TableFormatter::new(move |v| {
                calls_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(v == "1.0.0")
            });
            let result = requirement_is_unsatisfiable(
                &formatter,
                &VersionReq::new("modelled"),
                &versions(&["1.0.0", "0.9.0", "0.8.0"]),
            );
            assert!(!result);
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "must stop scanning at the first Some(true)"
            );
        }
    }

    /// Coverage for `matching_prerelease_would_satisfy` and `semver_prerelease_base` (#299):
    /// enriching the unsatisfiable-requirement WARNING for strict-SemVer ecosystems with a
    /// mention of a published pre-release that would satisfy the requirement's stable core.
    mod matching_prerelease_would_satisfy_tests {
        use super::*;

        /// Shares `matches()`'s logic with [`compile_semver_requirement`]'s matcher via
        /// `semver_req_matches`, but hand-rolls `strict_prerelease_exclusion() == false` rather
        /// than delegating — the whole point of this type is exercising the opposite of what the
        /// shared constructor always returns. Mirrors Maven/NuGet/Composer/Gradle's own
        /// matchers, none of which override it either, so this formatter must never get the
        /// enrichment.
        struct NonStrictSemverMatcher(semver::VersionReq);
        impl RequirementMatcher for NonStrictSemverMatcher {
            fn matches(&self, version: &ConcreteVersion) -> Option<bool> {
                crate::lsp_helpers::semver_req_matches(&self.0, version)
            }

            fn strict_prerelease_exclusion(&self) -> bool {
                false
            }
        }

        struct NonStrictFormatter;
        impl PackageNaming for NonStrictFormatter {}

        impl PackageRendering for NonStrictFormatter {
            fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                version.to_string()
            }

            fn package_url(&self, name: &PackageName) -> String {
                name.as_str().to_string()
            }
        }

        impl RequirementResolution for NonStrictFormatter {
            fn compile_bounded_requirement(
                &self,
                requirement: BoundedVersionReq<'_>,
            ) -> Option<Box<dyn RequirementMatcher>> {
                let requirement = requirement.get();
                requirement
                    .as_str()
                    .parse::<semver::VersionReq>()
                    .ok()
                    .map(|req| Box::new(NonStrictSemverMatcher(req)) as Box<dyn RequirementMatcher>)
            }
        }

        impl DiagnosticMessages for NonStrictFormatter {}

        impl DiagnosticPolicy for NonStrictFormatter {}

        impl SourcePolicy for NonStrictFormatter {}

        impl OsvNaming for NonStrictFormatter {}

        fn versions(strs: &[&str]) -> Vec<ConcreteVersion> {
            strs.iter().map(|s| (*s).into()).collect()
        }

        fn yanked_versions(strs: &[&str]) -> Vec<(ConcreteVersion, RemovalStatus)> {
            strs.iter()
                .map(|s| ((*s).into(), RemovalStatus::Yanked))
                .collect()
        }

        /// `matching_prerelease_would_satisfy` now takes an already-compiled matcher (#1494)
        /// rather than compiling `requirement` itself — this compiles it the way
        /// `apply_unsatisfiable_rule` does before calling that function.
        fn compile(
            formatter: &impl RequirementResolution,
            requirement: &VersionReq,
        ) -> Box<dyn RequirementMatcher> {
            formatter
                .compile_requirement(requirement)
                .expect("test requirement compiles")
        }

        #[test]
        fn test_semver_prerelease_base() {
            assert_eq!(semver_prerelease_base("2.0.0-rc.1"), Some("2.0.0"));
            assert_eq!(semver_prerelease_base("2.0.0-rc.1+build.5"), Some("2.0.0"));
            assert_eq!(semver_prerelease_base("2.0.0"), None);
            assert_eq!(semver_prerelease_base("2.0.0+build.5"), None);
        }

        #[test]
        fn test_requirement_names_prerelease() {
            assert!(requirement_names_prerelease("2.0.0-rc.5"));
            assert!(requirement_names_prerelease("^2.0.0-rc.5"));
            assert!(requirement_names_prerelease("~2.0.0-rc.5"));
            assert!(requirement_names_prerelease(">=2.0.0-rc.5"));
            assert!(requirement_names_prerelease("=2.0.0-rc.5"));
            assert!(!requirement_names_prerelease("^2.0.0"));
            assert!(!requirement_names_prerelease(">=1.0.0, <2.0.0"));
            // npm's whitespace-padded hyphen range operator must not be mistaken for an
            // embedded pre-release tag.
            assert!(!requirement_names_prerelease("1.2.3 - 2.3.4"));
        }

        /// (a) No pre-release exists among `available` — no enrichment.
        #[test]
        fn test_no_prerelease_available_returns_none() {
            let requirement = VersionReq::new("^2.0.0");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["1.5.0", "1.4.0"]),
                    &[],
                ),
                None
            );
        }

        /// (b) A pre-release exists that would satisfy the requirement's stable core — the
        /// scenario from the issue's example (`^2.0.0` vs. published `2.0.0-rc.1`).
        #[test]
        fn test_matching_prerelease_is_found() {
            let requirement = VersionReq::new("^2.0.0");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["2.0.0-rc.1", "1.5.0"]),
                    &[],
                ),
                Some("2.0.0-rc.1".to_string())
            );
        }

        /// The newest matching pre-release wins when several are published (`available` is
        /// newest-first).
        #[test]
        fn test_returns_newest_matching_prerelease_first() {
            let requirement = VersionReq::new("^2.0.0");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["2.0.0-rc.2", "2.0.0-rc.1", "1.5.0"]),
                    &[],
                ),
                Some("2.0.0-rc.2".to_string())
            );
        }

        /// A published pre-release whose stable core still fails the requirement (wrong
        /// major version) must not be surfaced.
        #[test]
        fn test_non_matching_prerelease_returns_none() {
            let requirement = VersionReq::new("^2.0.0");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["3.0.0-rc.1", "1.5.0"]),
                    &[],
                ),
                None
            );
        }

        /// (c) The requirement is itself an exact pin to a nonexistent pre-release
        /// (`=2.0.0-rc.5`) — existing #206 behavior. A published pre-release with a
        /// different tag must not be surfaced, since the requirement already names a
        /// pre-release tag (`matching_prerelease_would_satisfy` bails on
        /// `requirement_names_prerelease` before ever consulting the matcher).
        #[test]
        fn test_exact_prerelease_pin_does_not_misfire_on_unrelated_prerelease() {
            let requirement = VersionReq::new("=2.0.0-rc.5");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["2.0.0-rc.1", "1.5.0"]),
                    &[],
                ),
                None
            );
        }

        /// S1 regression: a `^`-ranged requirement whose floor itself names a pre-release
        /// tag must not enrich, even though `2.0.0-rc.1`'s stable core (`2.0.0`) would
        /// satisfy `^2.0.0-rc.5` (verified against real `semver` 1.0.28) — the real reason
        /// `2.0.0-rc.1` doesn't match is ordering against the requirement's own explicit
        /// floor (`rc.1 < rc.5`), not SemVer's default pre-release exclusion.
        #[test]
        fn test_caret_requirement_naming_prerelease_returns_none() {
            let requirement = VersionReq::new("^2.0.0-rc.5");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["2.0.0-rc.1", "1.5.0"]),
                    &[],
                ),
                None
            );
        }

        /// S1 regression, `~` shape.
        #[test]
        fn test_tilde_requirement_naming_prerelease_returns_none() {
            let requirement = VersionReq::new("~2.0.0-rc.5");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["2.0.0-rc.1", "1.5.0"]),
                    &[],
                ),
                None
            );
        }

        /// S1 regression, `>=` shape.
        #[test]
        fn test_gte_requirement_naming_prerelease_returns_none() {
            let requirement = VersionReq::new(">=2.0.0-rc.5");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["2.0.0-rc.1", "1.5.0"]),
                    &[],
                ),
                None
            );
        }

        /// M1: a matching pre-release that is itself yanked must not be surfaced — it isn't
        /// actually usable, so naming it as "would satisfy" would be misleading.
        #[test]
        fn test_yanked_matching_prerelease_is_skipped() {
            let requirement = VersionReq::new("^2.0.0");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["2.0.0-rc.1", "1.5.0"]),
                    &yanked_versions(&["2.0.0-rc.1"]),
                ),
                None
            );
        }

        /// M1: a yanked pre-release is skipped in favor of an older, non-yanked matching one.
        #[test]
        fn test_yanked_matching_prerelease_falls_back_to_non_yanked() {
            let requirement = VersionReq::new("^2.0.0");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&StrictSemverFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["2.0.0-rc.2", "2.0.0-rc.1", "1.5.0"]),
                    &yanked_versions(&["2.0.0-rc.2"]),
                ),
                Some("2.0.0-rc.1".to_string())
            );
        }

        /// Ecosystems that have not opted in (Maven/NuGet/Composer/Gradle) never get the
        /// enrichment, even against a requirement/available pair that would otherwise match.
        #[test]
        fn test_non_opted_in_ecosystem_returns_none() {
            let requirement = VersionReq::new("^2.0.0");
            assert_eq!(
                matching_prerelease_would_satisfy(
                    compile(&NonStrictFormatter, &requirement).as_ref(),
                    &requirement,
                    &versions(&["2.0.0-rc.1", "1.5.0"]),
                    &[],
                ),
                None
            );
        }
    }

    /// Coverage for `requirement_matches_only_yanked` and its wiring into
    /// `generate_diagnostics_from_cache` (issue #247): the cache-only diagnostics path's
    /// substitute for the network path's `current.removal_status()` check in `generate_diagnostics`,
    /// which never fires against a real registry because `Registry::get_latest_matching`
    /// filters yanked entries out by contract on every current implementation (#233). This
    /// scans `available`/`yanked` directly instead, so it observes yanked entries that
    /// `get_latest_matching` never returns.
    mod requirement_matches_only_yanked_tests {
        use super::*;

        type Decide = Arc<dyn Fn(&str) -> Option<bool> + Send + Sync>;

        struct ClosureMatcher(Decide);

        impl RequirementMatcher for ClosureMatcher {
            fn matches(&self, version: &ConcreteVersion) -> Option<bool> {
                (self.0)(version.as_str())
            }

            fn strict_prerelease_exclusion(&self) -> bool {
                false
            }
        }

        /// Same shape as `requirement_is_unsatisfiable_tests::TableFormatter`:
        /// `compile_bounded_requirement` only opts in for the literal requirement string `"modelled"`.
        struct TableFormatter<D = MockDep> {
            decide: Decide,
            dependency: std::marker::PhantomData<fn() -> D>,
        }

        impl TableFormatter {
            fn new(decide: impl Fn(&str) -> Option<bool> + Send + Sync + 'static) -> Self {
                Self {
                    decide: Arc::new(decide),
                    dependency: std::marker::PhantomData,
                }
            }
        }

        impl<D> TableFormatter<D> {
            fn retyped<E>(self) -> TableFormatter<E> {
                TableFormatter {
                    decide: self.decide,
                    dependency: std::marker::PhantomData,
                }
            }
        }

        impl<D> PackageNaming for TableFormatter<D> {}

        impl<D> PackageRendering for TableFormatter<D> {
            fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                version.to_string()
            }

            fn package_url(&self, name: &PackageName) -> String {
                name.as_str().to_string()
            }
        }

        impl<D> RequirementResolution for TableFormatter<D> {
            fn bounded_requirement_is_unresolved(
                &self,
                requirement: BoundedVersionReq<'_>,
            ) -> bool {
                requirement.as_str() == "unresolved"
            }

            fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
                requirement.as_str() == "modelled"
            }

            fn compile_bounded_requirement(
                &self,
                requirement: BoundedVersionReq<'_>,
            ) -> Option<Box<dyn RequirementMatcher>> {
                if requirement.as_str() != "modelled" {
                    return None;
                }
                Some(Box::new(ClosureMatcher(Arc::clone(&self.decide)))
                    as Box<dyn RequirementMatcher>)
            }
        }

        impl<D> DiagnosticMessages for TableFormatter<D> {}

        impl<D> DiagnosticPolicy for TableFormatter<D> {}

        impl<D> SourcePolicy for TableFormatter<D> {}

        impl<D> OsvNaming for TableFormatter<D> {}

        impl<D: crate::lsp_helpers::ProbeDependency + 'static> DependencyFormatter for TableFormatter<D> {
            type Dep = D;
        }

        fn versions(strs: &[&str]) -> Vec<ConcreteVersion> {
            strs.iter().map(|s| (*s).into()).collect()
        }

        fn yanked_versions(strs: &[&str]) -> Vec<(ConcreteVersion, RemovalStatus)> {
            strs.iter()
                .map(|s| ((*s).into(), RemovalStatus::Yanked))
                .collect()
        }

        #[test]
        fn test_yanked_only_match_is_true() {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1"));
            assert_eq!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &versions(&["1.2.1"]),
                    &yanked_versions(&["1.2.1"]),
                ),
                Some(RemovalStatus::Yanked)
            );
        }

        /// #437 M2 regression: a registry response can carry duplicate entries sharing the
        /// same version string (see `lifecycle.rs`'s in-use-version scan, which guards
        /// against exactly this). If such a pair has mixed statuses, the aggregate must
        /// prefer `Yanked`, not just take whichever entry happens to come first.
        #[test]
        fn test_duplicate_version_prefers_yanked_status_regardless_of_order() {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1"));

            let advisory_then_yanked = vec![
                ("1.2.1".into(), RemovalStatus::AdvisoryDeprecated),
                ("1.2.1".into(), RemovalStatus::Yanked),
            ];
            assert_eq!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &versions(&["1.2.1"]),
                    &advisory_then_yanked,
                ),
                Some(RemovalStatus::Yanked),
                "Yanked must win when it comes after AdvisoryDeprecated in the duplicate list"
            );

            let yanked_then_advisory = vec![
                ("1.2.1".into(), RemovalStatus::Yanked),
                ("1.2.1".into(), RemovalStatus::AdvisoryDeprecated),
            ];
            assert_eq!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &versions(&["1.2.1"]),
                    &yanked_then_advisory,
                ),
                Some(RemovalStatus::Yanked),
                "Yanked must win when it comes before AdvisoryDeprecated in the duplicate list"
            );
        }

        #[test]
        fn test_no_match_is_false() {
            let formatter = TableFormatter::new(|_v| Some(false));
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &versions(&["1.2.1"]),
                    &yanked_versions(&["1.2.1"]),
                )
                .is_none()
            );
        }

        #[test]
        fn test_match_on_non_yanked_alongside_yanked_is_false() {
            // "^1.0" matches both a yanked 1.0.0 and a non-yanked 1.0.1 — a non-yanked
            // alternative exists, so this must not be reported as "yanked-only".
            let formatter = TableFormatter::new(|v| Some(v == "1.0.0" || v == "1.0.1"));
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &versions(&["1.0.1", "1.0.0"]),
                    &yanked_versions(&["1.0.0"]),
                )
                .is_none()
            );
        }

        #[test]
        fn test_scan_continues_past_a_yanked_match_to_find_a_non_yanked_alternative() {
            // Same as above but with the yanked candidate ordered first, so a scan that
            // stopped at the first `Some(true)` (as `requirement_is_unsatisfiable` does) would
            // wrongly report "yanked-only" here.
            let formatter = TableFormatter::new(|v| Some(v == "1.0.0" || v == "1.0.1"));
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &versions(&["1.0.0", "1.0.1"]),
                    &yanked_versions(&["1.0.0"]),
                )
                .is_none()
            );
        }

        #[test]
        fn test_empty_yanked_list_is_false_without_compiling() {
            let formatter =
                TableFormatter::new(|_v| panic!("must not compile/scan when yanked is empty"));
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &versions(&["1.0.0"]),
                    &[],
                )
                .is_none()
            );
        }

        #[test]
        fn test_empty_available_list_is_false() {
            let formatter = TableFormatter::new(|_v| Some(true));
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &[],
                    &yanked_versions(&["1.0.0"]),
                )
                .is_none()
            );
        }

        #[test]
        fn test_unresolved_requirement_is_false() {
            let formatter = TableFormatter::new(|_v| Some(true));
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("unresolved"),
                    &versions(&["1.0.0"]),
                    &yanked_versions(&["1.0.0"]),
                )
                .is_none()
            );
        }

        #[test]
        fn test_compile_requirement_none_is_false() {
            let formatter = TableFormatter::new(|_v| Some(true));
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("not-modelled"),
                    &versions(&["1.0.0"]),
                    &yanked_versions(&["1.0.0"]),
                )
                .is_none()
            );
        }

        /// End-to-end: `generate_diagnostics_from_cache` emits the yanked diagnostic (default
        /// severity, `formatter.yanked_message()` plus a "; latest is X" suffix mirroring the
        /// sibling unsatisfiable diagnostic's actionability) and nothing else for a dependency
        /// whose requirement matches only a yanked version.
        #[test]
        fn test_generate_diagnostics_from_cache_yanked_only_match_fires_yanked_diagnostic() {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1"));

            let parse_result = MockParseResult {
                deps: vec![MockDep {
                    name: "serde".into(),
                    version_req: "modelled".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions {
                    latest: "2.0.0".into(),
                    available: Arc::from(vec!["2.0.0".into(), "1.2.1".into()]),
                    yanked: Arc::from(vec![("1.2.1".into(), RemovalStatus::Yanked)]),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            let resolved_versions = HashMap::new();

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(diagnostics.len(), 1, "expected exactly one diagnostic");
            assert_eq!(diagnostics[0].severity, Some(Severity::Warning));
            assert_eq!(
                diagnostics[0].message(),
                format!("{}; latest is 2.0.0", formatter.yanked_message())
            );
        }

        /// #437 (formerly I1, D5 gate regression): a package-level deprecation finding must
        /// NOT suppress the #247 `requirement_matches_only_yanked` check when there is no
        /// corresponding #263 (`versions.outcomes` yanked) entry to justify it AND the #247 match's own
        /// status is `Yanked` — a genuine hard yank must never be hidden behind a deprecation
        /// notice, exactly like D5 guards for #263. #247 now reads its own `RemovalStatus` per
        /// entry from `package_versions.yanked` (see `PackageVersions::yanked`), so "no #263
        /// finding for this name" is no longer a reason to fire unconditionally — it's simply
        /// evidence that #247 must decide for itself, from its own matched entry's status
        /// (the PyPI range-satisfiable-only-by-a-real-yank-with-no-exact-pin case).
        #[test]
        fn test_generate_diagnostics_from_cache_deprecation_never_suppresses_yanked_only_match_without_263_entry()
         {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1"));

            let parse_result = MockParseResult {
                deps: vec![MockDep {
                    name: "serde".into(),
                    version_req: "modelled".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions {
                    latest: "2.0.0".into(),
                    available: Arc::from(vec!["2.0.0".into(), "1.2.1".into()]),
                    yanked: Arc::from(vec![("1.2.1".into(), RemovalStatus::Yanked)]),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            let resolved_versions = HashMap::new();
            // Deliberately no yanked entry: no #263 (in-use-version) finding for "serde" —
            // the bug this test guards against is suppression that vacuously fires on this
            // case.
            let outcomes = DependencyOutcomes::new().with_deprecation(
                crate::NormalizedName::for_test("serde"),
                Deprecation {
                    reason: Some("archived".to_string()),
                    replacement: None,
                },
            );

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(
                diagnostics.len(),
                2,
                "expected exactly the deprecation diagnostic plus the #247 yanked-only \
                 match, got: {diagnostics:?}"
            );
            // R3 always runs before R6b (#247), so index 0 is deprecation and index 1 is the
            // #247 match — R6b fires regardless of `deprecation_found`, unlike R4's D5 gate.
            assert_eq!(
                diagnostics[0].message(),
                format!("{}: archived", formatter.deprecated_message()),
                "a genuine Yanked #247 match must still fire, without a #263 entry: {diagnostics:?}"
            );
            assert_eq!(diagnostics[0].code(), Some(DEPRECATED_DIAGNOSTIC_CODE));
            assert_eq!(
                diagnostics[1].message(),
                format!("{}; latest is 2.0.0", formatter.yanked_message())
            );
            assert_eq!(diagnostics[1].code(), None);
        }

        /// #437 companion: unlike the `Yanked` case above, a #247 match whose own status is
        /// `AdvisoryDeprecated` DOES yield to a co-occurring package-level deprecation
        /// finding, even with no #263 entry — mirroring D5's exact polarity for the #263
        /// check, now applied independently by #247 from its own matched entry's status.
        #[test]
        fn test_generate_diagnostics_from_cache_deprecation_suppresses_yanked_only_match_without_263_entry()
         {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1"));

            let parse_result = MockParseResult {
                deps: vec![MockDep {
                    name: "serde".into(),
                    version_req: "modelled".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions {
                    latest: "2.0.0".into(),
                    available: Arc::from(vec!["2.0.0".into(), "1.2.1".into()]),
                    yanked: Arc::from(vec![("1.2.1".into(), RemovalStatus::AdvisoryDeprecated)]),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            let resolved_versions = HashMap::new();
            // Deliberately no yanked entry: no #263 (in-use-version) finding for "serde" —
            // proves the suppression decision comes from #247's own matched-entry status,
            // not the #263 map.
            let outcomes = DependencyOutcomes::new().with_deprecation(
                crate::NormalizedName::for_test("serde"),
                Deprecation {
                    reason: Some("archived".to_string()),
                    replacement: None,
                },
            );

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics
                    .iter()
                    .all(|d| !d.message().starts_with(formatter.yanked_message())),
                "an AdvisoryDeprecated #247 match must yield to the co-occurring deprecation \
                 finding, got: {diagnostics:?}"
            );
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.message().starts_with(formatter.deprecated_message())),
                "the deprecation finding must still fire: {diagnostics:?}"
            );
        }

        /// #437 S1 regression: a D5-suppressed #263 finding (in-use version is
        /// `AdvisoryDeprecated`, deprecation co-occurs, so #263 pushes nothing) must NOT gate
        /// off a same-dependency #247 finding whose own matched entry is genuinely `Yanked`.
        /// An earlier version of this fix folded `deprecation_suppresses_yanked` into the same
        /// sentinel used for #247's dedup guard, which reintroduced #437's exact failure mode
        /// through this branch: the in-use version ("2.0.0") is merely deprecated and its own
        /// diagnostic is correctly suppressed, but the requirement ("modelled") is separately
        /// satisfiable only by a different, genuinely yanked version ("1.2.1") — that must
        /// still fire.
        #[test]
        fn test_generate_diagnostics_from_cache_suppressed_263_entry_does_not_gate_off_yanked_247_match()
         {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1"));

            let parse_result = MockParseResult {
                deps: vec![MockDep {
                    name: "serde".into(),
                    version_req: "modelled".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions {
                    latest: "2.0.0".into(),
                    available: Arc::from(vec!["2.0.0".into(), "1.2.1".into()]),
                    yanked: Arc::from(vec![("1.2.1".into(), RemovalStatus::Yanked)]),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            let resolved_versions = HashMap::new();
            // #263 entry for a *different* version ("2.0.0") than the one #247 matches
            // ("1.2.1"), with status `AdvisoryDeprecated` — this is the D5-suppressed case.
            let outcomes = DependencyOutcomes::new()
                .with_yanked(
                    crate::NormalizedName::for_test("serde"),
                    ("2.0.0".into(), RemovalStatus::AdvisoryDeprecated),
                )
                .with_deprecation(
                    crate::NormalizedName::for_test("serde"),
                    Deprecation {
                        reason: Some("archived".to_string()),
                        replacement: None,
                    },
                );

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(
                diagnostics.len(),
                2,
                "expected exactly the deprecation diagnostic plus the #247 yanked-only \
                 match — the D5-suppressed #263 in-use-version diagnostic (for the \
                 deprecated 2.0.0) must stay suppressed and contribute nothing, got: \
                 {diagnostics:?}"
            );
            // R3 always runs before R6b (#247), so index 0 is deprecation and index 1 is the
            // #247 match against the genuinely Yanked 1.2.1 — independent of R4's
            // D5-suppressed #263 finding for the unrelated 2.0.0 entry.
            assert_eq!(
                diagnostics[0].message(),
                format!("{}: archived", formatter.deprecated_message()),
                "the package-level deprecation finding must still fire: {diagnostics:?}"
            );
            assert_eq!(diagnostics[0].code(), Some(DEPRECATED_DIAGNOSTIC_CODE));
            assert_eq!(
                diagnostics[1].message(),
                format!("{}; latest is 2.0.0", formatter.yanked_message()),
                "the #247 match against the genuinely Yanked 1.2.1 must still fire even though \
                 the unrelated #263 in-use-version finding was D5-suppressed, got: {diagnostics:?}"
            );
            assert_eq!(diagnostics[1].code(), None);
        }

        /// #247 vs. #263 dedup: a dependency whose in-use version (lock-file-resolved, or an
        /// exact pin) is yanked *and* is the only version satisfying its own requirement
        /// triggers both the in-use-version check (`versions.outcomes` yanked, #263) and the
        /// requirement-only-satisfiable-by-yanked check (`requirement_matches_only_yanked`,
        /// #247). Exactly one diagnostic must be emitted, not two.
        #[test]
        fn test_generate_diagnostics_from_cache_yanked_dedup_in_use_and_requirement_only_match() {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1"));

            let parse_result = MockParseResult {
                deps: vec![MockDep {
                    name: "serde".into(),
                    version_req: "modelled".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions {
                    latest: "2.0.0".into(),
                    available: Arc::from(vec!["2.0.0".into(), "1.2.1".into()]),
                    yanked: Arc::from(vec![("1.2.1".into(), RemovalStatus::Yanked)]),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            let resolved_versions = HashMap::new();
            let outcomes = DependencyOutcomes::new().with_yanked(
                crate::NormalizedName::for_test("serde"),
                ("1.2.1".into(), RemovalStatus::Yanked),
            );

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            // Two diagnostics expected: #263 (in-use-version) has no `continue`, so it
            // co-emits with "outdated". This proves the narrower claim that #247's
            // `yanked_only` check does not also fire.
            assert_eq!(
                diagnostics.len(),
                2,
                "expected exactly the yanked diagnostic plus the co-emitted outdated \
                 diagnostic (#263's policy), got: {diagnostics:?}"
            );
            // R4 (#263) runs before R7 (outdated); R6b (#247) is dedup-suppressed by R4
            // having already emitted, so index 0 is in-use-yanked and index 1 is outdated.
            assert_eq!(
                diagnostics[0].message(),
                format!("{} (1.2.1)", formatter.yanked_message()),
                "expected the in-use-version check (#263) to run first and win, got: {diagnostics:?}"
            );
            assert_eq!(diagnostics[0].code(), None);
            assert_eq!(
                diagnostics[1].message(),
                "Newer version available: 2.0.0",
                "expected the co-emitted outdated diagnostic, got: {diagnostics:?}"
            );
            assert_eq!(diagnostics[1].code(), None);
        }

        /// `severities.yanked` reaches the emitted diagnostic on the cache-only path, the same
        /// way `outdated_severity`/`unknown_severity`/`unsatisfiable_severity` already do.
        #[test]
        fn test_generate_diagnostics_from_cache_yanked_only_match_uses_configured_severity() {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1"));

            let parse_result = MockParseResult {
                deps: vec![MockDep {
                    name: "serde".into(),
                    version_req: "modelled".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions {
                    latest: "1.2.1".into(),
                    available: Arc::from(vec!["1.2.1".into()]),
                    yanked: Arc::from(vec![("1.2.1".into(), RemovalStatus::Yanked)]),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            let resolved_versions = HashMap::new();

            let severities = DiagnosticSeverities {
                yanked: Severity::Error,
                ..DiagnosticSeverities::default()
            };

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                severities,
                PublishTime::now(),
            );

            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0].severity, Some(Severity::Error));
        }

        /// When a non-yanked version also satisfies the requirement, no yanked diagnostic
        /// fires — the dependency falls through to the ordinary outdated/up-to-date check.
        #[test]
        fn test_generate_diagnostics_from_cache_match_with_non_yanked_alternative_skips_yanked_diagnostic()
         {
            let formatter = TableFormatter::new(|v| Some(v == "1.0.0" || v == "1.0.1"));

            let parse_result = MockParseResult {
                deps: vec![MockDep {
                    name: "serde".into(),
                    version_req: "modelled".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions {
                    latest: "2.0.0".into(),
                    available: Arc::from(vec!["2.0.0".into(), "1.0.1".into(), "1.0.0".into()]),
                    yanked: Arc::from(vec![("1.0.0".into(), RemovalStatus::Yanked)]),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            let resolved_versions = HashMap::new();

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                !diagnostics
                    .iter()
                    .any(|d| d.message().starts_with(formatter.yanked_message())),
                "a non-yanked match exists, so no yanked diagnostic should fire, got: {diagnostics:?}"
            );
        }

        /// M1 regression: an undecided candidate (`matcher.matches` returns `None`) must not
        /// be silently skipped — it might have been a genuine non-yanked match this scan
        /// could not evaluate, so it disqualifies a `true` verdict entirely.
        #[test]
        fn test_undecided_candidate_prevents_true_verdict() {
            let formatter = TableFormatter::new(|v| match v {
                "1.2.1" => Some(true),
                "unparseable" => None,
                _ => Some(false),
            });
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &versions(&["1.2.1", "unparseable"]),
                    &yanked_versions(&["1.2.1"]),
                )
                .is_none()
            );
        }

        /// Same scenario, but the undecided candidate is scanned before the yanked match —
        /// proves the early `return false` on a non-yanked match doesn't accidentally mask
        /// this case, and that the `saw_undecided` flag survives regardless of scan order.
        #[test]
        fn test_undecided_candidate_before_match_still_prevents_true_verdict() {
            let formatter = TableFormatter::new(|v| match v {
                "1.2.1" => Some(true),
                "unparseable" => None,
                _ => Some(false),
            });
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new("modelled"),
                    &versions(&["unparseable", "1.2.1"]),
                    &yanked_versions(&["1.2.1"]),
                )
                .is_none()
            );
        }

        #[test]
        fn test_oversized_requirement_is_false_without_compiling() {
            let formatter =
                TableFormatter::new(|_v| panic!("must not compile/scan an oversized requirement"));
            let oversized = "1".repeat(MAX_REQUIREMENT_LEN + 1);
            assert!(
                requirement_matches_only_yanked(
                    &formatter,
                    &VersionReq::new(oversized),
                    &versions(&["1.0.0"]),
                    &yanked_versions(&["1.0.0"]),
                )
                .is_none()
            );
        }

        /// The yanked-only-match diagnostic must never fire for a non-registry-resolvable
        /// dependency source (path/git/URL/SDK/workspace) — the same guard
        /// `requirement_is_unsatisfiable` already has (see
        /// `test_generate_diagnostics_unsatisfiable_skipped_for_non_registry_sources`).
        #[test]
        fn test_yanked_only_match_skipped_for_non_registry_sources() {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1")).retyped::<NonRegistryDep>();
            let uri = crate::test_util::test_uri("/test/Cargo.toml");

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("dep"),
                PackageVersions {
                    latest: "2.0.0".into(),
                    available: Arc::from(vec!["2.0.0".into(), "1.2.1".into()]),
                    yanked: Arc::from(vec![("1.2.1".into(), RemovalStatus::Yanked)]),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            let resolved_versions = HashMap::new();

            let dep = MockDep {
                name: "dep".into(),
                version_req: "modelled".into(),
                version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                name_range: Range::new(Position::new(0, 0), Position::new(0, 3)),
            };
            let parse_result = SingleDepParseResult {
                dep: NonRegistryDep(
                    dep,
                    crate::parser::DependencySource::Path {
                        path: "../local".into(),
                    },
                ),
                uri,
            };

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics
                    .iter()
                    .all(|d| !d.message().starts_with(formatter.yanked_message())),
                "a path dependency must never produce the yanked diagnostic, got: {diagnostics:?}"
            );
        }

        /// The `continue` after emitting the yanked diagnostic must suppress the sibling
        /// outdated check for the same dependency — proven directly rather than just
        /// inferred from `diagnostics.len() == 1` elsewhere in this module.
        #[test]
        fn test_yanked_only_match_suppresses_outdated_diagnostic() {
            let formatter = TableFormatter::new(|v| Some(v == "1.2.1"));

            let parse_result = MockParseResult {
                deps: vec![MockDep {
                    name: "serde".into(),
                    version_req: "modelled".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions {
                    latest: "2.0.0".into(),
                    available: Arc::from(vec!["2.0.0".into(), "1.2.1".into()]),
                    yanked: Arc::from(vec![("1.2.1".into(), RemovalStatus::Yanked)]),
                    published_at: None,
                    gossip_excluded_version: None,
                    cooldown_candidates: Default::default(),
                    missing_publish_time: None,
                    publish_times: std::sync::Arc::from(Vec::new()),
                    prereleases: std::sync::Arc::from(Vec::new()),
                },
            );
            let resolved_versions = HashMap::new();

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                !diagnostics
                    .iter()
                    .any(|d| d.message().contains("Newer version available")),
                "the yanked diagnostic must suppress the outdated hint, not add to it, got: {diagnostics:?}"
            );
        }
    }

    // apply_license_policy_rule / R2a tests (issue #661)
    mod license_policy_tests {
        use super::*;
        use crate::LicensePolicy;
        use crate::position::{Position, Range};

        fn single_dep_parse_result() -> MockParseResult {
            MockParseResult {
                deps: vec![MockDep {
                    name: "serde".into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            }
        }

        #[test]
        fn no_policy_configured_produces_no_diagnostic() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec!["GPL-3.0".to_string()],
            );

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics.is_empty(),
                "no VersionData::license_policy attached must produce no license diagnostic, got: {diagnostics:?}"
            );
        }

        #[test]
        fn policy_configured_but_no_prefetch_data_produces_no_diagnostic() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let policy = LicensePolicy::new(vec![], vec!["GPL-3.0".to_string()]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions).with_license_policy(&policy),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics.is_empty(),
                "a dependency with no known license (NFR-003) must never be treated as a \
                 violation, got: {diagnostics:?}"
            );
        }

        #[test]
        fn denied_license_emits_error_diagnostic() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec!["GPL-3.0".to_string()],
            );
            let policy = LicensePolicy::new(vec![], vec!["GPL-3.0".to_string()]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0].severity, Some(Severity::Error));
            assert_eq!(diagnostics[0].message(), "serde: GPL-3.0 denied by policy");
            assert_eq!(
                diagnostics[0].code(),
                Some(LICENSE_POLICY_VIOLATION_DIAGNOSTIC_CODE)
            );
            assert_eq!(
                diagnostics[0].range,
                Range::new(Position::new(0, 0), Position::new(0, 5))
            );
        }

        /// Critic follow-up S1 (#1242, #1246): the license-policy diagnostic already
        /// truncates the *license* (`MAX_DIAGNOSTIC_VALUE_CHARS`) but, before
        /// this fix, interpolated the raw dependency *name* — same client-visible
        /// `Diagnostic.message()`, same CWE-532/CWE-117 exposure as R5a/R5c/R5d.
        #[test]
        fn denied_license_diagnostic_redacts_credential_shaped_name() {
            let formatter = MOCK_FORMATTER;
            let credential_name = "https://svcacct:glpat-AAAABBBBCCCCDDDD@gitlab.corp/g/p";
            let parse_result = MockParseResult {
                deps: vec![MockDep {
                    name: credential_name.into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
                }],
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test(credential_name),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test(credential_name),
                vec!["GPL-3.0".to_string()],
            );
            let policy = LicensePolicy::new(vec![], vec!["GPL-3.0".to_string()]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(diagnostics.len(), 1);
            assert!(diagnostics[0].message().contains("***@"));
            assert!(!diagnostics[0].message().contains("glpat-AAAABBBBCCCCDDDD"));
        }

        #[test]
        fn not_allowed_license_emits_warning_diagnostic() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(NormalizedName::for_test("serde"), vec!["ISC".to_string()]);
            let policy = LicensePolicy::new(vec!["MIT".to_string()], vec![]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0].severity, Some(Severity::Warning));
            assert_eq!(
                diagnostics[0].message(),
                "serde: ISC not on the allowed license list"
            );
        }

        /// #1257: registry-supplied license text is untrusted, free-form data — a
        /// bidirectional-override or other invisible character embedded in it must not
        /// survive into the client-visible diagnostic message (Trojan Source,
        /// CVE-2021-42574), the same concern [`redact_name_for_diagnostic`] already covers
        /// for the dependency name on this same message.
        #[test]
        fn not_allowed_license_diagnostic_sanitizes_bidi_override_in_license_text() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec!["ISC\u{202E}evil".to_string()],
            );
            let policy = LicensePolicy::new(vec!["MIT".to_string()], vec![]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(diagnostics.len(), 1);
            assert!(!diagnostics[0].message().contains('\u{202E}'));
            assert!(diagnostics[0].message().contains("ISC"));
        }

        #[test]
        fn compliant_license_produces_no_diagnostic() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(NormalizedName::for_test("serde"), vec!["MIT".to_string()]);
            let policy = LicensePolicy::new(vec!["MIT".to_string()], vec!["GPL-3.0".to_string()]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(diagnostics.is_empty());
        }

        /// The license-policy rule must fire independently of registry-cache state (like
        /// R2/R3/R4) — an unknown package (no cache entry) still gets its "Unknown package"
        /// diagnostic *and* the license-policy diagnostic, not one instead of the other.
        #[test]
        fn fires_alongside_unknown_package_diagnostic() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec!["GPL-3.0".to_string()],
            );
            let policy = LicensePolicy::new(vec![], vec!["GPL-3.0".to_string()]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(
                diagnostics.len(),
                2,
                "expected both diagnostics, got: {diagnostics:?}"
            );
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.message().contains("Unknown package"))
            );
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.message().contains("denied by policy"))
            );
        }

        /// Issue #679: a Gradle POM free-text license recognized by
        /// [`crate::licenses::normalize_pom_license_names_checked`] normalizes to its
        /// SPDX id before evaluation, so a compliant dependency produces no diagnostic — Gradle
        /// is no longer unconditionally excluded from this rule (issue #660/#661 critic
        /// C2's original gate).
        #[test]
        fn gradle_dependency_with_recognized_license_is_evaluated_and_compliant() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec!["The Apache Software License, Version 2.0".to_string()],
            );
            let policy = LicensePolicy::new(vec!["Apache-2.0".to_string()], vec![]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy)
                    .with_ecosystem(crate::EcosystemId::Gradle)
                    .with_license_source(crate::LicenseSource::PomFreeText),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics.is_empty(),
                "normalized Apache-2.0 must be compliant with an Apache-2.0 allow-list, \
                 got: {diagnostics:?}"
            );
        }

        /// Issue #679: a Gradle POM free-text license that normalizes to a denied SPDX
        /// id must produce a violation diagnostic — normalization re-enables real policy
        /// enforcement for Gradle, not just a no-op pass-through.
        #[test]
        fn gradle_dependency_with_recognized_license_is_denied() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec!["GNU General Public License v3".to_string()],
            );
            let policy = LicensePolicy::new(vec![], vec!["GPL-3.0".to_string()]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy)
                    .with_ecosystem(crate::EcosystemId::Gradle)
                    .with_license_source(crate::LicenseSource::PomFreeText),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.message().contains("denied by policy")),
                "normalized GPL-3.0 must be denied by a GPL-3.0 deny-list, got: {diagnostics:?}"
            );
        }

        /// Issue #679 fail-closed contract: a Gradle POM free-text license the
        /// normalization table doesn't recognize must never be flagged as a violation —
        /// it is dropped before evaluation, the same as a dependency with no license
        /// data at all (NFR-003 graceful degradation), not guessed at.
        #[test]
        fn gradle_dependency_with_unrecognized_license_fails_closed() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec!["Some Bespoke Corporate License".to_string()],
            );
            let policy = LicensePolicy::new(vec!["Apache-2.0".to_string()], vec![]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy)
                    .with_ecosystem(crate::EcosystemId::Gradle)
                    .with_license_source(crate::LicenseSource::PomFreeText),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics.is_empty(),
                "unrecognized free-text license must never be flagged, got: {diagnostics:?}"
            );
        }

        /// Issue #679 critic S1: a Gradle POM with one recognized and one unrecognized
        /// license entry must never manufacture a `NotAllowed` violation from the
        /// recognized entry alone — the unrecognized entry might have been the one that
        /// actually satisfied the allow-list, and dropping it silently shrinks the
        /// evidence. General form of the critic's `EPL-2.0` + `Eclipse Distribution
        /// License` repro (the exact EDL string is now in the table, so this test uses
        /// a still-unrecognized second entry to keep exercising the suppression path).
        #[test]
        fn gradle_partial_normalization_never_manufactures_false_not_allowed() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec![
                    "Eclipse Public License 2.0".to_string(),
                    "Some Custom OEM License Addendum".to_string(),
                ],
            );
            // The recognized entry (EPL-2.0) does not itself satisfy this allow-list —
            // only the dropped, unrecognized entry could have, and this rule cannot
            // know whether it would have.
            let policy = LicensePolicy::new(vec!["BSD-3-Clause".to_string()], vec![]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy)
                    .with_ecosystem(crate::EcosystemId::Gradle)
                    .with_license_source(crate::LicenseSource::PomFreeText),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics.is_empty(),
                "partial normalization must never manufacture a NotAllowed violation, \
                 got: {diagnostics:?}"
            );
        }

        /// Issue #679 critic S1: unlike `NotAllowed`, a `Denied` conclusion must still
        /// fire even when another entry on the same POM failed to normalize — a
        /// recognized entry matching `deny` is real evidence regardless of what else
        /// wasn't recognized (dropping entries can only ever miss a denial, never
        /// fabricate one).
        #[test]
        fn gradle_partial_normalization_still_allows_denied_to_fire() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec![
                    "GNU General Public License v3".to_string(),
                    "Some Custom OEM License Addendum".to_string(),
                ],
            );
            let policy = LicensePolicy::new(vec![], vec!["GPL-3.0".to_string()]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy)
                    .with_ecosystem(crate::EcosystemId::Gradle)
                    .with_license_source(crate::LicenseSource::PomFreeText),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.message().contains("denied by policy")),
                "a recognized denied entry must still fire despite a sibling \
                 unrecognized entry, got: {diagnostics:?}"
            );
        }

        /// Tester gap: a genuinely dual-licensed Gradle POM (two distinct, both
        /// recognized, free-text license entries) must flow through the full pipeline —
        /// normalization inside `apply_license_policy_rule` feeding
        /// `evaluate_license_policy`'s "any entry matches allow" logic — not just a
        /// single-entry POM.
        #[test]
        fn gradle_dual_licensed_pom_is_compliant_if_any_normalized_entry_matches_allow() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec![
                    "Apache License, Version 2.0".to_string(),
                    "GNU General Public License v3".to_string(),
                ],
            );
            let policy = LicensePolicy::new(vec!["Apache-2.0".to_string()], vec![]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy)
                    .with_ecosystem(crate::EcosystemId::Gradle)
                    .with_license_source(crate::LicenseSource::PomFreeText),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics.is_empty(),
                "dual-licensed dependency must be compliant when the Apache-2.0 side \
                 matches the allow-list, got: {diagnostics:?}"
            );
        }

        /// Tester gap (continued): the same dual-licensed POM is denied when the GPL-3.0
        /// side matches a deny-list — deny wins over allow even though the Apache-2.0
        /// side would otherwise be compliant.
        #[test]
        fn gradle_dual_licensed_pom_denied_wins_over_allow() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(
                NormalizedName::for_test("serde"),
                vec![
                    "Apache License, Version 2.0".to_string(),
                    "GNU General Public License v3".to_string(),
                ],
            );
            let policy =
                LicensePolicy::new(vec!["Apache-2.0".to_string()], vec!["GPL-3.0".to_string()]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy)
                    .with_ecosystem(crate::EcosystemId::Gradle)
                    .with_license_source(crate::LicenseSource::PomFreeText),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.message().contains("denied by policy")),
                "GPL-3.0 side must be denied even though Apache-2.0 is also present and \
                 allow-listed, got: {diagnostics:?}"
            );
        }

        /// Issue #660/#661 critic security P2: a registry-declared license entry longer
        /// than `MAX_DIAGNOSTIC_VALUE_CHARS` must be truncated in the
        /// rendered diagnostic message rather than interpolated verbatim. Uses the
        /// `NotAllowed` branch (not `Denied`): an entry long enough to matter here can
        /// never also be a `policy.deny` match, since `LicensePolicy::new` itself caps
        /// every *configured* SPDX identifier at 128 chars — only the untrusted
        /// `license_prefetch` side is unbounded.
        #[test]
        fn overlong_not_allowed_license_is_truncated_in_message() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let overlong = "X".repeat(MAX_DIAGNOSTIC_VALUE_CHARS + 50);
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(NormalizedName::for_test("serde"), vec![overlong.clone()]);
            let policy = LicensePolicy::new(vec!["MIT".to_string()], vec![]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(diagnostics.len(), 1);
            assert!(
                diagnostics[0].message().len() < overlong.len(),
                "expected the message to be truncated, got: {:?}",
                diagnostics[0].message()
            );
            assert!(diagnostics[0].message().contains('…'));
        }

        /// Issue #660/#661 critic security P2: a `NotAllowed` violation against a
        /// dependency declaring many license entries must cap the number of entries
        /// joined into the message, not render an unbounded list.
        #[test]
        fn many_license_entries_are_capped_in_not_allowed_message() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result();
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let many: Vec<String> = (0..50).map(|i| format!("License-{i}")).collect();
            let mut license_prefetch = HashMap::new();
            license_prefetch.insert(NormalizedName::for_test("serde"), many);
            let policy = LicensePolicy::new(vec!["MIT".to_string()], vec![]);

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_license_prefetch(&license_prefetch)
                    .with_license_policy(&policy),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(diagnostics.len(), 1);
            assert!(
                diagnostics[0].message().contains("more)"),
                "expected the entry list to be capped with a '(+N more)' suffix, got: {:?}",
                diagnostics[0].message()
            );
        }
    }

    // apply_typosquat_rule / fetch_typosquat_signals tests (issue #1437, spec 071)
    mod typosquat_tests {
        use super::*;
        use crate::deps_dev::DepsDevClient;
        use crate::position::{Position, Range};
        use crate::{EcosystemId, HttpCache, TyposquatSignal};

        fn single_dep_parse_result(name: &str) -> MockParseResult {
            MockParseResult {
                deps: vec![MockDep {
                    name: name.into(),
                    version_req: "1.0.0".into(),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                }],
                uri: crate::test_util::test_uri("/test/package.json"),
            }
        }

        fn crossenv_signal() -> TyposquatSignal {
            TyposquatSignal {
                suspected_name: "cross-env".to_string(),
                declared_dependent_count: 3,
                suspected_dependent_count: 900,
            }
        }

        /// A dependency sourced from a git repository, not a registry — for exercising the
        /// `source_is_public_registry_content` gate (issue #1437 security-review finding).
        struct MockGitSourceDep {
            name: PackageName,
            name_range: Range,
        }

        impl Dependency for MockGitSourceDep {
            fn name(&self) -> &PackageName {
                &self.name
            }
            fn name_range(&self) -> Range {
                self.name_range
            }
            fn version_requirement(&self) -> Option<&VersionReq> {
                None
            }
            fn version_range(&self) -> Option<Range> {
                None
            }
            fn source(&self) -> crate::parser::DependencySource {
                crate::parser::DependencySource::Git {
                    url: "https://example.com/private/repo.git".to_string(),
                    rev: None,
                }
            }
        }

        #[test]
        fn no_signal_entry_produces_no_diagnostic() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result("serde");
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let typosquat: HashMap<NormalizedName, TyposquatSignal> = HashMap::new();

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_typosquat_prefetch(&typosquat),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics.is_empty(),
                "an empty typosquat map must produce no diagnostic, got: {diagnostics:?}"
            );
        }

        #[test]
        fn no_typosquat_field_attached_produces_no_diagnostic() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result("crossenv");
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("crossenv"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                diagnostics.is_empty(),
                "VersionData::typosquat left None must produce no diagnostic, got: {diagnostics:?}"
            );
        }

        #[test]
        fn matching_signal_produces_hint_diagnostic() {
            let formatter = MOCK_FORMATTER;
            let parse_result = single_dep_parse_result("crossenv");
            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("crossenv"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved_versions = HashMap::new();
            let mut typosquat: HashMap<NormalizedName, TyposquatSignal> = HashMap::new();
            typosquat.insert(NormalizedName::for_test("crossenv"), crossenv_signal());

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_typosquat_prefetch(&typosquat),
                &formatter,
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0].severity, Some(Severity::Hint));
            assert_eq!(diagnostics[0].code(), Some(TYPOSQUAT_DIAGNOSTIC_CODE));
            assert!(diagnostics[0].message().contains("cross-env"));
        }

        /// Issue #1437 impl-critic N1: a stale prefetched signal for a dependency whose
        /// source has since switched to git/path/an alternate registry must not render —
        /// `apply_typosquat_rule` re-checks `source_is_public_registry_content` against the
        /// dependency's *current* source, not just trusting that the prefetch-time gate
        /// (`fetch_typosquat_signals`) already filtered it out at resolution time.
        #[test]
        fn matching_signal_for_now_private_source_does_not_render() {
            let formatter = MOCK_FORMATTER;
            let parse_result = MockMixedParseResult {
                deps: vec![Box::new(MockGitSourceDep {
                    name: PackageName::from("crossenv"),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 8)),
                })],
                uri: crate::test_util::test_uri("/test/package.json"),
            };
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();
            let mut typosquat: HashMap<NormalizedName, TyposquatSignal> = HashMap::new();
            typosquat.insert(NormalizedName::for_test("crossenv"), crossenv_signal());

            let diagnostics = generate_diagnostics_from_cache(
                &parse_result,
                VersionData::new(&cached_versions, &resolved_versions)
                    .with_typosquat_prefetch(&typosquat),
                &formatter.for_dependency(),
                parse_result.uri(),
                crate::freshness::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );

            assert!(
                !diagnostics
                    .iter()
                    .any(|d| d.code() == Some(TYPOSQUAT_DIAGNOSTIC_CODE)),
                "a stale signal for a now-git-sourced dependency must not render, got: \
                 {diagnostics:?}"
            );
        }

        #[tokio::test]
        async fn fetch_typosquat_signals_no_client_issues_zero_requests() {
            let mut server = mockito::Server::new_async().await;
            let package_call = server
                .mock("GET", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;

            let parse_result = single_dep_parse_result("crossenv");
            let outcome = fetch_typosquat_signals(
                EcosystemId::Npm,
                &parse_result,
                &MOCK_FORMATTER,
                crate::NetworkMode::Online,
                None,
            )
            .await;

            assert!(outcome.signals.is_empty());
            assert_eq!(outcome.completeness, FetchCompleteness::Complete);
            package_call.assert_async().await;
            drop(server);
        }

        /// Issue #1437 security review L1/impl-critic S3: offline must gate before any
        /// dependency name is even collected, mirroring `hover::spawn_trust_signal_fetch`'s
        /// `versions.offline` check.
        #[tokio::test]
        async fn fetch_typosquat_signals_offline_issues_zero_requests() {
            let mut server = mockito::Server::new_async().await;
            let package_call = server
                .mock("GET", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let client = Arc::new(DepsDevClient::for_test(
                Arc::new(HttpCache::new()),
                server.url(),
            ));

            let parse_result = single_dep_parse_result("crossenv");
            let outcome = fetch_typosquat_signals(
                EcosystemId::Npm,
                &parse_result,
                &MOCK_FORMATTER,
                crate::NetworkMode::Offline,
                Some(&client),
            )
            .await;

            assert!(outcome.signals.is_empty());
            assert_eq!(outcome.completeness, FetchCompleteness::Complete);
            package_call.assert_async().await;
        }

        /// Spec 080 FR-003: a Gradle (or Maven) name carrying an unexpanded template
        /// placeholder never reaches deps.dev, on both the typosquat and GOSSIP fan-outs.
        #[tokio::test]
        async fn deps_dev_fan_outs_skip_template_placeholder_names() {
            let mut server = mockito::Server::new_async().await;
            let any_get = server
                .mock("GET", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let any_post = server
                .mock("POST", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let client = Arc::new(DepsDevClient::for_test(
                Arc::new(HttpCache::new()),
                server.url(),
            ));

            for (ecosystem, name) in [
                (EcosystemId::Gradle, "$grp:art"),
                (EcosystemId::Maven, "${project.groupId}:x"),
            ] {
                let parse_result = single_dep_parse_result(name);
                let typosquat = fetch_typosquat_signals(
                    ecosystem,
                    &parse_result,
                    &MOCK_FORMATTER,
                    crate::NetworkMode::Online,
                    Some(&client),
                )
                .await;
                assert!(typosquat.signals.is_empty());
                assert_eq!(typosquat.completeness, FetchCompleteness::Complete);

                let gossip = fetch_gossip_findings_batch(
                    ecosystem,
                    &parse_result,
                    &MOCK_FORMATTER,
                    crate::NetworkMode::Online,
                    Some(&client),
                )
                .await;
                assert!(gossip.is_empty());

                let keys = [PackageKey::new(&PackageName::new(name), &MOCK_FORMATTER)];
                assert!(
                    force_refresh_gossip_findings(ecosystem, &keys, &client)
                        .await
                        .is_empty()
                );
            }
            any_get.assert_async().await;
            any_post.assert_async().await;
        }

        /// Spec 080 FR-001: a real Gradle coordinate is routed to the `maven` system.
        #[tokio::test]
        async fn fetch_typosquat_signals_routes_gradle_to_maven_system() {
            let mut server = mockito::Server::new_async().await;
            let similar = server
                .mock(
                    "GET",
                    "/v3alpha/systems/maven/packages/com.google.guava%3Aguava:similarlyNamedPackages",
                )
                .with_status(200)
                .with_body(r#"{"packages": []}"#)
                .expect(1)
                .create_async()
                .await;
            let client = Arc::new(DepsDevClient::for_test(
                Arc::new(HttpCache::new()),
                server.url(),
            ));

            let parse_result = single_dep_parse_result("com.google.guava:guava");
            fetch_typosquat_signals(
                EcosystemId::Gradle,
                &parse_result,
                &MOCK_FORMATTER,
                crate::NetworkMode::Online,
                Some(&client),
            )
            .await;

            similar.assert_async().await;
        }

        #[tokio::test]
        async fn fetch_typosquat_signals_unsupported_ecosystem_issues_zero_requests() {
            let mut server = mockito::Server::new_async().await;
            let package_call = server
                .mock("GET", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let client = Arc::new(DepsDevClient::for_test(
                Arc::new(HttpCache::new()),
                server.url(),
            ));

            let parse_result = single_dep_parse_result("crossenv");
            let outcome = fetch_typosquat_signals(
                EcosystemId::Deno,
                &parse_result,
                &MOCK_FORMATTER,
                crate::NetworkMode::Online,
                Some(&client),
            )
            .await;

            assert!(outcome.signals.is_empty());
            assert_eq!(outcome.completeness, FetchCompleteness::Complete);
            package_call.assert_async().await;
        }

        #[tokio::test]
        async fn fetch_typosquat_signals_resolves_positive_case() {
            let mut server = mockito::Server::new_async().await;
            let _similarity = server
                .mock(
                    "GET",
                    "/v3alpha/systems/npm/packages/crossenv:similarlyNamedPackages",
                )
                .with_status(200)
                .with_body(
                    r#"{"packageKey": {"name": "crossenv"}, "packages": [{"packageKey": {"name": "cross-env"}}]}"#,
                )
                .create_async()
                .await;
            let _declared_package = server
                .mock("GET", "/v3alpha/systems/npm/packages/crossenv")
                .with_status(200)
                .with_body(
                    r#"{"versions": [{"versionKey": {"version": "1.0.0"}, "isDefault": true}]}"#,
                )
                .create_async()
                .await;
            let _declared_dependents = server
                .mock(
                    "GET",
                    "/v3alpha/systems/npm/packages/crossenv/versions/1.0.0:dependents",
                )
                .with_status(200)
                .with_body(r#"{"dependentCount": 3}"#)
                .create_async()
                .await;
            let _candidate_package = server
                .mock("GET", "/v3alpha/systems/npm/packages/cross-env")
                .with_status(200)
                .with_body(
                    r#"{"versions": [{"versionKey": {"version": "7.0.0"}, "isDefault": true}]}"#,
                )
                .create_async()
                .await;
            let _candidate_dependents = server
                .mock(
                    "GET",
                    "/v3alpha/systems/npm/packages/cross-env/versions/7.0.0:dependents",
                )
                .with_status(200)
                .with_body(r#"{"dependentCount": 900}"#)
                .create_async()
                .await;
            let client = Arc::new(DepsDevClient::for_test(
                Arc::new(HttpCache::new()),
                server.url(),
            ));

            let parse_result = single_dep_parse_result("crossenv");
            let outcome = fetch_typosquat_signals(
                EcosystemId::Npm,
                &parse_result,
                &MOCK_FORMATTER,
                crate::NetworkMode::Online,
                Some(&client),
            )
            .await;

            assert_eq!(outcome.completeness, FetchCompleteness::Complete);
            let signal = outcome
                .signals
                .get(&NormalizedName::for_test("crossenv"))
                .expect("signal expected");
            assert_eq!(signal.suspected_name, "cross-env");
        }

        #[tokio::test]
        async fn fetch_typosquat_signals_empty_parse_result_issues_zero_requests() {
            let mut server = mockito::Server::new_async().await;
            let package_call = server
                .mock("GET", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let client = Arc::new(DepsDevClient::for_test(
                Arc::new(HttpCache::new()),
                server.url(),
            ));
            let parse_result = MockParseResult {
                deps: vec![],
                uri: crate::test_util::test_uri("/test/package.json"),
            };

            let outcome = fetch_typosquat_signals(
                EcosystemId::Npm,
                &parse_result,
                &MOCK_FORMATTER,
                crate::NetworkMode::Online,
                Some(&client),
            )
            .await;

            assert!(outcome.signals.is_empty());
            assert_eq!(outcome.completeness, FetchCompleteness::Complete);
            package_call.assert_async().await;
        }

        /// Issue #1437 security-review finding: a dependency whose source is not
        /// public-registry content (a private/git/path dependency, or an
        /// `AlternateRegistry` that doesn't mirror the public registry) must never have its
        /// name sent to deps.dev — mirrors `hover::spawn_trust_signal_fetch`'s identical
        /// gate on `source_is_public_registry_content`.
        #[tokio::test]
        async fn fetch_typosquat_signals_non_public_registry_source_issues_zero_requests() {
            let mut server = mockito::Server::new_async().await;
            let package_call = server
                .mock("GET", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let client = Arc::new(DepsDevClient::for_test(
                Arc::new(HttpCache::new()),
                server.url(),
            ));
            let parse_result = MockMixedParseResult {
                deps: vec![Box::new(MockGitSourceDep {
                    name: PackageName::from("private-pkg"),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 11)),
                })],
                uri: crate::test_util::test_uri("/test/package.json"),
            };

            let outcome = fetch_typosquat_signals(
                EcosystemId::Npm,
                &parse_result,
                &MOCK_FORMATTER,
                crate::NetworkMode::Online,
                Some(&client),
            )
            .await;

            assert!(outcome.signals.is_empty());
            assert_eq!(outcome.completeness, FetchCompleteness::Complete);
            package_call.assert_async().await;
        }
    }

    mod producer_key_tests {
        use super::*;
        #[test]
        fn gated_targets_dedupe_by_first_occurrence() {
            let parse_result = MockParseResult {
                deps: ["serde", "tokio", "serde"]
                    .into_iter()
                    .map(|name| MockDep {
                        name: name.into(),
                        version_req: "1.0.0".into(),
                        version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                        name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
                    })
                    .collect(),
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            };

            let scope = DepsDevScope::new(EcosystemId::Cargo, crate::NetworkMode::Online)
                .expect("cargo is deps.dev-covered");
            let targets = scope
                .targets(parse_result.dependencies(), &MOCK_FORMATTER)
                .expect("public dependencies qualify");

            assert_eq!(targets.declared_names(), ["serde", "tokio"]);
        }
    }

    #[test]
    fn transitive_dependency_runs_only_vulnerability_rule_and_skips_r2a_to_r7() {
        use crate::LicensePolicy;
        use crate::osv::{Advisory, Capped, DependencyVulnerabilities, ScanOutcome, VulnSeverity};

        struct TransitiveDep {
            name: PackageName,
            version_req: VersionReq,
            name_range: Range,
        }
        crate::impl_unprobed_dependency!(TransitiveDep);
        impl Dependency for TransitiveDep {
            fn name(&self) -> &PackageName {
                &self.name
            }
            fn name_range(&self) -> Range {
                self.name_range
            }
            fn version_requirement(&self) -> Option<&VersionReq> {
                Some(&self.version_req)
            }
            fn version_range(&self) -> Option<Range> {
                None
            }
            fn source(&self) -> crate::parser::DependencySource {
                crate::parser::DependencySource::Registry
            }
            fn rewrite_restriction(&self) -> Option<crate::RewriteRestriction> {
                Some(crate::RewriteRestriction::VersionElsewhere)
            }
            fn is_transitive(&self) -> bool {
                true
            }
        }
        struct TransitiveParseResult {
            deps: Vec<TransitiveDep>,
            uri: url::Url,
        }
        impl ParseResult for TransitiveParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.deps.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
        }
        impl TypedParseResult for TransitiveParseResult {
            type Dep = TransitiveDep;
            fn own_dependencies(&self) -> &[TransitiveDep] {
                &self.deps
            }
        }

        let name = PackageName::new("org/transitive-action");
        let parse_result = TransitiveParseResult {
            deps: vec![TransitiveDep {
                name,
                version_req: VersionReq::new("v2.0.0"),
                name_range: Range::new(Position::new(5, 14), Position::new(5, 35)),
            }],
            uri: crate::test_util::test_uri("/test/.github/workflows/ci.yml"),
        };

        let cached = HashMap::new();
        let resolved = HashMap::new();
        let outcomes = crate::DependencyOutcomes::new();
        let key = crate::test_util::vuln_key("org/transitive-action");
        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-2512-0000-0001".to_string(),
                "2025-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .unwrap(),
        );
        let vulns = HashMap::from([(
            key,
            ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
                vec![advisory],
                1,
            ))),
        )]);
        let policy = LicensePolicy::new(vec![], vec!["GPL-3.0".to_string()]);
        let licenses = HashMap::from([(
            NormalizedName::for_test("org/transitive-action"),
            vec!["GPL-3.0".to_string()],
        )]);
        let typosquats = HashMap::from([(
            NormalizedName::for_test("org/transitive-action"),
            TyposquatSignal {
                suspected_name: "org/action".to_string(),
                declared_dependent_count: 3,
                suspected_dependent_count: 900,
            },
        )]);

        let formatter = crate::test_util::StubFormatter::DEFAULT.for_dependency::<TransitiveDep>();
        let diagnostics = generate_diagnostics_from_cache(
            &parse_result,
            VersionData::new(&cached, &resolved)
                .with_outcomes(&outcomes)
                .with_vulnerabilities(&vulns)
                .with_license_policy(&policy)
                .with_license_prefetch(&licenses)
                .with_typosquat_prefetch(&typosquats),
            &formatter,
            parse_result.uri(),
            crate::freshness::FreshnessSettings::default(),
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].code(), Some("GHSA-2512-0000-0001"));
    }
}
