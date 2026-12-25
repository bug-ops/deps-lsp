//! Protocol-agnostic manifest-edit planning (issue #1329, spec 068).
//!
//! Ungated (unlike `lsp_helpers::code_lenses`/`lsp_helpers::code_actions`, which require the
//! `lsp-responses` feature): `deps-cli update` links this module directly,
//! and CI forbids `tower-lsp-server` from reaching `deps-cli`'s non-dev dependency tree (spec
//! 064, #1083). [`collect_update_candidates`] and [`plan_vulnerability_fix`] are the domain-level
//! planners `deps-lsp`'s `lsp_helpers::code_lenses::collect_update_all_edits` and
//! `lsp_helpers::code_actions::build_vulnerability_fix_action` now delegate to as thin
//! adapters — the extraction shape spec 064 already applied to [`crate::diagnostic::Diagnostic`]
//! and spec 063 applied to [`crate::Dependency`]/[`crate::lockfile::LockFileCache`].

use crate::lsp_helpers::{CooldownFallback, DeclarationView};
use crate::lsp_helpers::{
    DependencyFormatter, DependencyGate, EcosystemFormatter, FallbackEditRejection,
    FallbackEditVerdict, FormattedDependency, GuardCandidate, LineOffsetTable, PackageVersions,
    RecognisedRequirement, RequirementGate, RequirementStatus, VersionData, is_safe_version_string,
    literal_span_matches, requirement_is_oversized, requirement_len_exceeds_cap,
    resolve_in_use_version, slice_for_range, strip_whitespace, verify_candidates,
    warn_rejected_value,
};
use crate::{
    ConcreteVersion, Dependency, PackageKey, ParseResult, RemovalStatus, RewriteRestriction,
    TypedParseResult, VersionReq,
};

/// Whether `current` — or `dep`'s own literal version span — is an unexpanded placeholder.
///
/// Checks both `current` (the requirement text a caller is about to consider rewriting) and
/// [`Dependency::version_literal`] (when present) rather than `current` alone, folding
/// `deps-swift`'s literal-vs-synthesized-comparator distinction (a `from: "\(v)"` declaration's
/// `current` is a synthesized `">=\(v), <1.0.0"` comparator, while `version_literal` is the raw
/// `\(v)` interpolation actually embedded in the manifest) into one shared check instead of a
/// per-ecosystem `format_version_replacing_for` override having to re-derive it.
///
/// This is the gate every central edit-planning call site
/// ([`collect_update_candidates`], [`plan_verified_fix`],
/// `crate::lsp_helpers::code_actions`'s unsatisfiable-requirement fix builder and REFACTOR
/// "Update to X" loop) checks before ever calling [`replacement_text`] — see that function's
/// doc for why the two are split into a boolean gate and a text-producing step rather than one
/// combined call.
///
/// # Examples
///
/// ```
/// use deps_core::edit::requirement_is_placeholder_for;
/// use deps_core::lsp_helpers::{DiagnosticMessages, DiagnosticPolicy, OsvNaming, PackageNaming, PackageRendering, RequirementResolution, SourcePolicy};
/// use deps_core::{ConcreteVersion, Dependency, PackageName, VersionReq};
///
/// struct PlainFormatter;
/// impl PackageNaming for PlainFormatter {}
/// impl PackageRendering for PlainFormatter {
///     fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
///         version.to_string()
///     }
///     fn package_url(&self, name: &PackageName) -> String {
///         name.as_str().to_string()
///     }
/// }
/// impl RequirementResolution for PlainFormatter {}
/// impl DiagnosticMessages for PlainFormatter {}
/// impl DiagnosticPolicy for PlainFormatter {}
/// impl SourcePolicy for PlainFormatter {}
/// impl OsvNaming for PlainFormatter {}
///
/// struct PlainDependency(PackageName);
/// impl Dependency for PlainDependency {
///     fn name(&self) -> &PackageName {
///         &self.0
///     }
///     fn name_range(&self) -> deps_core::position::Range {
///         deps_core::position::Range::default()
///     }
///     fn version_requirement(&self) -> Option<&VersionReq> {
///         None
///     }
///     fn version_range(&self) -> Option<deps_core::position::Range> {
///         None
///     }
///     fn source(&self) -> deps_core::parser::DependencySource {
///         deps_core::parser::DependencySource::Registry
///     }
/// }
///
/// let dep = PlainDependency(PackageName::new("example"));
/// assert!(!requirement_is_placeholder_for(&PlainFormatter, &dep, "^1.2"));
/// assert!(requirement_is_placeholder_for(&PlainFormatter, &dep, "{{ version }}"));
/// ```
#[must_use]
pub fn requirement_is_placeholder_for(
    formatter: &dyn EcosystemFormatter,
    dep: &dyn Dependency,
    current: &str,
) -> bool {
    formatter.requirement_is_placeholder(&VersionReq::new(current))
        || dep
            .version_literal()
            .is_some_and(|literal| formatter.requirement_is_placeholder(&VersionReq::new(literal)))
}

/// The only production path that rewrites a manifest's version-requirement text.
///
/// `None` when [`requirement_is_placeholder_for`] says `current`/`dep`'s literal is an
/// unexpanded placeholder, or `current` is not
/// [recognised](crate::lsp_helpers::RequirementGate::recognise_requirement) (#2506), else
/// `Some(formatter.format_version_replacing_for(dep, version, ..))`.
///
/// Centralizing the placeholder gate here — rather than leaving it to each ecosystem's
/// [`PackageRendering::format_version_replacing`](crate::lsp_helpers::PackageRendering::format_version_replacing)/
/// [`format_version_replacing_for`](crate::lsp_helpers::DependencyFormatter::format_version_replacing_for)
/// override to re-check — means a formatter implementation can never destructively rewrite a
/// placeholder no matter how it is reached: the 14 previously hand-rolled per-crate guards
/// inside those methods are gone (#1391), and this free function is the sole call site that
/// still invokes them in production. Every central edit-planning call site
/// ([`collect_update_candidates`], [`plan_verified_fix`],
/// `crate::lsp_helpers::code_actions`'s unsatisfiable-requirement fix builder and REFACTOR
/// "Update to X" loop) already checks [`requirement_is_placeholder_for`] as an early gate for
/// its own control-flow reasons (skip vs. `Err`/`None`/`continue` differ per caller) before
/// ever reaching this call — that earlier check makes this function's own `None` branch
/// unreachable in practice, and is kept anyway as a fail-closed defense-in-depth backstop
/// rather than relied upon as the only gate.
///
/// # Examples
///
/// ```
/// use deps_core::edit::replacement_text;
/// use deps_core::lsp_helpers::{DependencyFormatter, DiagnosticMessages, DiagnosticPolicy, OsvNaming, PackageNaming, PackageRendering, RequirementResolution, SourcePolicy};
/// use deps_core::{ConcreteVersion, Dependency, PackageName, VersionReq};
///
/// struct PlainFormatter;
/// impl PackageNaming for PlainFormatter {}
/// impl PackageRendering for PlainFormatter {
///     fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
///         version.to_string()
///     }
///     fn package_url(&self, name: &PackageName) -> String {
///         name.as_str().to_string()
///     }
/// }
/// impl RequirementResolution for PlainFormatter {}
/// impl DiagnosticMessages for PlainFormatter {}
/// impl DiagnosticPolicy for PlainFormatter {}
/// impl SourcePolicy for PlainFormatter {}
/// impl OsvNaming for PlainFormatter {}
/// impl DependencyFormatter for PlainFormatter {
///     type Dep = PlainDependency;
/// }
///
/// struct PlainDependency(PackageName);
/// # deps_core::impl_unprobed_dependency!(PlainDependency);
/// impl Dependency for PlainDependency {
///     fn name(&self) -> &PackageName {
///         &self.0
///     }
///     fn name_range(&self) -> deps_core::position::Range {
///         deps_core::position::Range::default()
///     }
///     fn version_requirement(&self) -> Option<&VersionReq> {
///         None
///     }
///     fn version_range(&self) -> Option<deps_core::position::Range> {
///         None
///     }
///     fn source(&self) -> deps_core::parser::DependencySource {
///         deps_core::parser::DependencySource::Registry
///     }
/// }
///
/// let dep = PlainDependency(PackageName::new("example"));
/// assert_eq!(
///     replacement_text(&PlainFormatter, &dep, &ConcreteVersion::new("1.2.3"), "^1.0"),
///     Some("1.2.3".to_string())
/// );
/// assert_eq!(
///     replacement_text(&PlainFormatter, &dep, &ConcreteVersion::new("1.2.3"), "{{ version }}"),
///     None
/// );
/// ```
#[must_use]
pub fn replacement_text<F: DependencyFormatter>(
    formatter: &F,
    dep: &F::Dep,
    version: &ConcreteVersion,
    current: &str,
) -> Option<String> {
    if requirement_is_placeholder_for(formatter, dep, current) {
        return None;
    }
    let current = formatter.recognise_requirement(current)?;
    Some(formatter.format_version_replacing_for(dep, version, current))
}

/// [`replacement_text`] for a security-fix or cooldown-fallback target.
///
/// The rendering keeps the requirement's floor at `version` (see
/// [`crate::lsp_helpers::DependencyFormatter::format_version_replacing_floor_for`]).
///
/// Returns `None` for a placeholder or unrecognised text, exactly like [`replacement_text`].
#[must_use]
pub fn floor_safe_replacement_text<F: DependencyFormatter>(
    formatter: &F,
    dep: &F::Dep,
    version: &ConcreteVersion,
    current: &str,
) -> Option<String> {
    if requirement_is_placeholder_for(formatter, dep, current) {
        return None;
    }
    let current = formatter.recognise_requirement(current)?;
    Some(formatter.format_version_replacing_floor_for(dep, version, current))
}

/// Protocol-agnostic replacement for `ls_types::TextEdit` — a single manifest-text
/// replacement.
///
/// # Examples
///
/// ```
/// use deps_core::edit::ManifestEdit;
/// use deps_core::position::{Position, Range};
///
/// let edit = ManifestEdit {
///     range: Range::new(Position::new(0, 9), Position::new(0, 14)),
///     new_text: "1.2.0".to_string(),
/// };
/// assert_eq!(edit.new_text, "1.2.0");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEdit {
    /// The span in the manifest source this edit replaces.
    pub range: crate::position::Range,
    /// The replacement text.
    pub new_text: String,
}

/// What a [`PlannedUpdate`] knows of its dependency's present version — one exhaustive state
/// instead of a resolved/declared pair that could contradict each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedCurrent {
    /// The in-use version resolved from a lockfile or pin (see
    /// [`collect_update_candidates`]). A caller classifying it via [`classify_update`] gets a real
    /// [`UpdateKind`].
    Resolved(ConcreteVersion),
    /// No in-use version resolved, but the manifest's raw requirement text is itself a
    /// concrete pin (e.g. an `actions/checkout@4.2.2` tag the registry never published,
    /// issue #1833; `==4.9.0` and `[1.2.3]` pins also qualify). For display only: never fed
    /// to OSV, yank or ignore-rule classification, which treat it as unresolved.
    Declared(VersionReq),
    /// Genuinely unresolvable, or never attempted ([`plan_verified_fix`] does not resolve it).
    /// Classifies as [`UpdateKind::Unknown`].
    Unresolved,
}

impl PlannedCurrent {
    /// The resolved in-use version, if there is one.
    #[must_use]
    pub const fn resolved(&self) -> Option<&ConcreteVersion> {
        match self {
            Self::Resolved(version) => Some(version),
            Self::Declared(_) | Self::Unresolved => None,
        }
    }
}

/// A manifest-edit plan with attribution — what makes ignore-rule/`--package` filtering
/// possible. The `ls_types::TextEdit` this generalizes discards everything but the edit
/// itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedUpdate {
    /// The dependency's declared and normalized names; rendered output uses the declared one.
    pub key: PackageKey,
    /// The dependency name's span in the manifest source.
    pub name_range: crate::position::Range,
    /// What is known of the dependency's present version; see [`PlannedCurrent`].
    pub current: PlannedCurrent,
    /// The version this edit would move the dependency to.
    pub target: ConcreteVersion,
    /// The edit itself.
    pub edit: ManifestEdit,
}

impl PlannedUpdate {
    /// The size of this update, [`UpdateKind::Unknown`] unless the in-use version resolved.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::edit::{ManifestEdit, PlannedCurrent, PlannedUpdate, UpdateKind};
    /// use deps_core::position::Range;
    /// use deps_core::test_util::StubFormatter;
    /// use deps_core::{PackageKey, PackageName};
    ///
    /// let key = PackageKey::new(&PackageName::new("serde"), &StubFormatter::DEFAULT);
    /// let planned = PlannedUpdate {
    ///     key,
    ///     name_range: Range::default(),
    ///     current: PlannedCurrent::Resolved("1.0.0".into()),
    ///     target: "1.1.0".into(),
    ///     edit: ManifestEdit { range: Range::default(), new_text: "1.1.0".into() },
    /// };
    /// assert_eq!(planned.update_kind(), UpdateKind::Minor);
    /// ```
    #[must_use]
    pub fn update_kind(&self) -> UpdateKind {
        match &self.current {
            PlannedCurrent::Resolved(version) => {
                classify_update(version.as_str(), self.target.as_str())
            }
            PlannedCurrent::Declared(_) | PlannedCurrent::Unresolved => UpdateKind::Unknown,
        }
    }
}

/// A type with a `[start, end)` span, generalizing over [`ManifestEdit`] (this crate) and
/// `ls_types::TextEdit` (the `lsp-responses`-gated impl in [`crate::lsp_helpers`]).
///
/// Implemented locally for a foreign type (`ls_types::TextEdit`) in the gated module —
/// orphan-rule-clean since this trait is local to this crate.
pub trait EditSpan {
    /// The span's inclusive start, as `(line, character)`.
    fn start(&self) -> (u32, u32);
    /// The span's exclusive end, as `(line, character)`.
    fn end(&self) -> (u32, u32);
}

impl EditSpan for ManifestEdit {
    fn start(&self) -> (u32, u32) {
        (self.range.start.line, self.range.start.character)
    }

    fn end(&self) -> (u32, u32) {
        (self.range.end.line, self.range.end.character)
    }
}

impl EditSpan for PlannedUpdate {
    fn start(&self) -> (u32, u32) {
        self.edit.start()
    }

    fn end(&self) -> (u32, u32) {
        self.edit.end()
    }
}

/// Sorts `edits` by start position and drops any edit that overlaps the previous one.
///
/// A dropped edit's start falls before the previous (surviving) edit's end — an overlap no
/// LSP `WorkspaceEdit`/manifest rewrite can apply safely. Generic replacement for the
/// type-specific `TextEdit` version this crate carried before #1329 — see [`EditSpan`]'s doc.
///
/// **Breaking**: this is a breaking `pub` API change on `deps-core` (the old signature only
/// accepted `Vec<ls_types::TextEdit>`) — see `CHANGELOG.md`'s `[Unreleased]` section.
///
/// `caller` names the collector in the `tracing::warn!` emitted for each dropped edit.
///
/// # Examples
///
/// ```
/// use deps_core::edit::{ManifestEdit, dedup_overlapping_edits};
/// use deps_core::position::{Position, Range};
///
/// let edits = vec![
///     ManifestEdit {
///         range: Range::new(Position::new(0, 0), Position::new(0, 5)),
///         new_text: "a".to_string(),
///     },
///     ManifestEdit {
///         range: Range::new(Position::new(0, 2), Position::new(0, 7)),
///         new_text: "b".to_string(),
///     },
/// ];
/// let kept = dedup_overlapping_edits(edits, "test");
/// assert_eq!(kept.len(), 1);
/// ```
pub fn dedup_overlapping_edits<E: EditSpan>(mut edits: Vec<E>, caller: &str) -> Vec<E> {
    edits.sort_by_key(EditSpan::start);

    let mut non_overlapping: Vec<E> = Vec::with_capacity(edits.len());
    for edit in edits {
        let overlaps_prev = non_overlapping
            .last()
            .is_some_and(|prev: &E| edit.start() < prev.end());
        if overlaps_prev {
            tracing::warn!(
                start = ?edit.start(),
                end = ?edit.end(),
                caller,
                "dropping overlapping edit"
            );
            continue;
        }
        non_overlapping.push(edit);
    }

    non_overlapping
}

/// Applies `edits` to `content`, returning the rewritten manifest text.
///
/// `edits` must be non-overlapping (see [`dedup_overlapping_edits`]) — this function does not
/// itself check for overlap, it splices every edit's range in reverse start-position order so
/// an earlier edit's byte offsets are never invalidated by a later one's length change. Each
/// edit's `range.start` must not come after its own `range.end` (an inverted range); an edit
/// violating this precondition is skipped rather than applied — every current parser
/// produces structurally ordered ranges, so this is a defense-in-depth guard against a
/// future parser bug, not an expected code path (this function is `pub` `deps-core` API
/// consumed in-process by `deps-cli`, unlike its pre-#1329 callers, which only ever handed
/// equivalent ranges back to an LSP client as `TextEdit`s for the editor to apply).
///
/// # Examples
///
/// ```
/// use deps_core::edit::{ManifestEdit, apply_edits};
/// use deps_core::position::{Position, Range};
///
/// let content = "serde = \"1.0.0\"\n";
/// let edits = vec![ManifestEdit {
///     range: Range::new(Position::new(0, 9), Position::new(0, 14)),
///     new_text: "1.2.0".to_string(),
/// }];
/// assert_eq!(apply_edits(content, &edits), "serde = \"1.2.0\"\n");
/// ```
#[must_use]
pub fn apply_edits(content: &str, edits: &[ManifestEdit]) -> String {
    let table = LineOffsetTable::new(content);
    let mut byte_edits: Vec<(usize, usize, &str)> = edits
        .iter()
        .filter_map(|edit| {
            let start = table.position_to_byte_offset(content, edit.range.start);
            let end = table.position_to_byte_offset(content, edit.range.end);
            if start > end {
                tracing::warn!(range = ?edit.range, "dropping edit with an inverted range");
                return None;
            }
            Some((start, end, edit.new_text.as_str()))
        })
        .collect();
    byte_edits.sort_by_key(|&(start, ..)| start);

    let mut result = content.to_string();
    for &(start, end, new_text) in byte_edits.iter().rev() {
        result.replace_range(start..end, new_text);
    }
    result
}

/// Re-parses manifest text, abstracting over the production path.
///
/// [`EcosystemReparse`]/[`crate::ecosystem::parse_manifest_now`] is the production impl, so
/// [`crate::lsp_helpers::fallback_edit_excludes_newer`] (spec 076 FR-024) can be unit-tested
/// with a stub instead of a real ecosystem parser.
///
/// FR-024's guard validates the manifest's EFFECTIVE post-edit requirement, not the replacement
/// span's own text in isolation — some grammars (Swift's `from:`/`.exact`/`.upToNextMinor`
/// labels, Bundler's multi-constraint literals) build the effective requirement from context
/// outside the edited span, so only re-parsing the whole edited document proves what the edit
/// actually expresses.
///
/// # Examples
///
/// ```
/// use deps_core::edit::ManifestReparse;
///
/// let reparse = |_content: &str| None;
/// assert!(reparse.reparse("anything").is_none());
/// ```
pub trait ManifestReparse {
    /// Re-parses `content` (an edited scratch copy of a manifest), or `None` if it could not be
    /// parsed (fail closed).
    fn reparse(&self, content: &str) -> Option<Box<dyn ParseResult>>;
}

/// Blanket impl so a test can pass a plain closure as a [`ManifestReparse`] instead of defining
/// a stub type.
impl<F: Fn(&str) -> Option<Box<dyn ParseResult>>> ManifestReparse for F {
    fn reparse(&self, content: &str) -> Option<Box<dyn ParseResult>> {
        self(content)
    }
}

/// Production [`ManifestReparse`]: re-parses via [`crate::ecosystem::parse_manifest_now`].
///
/// That is the synchronous, dependency-count-capped sibling of
/// [`crate::ecosystem::parse_manifest_blocking`] (spec 076 FR-024).
///
/// # Examples
///
/// ```
/// use deps_core::edit::{EcosystemReparse, ManifestReparse};
/// use deps_core::Ecosystem;
/// use url::Url;
///
/// # fn example(ecosystem: &std::sync::Arc<dyn Ecosystem>, uri: Url) {
/// let reparse = EcosystemReparse {
///     ecosystem,
///     uri: &uri,
/// };
/// let _ = reparse.reparse("content");
/// # }
/// ```
pub struct EcosystemReparse<'a> {
    /// The ecosystem to re-parse through.
    pub ecosystem: &'a std::sync::Arc<dyn crate::Ecosystem>,
    /// The manifest document's URI, for position tracking.
    pub uri: &'a url::Url,
}

impl ManifestReparse for EcosystemReparse<'_> {
    fn reparse(&self, content: &str) -> Option<Box<dyn ParseResult>> {
        crate::ecosystem::parse_manifest_now(self.ecosystem, content, self.uri)
            .map(|manifest| manifest as Box<dyn ParseResult>)
    }
}

/// The magnitude of a version bump, per semver-shaped leading-numeric-segment comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateKind {
    /// The leading numeric segment (major) differs.
    Major,
    /// Major is equal, minor differs.
    Minor,
    /// Major and minor are equal (only patch, or nothing, differs).
    Patch,
    /// `from`/`to` could not both be classified as a version with an unambiguous leading
    /// dotted-numeric segment (a SHA pin, a Go pseudo-version, a range/comparator string,
    /// `*`/`latest`/`workspace:*`, Gradle's `{strictly}!!{preferred}`, ...).
    Unknown,
}

/// Which semver levels a bulk update may write.
///
/// A bulk writer filters its planned edits through [`Self::admits`], so a scoped edit set is
/// always a subset of the [`Self::All`] one. Exhaustive by design: adding a scope must break
/// every `match` on it.
///
/// # Examples
///
/// ```
/// use deps_core::edit::{UpdateKind, UpdateScope};
///
/// assert!(UpdateScope::All.admits(UpdateKind::Unknown));
/// assert!(UpdateScope::Patch.admits(UpdateKind::Patch));
/// assert!(!UpdateScope::Patch.admits(UpdateKind::Minor));
/// assert!(!UpdateScope::Major.admits(UpdateKind::Unknown));
/// ```
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum UpdateScope {
    /// Every update, including ones whose kind could not be determined.
    #[default]
    All,
    /// Patch updates only.
    Patch,
    /// Minor and patch updates.
    MinorAndPatch,
    /// Major updates only.
    Major,
}

impl UpdateScope {
    /// Whether an update of `kind` is within this scope.
    ///
    /// [`UpdateKind::Unknown`] is admitted only by [`Self::All`]: a narrowed scope cannot vouch
    /// for an update whose size is not known.
    #[must_use]
    pub const fn admits(self, kind: UpdateKind) -> bool {
        match (self, kind) {
            (Self::All, _)
            | (Self::Patch, UpdateKind::Patch)
            | (Self::MinorAndPatch, UpdateKind::Minor | UpdateKind::Patch)
            | (Self::Major, UpdateKind::Major) => true,
            (
                Self::Patch | Self::MinorAndPatch | Self::Major,
                UpdateKind::Major | UpdateKind::Minor | UpdateKind::Patch | UpdateKind::Unknown,
            ) => false,
        }
    }
}

/// Classifies the version bump from `from` to `to`.
///
/// Returns [`UpdateKind::Unknown`] unless **both** strings have an unambiguous leading
/// dotted-numeric segment (an optional `v`/`V` prefix, then one or more all-digit
/// dot-separated components, then either nothing or a `-`/`+` suffix) — deliberately not
/// built on [`crate::lsp_helpers::is_same_major_minor`], whose permissive `_ => true`
/// fallback arm is wrong for this purpose. A Go pseudo-version
/// (`v0.0.0-20210101000000-abcdef123456`) would otherwise parse as a plain leading version
/// (`0.0.0`) by accident, so it is rejected by an explicit shape check before the general
/// parse runs.
///
/// # Examples
///
/// ```
/// use deps_core::edit::{UpdateKind, classify_update};
///
/// assert_eq!(classify_update("1.2.3", "2.0.0"), UpdateKind::Major);
/// assert_eq!(classify_update("1.2.3", "1.3.0"), UpdateKind::Minor);
/// assert_eq!(classify_update("1.2.3", "1.2.4"), UpdateKind::Patch);
/// assert_eq!(classify_update("*", "1.0.0"), UpdateKind::Unknown);
/// assert_eq!(
///     classify_update("v0.0.0-20210101000000-abcdef123456", "v1.0.0"),
///     UpdateKind::Unknown
/// );
/// ```
#[must_use]
pub fn classify_update(from: &str, to: &str) -> UpdateKind {
    match (
        parse_leading_dotted_numeric(from),
        parse_leading_dotted_numeric(to),
    ) {
        (Some(f), Some(t)) => {
            if f.0 != t.0 {
                UpdateKind::Major
            } else if f.1 != t.1 {
                UpdateKind::Minor
            } else {
                UpdateKind::Patch
            }
        }
        _ => UpdateKind::Unknown,
    }
}

/// Whether `s` has the shape of a Go pseudo-version: an optional `v`/`V` prefix, then a
/// component ending in a hyphen-separated 14-digit timestamp and a 12-hex-digit commit hash
/// (`vX.Y.Z-yyyymmddhhmmss-abcdefabcdef`, or the pre-release-shaped
/// `vX.Y.Z-0.yyyymmddhhmmss-abcdefabcdef`, whose timestamp segment carries a `0.` prefix).
///
/// Checked before [`parse_leading_dotted_numeric`] runs its general parse, since a pseudo-
/// version's leading `vX.Y.Z` would otherwise parse as an ordinary version by accident.
fn is_go_pseudo_version(s: &str) -> bool {
    let body = s.strip_prefix(['v', 'V']).unwrap_or(s);
    let mut parts = body.rsplitn(3, '-');
    let Some(hash) = parts.next() else {
        return false;
    };
    let Some(timestamp) = parts.next() else {
        return false;
    };
    if parts.next().is_none() {
        return false;
    }
    let timestamp = timestamp.strip_prefix("0.").unwrap_or(timestamp);
    hash.len() == 12
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && timestamp.len() == 14
        && timestamp.bytes().all(|b| b.is_ascii_digit())
}

/// Parses `s`'s leading `(major, minor, patch)` dotted-numeric segment, or `None` when `s` is
/// not unambiguously one (see [`classify_update`]'s doc). A component beyond the third is
/// still required to be all-digit (so a 4-component version like NuGet's assembly-version
/// style is accepted), but only the first three are returned.
fn parse_leading_dotted_numeric(s: &str) -> Option<(u64, u64, u64)> {
    if is_go_pseudo_version(s) {
        return None;
    }
    let stripped = s.strip_prefix(['v', 'V']).unwrap_or(s);
    let core = match stripped.find(['-', '+']) {
        Some(idx) => stripped.get(..idx)?,
        None => stripped,
    };
    if core.is_empty() {
        return None;
    }

    let mut major = 0u64;
    let mut minor = 0u64;
    let mut patch = 0u64;
    let mut count = 0usize;
    for part in core.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u64 = part.parse().ok()?;
        match count {
            0 => major = n,
            1 => minor = n,
            2 => patch = n,
            _ => {}
        }
        count += 1;
    }
    if count == 0 {
        return None;
    }
    Some((major, minor, patch))
}

/// Why a dependency [`crate::lsp_helpers::RequirementStatus::Outdated`] could not become a
/// writable [`PlannedUpdate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnplannableReason {
    /// The registry's cached `latest` value failed the [`is_safe_version_string`] gate.
    UnsafeLatestVersion,
    /// The declared span does not hold the literal requirement text — a Maven
    /// `${property}` reference, a Gradle DSL variable/version-catalog alias, or similar.
    NonLiteralSpan,
    /// The declared span holds the literal requirement text only as XML character or entity
    /// references (`1&#46;2&#46;3`): the decoded version is known, but the edit would have to
    /// rewrite the reference markup.
    EntityEncodedLiteral,
    /// The declared span holds an alias specifier around the requirement,
    /// which a rewrite would have to splice into; the requirement itself is known.
    AliasedSpecifier,
    /// The declared requirement spans several lines (a backslash continuation, a wrapped XML
    /// element or a multi-line scalar), so a rewrite would have to rejoin them; the requirement
    /// itself is known.
    SplitAcrossLines,
    /// The formatter's rewrite would be a no-op (no single unambiguous rewrite exists, e.g.
    /// `deps-gradle`'s `{strictly}!!{preferred}` shorthand).
    NoOpRewrite,
    /// Issue #1517: OSV checked this exact `latest` version and found it affected by a
    /// non-informational advisory (or a confirmed-malicious record) —
    /// [`crate::lsp_helpers::LatestVerdict::Flagged`]. Writing this version into the manifest
    /// would be the exact supply-chain exposure this variant exists to prevent; the shared
    /// planner this variant lives in ([`collect_update_candidates`]) is used by both the LSP
    /// code lens and `deps-cli update`'s default mode, so both refuse it identically.
    LatestFlaggedByOsv,
    /// Issue #1517: `latest`'s OSV status could not be verified —
    /// [`crate::lsp_helpers::LatestVerdict::Unverified`] (never checked, a transient
    /// failure/timeout, or the checked version has since diverged from what's now cached as
    /// `latest`). Fails closed the same way [`Self::LatestFlaggedByOsv`] does: an unverified
    /// version is never distinguishable from a flagged one at write time, so neither is ever
    /// planned.
    LatestUnverified,
    /// The declared requirement is in a syntax the ecosystem does not recognise (#2506), so it
    /// is never rewritten.
    UnrecognisedRequirement,
}

impl UnplannableReason {
    /// Whether this reason is reported instead of a release-age hold on the same row.
    ///
    /// True for a declaration that must be edited by hand whatever the target, since naming the
    /// hold would suggest that waiting fixes it.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::edit::UnplannableReason;
    ///
    /// assert!(UnplannableReason::EntityEncodedLiteral.outranks_release_age_hold());
    /// assert!(UnplannableReason::NonLiteralSpan.outranks_release_age_hold());
    /// assert!(!UnplannableReason::NoOpRewrite.outranks_release_age_hold());
    /// ```
    #[must_use]
    pub const fn outranks_release_age_hold(self) -> bool {
        match self {
            Self::NonLiteralSpan
            | Self::EntityEncodedLiteral
            | Self::AliasedSpecifier
            | Self::SplitAcrossLines
            | Self::UnrecognisedRequirement => true,
            Self::UnsafeLatestVersion
            | Self::NoOpRewrite
            | Self::LatestFlaggedByOsv
            | Self::LatestUnverified => false,
        }
    }
}

/// Which release-age window keeps a `latest` from being written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CooldownHold {
    /// The freshness cooldown (GOSSIP or the local heuristic).
    Freshness,
    /// The package manager's own publish-age window.
    Native,
}

/// Why a dependency with a newer `latest` is reported but never written by a bulk update.
///
/// Exhaustive by design: adding a variant must break every `match` on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportOnlyReason {
    /// One of several constraints of one package ([`RewriteRestriction::OneOfMultipleConstraints`]).
    MultipleConstraints,
    /// A peer requirement ([`RewriteRestriction::PeerRange`]): the host versions a library
    /// supports, not a version it installs.
    PeerRange,
    /// The called path is gone at the target
    /// ([`DependencyFormatter::target_lacks_called_path`]).
    CalledPathMissing,
    /// A hash-pinned requirement ([`RewriteRestriction::HashPinned`]).
    HashPinned,
    /// An inline alias ([`RewriteRestriction::InlineAlias`]).
    InlineAlias,
    /// The version is not written at this declaration
    /// ([`RewriteRestriction::VersionElsewhere`]).
    VersionElsewhere,
}

impl ReportOnlyReason {
    /// The reason a [`RewriteRestriction`] is reported instead of written, `None` when the
    /// restriction leaves the dependency out of bulk updates altogether.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::RewriteRestriction;
    /// use deps_core::edit::ReportOnlyReason;
    ///
    /// assert_eq!(
    ///     ReportOnlyReason::of(RewriteRestriction::PeerRange),
    ///     Some(ReportOnlyReason::PeerRange)
    /// );
    /// assert_eq!(ReportOnlyReason::of(RewriteRestriction::VersionSelector), None);
    /// ```
    #[must_use]
    pub const fn of(restriction: RewriteRestriction) -> Option<Self> {
        match restriction {
            RewriteRestriction::OneOfMultipleConstraints => Some(Self::MultipleConstraints),
            RewriteRestriction::PeerRange => Some(Self::PeerRange),
            RewriteRestriction::HashPinned => Some(Self::HashPinned),
            RewriteRestriction::InlineAlias => Some(Self::InlineAlias),
            RewriteRestriction::VersionElsewhere => Some(Self::VersionElsewhere),
            RewriteRestriction::VersionSelector
            | RewriteRestriction::ReplacementPin
            | RewriteRestriction::WorkspaceReplacement
            | RewriteRestriction::CentralVersion => None,
        }
    }
}

/// The planning outcome of one [`crate::lsp_helpers::RequirementStatus::Outdated`] dependency, or
/// of one whose requirement text the ecosystem does not recognise.
#[derive(Debug, Clone)]
pub enum UpdateCandidate {
    /// A safe edit was planned.
    Planned(PlannedUpdate),
    /// `latest` is inside a release-age window: reported with its current and target, never
    /// written.
    Held {
        /// The dependency's declared and normalized names.
        key: PackageKey,
        /// The dependency name's span in the manifest source.
        name_range: crate::position::Range,
        /// The in-use version, as for [`PlannedUpdate::current`].
        current: PlannedCurrent,
        /// The held `latest`.
        target: ConcreteVersion,
        /// Which window holds it.
        hold: CooldownHold,
    },
    /// The dependency is restricted ([`ReportOnlyReason`]) and its safe, verified `latest` is
    /// newer than its own requirement: reported with its current and target, never written. A
    /// flagged, unverified or unsafe `latest` is [`Self::Unplannable`] instead, and a `latest`
    /// held by a release-age window is still reported here, as the restriction outranks it.
    ReportOnly {
        /// Why the row is not written.
        reason: ReportOnlyReason,
        /// The dependency's declared and normalized names.
        key: PackageKey,
        /// The dependency name's span in the manifest source.
        name_range: crate::position::Range,
        /// The in-use version, as for [`PlannedUpdate::current`]; the constraint's own
        /// requirement ([`PlannedCurrent::Declared`]) when none resolves.
        current: PlannedCurrent,
        /// The safe, verified `latest`, or, while a release-age window holds it, the newest
        /// eligible version the diagnostic names instead.
        target: ConcreteVersion,
    },
    /// The dependency is `Outdated` but no edit could be safely produced — callers that
    /// report per-dependency outcomes (`deps-cli update`) must surface this rather than
    /// silently dropping the dependency; the bulk lens, which only needs the writable subset,
    /// drops it instead.
    Unplannable {
        /// The dependency's declared and normalized names; rendered output uses the declared
        /// one.
        key: PackageKey,
        /// The dependency name's span in the manifest source.
        name_range: crate::position::Range,
        /// Why no edit could be planned.
        reason: UnplannableReason,
        /// What is known of the in-use version: the parsed requirement
        /// ([`PlannedCurrent::Declared`]) for [`UnplannableReason::NonLiteralSpan`],
        /// [`UnplannableReason::EntityEncodedLiteral`], [`UnplannableReason::AliasedSpecifier`] and
        /// [`UnplannableReason::SplitAcrossLines`],
        /// otherwise [`PlannedCurrent::Unresolved`].
        current: PlannedCurrent,
    },
}

/// Every [`crate::lsp_helpers::RequirementStatus::Outdated`] dependency, and every one whose
/// requirement text the ecosystem does not recognise, classified into an [`UpdateCandidate`].
///
/// `deps-cli update`'s default-mode planner consumes the whole list, so an `Unplannable`
/// dependency is reported to the operator instead of vanishing from the plan with no signal
/// (spec 068 S4).
///
/// [`PlannedUpdate::current`] is the dependency's resolved in-use version
/// (per occurrence, never the collapsed per-name map, spec 050) when `versions` carries an
/// [`crate::EcosystemId`] ([`VersionData::with_ecosystem`]) and resolution succeeds.
///
/// A dependency that never reaches `Outdated` status at all (no `version_range`, unknown to
/// the registry, no declared requirement, an empty requirement, or genuinely up to date) is
/// not a candidate and produces no entry here — reporting those would be noise, not signal
/// (most manifest dependencies are exactly this case on any given run). An unexpanded
/// placeholder ([`crate::lsp_helpers::RequirementResolution::bounded_requirement_is_placeholder`],
/// #1370) is checked and skipped the same way, independent of whatever status an ecosystem's
/// own classification logic reports for it — this is one of the four central edit-planning
/// gates that predicate consults.
///
/// A dependency with a [`ReportOnlyReason`] ([`RewriteRestriction::OneOfMultipleConstraints`],
/// [`RewriteRestriction::PeerRange`]) is reported as [`UpdateCandidate::ReportOnly`] and never planned (an unsafe, flagged or
/// unverified `latest` is [`UpdateCandidate::Unplannable`] with its own reason); a
/// [`RewriteRestriction::VersionSelector`] or [`RewriteRestriction::ReplacementPin`] one is not
/// a candidate at all.
#[must_use]
pub fn collect_update_candidates<P, F>(
    parse_result: &P,
    content: &str,
    versions: VersionData<'_>,
    freshness: crate::freshness::FreshnessSettings,
    formatter: &F,
) -> Vec<UpdateCandidate>
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    let planner = DocumentPlanner::new(parse_result, content, &versions, freshness, formatter);
    parse_result
        .own_dependencies()
        .iter()
        .filter_map(|dep| planner.plan_dependency(dep, versions))
        .collect()
}

/// The non-overlapping edits a bulk writer applies: the planned `latest` of every outdated
/// dependency, and for any non-planned `latest` under a hold with an eligible version, that
/// version, planned the same way `deps-cli update` plans it.
///
/// A dependency sharing its normalized name and name span with another one gets no substitute:
/// the two cannot be told apart, so neither is guessed.
///
/// All substitutes are guarded together, so `reparse` does not run once per held dependency
/// (#2214) or per repetition of one name (#2232).
///
/// Only updates within `scope` are kept, judged by [`PlannedUpdate::update_kind`] of the edit
/// that would be written, so the result is a subset of the [`UpdateScope::All`] one.
#[cfg(feature = "lsp-responses")]
pub(crate) fn collect_bulk_updates<P, F>(
    parse_result: &P,
    content: &str,
    versions: VersionData<'_>,
    freshness: crate::freshness::FreshnessSettings,
    formatter: &F,
    reparse: &dyn ManifestReparse,
    scope: UpdateScope,
) -> Vec<PlannedUpdate>
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    let planned = plan_bulk_updates(
        parse_result,
        content,
        versions,
        freshness,
        formatter,
        reparse,
    )
    .into_iter()
    .filter(|planned| scope.admits(planned.update_kind()))
    .collect();
    dedup_overlapping_edits(planned, "collect_update_all_edits")
}

#[cfg(all(test, feature = "lsp-responses"))]
thread_local! {
    pub(crate) static BULK_PLAN_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The updates [`collect_bulk_updates`] picks its scoped, overlap-free subset from: every
/// planned edit of the document, in dependency order.
#[cfg(feature = "lsp-responses")]
pub(crate) fn plan_bulk_updates<P, F>(
    parse_result: &P,
    content: &str,
    versions: VersionData<'_>,
    freshness: crate::freshness::FreshnessSettings,
    formatter: &F,
    reparse: &dyn ManifestReparse,
) -> Vec<PlannedUpdate>
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    #[cfg(test)]
    BULK_PLAN_PASSES.with(|passes| passes.set(passes.get() + 1));
    let planner = DocumentPlanner::new(parse_result, content, &versions, freshness, formatter);
    let deps = parse_result.own_dependencies();
    use crate::lsp_helpers::NormalizeName;

    let identity = |dep: &P::Dep| {
        (
            formatter.normalize_package_name(dep.name()),
            dep.name_range(),
        )
    };
    let mut occurrences = std::collections::HashMap::new();
    for dep in deps {
        *occurrences.entry(identity(dep)).or_insert(0_usize) += 1;
    }

    enum Slot {
        Latest(PlannedUpdate),
        Substitute,
    }

    let mut substitutes = Vec::new();
    let slots: Vec<_> = deps
        .iter()
        .filter_map(|dep| match planner.plan_dependency(dep, versions)? {
            UpdateCandidate::Planned(planned) => Some(Slot::Latest(planned)),
            UpdateCandidate::Held { .. }
            | UpdateCandidate::ReportOnly { .. }
            | UpdateCandidate::Unplannable { .. } => (occurrences.get(&identity(dep)) == Some(&1))
                .then(|| planner.plan_substitute(dep, versions))
                .flatten()
                .map(|request| {
                    substitutes.push(request);
                    Slot::Substitute
                }),
        })
        .collect();

    let mut guarded = held_fallback_updates(formatter, &substitutes, reparse, content).into_iter();
    slots
        .into_iter()
        .filter_map(|slot| match slot {
            Slot::Latest(planned) => Some(planned),
            Slot::Substitute => guarded.next().flatten(),
        })
        .collect()
}

/// One planned edit of a bulk update with what [`UpdateScope`] filtering and the user's
/// suppression need, so the number of edits any scope would write is counted without planning
/// again.
#[cfg(feature = "lsp-responses")]
#[derive(Debug, Clone)]
pub(crate) struct CountedEdit {
    pub(crate) kind: UpdateKind,
    pub(crate) hidden: bool,
    pub(crate) edit: ManifestEdit,
}

#[cfg(feature = "lsp-responses")]
impl EditSpan for CountedEdit {
    fn start(&self) -> (u32, u32) {
        self.edit.start()
    }

    fn end(&self) -> (u32, u32) {
        self.edit.end()
    }
}

/// Every edit of one bulk plan, countable per [`UpdateScope`].
#[cfg(feature = "lsp-responses")]
#[derive(Debug, Clone, Default)]
pub struct ScopeCounter {
    edits: Vec<CountedEdit>,
}

#[cfg(feature = "lsp-responses")]
impl ScopeCounter {
    pub(crate) const fn new(edits: Vec<CountedEdit>) -> Self {
        Self { edits }
    }

    /// The number of edits the bulk update of `scope` writes: scope filter, then overlap
    /// resolution, then suppression, in the order the update itself applies them.
    #[must_use]
    pub fn count(&self, scope: UpdateScope) -> usize {
        let admitted = self
            .edits
            .iter()
            .filter(|counted| scope.admits(counted.kind))
            .cloned()
            .collect();
        dedup_overlapping_edits(admitted, "count_update_all_edits")
            .iter()
            .filter(|counted| !counted.hidden)
            .count()
    }
}

/// Whether `slice` is `literal` written with XML character or entity references.
fn is_entity_encoded_literal(slice: &str, literal: &str) -> bool {
    slice.contains('&')
        && crate::xml_text::decode_references(slice)
            .is_some_and(|decoded| crate::lsp_helpers::literal_span_matches(&decoded, literal))
}

/// The inputs every dependency of one document is planned with.
struct DocumentPlanner<'a, F> {
    content: &'a str,
    line_offsets: LineOffsetTable,
    vuln_keys: Option<crate::osv::VulnKeys>,
    freshness: crate::freshness::FreshnessSettings,
    formatter: &'a F,
}

impl<'a, F: DependencyFormatter> DocumentPlanner<'a, F> {
    fn new<P: TypedParseResult<Dep = F::Dep>>(
        parse_result: &P,
        content: &'a str,
        versions: &VersionData<'_>,
        freshness: crate::freshness::FreshnessSettings,
        formatter: &'a F,
    ) -> Self {
        // Issue #1517: shared by both the LSP code lens and `deps-cli update`'s default mode
        // planner — the single gate neither can bypass.
        let vuln_keys = versions.ecosystem.map(|ecosystem| {
            crate::osv::vulnerability_keys(
                parse_result,
                versions.resolved_map(),
                versions.candidates_map(),
                formatter,
                ecosystem,
            )
        });
        Self {
            content,
            line_offsets: LineOffsetTable::new(content),
            vuln_keys,
            freshness,
            formatter,
        }
    }

    /// `dep`'s candidate against `versions`, `None` when it is neither `Outdated` nor text the
    /// ecosystem refuses to rewrite.
    fn plan_dependency(&self, dep: &F::Dep, versions: VersionData<'_>) -> Option<UpdateCandidate> {
        let formatter = self.formatter;
        let version_range = dep.version_range()?;

        let key = PackageKey::new(dep.name(), formatter);
        let declared = DeclarationView::of(&versions, &key, dep.version_requirement(), formatter);
        let versions = declared.apply(versions);
        let cached = versions.cached_for(&key)?;
        let latest = &cached.latest;

        let version_req = dep.version_requirement()?;
        if version_req.as_str().is_empty() {
            // Defense-in-depth: an empty requirement would trivially satisfy the literal-span
            // guard below (both sides normalize to "") and could anchor an edit on a
            // non-literal span.
            return None;
        }
        // #1370: central placeholder gate, checked independently of `requirement_status_for`'s
        // own classification — a placeholder is never a rewrite candidate regardless of what
        // status an ecosystem's own (possibly still-buggy) classification logic reports for it,
        // the same defense-in-depth reasoning as the other three central edit-planning gates.
        // An inline alias is also a placeholder, but an outdated one still gets a report-only row.
        if requirement_is_placeholder_for(formatter, dep, version_req.as_str())
            && dep.rewrite_restriction() != Some(RewriteRestriction::InlineAlias)
        {
            return None;
        }
        // Versions are cached by name, so another declaration of it may have filled `cached`.
        if !formatter.can_resolve_source(&dep.source()) {
            return None;
        }
        match formatter.requirement_status_against(dep, version_req, cached) {
            RequirementStatus::Outdated => {}
            // Never reported outdated (#2643), yet `update` still names it.
            RequirementStatus::Unresolved
                if RecognisedRequirement::is_refused(formatter, version_req) => {}
            RequirementStatus::Unresolved | RequirementStatus::UpToDate => return None,
        }

        // From here, `dep` is an update candidate — every remaining guard below
        // must surface as `UpdateCandidate::Unplannable`, not a silent `None`.
        let name_range = dep.name_range();
        let unplannable = |key, reason| {
            Some(UpdateCandidate::Unplannable {
                key,
                name_range,
                reason,
                current: PlannedCurrent::Unresolved,
            })
        };

        // A restriction with no report-only reason is nothing a bulk update may move: not a
        // candidate at all.
        let report_only = match dep.rewrite_restriction() {
            Some(restriction) => Some(ReportOnlyReason::of(restriction)?),
            None => None,
        };

        if !is_safe_version_string(latest.as_str()) {
            warn_rejected_value(
                "is_safe_version_string",
                "update edit plan",
                latest.as_str(),
            );
            return unplannable(key, UnplannableReason::UnsafeLatestVersion);
        }

        // Issue #1517: never plan an edit that writes a flagged/unverified `latest` into the
        // manifest — the exact live-exploitable gap this issue closes (`deps-cli update`'s
        // default mode previously wrote a known-malicious version straight into the manifest).
        // Checked before the literal-span/no-op guards below: those are about *whether* an
        // edit can be produced at all, this is about whether the edit's *target* is safe to
        // write, and the latter must never be skipped just because the former also failed.
        match crate::lsp_helpers::latest_verdict(
            versions.latest_status,
            dep,
            self.vuln_keys.as_ref(),
            &key,
            latest.as_str(),
            formatter,
        ) {
            crate::lsp_helpers::LatestVerdict::Verified
            | crate::lsp_helpers::LatestVerdict::NotApplicable => {}
            crate::lsp_helpers::LatestVerdict::Flagged { .. } => {
                return unplannable(key, UnplannableReason::LatestFlaggedByOsv);
            }
            crate::lsp_helpers::LatestVerdict::Unverified => {
                return unplannable(key, UnplannableReason::LatestUnverified);
            }
        }

        // The restriction outranks every release-age window: the row is never written either way.
        if let Some(reason) = report_only {
            // The declared constraint is what tells the rows of one package apart.
            let current = match planned_current(dep, &key, &versions, version_req, formatter) {
                PlannedCurrent::Unresolved => PlannedCurrent::Declared(version_req.clone()),
                known @ (PlannedCurrent::Resolved(_) | PlannedCurrent::Declared(_)) => known,
            };
            let target = self.reported_target(dep, &key, &versions, cached);
            return Some(UpdateCandidate::ReportOnly {
                reason,
                current,
                target,
                name_range,
                key,
            });
        }

        // Intentionally not calling `dependency_version_range_is_literal` (#919) —
        // empty-requirement semantics differ (edit: nothing to update; completion: everything
        // to offer).
        let slice = slice_for_range(self.content, &self.line_offsets, version_range);
        let literal_target = dep
            .version_literal()
            .unwrap_or_else(|| version_req.as_str());
        let span_defect = (!literal_span_matches(slice, literal_target)).then(|| {
            if is_entity_encoded_literal(slice, literal_target) {
                UnplannableReason::EntityEncodedLiteral
            } else if dep.indirect_version() == Some(crate::IndirectVersion::Alias) {
                UnplannableReason::AliasedSpecifier
            } else if version_range.start.line != version_range.end.line {
                UnplannableReason::SplitAcrossLines
            } else {
                UnplannableReason::NonLiteralSpan
            }
        });
        // Ahead of the hold: no release-age window makes such a span writable.
        if let Some(reason) = span_defect {
            return Some(UpdateCandidate::Unplannable {
                key,
                name_range,
                reason,
                current: PlannedCurrent::Declared(version_req.clone()),
            });
        }

        // Ahead of the hold too: waiting does not make the syntax writable.
        if formatter
            .recognise_requirement(version_req.as_str())
            .is_none()
        {
            return Some(UpdateCandidate::Unplannable {
                key,
                name_range,
                reason: UnplannableReason::UnrecognisedRequirement,
                current: PlannedCurrent::Declared(version_req.clone()),
            });
        }

        // A held `latest` is reported, never written.
        if let Some(hold) = latest_hold(dep, &key, &versions, self.freshness) {
            return Some(UpdateCandidate::Held {
                current: planned_current(dep, &key, &versions, version_req, formatter),
                target: latest.clone(),
                name_range,
                hold,
                key,
            });
        }

        if formatter.target_lacks_called_path(dep, latest) {
            return Some(UpdateCandidate::ReportOnly {
                reason: ReportOnlyReason::CalledPathMissing,
                current: match planned_current(dep, &key, &versions, version_req, formatter) {
                    PlannedCurrent::Unresolved => PlannedCurrent::Declared(version_req.clone()),
                    known @ (PlannedCurrent::Resolved(_) | PlannedCurrent::Declared(_)) => known,
                },
                target: latest.clone(),
                name_range,
                key,
            });
        }

        // Unreachable after the two gates above; fails closed rather than unwrapping.
        let new_text = replacement_text(formatter, dep, latest, version_req.as_str())?;
        if strip_whitespace(&new_text) == strip_whitespace(literal_target) {
            return unplannable(key, UnplannableReason::NoOpRewrite);
        }

        let current = planned_current(dep, &key, &versions, version_req, formatter);

        Some(UpdateCandidate::Planned(PlannedUpdate {
            key,
            name_range,
            current,
            target: latest.clone(),
            edit: ManifestEdit {
                range: version_range,
                new_text,
            },
        }))
    }

    /// The version a never-written row names: `latest`, unless a release-age window holds it
    /// and the diagnostic names an eligible version instead.
    fn reported_target(
        &self,
        dep: &F::Dep,
        key: &PackageKey,
        versions: &VersionData<'_>,
        cached: &PackageVersions,
    ) -> ConcreteVersion {
        use crate::lsp_helpers::{CooldownDisposition, HeldOutcome, judge_held_latest};

        let newest = match disposition_of(dep, key, versions, self.freshness) {
            Some(
                CooldownDisposition::Blocked { newest, .. }
                | CooldownDisposition::NativeHeld { newest, .. },
            ) => newest,
            Some(CooldownDisposition::NotEvaluated | CooldownDisposition::Cleared) | None => {
                return cached.latest.clone();
            }
        };
        match judge_held_latest(
            dep,
            key,
            versions,
            self.formatter,
            self.vuln_keys.as_ref(),
            cached,
            newest,
        ) {
            HeldOutcome::Name { version, .. } => version.clone(),
            HeldOutcome::Silent | HeldOutcome::ReportLatest => cached.latest.clone(),
        }
    }

    /// The update writing `dep`'s newest eligible version while its `latest` is not written,
    /// not yet guarded.
    #[cfg(feature = "lsp-responses")]
    fn plan_substitute<'s>(
        &self,
        dep: &'s F::Dep,
        versions: VersionData<'s>,
    ) -> Option<HeldFallbackRequest<'s>>
    where
        'a: 's,
    {
        use crate::lsp_helpers::{BoundDependency, CooldownDisposition};

        let key = PackageKey::new(dep.name(), self.formatter);
        let package = versions.cached_for(&key)?;
        let declared =
            DeclarationView::of(&versions, &key, dep.version_requirement(), self.formatter);
        let read = declared.apply(versions);
        let eligible = match disposition_of(dep, &key, &read, self.freshness)? {
            CooldownDisposition::Blocked { newest, .. }
            | CooldownDisposition::NativeHeld { newest, .. } => newest.candidate()?,
            CooldownDisposition::NotEvaluated | CooldownDisposition::Cleared => return None,
        };
        let view = crate::CachedVersionsMap::from([(
            key.normalized().clone(),
            read.cached_for(&key)?.to_fallback(eligible),
        )]);
        let fallback = self.plan_dependency(dep, read.for_fallback(&view));
        HeldFallbackRequest::new(
            fallback.as_ref(),
            eligible,
            &BoundDependency::new(self.formatter, dep),
            &package.available,
        )
    }
}

/// The planned update in `fallback`, only if it writes exactly `eligible`.
fn planned_for<'a>(
    fallback: Option<&'a UpdateCandidate>,
    eligible: &CooldownFallback,
) -> Option<&'a PlannedUpdate> {
    match fallback? {
        UpdateCandidate::Planned(planned) if planned.target == eligible.version => Some(planned),
        UpdateCandidate::Planned(_)
        | UpdateCandidate::Held { .. }
        | UpdateCandidate::ReportOnly { .. }
        | UpdateCandidate::Unplannable { .. } => None,
    }
}

/// One held dependency's substitute update, pre-rendered for the fallback guard.
///
/// Built by [`HeldFallbackRequest::new`] while the dependency's [`FormattedDependency`] is
/// bound, so [`held_fallback_updates`] can verify many of them against one edited copy of the
/// document (#2231).
///
/// # Examples
///
/// ```
/// use deps_core::PublishTime;
/// use deps_core::edit::HeldFallbackRequest;
/// use deps_core::lsp_helpers::{BoundDependency, CooldownFallback};
/// use deps_core::test_util::{StubDependency, StubFormatter};
///
/// let formatter = StubFormatter::DEFAULT;
/// let dep = StubDependency::new("serde");
/// let eligible = CooldownFallback::new("1.1.0".into(), PublishTime::from_unix_secs(1_000));
///
/// // Nothing was planned for the substitute, so there is nothing to guard.
/// let request =
///     HeldFallbackRequest::new(None, &eligible, &BoundDependency::new(&formatter, &dep), &[]);
/// assert!(request.is_none());
/// ```
pub struct HeldFallbackRequest<'a> {
    dep: &'a dyn Dependency,
    planned: PlannedUpdate,
    floor_safe: Option<ManifestEdit>,
    available: &'a [ConcreteVersion],
}

impl<'a> HeldFallbackRequest<'a> {
    /// The request guarding `fallback`, the candidate planned against the substitute view.
    ///
    /// `None` when `fallback` is not [`UpdateCandidate::Planned`] for exactly `eligible`: there
    /// is then nothing to guard. `available` is every version the registry lists for the
    /// package.
    #[must_use]
    pub fn new<'b: 'a>(
        fallback: Option<&UpdateCandidate>,
        eligible: &CooldownFallback,
        bound: &dyn FormattedDependency<'b>,
        available: &'a [ConcreteVersion],
    ) -> Option<Self> {
        let planned = planned_for(fallback, eligible)?.clone();
        let floor_safe = floor_safe_candidate(bound, &planned.edit, &planned.target);
        Some(Self {
            dep: bound.dependency(),
            planned,
            floor_safe,
            available,
        })
    }

    fn request(&self) -> FallbackRequest<'_> {
        FallbackRequest {
            dep: self.dep,
            candidate: self.floor_safe.clone(),
            target: &self.planned.target,
            available: self.available,
            package_key: &self.planned.key,
        }
    }
}

/// The writes of many held dependencies' substitutes against one document, in order.
///
/// Element `i` is the write of `requests[i]` alone, but the substitutes
/// share one verification and the exact-pin retries another: at most two runs of `reparse`,
/// plus the splits that isolate an edit spoiling its group, and none for an empty `requests`.
/// A returned edit reparses to a requirement admitting the target and excluding every newer
/// entry of the request's `available`.
///
/// Every request must come from the dependencies of the document `content` was parsed into,
/// and `formatter` must be that document's own formatter.
///
/// # Examples
///
/// ```
/// use deps_core::edit::held_fallback_updates;
/// use deps_core::test_util::StubFormatter;
///
/// // No held dependency, so no reparse and no write.
/// let writes = held_fallback_updates(&StubFormatter::DEFAULT, &[], &|_: &str| None, "");
/// assert!(writes.is_empty());
/// ```
#[must_use]
pub fn held_fallback_updates(
    formatter: &dyn EcosystemFormatter,
    requests: &[HeldFallbackRequest<'_>],
    reparse: &dyn ManifestReparse,
    content: &str,
) -> Vec<Option<PlannedUpdate>> {
    let guard_requests: Vec<FallbackRequest<'_>> =
        requests.iter().map(HeldFallbackRequest::request).collect();
    writable_fallback_edits(formatter, reparse, content, &guard_requests)
        .into_iter()
        .zip(requests)
        .map(|(edit, request)| {
            edit.map(|edit| PlannedUpdate {
                edit,
                ..request.planned.clone()
            })
        })
        .collect()
}

/// `candidate` re-rendered so its requirement keeps the floor at the fallback `target`
/// (a bare partial such as `5` must not become `6`, which admits older `6.x`); `None` for an
/// unexpanded placeholder.
fn floor_safe_candidate(
    dep: &dyn FormattedDependency<'_>,
    candidate: &ManifestEdit,
    target: &ConcreteVersion,
) -> Option<ManifestEdit> {
    let current = dep.dependency().version_requirement()?;
    let new_text = dep.floor_safe_replacement_text(target, current.as_str())?;
    Some(ManifestEdit {
        range: candidate.range,
        new_text,
    })
}

/// The edit to write for a cooldown/OSV fallback `target`, or `None` when the fail-closed
/// guard rejects every rendering of it.
///
/// The operator-preserving `candidate` goes through
/// [`fallback_edit_excludes_newer`](crate::lsp_helpers::fallback_edit_excludes_newer) first.
/// Only an `EditedAdmitsNewer` rejection (a caret range that would admit the withheld newer
/// version) triggers one retry with the ecosystem's exact-pin rendering
/// (`PackageRendering::format_version_exact_pin`), re-validated by the same guard (#1892).
///
/// A returned edit, once reparsed, admits `target` and excludes every newer entry of
/// `available`; a document that cannot be reparsed yields `None`.
///
/// # Examples
///
/// ```
/// use deps_core::edit::{ManifestEdit, writable_fallback_edit};
/// use deps_core::lsp_helpers::{BoundDependency, PackageNaming};
/// use deps_core::position::Range;
/// use deps_core::test_util::{StubDependency, StubFormatter};
/// use deps_core::{PackageKey, PackageName};
///
/// let formatter = StubFormatter::DEFAULT;
/// let dep = StubDependency::new("serde");
/// let candidate = ManifestEdit {
///     range: Range::default(),
///     new_text: "1.1.0".to_string(),
/// };
///
/// // A document that cannot be reparsed is never written.
/// let edit = writable_fallback_edit(
///     &|_: &str| None,
///     "",
///     &BoundDependency::new(&formatter, &dep),
///     &candidate,
///     &"1.1.0".into(),
///     &[],
///     &PackageKey::new(&PackageName::new("serde"), &formatter),
/// );
/// assert!(edit.is_none());
/// ```
#[must_use]
pub fn writable_fallback_edit(
    reparse: &dyn ManifestReparse,
    content: &str,
    bound: &dyn FormattedDependency<'_>,
    candidate: &ManifestEdit,
    target: &ConcreteVersion,
    available: &[ConcreteVersion],
    package_key: &PackageKey,
) -> Option<ManifestEdit> {
    let request = FallbackRequest {
        dep: bound.dependency(),
        candidate: floor_safe_candidate(bound, candidate, target),
        target,
        available,
        package_key,
    };
    writable_fallback_edits(bound.formatter(), reparse, content, &[request])
        .pop()
        .flatten()
}

/// One edit awaiting the fallback guard, its first rendering already floor-safe.
struct FallbackRequest<'a> {
    dep: &'a dyn Dependency,
    candidate: Option<ManifestEdit>,
    target: &'a ConcreteVersion,
    available: &'a [ConcreteVersion],
    package_key: &'a PackageKey,
}

/// The one implementation of the fallback guard: [`writable_fallback_edit`],
/// [`held_fallback_updates`] and the bulk planner all end here. `requests` come from one
/// document, which `formatter` renders.
///
/// The first renderings share a verification, as do the exact-pin retries.
fn writable_fallback_edits(
    formatter: &dyn EcosystemFormatter,
    reparse: &dyn ManifestReparse,
    content: &str,
    requests: &[FallbackRequest<'_>],
) -> Vec<Option<ManifestEdit>> {
    let candidates: Vec<Option<ManifestEdit>> = requests
        .iter()
        .map(|request| request.candidate.clone())
        .collect();
    let verdicts = guard_edits(formatter, reparse, content, requests, &candidates);

    let mut written = vec![None; requests.len()];
    let mut retries: Vec<Option<ManifestEdit>> = vec![None; requests.len()];
    for (((request, candidate), verdict), (write, retry)) in requests
        .iter()
        .zip(candidates)
        .zip(verdicts)
        .zip(written.iter_mut().zip(retries.iter_mut()))
    {
        let (Some(candidate), Some(verdict)) = (candidate, verdict) else {
            continue;
        };
        let reason = match verdict {
            FallbackEditVerdict::Writable => {
                *write = Some(candidate);
                continue;
            }
            FallbackEditVerdict::Rejected(reason) => reason,
        };
        tracing::debug!(
            package = ?request.package_key.normalized(),
            fallback = %request.target,
            ?reason,
            "fallback edit rejected by fallback_edit_excludes_newer"
        );
        if reason != FallbackEditRejection::EditedAdmitsNewer {
            continue;
        }
        *retry = request
            .dep
            .version_requirement()
            .and_then(|current| formatter.recognise_requirement(current.as_str()))
            .and_then(|current| {
                formatter.format_version_exact_pin_replacing(request.target, current)
            })
            .filter(|text| *text != candidate.new_text)
            .map(|new_text| ManifestEdit {
                range: candidate.range,
                new_text,
            });
    }

    let verdicts = guard_edits(formatter, reparse, content, requests, &retries);
    for ((write, retry), verdict) in written.iter_mut().zip(retries).zip(verdicts) {
        if verdict == Some(FallbackEditVerdict::Writable) {
            *write = retry;
        }
    }
    written
}

/// The guard's verdict on each present edit, aligned with `requests`.
fn guard_edits(
    formatter: &dyn EcosystemFormatter,
    reparse: &dyn ManifestReparse,
    content: &str,
    requests: &[FallbackRequest<'_>],
    edits: &[Option<ManifestEdit>],
) -> Vec<Option<FallbackEditVerdict>> {
    let mut verdicts = vec![None; requests.len()];
    let mut guarded = Vec::new();
    let mut slots = Vec::new();
    for ((request, edit), slot) in requests.iter().zip(edits).zip(verdicts.iter_mut()) {
        let Some(edit) = edit else {
            continue;
        };
        match GuardCandidate::new(
            formatter,
            request.dep,
            edit.clone(),
            request.target,
            request.available,
        ) {
            Ok(candidate) => {
                guarded.push(candidate);
                slots.push(slot);
            }
            Err(reason) => *slot = Some(FallbackEditVerdict::Rejected(reason)),
        }
    }
    for (slot, verdict) in slots
        .into_iter()
        .zip(verify_candidates(formatter, reparse, content, &guarded))
    {
        *slot = Some(verdict);
    }
    verdicts
}

/// Which release-age window holds `dep`'s registry `latest`, if any.
fn latest_hold(
    dep: &dyn Dependency,
    key: &PackageKey,
    versions: &VersionData<'_>,
    freshness: crate::freshness::FreshnessSettings,
) -> Option<CooldownHold> {
    use crate::lsp_helpers::CooldownDisposition;

    match disposition_of(dep, key, versions, freshness)? {
        CooldownDisposition::Blocked { .. } => Some(CooldownHold::Freshness),
        CooldownDisposition::NativeHeld { .. } => Some(CooldownHold::Native),
        CooldownDisposition::NotEvaluated | CooldownDisposition::Cleared => None,
    }
}

/// The release-age verdict of `dep`'s registry `latest` under every window in effect.
fn disposition_of<'a>(
    dep: &'a dyn Dependency,
    key: &PackageKey,
    versions: &VersionData<'a>,
    freshness: crate::freshness::FreshnessSettings,
) -> Option<crate::lsp_helpers::CooldownDisposition<'a>> {
    let cached = versions.cached_for(key)?;
    let gate = crate::native_cooldown::NativeGate::for_dependency(dep, key, versions);
    Some(crate::lsp_helpers::cooldown_disposition(
        cached,
        key.normalized(),
        freshness,
        versions.gossip_prefetch,
        gate.as_ref(),
        versions.now,
    ))
}

/// The in-use version an update of `dep` starts from, per occurrence and never the collapsed
/// per-name map (spec 050): a renamed or aliased dependency classifies against its own pin.
fn planned_current<F: DependencyFormatter>(
    dep: &F::Dep,
    key: &PackageKey,
    versions: &VersionData<'_>,
    version_req: &VersionReq,
    formatter: &F,
) -> PlannedCurrent {
    let resolved = versions.ecosystem.and_then(|ecosystem| {
        resolve_in_use_version(
            dep,
            key,
            versions.resolved_map(),
            versions.candidates_map(),
            formatter,
            ecosystem,
        )
    });
    match resolved {
        Some(version) => PlannedCurrent::Resolved(version),
        None if versions.ecosystem.is_some_and(|ecosystem| {
            crate::lsp_helpers::concrete_pin_version(version_req.as_str(), ecosystem).is_some()
        }) =>
        {
            PlannedCurrent::Declared(version_req.clone())
        }
        None => PlannedCurrent::Unresolved,
    }
}

/// Why [`plan_vulnerability_fix`] could not produce a [`PlannedUpdate`] for a dependency
/// already known to be [`crate::osv::ScanOutcome::Vulnerable`].
///
/// Mirrors [`UnplannableReason`]'s role for the default-mode planner (spec 068's typed-skip
/// convention) — before this type existed, every one of these causes collapsed into a
/// single `None`, forcing `deps-cli update --security-only`'s
/// `classify_vulnerable_dependency` to re-run [`resolve_recommended_fix`]'s and
/// `fix_target_is_verified`'s own chain itself just to tell `NoVerifiedFix` apart from
/// `RequiresLockfileUpdate` (#1350).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VulnFixSkip {
    /// No advisory on `dv` has a claimable fix — [`crate::osv::DependencyVulnerabilities::recommended_fix`]
    /// returned `None`.
    NoRecommendedFix,
    /// The recommended fix's version, converted to this ecosystem's native namespace, failed
    /// [`is_safe_version_string`].
    UnsafeVersion,
    /// The internal fix-target verification gate could not confirm the fix target F against
    /// OSV — F was never live-checked, or the live check found F still vulnerable to an
    /// advisory this recommendation claims to resolve. Also reported when a commit pin's
    /// rewrite to F cannot be confirmed because its tag list is missing, cold, empty or
    /// truncated ([`crate::lsp_helpers::CommitRewrite::IndexUnavailable`]).
    UnverifiedTarget,
    /// A commit (SHA) pin cannot be rewritten to the fix target because a complete tag list
    /// proves no release tag names that version
    /// ([`crate::lsp_helpers::CommitRewrite::NoReleaseTag`], #1779). The requirement does not
    /// already admit the fix, so this is never a lockfile-only update.
    NoReleaseTagForFix,
    /// The called file or directory is proven absent at the fix target
    /// ([`DependencyFormatter::target_lacks_called_path`]), so the rewrite is withheld.
    CalledPathMissing,
    /// The dependency's declared requirement, left unedited, already resolves forward to the
    /// fix target under this ecosystem's own resolution rules — nothing to rewrite (#1344).
    RequirementAlreadyResolves,
    /// The formatter's rewrite would be textually identical to the declared literal — no edit
    /// to make.
    NoOpRewrite,
    /// `current` is an unexpanded placeholder/interpolation
    /// ([`crate::lsp_helpers::RequirementResolution::bounded_requirement_is_placeholder`]) — there is
    /// no concrete version text to replace, so the requirement is never rewritten regardless
    /// of what any other resolution predicate or the formatter's own rewrite logic would do
    /// with it (#1370).
    UnresolvedPlaceholder,
    /// `current`, the dependency's requirement, or its version literal exceeds
    /// [`crate::lsp_helpers::MAX_REQUIREMENT_LEN`] — unmodellable text is never rewritten,
    /// fail-closed and distinct from a placeholder so a caller can report the size cause.
    OversizedRequirement,
    /// The fix would rewrite one of several constraints of a package
    /// ([`RewriteRestriction::OneOfMultipleConstraints`]), so a bulk writer reports it instead of
    /// applying it. [`plan_verified_fix`] and [`plan_vulnerability_fix`] never return this: a
    /// per-position code action may still apply the fix.
    MultipleConstraints,
    /// The declared version is a [`RewriteRestriction::VersionSelector`], not the version in
    /// use (a go.mod `exclude` or `replace` selects or overrides it), so no writer rewrites it.
    VersionSelector,
    /// The declared version is a [`RewriteRestriction::ReplacementPin`], which a bulk writer
    /// never moves.
    ReplacementPin,
    /// The declared version is a [`RewriteRestriction::WorkspaceReplacement`]: a `go.work`
    /// `replace` pins it, so neither a rewrite of the declaration nor a lock file update
    /// changes the version in use (#2528).
    WorkspaceReplacement,
    /// The declaration is a [`RewriteRestriction::PeerRange`]: a bulk writer reports it instead
    /// of narrowing the host versions the library supports. [`plan_verified_fix`] and
    /// [`plan_vulnerability_fix`] never return this: a per-position code action may still
    /// apply the fix.
    PeerRange,
    /// The declaration is a [`RewriteRestriction::HashPinned`]: no writer can compute the new
    /// hashes.
    HashPinned,
    /// The declaration is a [`RewriteRestriction::InlineAlias`], which no writer rewrites.
    InlineAlias,
    /// A rewrite is needed, but the version is not written at this declaration
    /// ([`RewriteRestriction::VersionElsewhere`]), so no writer touches it.
    VersionElsewhere,
    /// The version is set by central package management
    /// ([`RewriteRestriction::CentralVersion`]), so it is edited in the central file.
    CentralVersion,
    /// The declared requirement is in a syntax the ecosystem does not recognise (#2506), so it
    /// is never rewritten. Reported after every other reason.
    UnrecognisedRequirement,
}

/// Per-dependency inputs [`resolve_recommended_fix`] consults beyond the advisories
/// themselves: the dependency's entry in the shared [`crate::osv::LatestStatusMap`] and a
/// snapshot of its registry version data.
///
/// Bundled so adding a further input does not ripple through every fix-planning call site
/// again (#1832). `Default` is "no extra context" — the pre-#1832 behaviour.
///
/// # Examples
///
/// ```
/// use deps_core::edit::FixTargetContext;
///
/// let ctx = FixTargetContext::default();
/// assert!(ctx.latest().is_none());
/// assert!(ctx.registry().is_none());
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct FixTargetContext<'a> {
    latest: Option<&'a crate::osv::UpgradeStatus>,
    registry: Option<&'a PackageVersions>,
    declared: Option<&'a VersionReq>,
}

impl<'a> FixTargetContext<'a> {
    /// Context carrying only this dependency's `latest` upgrade status (issue #1517).
    #[must_use]
    pub const fn new(latest: Option<&'a crate::osv::UpgradeStatus>) -> Self {
        Self {
            latest,
            registry: None,
            declared: None,
        }
    }

    /// Attaches the requirement the dependency declares, which decides which build of a
    /// version the fix keeps (#2657, [`OsvNaming::preferred_fix_build`]).
    ///
    /// Every caller planning or verifying a fix for one dependency must pass the same value,
    /// or they disagree on the target.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::VersionReq;
    /// use deps_core::edit::FixTargetContext;
    ///
    /// let declared = VersionReq::new("32.0.0-android");
    /// let ctx = FixTargetContext::default().with_declared(Some(&declared));
    /// assert_eq!(ctx.declared(), Some(&declared));
    /// ```
    ///
    /// [`OsvNaming::preferred_fix_build`]: crate::lsp_helpers::OsvNaming::preferred_fix_build
    #[must_use]
    pub const fn with_declared(mut self, declared: Option<&'a VersionReq>) -> Self {
        self.declared = declared;
        self
    }

    /// The requirement the dependency declares, when known.
    #[must_use]
    pub const fn declared(&self) -> Option<&'a VersionReq> {
        self.declared
    }

    /// Attaches the dependency's registry version data, used to steer past a deprecated
    /// fix target (#1832) and to pick among the builds of a version.
    #[must_use]
    pub const fn with_registry(mut self, registry: Option<&'a PackageVersions>) -> Self {
        self.registry = registry;
        self
    }

    /// This dependency's entry in the shared [`crate::osv::LatestStatusMap`].
    #[must_use]
    pub const fn latest(&self) -> Option<&'a crate::osv::UpgradeStatus> {
        self.latest
    }

    /// This dependency's registry version data, when known.
    #[must_use]
    pub const fn registry(&self) -> Option<&'a PackageVersions> {
        self.registry
    }
}

/// Resolves and validates the OSV-recommended fix for `dv`.
///
/// The common prefix every vulnerability-fix caller needs before it can decide what to do
/// next: is there a fix, and is its version string safe to act on. Shared by
/// [`plan_vulnerability_fix`] and `deps-engine`'s phase-B fix-target verification
/// (`classify::osv::resolve_fix_target`), which independently ran the same two steps before
/// this was extracted (#1350).
///
/// # Errors
///
/// Returns [`VulnFixSkip::NoRecommendedFix`] when `dv.recommended_fix(latest)` is `None`, or
/// [`VulnFixSkip::UnsafeVersion`] when the fix's version fails [`is_safe_version_string`].
///
/// # Arguments
///
/// * `ctx` - Its [`FixTargetContext::latest`] (issue #1517) is forwarded verbatim to
///   [`crate::osv::DependencyVulnerabilities::recommended_fix`] — see that method's doc for its
///   effect.
///
/// # Examples
///
/// ```
/// use deps_core::edit::{FixTargetContext, VulnFixSkip, resolve_recommended_fix};
/// use deps_core::lsp_helpers::{
///     DiagnosticMessages, DiagnosticPolicy, OsvNaming, PackageNaming, PackageRendering,
///     RequirementResolution, SourcePolicy,
/// };
/// use deps_core::osv::{Advisory, Capped, DependencyVulnerabilities, VulnSeverity};
/// use deps_core::{ConcreteVersion, PackageName};
/// use std::sync::Arc;
///
/// struct MockFormatter;
/// impl PackageNaming for MockFormatter {}
/// impl PackageRendering for MockFormatter {
///     fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
///         version.to_string()
///     }
///     fn package_url(&self, name: &PackageName) -> String {
///         format!("https://example.com/{}", name.as_str())
///     }
/// }
/// impl RequirementResolution for MockFormatter {}
/// impl DiagnosticMessages for MockFormatter {}
/// impl DiagnosticPolicy for MockFormatter {}
/// impl SourcePolicy for MockFormatter {}
/// impl OsvNaming for MockFormatter {}
///
/// let dv = DependencyVulnerabilities::new(Capped::new(Vec::<Arc<Advisory>>::new(), 0));
/// assert_eq!(
///     resolve_recommended_fix(&dv, FixTargetContext::default(), &MockFormatter),
///     Err(VulnFixSkip::NoRecommendedFix)
/// );
/// ```
pub fn resolve_recommended_fix(
    dv: &crate::osv::DependencyVulnerabilities,
    ctx: FixTargetContext<'_>,
    formatter: &dyn EcosystemFormatter,
) -> Result<(crate::osv::FixRecommendation, String), VulnFixSkip> {
    let mut fix = dv
        .recommended_fix(ctx.latest())
        .ok_or(VulnFixSkip::NoRecommendedFix)?;
    let mut version_native = formatter.osv_version_to_native(&fix.version).into_string();
    if let Some(registry) = ctx.registry() {
        let now = crate::PublishTime::now();
        let undeprecated = steer_past_deprecated(&version_native, registry, now);
        let target = undeprecated.map_or(version_native.as_str(), ConcreteVersion::as_str);
        let candidates = FixCandidates::new(registry, now);
        let steered = formatter
            .preferred_fix_build(target, ctx.declared(), &candidates)
            .or(undeprecated);
        if let Some(steered) = steered {
            fix.version = formatter.osv_version(steered);
            steered.as_str().clone_into(&mut version_native);
        }
    }
    if !is_safe_version_string(&version_native) {
        warn_rejected_value(
            "is_safe_version_string",
            "vulnerability fix plan",
            &version_native,
        );
        return Err(VulnFixSkip::UnsafeVersion);
    }
    Ok((fix, version_native))
}

/// Whether `version` is a bare `MAJOR.MINOR.PATCH` release (optionally `v`-prefixed) with no
/// pre-release, build suffix or extra segment.
fn is_plain_release(version: &str) -> bool {
    let digits = version.strip_prefix(['v', 'V']).unwrap_or(version);
    let mut segments = digits.split('.');
    let numeric = |segment: Option<&str>| {
        segment.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    };
    numeric(segments.next())
        && numeric(segments.next())
        && numeric(segments.next())
        && segments.next().is_none()
}

/// The compatibility line of `version`: its major, plus the minor for a `0.x` release, where
/// every minor may break.
fn compatibility_line(version: &str) -> Option<(u64, Option<u64>)> {
    let digits = version.strip_prefix(['v', 'V']).unwrap_or(version);
    let mut numbers = digits
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()?
        .split('.')
        .map(str::parse::<u64>);
    let major = numbers.next()?.ok()?;
    if major != 0 {
        return Some((major, None));
    }
    Some((0, Some(numbers.next()?.ok()?)))
}

/// The releases of one package that a fix may be moved to instead of the advisory's version.
///
/// A release qualifies when the registry flags it in no way, GOSSIP did not exclude it, it has
/// left the default release cooldown, its publish time is not lost, and it is no newer than the
/// registry `latest`.
///
/// # Examples
///
/// ```
/// use deps_core::ConcreteVersion;
/// use deps_core::edit::FixCandidates;
///
/// fn android_build<'v>(
///     candidates: &FixCandidates<'v>,
///     target: &str,
/// ) -> Option<&'v ConcreteVersion> {
///     candidates
///         .on_line_of(target)
///         .find(|version| version.as_str().ends_with("-android"))
/// }
/// ```
pub struct FixCandidates<'v> {
    registry: &'v PackageVersions,
    flagged: std::collections::HashSet<&'v str>,
    now: crate::PublishTime,
}

impl<'v> FixCandidates<'v> {
    fn new(registry: &'v PackageVersions, now: crate::PublishTime) -> Self {
        Self {
            registry,
            flagged: registry
                .yanked
                .iter()
                .map(|(version, _)| version.as_str())
                .collect(),
            now,
        }
    }

    /// The registry `latest`.
    #[must_use]
    pub const fn latest(&self) -> &'v ConcreteVersion {
        &self.registry.latest
    }

    /// The qualifying releases on the compatibility line of `target`: its major, plus the minor
    /// for a `0.x` release. Empty when `target` has no readable line.
    pub fn on_line_of(&self, target: &str) -> impl Iterator<Item = &'v ConcreteVersion> + '_ {
        self.on_line_of_by_base(target, |version| version)
    }

    /// Like [`on_line_of`](Self::on_line_of), but a release is bounded by the registry `latest`
    /// on their bases, as `base` reads them.
    ///
    /// It serves ecosystems that publish one version in several builds: the builds of the
    /// `latest` base qualify, whichever of them the registry names. `base` must return the part
    /// of its input that orders releases, so that it never widens a version.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::ConcreteVersion;
    /// use deps_core::edit::FixCandidates;
    ///
    /// fn jre_build<'v>(
    ///     candidates: &FixCandidates<'v>,
    ///     target: &str,
    /// ) -> Option<&'v ConcreteVersion> {
    ///     candidates
    ///         .on_line_of_by_base(target, |version| {
    ///             version.split_once('-').map_or(version, |(base, _)| base)
    ///         })
    ///         .find(|version| version.as_str().ends_with("-jre"))
    /// }
    /// ```
    pub fn on_line_of_by_base(
        &self,
        target: &str,
        base: fn(&str) -> &str,
    ) -> impl Iterator<Item = &'v ConcreteVersion> + '_ {
        let line = compatibility_line(target);
        self.registry.available.iter().filter(move |candidate| {
            line.is_some()
                && compatibility_line(candidate.as_str()) == line
                && self.qualifies(candidate, base)
        })
    }

    fn qualifies(&self, candidate: &ConcreteVersion, base: fn(&str) -> &str) -> bool {
        let version = candidate.as_str();
        // A lost publish time cannot prove a release is old enough, so it counts as in cooldown.
        let in_cooldown = self.registry.missing_publish_time_of(candidate).is_some()
            || self
                .registry
                .published_at_of(candidate)
                .is_some_and(|published_at| {
                    crate::CooldownWindow::DEFAULT.contains(published_at.age_secs_from(self.now))
                });
        crate::osv::compare_version_strings(base(version), base(self.registry.latest.as_str()))
            .is_le()
            && !self.flagged.contains(version)
            && self.registry.gossip_excluded_version.as_ref() != Some(candidate)
            && !in_cooldown
    }
}

/// The smallest registry version above a deprecated fix target that is still a fresh,
/// installable release on the target's own compatibility line, or `None` when the target
/// should stay as it is (#1832).
///
/// A target the registry flags only as [`RemovalStatus::AdvisoryDeprecated`] is installable
/// but a bad release to recommend (npm's `lodash@4.18.0`). The steer applies only then: a
/// healthy target is kept, and a yanked one falls to the caller's existing drop path. The
/// replacement is the minimum version strictly greater than the target that carries no
/// registry flag, is a plain `MAJOR.MINOR.PATCH` release (unless the target itself has a
/// suffix), shares the target's major (major and minor for `0.x`) and is no newer than the
/// registry `latest`. It is never a version GOSSIP excluded, nor one still inside the default
/// release cooldown or whose publish time was lost.
fn steer_past_deprecated<'v>(
    target_native: &str,
    registry: &'v PackageVersions,
    now: crate::PublishTime,
) -> Option<&'v ConcreteVersion> {
    let target_deprecated = registry.yanked.iter().any(|(version, status)| {
        version.as_str() == target_native && *status == RemovalStatus::AdvisoryDeprecated
    });
    if !target_deprecated {
        return None;
    }
    let target_is_plain = is_plain_release(target_native);
    let cmp = crate::osv::compare_version_strings;
    FixCandidates::new(registry, now)
        .on_line_of(target_native)
        .filter(|candidate| {
            let version = candidate.as_str();
            cmp(version, target_native).is_gt() && (!target_is_plain || is_plain_release(version))
        })
        .min_by(|a, b| cmp(a.as_str(), b.as_str()))
}

/// Whether `dv.fix_target_status` clears `fix`'s target version as an honest, presentable fix
/// (#462 FR-003) — verbatim move of `lsp_helpers::code_actions`'s private helper of the same
/// name and doc.
///
/// `CandidateClean { version: F }` always clears it. A `CandidateVulnerable { version: F,
/// advisory_ids }` result can also clear it — F may legitimately still be affected by
/// advisories `recommended_fix()` never claimed to resolve in the first place — but is
/// suppressed the moment `advisory_ids` names either a *claimed* advisory or one this
/// dependency's own `advisories` never recorded at all. Any other state means F was never
/// actually verified, so it is rejected too. `known_ids` is built from `dv.advisories`, the
/// fix-computation set capped at [`crate::osv::MAX_ADVISORY_RECORDS`] — not the smaller,
/// render-only [`crate::osv::DependencyVulnerabilities::advisories_for_display`] — so this gate
/// sees the same advisory set `recommended_fix()` itself claimed against (#1422).
///
/// `pub(crate)`: `deps-cli update --security-only` (#1329) used to call this directly to
/// distinguish "no verified fix target" from [`plan_vulnerability_fix`]'s other `None` cause,
/// but now matches on [`VulnFixSkip`] directly (#1350), so this no longer needs to be `pub`.
#[must_use]
pub(crate) fn fix_target_is_verified(
    dv: &crate::osv::DependencyVulnerabilities,
    fix: &crate::osv::FixRecommendation,
    version_native: &str,
) -> bool {
    use crate::osv::UpgradeStatus;
    use std::collections::HashSet;

    match &dv.fix_target_status {
        UpgradeStatus::CandidateClean { version } => version == version_native,
        UpgradeStatus::CandidateVulnerable {
            version,
            advisory_ids,
            ..
        } => {
            if version != version_native || !advisory_ids.is_complete() {
                return false;
            }
            let known_ids: HashSet<&crate::osv::OsvId> =
                dv.advisories.items().iter().map(|a| a.id()).collect();
            advisory_ids
                .items()
                .iter()
                .all(|id| known_ids.contains(id) && !fix.advisory_ids.contains(id))
        }
        UpgradeStatus::NotChecked
        | UpgradeStatus::CandidateUnverified { .. }
        | UpgradeStatus::StructurallyUnchecked(_) => false,
    }
}

/// [`resolve_recommended_fix`] plus the internal `fix_target_is_verified` gate — resolves the
/// OSV-recommended fix for `dv` AND confirms its target version's own OSV status.
///
/// Callers that need to know "is there a *usable* fix" (not just "is there *a* fix") call
/// this instead of [`resolve_recommended_fix`] alone — see [`plan_vulnerability_fix`] and
/// `deps-cli`'s `classify_vulnerable_dependency` (#1350 S1 regression fix: that caller must
/// run this check *before* any other requirement/range/yanked-status decision, exactly as it
/// did when it held its own copy of the `fix_target_is_verified` call, or an unverified fix
/// target gets misreported as `RequiresLockfileUpdate`/`Unfixable(Yanked)` instead of
/// `Unfixable(NoVerifiedFix)`).
///
/// `deps-engine`'s phase-B fix-target verification (`classify::osv::resolve_fix_target`) is
/// the producer of `dv.fix_target_status` in the first place, so it calls
/// [`resolve_recommended_fix`] directly instead of this function — gating on a status it has
/// not computed yet would be circular.
///
/// # Errors
///
/// Returns anything [`resolve_recommended_fix`] can return, plus
/// [`VulnFixSkip::UnverifiedTarget`] when the internal `fix_target_is_verified` gate rejects
/// the fix target.
///
/// # Examples
///
/// ```
/// use deps_core::edit::{FixTargetContext, VulnFixSkip, resolve_verified_fix};
/// use deps_core::lsp_helpers::{
///     DiagnosticMessages, DiagnosticPolicy, OsvNaming, PackageNaming, PackageRendering,
///     RequirementResolution, SourcePolicy,
/// };
/// use deps_core::osv::{
///     Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
/// };
/// use deps_core::{ConcreteVersion, PackageName};
/// use std::sync::Arc;
///
/// struct MockFormatter;
/// impl PackageNaming for MockFormatter {}
/// impl PackageRendering for MockFormatter {
///     fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
///         version.to_string()
///     }
///     fn package_url(&self, name: &PackageName) -> String {
///         format!("https://example.com/{}", name.as_str())
///     }
/// }
/// impl RequirementResolution for MockFormatter {}
/// impl DiagnosticMessages for MockFormatter {}
/// impl DiagnosticPolicy for MockFormatter {}
/// impl SourcePolicy for MockFormatter {}
/// impl OsvNaming for MockFormatter {}
///
/// let advisory = Arc::new(
///     Advisory::new(
///         "RUSTSEC-2024-0001".to_string(),
///         "2024-01-01T00:00:00Z".to_string(),
///         VulnSeverity::High,
///     )
///     .expect("valid osv id")
///     .with_fixed_versions(vec![OsvVersion::new("1.2.0")]),
/// );
/// // `fix_target_status` left at its `NotChecked` default — never live-checked yet.
/// let unverified = DependencyVulnerabilities::new(Capped::new(vec![advisory.clone()], 1));
/// assert_eq!(
///     resolve_verified_fix(&unverified, FixTargetContext::default(), &MockFormatter),
///     Err(VulnFixSkip::UnverifiedTarget)
/// );
///
/// let verified = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
///     .with_fix_target_status(UpgradeStatus::CandidateClean { version: ConcreteVersion::new("1.2.0") });
/// assert!(resolve_verified_fix(&verified, FixTargetContext::default(), &MockFormatter).is_ok());
/// ```
pub fn resolve_verified_fix(
    dv: &crate::osv::DependencyVulnerabilities,
    ctx: FixTargetContext<'_>,
    formatter: &dyn EcosystemFormatter,
) -> Result<(crate::osv::FixRecommendation, String), VulnFixSkip> {
    let (fix, version_native) = resolve_recommended_fix(dv, ctx, formatter)?;
    if !fix_target_is_verified(dv, &fix, &version_native) {
        return Err(VulnFixSkip::UnverifiedTarget);
    }
    Ok((fix, version_native))
}

/// Security-mode planner: plans the vulnerability-fix edit for one dependency.
///
/// The dependency must already be known to be [`crate::osv::ScanOutcome::Vulnerable`]; this
/// targets [`crate::osv::DependencyVulnerabilities::recommended_fix`] rather than `latest`.
///
/// Originally a verbatim move of `lsp_helpers::code_actions::build_vulnerability_fix_action`'s
/// planning core (the no-op guard, `is_safe_version_string`, `osv_version_to_native`,
/// `format_version_replacing_for`, and the `fix_target_is_verified` gate) — yank/timeout
/// filtering is deliberately **not** moved: both `deps-lsp` and `deps-cli` apply their own
/// source and policy for that (see `lsp_helpers::code_actions::generate_code_actions`'s
/// yank-filtering block and `deps-cli`'s `update::security` module).
///
/// #1344: also gated on whether `dep`'s own declared requirement, left unedited, already
/// *resolves forward* to the fix target under this ecosystem's own resolution rules
/// (`formatter.requirement_already_resolves_to(..)`) — not just the textual no-op guard below
/// (which only catches the declared literal already *spelling* the fix version verbatim).
/// `serde = "1"` with fix `1.0.2` must not be rewritten to `serde = "1.0.2"`: the declared
/// range already accepts `1.0.2`, so re-resolving already gets there without a manifest edit
/// (a `cargo update`/lock-file refresh, for an ecosystem that has one — not every ecosystem
/// does: Maven and Gradle have none, and a NuGet project's is opt-in. For those, suppression
/// is instead because the requirement already structurally expresses the fix — e.g. a Maven
/// dynamic range/`LATEST`/`SNAPSHOT` resolves it at build time — not because of any lock
/// file). `bounded_requirement_already_resolves_to`'s default asks only "is the fix a member of the
/// requirement's accepted set", correct for a requirement a resolver picks its *newest*
/// admissible member from, but wrong for one a resolver instead pins to its *lowest*
/// admissible member (NuGet's bare `Version="1.0.0"` floor, #1344) — ecosystems with that
/// resolution shape override the method rather than relying on the default; see
/// `deps-nuget`'s override. Ecosystems with no `compile_bounded_requirement` override (GitHub Actions,
/// GitLab CI — SHA/tag pins, not version ranges) fall through to the textual no-op guard as
/// the only available signal. Originally only checked by `deps-cli update --security-only`'s
/// `classify_vulnerable_dependency` (#1329); moved here so `deps-lsp`'s vulnerability-fix code
/// action shares the same decision instead of reimplementing it.
///
/// `dv` and `current` are supplied by the caller rather than resolved internally — the
/// pre-extraction function rebuilt `crate::osv::vulnerability_keys` per call, tolerable for
/// one position-driven LSP request but O(n²) for a planner iterating every dependency in a
/// manifest; both call sites now build that map once and look up each dependency's key
/// themselves.
///
/// # Examples
///
/// ```
/// use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
/// use deps_core::lsp_helpers::{
///     DependencyFormatter, DiagnosticMessages, DiagnosticPolicy, OsvNaming, PackageNaming,
///     PackageRendering, RequirementResolution, SourcePolicy,
/// };
/// use deps_core::osv::{
///     Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
/// };
/// use deps_core::{ConcreteVersion, Dependency, PackageName, VersionReq};
/// use deps_core::position::{Position, Range};
/// use std::any::Any;
/// use std::sync::Arc;
///
/// struct MockFormatter;
/// impl PackageNaming for MockFormatter {}
/// impl PackageRendering for MockFormatter {
///     fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
///         version.to_string()
///     }
///     fn package_url(&self, name: &PackageName) -> String {
///         format!("https://example.com/{}", name.as_str())
///     }
/// }
/// impl RequirementResolution for MockFormatter {}
/// impl DiagnosticMessages for MockFormatter {}
/// impl DiagnosticPolicy for MockFormatter {}
/// impl SourcePolicy for MockFormatter {}
/// impl OsvNaming for MockFormatter {}
/// impl DependencyFormatter for MockFormatter {
///     type Dep = MockDep;
/// }
///
/// struct MockDep {
///     name: PackageName,
///     version_req: VersionReq,
///     version_range: Range,
///     name_range: Range,
/// }
/// # deps_core::impl_unprobed_dependency!(MockDep);
/// impl Dependency for MockDep {
///     fn name(&self) -> &PackageName { &self.name }
///     fn name_range(&self) -> Range { self.name_range }
///     fn version_requirement(&self) -> Option<&VersionReq> { Some(&self.version_req) }
///     fn version_range(&self) -> Option<Range> { Some(self.version_range) }
///     fn source(&self) -> deps_core::parser::DependencySource {
///         deps_core::parser::DependencySource::Registry
///     }
/// }
///
/// let dep = MockDep {
///     name: PackageName::new("serde"),
///     version_req: VersionReq::new("1.0.0"),
///     version_range: Range::new(Position::new(0, 9), Position::new(0, 14)),
///     name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
/// };
///
/// let advisory = Arc::new(
///     Advisory::new(
///         "RUSTSEC-2024-0001".to_string(),
///         "2024-01-01T00:00:00Z".to_string(),
///         VulnSeverity::High,
///     )
///     .expect("valid osv id")
///     .with_fixed_versions(vec![OsvVersion::new("1.2.0")]),
/// );
/// let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
///     .with_fix_target_status(UpgradeStatus::CandidateClean { version: ConcreteVersion::new("1.2.0") });
///
/// let planned =
///     plan_vulnerability_fix(
///         &dep,
///         dep.version_range,
///         "1.0.0",
///         &dv,
///         FixTargetContext::default(),
///         &MockFormatter,
///     );
/// assert_eq!(planned.unwrap().edit.new_text, "1.2.0");
/// ```
///
/// # Errors
///
/// Returns [`VulnFixSkip`] for any of the causes that make an edit impossible or
/// unnecessary — see that type's variants.
pub fn plan_vulnerability_fix<F: DependencyFormatter>(
    dep: &F::Dep,
    version_range: crate::position::Range,
    current: &str,
    dv: &crate::osv::DependencyVulnerabilities,
    ctx: FixTargetContext<'_>,
    formatter: &F,
) -> Result<PlannedUpdate, VulnFixSkip> {
    let (_fix, version_native) = resolve_verified_fix(dv, ctx, formatter)?;
    plan_verified_fix(dep, version_range, current, &version_native, formatter)
}

/// The remainder of [`plan_vulnerability_fix`]'s decision, for a fix target already resolved
/// and verified via [`resolve_verified_fix`].
///
/// Split out for a caller that already holds `version_native` because it needed it for its
/// own decision (e.g. a yank check) before ever reaching this point —
/// [`plan_vulnerability_fix`] itself calls [`resolve_verified_fix`] internally, so calling
/// that first and then [`plan_vulnerability_fix`] would run the same resolve-and-verify chain
/// twice per dependency (code review finding, #1350). `deps-cli`'s
/// `classify_vulnerable_dependency` is this function's only caller outside
/// [`plan_vulnerability_fix`] itself.
///
/// # Errors
///
/// Returns [`VulnFixSkip::VersionSelector`] for a declaration no writer may touch, else
/// [`VulnFixSkip::OversizedRequirement`], [`VulnFixSkip::UnresolvedPlaceholder`],
/// [`VulnFixSkip::RequirementAlreadyResolves`], [`VulnFixSkip::NoReleaseTagForFix`],
/// [`VulnFixSkip::CalledPathMissing`],
/// [`VulnFixSkip::UnverifiedTarget`] (a commit pin whose tag list is unavailable),
/// [`VulnFixSkip::UnrecognisedRequirement`] or
/// [`VulnFixSkip::NoOpRewrite`] — the causes that can still make an edit unnecessary or
/// impossible once the fix is already known resolved and verified.
pub fn plan_verified_fix<F: DependencyFormatter>(
    dep: &F::Dep,
    version_range: crate::position::Range,
    current: &str,
    version_native: &str,
    formatter: &F,
) -> Result<PlannedUpdate, VulnFixSkip> {
    match dep.rewrite_restriction() {
        Some(RewriteRestriction::VersionSelector) => return Err(VulnFixSkip::VersionSelector),
        Some(RewriteRestriction::WorkspaceReplacement) => {
            return Err(VulnFixSkip::WorkspaceReplacement);
        }
        Some(RewriteRestriction::HashPinned) => return Err(VulnFixSkip::HashPinned),
        Some(RewriteRestriction::InlineAlias) => return Err(VulnFixSkip::InlineAlias),
        Some(RewriteRestriction::CentralVersion) => return Err(VulnFixSkip::CentralVersion),
        Some(
            RewriteRestriction::OneOfMultipleConstraints
            | RewriteRestriction::ReplacementPin
            | RewriteRestriction::PeerRange
            // Refused only once a rewrite turns out to be needed, below.
            | RewriteRestriction::VersionElsewhere,
        )
        | None => {}
    }

    // Checked before the placeholder gate: that gate reports oversized text as a placeholder,
    // which would misattribute a size-based skip to `UnresolvedPlaceholder`.
    if requirement_len_exceeds_cap(current)
        || dep
            .version_requirement()
            .is_some_and(requirement_is_oversized)
        || dep
            .version_literal()
            .is_some_and(requirement_len_exceeds_cap)
    {
        return Err(VulnFixSkip::OversizedRequirement);
    }

    // #1370: central placeholder gate, checked first — an unexpanded placeholder has no
    // concrete version text to replace, independent of whether `bounded_requirement_already_resolves_to`
    // or the formatter's own rewrite logic would coincidentally treat it as safe. Checked
    // against `current` (the exact text a caller is about to consider rewriting), not
    // `dep.version_requirement()`, since a caller may reach this with `current` derived from
    // somewhere other than the dependency's own preserved requirement field.
    if requirement_is_placeholder_for(formatter, dep, current) {
        return Err(VulnFixSkip::UnresolvedPlaceholder);
    }

    let fix_concrete = formatter.spell_fix_target(dep, ConcreteVersion::new(version_native));
    let requirement_already_resolves_to_fix =
        dep.version_requirement().is_some_and(|version_req| {
            formatter.requirement_already_resolves_to(version_req, &fix_concrete)
        });
    if requirement_already_resolves_to_fix {
        return Err(VulnFixSkip::RequirementAlreadyResolves);
    }

    match formatter.commit_rewrite_for(dep, &fix_concrete) {
        crate::lsp_helpers::CommitRewrite::NoReleaseTag => {
            return Err(VulnFixSkip::NoReleaseTagForFix);
        }
        crate::lsp_helpers::CommitRewrite::IndexUnavailable => {
            return Err(VulnFixSkip::UnverifiedTarget);
        }
        crate::lsp_helpers::CommitRewrite::NotACommitPin
        | crate::lsp_helpers::CommitRewrite::Resolved => {}
    }

    // Ahead of the no-op check, which would read the withheld rewrite as a lock-file update.
    if formatter.target_lacks_called_path(dep, &fix_concrete) {
        return Err(VulnFixSkip::CalledPathMissing);
    }

    let Some(new_text) = floor_safe_replacement_text(formatter, dep, &fix_concrete, current) else {
        // Placeholders were refused above, so only unrecognised text is left; every other
        // reason keeps its meaning by being reported first.
        if dep.rewrite_restriction() == Some(RewriteRestriction::VersionElsewhere) {
            return Err(VulnFixSkip::VersionElsewhere);
        }
        return Err(VulnFixSkip::UnrecognisedRequirement);
    };
    let literal_target = dep.version_literal().unwrap_or(current);
    if strip_whitespace(literal_target) == strip_whitespace(&new_text) {
        return Err(VulnFixSkip::NoOpRewrite);
    }

    let key = PackageKey::new(dep.name(), formatter);
    if dep.rewrite_restriction() == Some(RewriteRestriction::VersionElsewhere) {
        return Err(VulnFixSkip::VersionElsewhere);
    }

    Ok(PlannedUpdate {
        key,
        name_range: dep.name_range(),
        // `current` here is the requirement text passed in for placeholder/no-op checks
        // above, not a resolved pinned version — `PlannedUpdate::current` documents only the
        // latter, so this caller has none to report.
        current: PlannedCurrent::Unresolved,
        target: fix_concrete,
        edit: ManifestEdit {
            range: version_range,
            new_text,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NormalizedName;
    use crate::position::Position;

    #[test]
    fn replacement_text_declines_a_placeholder_requirement_and_renders_a_plain_one() {
        use crate::lsp_helpers::test_support::{MOCK_FORMATTER, dep_at};

        let dep = dep_at("serde");
        let version = ConcreteVersion::new("1.2.3");

        for placeholder in ["${serde.version}", "{{ version }}", "$VERSION"] {
            assert_eq!(
                replacement_text(&MOCK_FORMATTER, &dep, &version, placeholder),
                None,
                "{placeholder:?} must never be rewritten"
            );
        }
        assert_eq!(
            replacement_text(&MOCK_FORMATTER, &dep, &version, "1.0.0"),
            Some("\"1.2.3\"".to_string())
        );
    }

    fn range(sl: u32, sc: u32, el: u32, ec: u32) -> crate::position::Range {
        crate::position::Range::new(Position::new(sl, sc), Position::new(el, ec))
    }

    // --- classify_update / UpdateKind ---

    #[test]
    fn test_classify_update_major() {
        assert_eq!(classify_update("1.2.3", "2.0.0"), UpdateKind::Major);
    }

    #[test]
    fn test_classify_update_minor() {
        assert_eq!(classify_update("1.2.3", "1.3.0"), UpdateKind::Minor);
    }

    #[test]
    fn test_classify_update_patch() {
        assert_eq!(classify_update("1.2.3", "1.2.4"), UpdateKind::Patch);
    }

    #[test]
    fn test_classify_update_v_prefix() {
        assert_eq!(classify_update("v1.2.3", "v2.0.0"), UpdateKind::Major);
    }

    #[test]
    fn test_classify_update_prerelease_and_build_suffix_ignored() {
        assert_eq!(
            classify_update("1.2.3-alpha.1", "1.2.3+build.5"),
            UpdateKind::Patch
        );
    }

    #[test]
    fn test_classify_update_github_actions_sha_pin_is_unknown() {
        assert_eq!(
            classify_update(
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
                "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3"
            ),
            UpdateKind::Unknown
        );
    }

    #[test]
    fn test_classify_update_go_pseudo_version_is_unknown() {
        assert_eq!(
            classify_update("v0.0.0-20210101000000-abcdef123456", "v1.0.0"),
            UpdateKind::Unknown
        );
        assert_eq!(
            classify_update(
                "v1.2.3-0.20210101000000-abcdef123456",
                "v1.2.3-0.20210102000000-abcdef654321"
            ),
            UpdateKind::Unknown
        );
    }

    #[test]
    fn test_classify_update_maven_nuget_range_syntax_is_unknown() {
        assert_eq!(classify_update("[1.0,2.0)", "2.0.0"), UpdateKind::Unknown);
        assert_eq!(classify_update("1.0.0", "[1.0,2.0)"), UpdateKind::Unknown);
    }

    #[test]
    fn test_classify_update_wildcard_latest_workspace_star_is_unknown() {
        assert_eq!(classify_update("*", "1.0.0"), UpdateKind::Unknown);
        assert_eq!(classify_update("latest", "1.0.0"), UpdateKind::Unknown);
        assert_eq!(classify_update("workspace:*", "1.0.0"), UpdateKind::Unknown);
    }

    #[test]
    fn test_classify_update_gradle_strictly_preferred_syntax_is_unknown() {
        assert_eq!(
            classify_update("{strictly 1.0}!!1.2", "1.3.0"),
            UpdateKind::Unknown
        );
    }

    #[test]
    fn test_classify_update_equal_versions_is_patch() {
        assert_eq!(classify_update("1.2.3", "1.2.3"), UpdateKind::Patch);
    }

    #[test]
    fn test_classify_update_four_component_version() {
        assert_eq!(classify_update("1.0.0.0", "1.0.1.0"), UpdateKind::Patch);
    }

    // --- dedup_overlapping_edits<ManifestEdit> ---

    #[test]
    fn test_dedup_overlapping_manifest_edits_drops_the_later_overlap() {
        let edits = vec![
            ManifestEdit {
                range: range(0, 0, 0, 5),
                new_text: "a".to_string(),
            },
            ManifestEdit {
                range: range(0, 2, 0, 7),
                new_text: "b".to_string(),
            },
        ];
        let kept = dedup_overlapping_edits(edits, "test");
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].new_text, "a");
    }

    #[test]
    fn test_dedup_non_overlapping_manifest_edits_keeps_both() {
        let edits = vec![
            ManifestEdit {
                range: range(0, 0, 0, 5),
                new_text: "a".to_string(),
            },
            ManifestEdit {
                range: range(1, 0, 1, 5),
                new_text: "b".to_string(),
            },
        ];
        let kept = dedup_overlapping_edits(edits, "test");
        assert_eq!(kept.len(), 2);
    }

    // --- apply_edits ---

    #[test]
    fn test_apply_edits_single_line() {
        let content = "serde = \"1.0.0\"\n";
        let edits = vec![ManifestEdit {
            range: range(0, 9, 0, 14),
            new_text: "1.2.0".to_string(),
        }];
        assert_eq!(apply_edits(content, &edits), "serde = \"1.2.0\"\n");
    }

    #[test]
    fn test_apply_edits_multiple_lines_reverse_splice() {
        let content = "serde = \"1.0.0\"\ntokio = \"1.0.0\"\n";
        let edits = vec![
            ManifestEdit {
                range: range(0, 9, 0, 14),
                new_text: "1.2.0".to_string(),
            },
            ManifestEdit {
                range: range(1, 9, 1, 14),
                new_text: "1.3.0".to_string(),
            },
        ];
        assert_eq!(
            apply_edits(content, &edits),
            "serde = \"1.2.0\"\ntokio = \"1.3.0\"\n"
        );
    }

    #[test]
    fn test_apply_edits_empty_slice_is_a_no_op() {
        let content = "serde = \"1.0.0\"\n";
        assert_eq!(apply_edits(content, &[]), content);
    }

    /// Security-S2 regression: an inverted range (`start > end`) must be dropped, not panic
    /// `replace_range`. `apply_edits` splices ranges in-process now (deps-cli), unlike its
    /// pre-#1329 callers, which only ever handed ranges back to an LSP client.
    #[test]
    fn test_apply_edits_drops_inverted_range_instead_of_panicking() {
        let content = "serde = \"1.0.0\"\n";
        let edits = vec![ManifestEdit {
            range: range(0, 14, 0, 9),
            new_text: "evil".to_string(),
        }];
        assert_eq!(apply_edits(content, &edits), content);
    }

    #[test]
    fn test_apply_edits_valid_edit_still_applies_alongside_a_dropped_inverted_one() {
        let content = "serde = \"1.0.0\"\ntokio = \"1.0.0\"\n";
        let edits = vec![
            ManifestEdit {
                range: range(0, 14, 0, 9),
                new_text: "evil".to_string(),
            },
            ManifestEdit {
                range: range(1, 9, 1, 14),
                new_text: "1.3.0".to_string(),
            },
        ];
        assert_eq!(
            apply_edits(content, &edits),
            "serde = \"1.0.0\"\ntokio = \"1.3.0\"\n"
        );
    }

    #[test]
    fn test_apply_edits_non_ascii_line_with_several_edits() {
        let content = "h\u{e9}llo \u{1f600} a = \"1.0.0\", b = \"2.0.0\"\n";
        let edit = |sc, ec, text: &str| ManifestEdit {
            range: range(0, sc, 0, ec),
            new_text: text.to_string(),
        };
        let edits = vec![
            edit(27, 32, "2.2.2"),
            edit(6, 8, "X"),
            edit(14, 19, "1.1.0"),
        ];
        assert_eq!(
            apply_edits(content, &edits),
            "h\u{e9}llo X a = \"1.1.0\", b = \"2.2.2\"\n"
        );
    }

    #[test]
    fn test_apply_edits_many_edits_on_one_long_non_ascii_line() {
        const UNITS: usize = 5000;
        const UNIT_UTF16_LEN: u32 = 18;
        const VERSION_COL: u32 = 10;
        let unit = |version: &str| format!("\u{e9}\u{1f600}dep = \"{version}\", ");
        let content = "\u{e9}\u{1f600}dep = \"1.0.0\", ".repeat(UNITS);
        let edits: Vec<ManifestEdit> = (0..UNITS)
            .filter(|i| i % 30 == 0)
            .map(|i| {
                let start = VERSION_COL + UNIT_UTF16_LEN * u32::try_from(i).unwrap();
                ManifestEdit {
                    range: range(0, start, 0, start + 5),
                    new_text: "9.9.9".to_string(),
                }
            })
            .collect();
        assert!(edits.len() >= 100);
        let expected: String = (0..UNITS)
            .map(|i| unit(if i % 30 == 0 { "9.9.9" } else { "1.0.0" }))
            .collect();
        assert_eq!(apply_edits(&content, &edits), expected);
    }

    // --- collect_update_candidates ---

    mod collect_update_tests {
        use super::*;
        use crate::lsp_helpers::PackageVersions;
        use crate::lsp_helpers::RecognisedRequirement;
        use crate::lsp_helpers::test_support::{MOCK_FORMATTER, MockDep, MockParseResult, pkg};
        use crate::{EcosystemId, PackageName};
        use std::assert_matches;
        use std::collections::HashMap;

        fn dep(name: &str, req: &str, version_range: crate::position::Range) -> MockDep {
            MockDep {
                name: pkg(name),
                version_req: crate::VersionReq::new(req),
                version_range,
                name_range: crate::position::Range::default(),
            }
        }

        /// The writable subset of [`collect_update_candidates`].
        fn planned_updates(
            parse_result: &MockParseResult,
            content: &str,
            versions: VersionData<'_>,
        ) -> Vec<PlannedUpdate> {
            collect_update_candidates(
                parse_result,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            )
            .into_iter()
            .filter_map(|candidate| match candidate {
                UpdateCandidate::Planned(planned) => Some(planned),
                UpdateCandidate::Held { .. }
                | UpdateCandidate::ReportOnly { .. }
                | UpdateCandidate::Unplannable { .. } => None,
            })
            .collect()
        }

        /// Two declarations sharing a name and a name span cannot be told apart, so neither gets
        /// a substitute; a single one does.
        #[cfg(feature = "lsp-responses")]
        #[test]
        fn collect_bulk_updates_writes_no_substitute_for_colliding_declarations() {
            use crate::lsp_helpers::CooldownFallback;
            use crate::lsp_helpers::test_support::StrictSemverFormatter;

            let now = crate::PublishTime::now();
            let recent = crate::PublishTime::from_unix_secs(now.as_unix_secs() - 60);
            let package = PackageVersions::new(
                "2.0.0".into(),
                std::sync::Arc::from(vec!["2.0.0".into(), "1.1.0".into(), "0.9.0".into()]),
            )
            .with_published_at(recent)
            .with_cooldown_fallback(CooldownFallback::new(
                "1.1.0".into(),
                crate::PublishTime::from_unix_secs(1_000),
            ));
            let cached = HashMap::from([(NormalizedName::for_test("serde"), package)]);
            let resolved = HashMap::new();
            let reparse = |content: &str| -> Option<Box<dyn ParseResult>> {
                let deps = content
                    .lines()
                    .zip(0..)
                    .map(|(line, row)| {
                        let version = line.split('"').nth(1)?;
                        let end = 9 + u32::try_from(version.len()).ok()?;
                        Some(dep("serde", version, range(row, 9, row, end)))
                    })
                    .collect::<Option<_>>()?;
                Some(Box::new(parse_result(deps)))
            };
            let written = |content: &str, deps: Vec<MockDep>| {
                collect_bulk_updates(
                    &parse_result(deps),
                    content,
                    VersionData::new(&cached, &resolved),
                    crate::FreshnessSettings::Enabled {
                        cooldown: crate::CooldownWindow::DEFAULT,
                    },
                    &StrictSemverFormatter,
                    &reparse,
                    crate::edit::UpdateScope::All,
                )
            };
            let first = || dep("serde", "0.9.0", range(0, 9, 0, 14));
            let second = dep("serde", "0.9.0", range(1, 9, 1, 14));

            let unique = written("serde = \"0.9.0\"\n", vec![first()]);
            assert_eq!(unique.len(), 1, "{unique:?}");
            assert_eq!(unique[0].edit.new_text, "1.1.0");

            let colliding = written(
                "serde = \"0.9.0\"\nserde = \"0.9.0\"\n",
                vec![first(), second],
            );
            assert!(colliding.is_empty(), "{colliding:?}");
        }

        fn parse_result(deps: Vec<MockDep>) -> MockParseResult {
            MockParseResult {
                deps,
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            }
        }

        /// spec 050 (T002): a renamed/aliased dependency's two occurrences must each
        /// classify `current` against their own resolved pin, never the collapsed per-name
        /// map.
        #[test]
        fn test_planned_update_renamed_occurrence_resolves_its_own_pin() {
            let content = "serde = \"0.9\"\nserde = \"1.0\"\n";
            let pr = parse_result(vec![
                dep("serde", "0.9", range(0, 9, 0, 12)),
                dep("serde", "1.0", range(1, 9, 1, 12)),
            ]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.2.0"),
            );
            let resolved_versions: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let mut candidates = HashMap::new();
            candidates.insert(
                NormalizedName::for_test("serde"),
                crate::lsp_helpers::LockCandidates::from(vec![
                    ConcreteVersion::from("0.9.15"),
                    ConcreteVersion::from("1.0.219"),
                ]),
            );
            let versions = VersionData::new(&cached, &resolved_versions)
                .with_resolved_version_candidates(&candidates)
                .with_ecosystem(EcosystemId::Cargo);

            let mut planned = planned_updates(&pr, content, versions);
            planned.sort_by_key(|p| p.edit.range.start.line);

            assert_eq!(planned.len(), 2);
            assert_eq!(
                planned[0].current,
                PlannedCurrent::Resolved(ConcreteVersion::from("0.9.15"))
            );
            assert_eq!(
                planned[1].current,
                PlannedCurrent::Resolved(ConcreteVersion::from("1.0.219"))
            );
        }

        #[test]
        fn held_fallback_updates_without_requests_never_reparses() {
            let calls = std::cell::Cell::new(0_usize);
            let reparse = |_: &str| {
                calls.set(calls.get() + 1);
                None
            };
            let writes =
                held_fallback_updates(&crate::test_util::StubFormatter::DEFAULT, &[], &reparse, "");
            assert!(writes.is_empty());
            assert_eq!(calls.get(), 0);
        }

        #[test]
        fn update_scope_admits_truth_table() {
            use UpdateKind::{Major, Minor, Patch, Unknown};
            use UpdateScope::{All, MinorAndPatch};

            let admitted =
                |scope: UpdateScope| [Major, Minor, Patch, Unknown].map(|k| scope.admits(k));
            assert_eq!(admitted(All), [true, true, true, true]);
            assert_eq!(admitted(UpdateScope::Patch), [false, false, true, false]);
            assert_eq!(admitted(MinorAndPatch), [false, true, true, false]);
            assert_eq!(admitted(UpdateScope::Major), [true, false, false, false]);
        }

        /// #2331: with overlapping edits, the per-scope counts equal what each scope writes.
        #[cfg(feature = "lsp-responses")]
        #[test]
        fn scope_counter_matches_each_scope_when_edits_overlap() {
            let content = "a = \"1.0.2\"\n";
            let pr = parse_result(vec![
                dep("a", "1.0.2", range(0, 5, 0, 10)),
                dep("b", "1.0.2", range(0, 5, 0, 10)),
            ]);
            let cached: HashMap<_, _> = [("a", "1.0.7"), ("b", "2.0.0")]
                .into_iter()
                .map(|(name, latest)| {
                    (
                        NormalizedName::for_test(name),
                        PackageVersions::latest_only(latest),
                    )
                })
                .collect();
            let resolved: HashMap<_, _> = [("a", "1.0.2"), ("b", "1.0.2")]
                .into_iter()
                .map(|(name, locked)| {
                    (
                        NormalizedName::for_test(name),
                        ConcreteVersion::from(locked),
                    )
                })
                .collect();
            let versions = VersionData::new(&cached, &resolved).with_ecosystem(EcosystemId::Cargo);

            let counter = crate::lsp_helpers::count_update_all_scopes(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
                &|_: &str| None,
            );
            let written = |scope| {
                collect_bulk_updates(
                    &pr,
                    content,
                    versions,
                    crate::FreshnessSettings::Disabled,
                    &MOCK_FORMATTER,
                    &|_: &str| None,
                    scope,
                )
                .len()
            };
            assert_eq!(written(UpdateScope::Patch), 1);
            assert_eq!(written(UpdateScope::Major), 1);
            for scope in [
                UpdateScope::All,
                UpdateScope::Patch,
                UpdateScope::MinorAndPatch,
                UpdateScope::Major,
            ] {
                assert_eq!(counter.count(scope), written(scope), "{scope:?}");
            }
        }

        /// Each scope keeps exactly the updates of its size and never one the unscoped set lacks.
        #[cfg(feature = "lsp-responses")]
        #[test]
        fn collect_bulk_updates_keeps_only_updates_within_the_scope() {
            let content = "a = \"1.0.2\"\nb = \"1.0.219\"\nc = \"1.2.0\"\nd = \"1.0.5\"\n";
            let pr = parse_result(vec![
                dep("a", "1.0.2", range(0, 5, 0, 10)),
                dep("b", "1.0.219", range(1, 5, 1, 12)),
                dep("c", "1.2.0", range(2, 5, 2, 10)),
                dep("d", "1.0.5", range(3, 5, 3, 10)),
            ]);
            let latest = [
                ("a", "1.0.7"),
                ("b", "2.0.0"),
                ("c", "1.4.0"),
                ("d", "1.0.9"),
            ];
            let cached: HashMap<_, _> = latest
                .into_iter()
                .map(|(name, latest)| {
                    (
                        NormalizedName::for_test(name),
                        PackageVersions::latest_only(latest),
                    )
                })
                .collect();
            let locked = [("a", "1.0.2"), ("b", "1.0.219"), ("c", "1.2.0")];
            let resolved: HashMap<_, _> = locked
                .into_iter()
                .map(|(name, locked)| {
                    (
                        NormalizedName::for_test(name),
                        ConcreteVersion::from(locked),
                    )
                })
                .collect();
            let versions = VersionData::new(&cached, &resolved).with_ecosystem(EcosystemId::Cargo);
            let written = |scope| -> Vec<u32> {
                let mut lines: Vec<u32> = collect_bulk_updates(
                    &pr,
                    content,
                    versions,
                    crate::FreshnessSettings::Disabled,
                    &MOCK_FORMATTER,
                    &|_: &str| None,
                    scope,
                )
                .iter()
                .map(|planned| planned.edit.range.start.line)
                .collect();
                lines.sort_unstable();
                lines
            };

            // `d` has no lock entry: a range requirement with no lock cannot be classified.
            assert_eq!(written(UpdateScope::All), [0, 1, 2, 3]);
            assert_eq!(written(UpdateScope::Patch), [0]);
            assert_eq!(written(UpdateScope::MinorAndPatch), [0, 2]);
            assert_eq!(written(UpdateScope::Major), [1]);
        }

        #[test]
        fn test_collect_update_candidates_entity_encoded_literal_keeps_decoded_current() {
            let content = "<version>1&#46;2&#46;3</version>";
            let pr = parse_result(vec![dep("slf4j-api", "1.2.3", range(0, 9, 0, 22))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("slf4j-api"),
                PackageVersions::latest_only("2.1.0"),
            );
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let candidates = collect_update_candidates(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );
            assert_eq!(candidates.len(), 1);
            assert_matches!(
                &candidates[0],
                UpdateCandidate::Unplannable {
                    reason: UnplannableReason::EntityEncodedLiteral,
                    current: PlannedCurrent::Declared(req),
                    ..
                } if req.as_str() == "1.2.3"
            );
        }

        /// #2516: a multi-line span that is not a line continuation (a property reference
        /// wrapped over lines) gets the same ecosystem-neutral reason.
        #[test]
        fn test_multi_line_non_continuation_span_is_split_across_lines() {
            let content = "<version>\n  ${rev}\n</version>\n";
            let pr = parse_result(vec![dep("lib", "1.2.3", range(0, 9, 2, 0))]);
            let cached = HashMap::from([(
                NormalizedName::for_test("lib"),
                PackageVersions::latest_only("2.0.0"),
            )]);
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let candidates = collect_update_candidates(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );
            assert_matches!(
                candidates[0],
                UpdateCandidate::Unplannable {
                    reason: UnplannableReason::SplitAcrossLines,
                    ..
                }
            );
        }

        /// #2643: refused text is never `Outdated`, yet `update` still names it.
        #[test]
        fn unrecognised_requirement_is_unplannable_though_not_outdated() {
            let content = "x = \"foo:^1.0.0\"\n";
            let pr = parse_result(vec![dep("serde", "foo:^1.0.0", range(0, 5, 0, 15))]);
            let cached = HashMap::from([(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("2.0.0"),
            )]);
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();

            let candidates = collect_update_candidates(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );

            assert_matches!(
                candidates[..],
                [UpdateCandidate::Unplannable {
                    reason: UnplannableReason::UnrecognisedRequirement,
                    ..
                }]
            );
        }

        /// #2516: a requirement split by a line continuation gets its own reason.
        #[test]
        fn test_requirement_split_across_lines_is_unplannable_with_its_own_reason() {
            let content = "six>=1.0,\\\n<1.10\n";
            let pr = parse_result(vec![dep("six", ">=1.0,<1.10", range(0, 3, 1, 5))]);
            let cached = HashMap::from([(
                NormalizedName::for_test("six"),
                PackageVersions::latest_only("1.17.0"),
            )]);
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let candidates = collect_update_candidates(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );
            assert_eq!(candidates.len(), 1);
            assert_matches!(
                candidates[0],
                UpdateCandidate::Unplannable {
                    reason: UnplannableReason::SplitAcrossLines,
                    ..
                }
            );
            assert!(UnplannableReason::SplitAcrossLines.outranks_release_age_hold());
        }

        #[test]
        fn test_collect_update_candidates_non_literal_span_is_unplannable() {
            // Mirrors the Maven `${property}` class: `version_range` spans a reference, not
            // the literal requirement text.
            let content = "<version>${slf4j.version}</version>";
            let pr = parse_result(vec![dep("slf4j-api", "2.0.16", range(0, 9, 0, 25))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("slf4j-api"),
                PackageVersions::latest_only("2.1.0"),
            );
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let candidates = collect_update_candidates(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );
            assert_eq!(candidates.len(), 1);
            assert_matches!(
                candidates[0],
                UpdateCandidate::Unplannable {
                    reason: UnplannableReason::NonLiteralSpan,
                    ..
                }
            );
            assert!(
                planned_updates(&pr, content, versions).is_empty(),
                "an unplannable candidate must never reach the writable subset"
            );
        }

        /// #2375: a declaration that must be edited by hand is reported as such even while its
        /// `latest` is inside the cooldown window.
        #[test]
        fn test_entity_encoded_literal_outranks_the_cooldown_hold() {
            let content = "serde = \"1&#46;0\"\n";
            let pr = parse_result(vec![dep("serde", "1.0", range(0, 9, 0, 16))]);
            let cached = HashMap::from([(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("2.0.0").with_published_at(crate::PublishTime::now()),
            )]);
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();

            let candidates = collect_update_candidates(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::default(),
                &MOCK_FORMATTER,
            );

            assert_matches!(
                candidates.as_slice(),
                [UpdateCandidate::Unplannable {
                    reason: UnplannableReason::EntityEncodedLiteral,
                    ..
                }]
            );
        }

        /// #2388: a property reference still shows which version the row is on.
        #[test]
        fn test_non_literal_span_reports_the_parsed_requirement_as_current() {
            let content = "junit = \"${v}\"\n";
            let pr = parse_result(vec![dep("junit", "4.12", range(0, 9, 0, 13))]);
            let cached = HashMap::from([(
                NormalizedName::for_test("junit"),
                PackageVersions::latest_only("5.0"),
            )]);
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();

            let candidates = collect_update_candidates(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );

            assert_matches!(
                candidates.as_slice(),
                [UpdateCandidate::Unplannable {
                    reason: UnplannableReason::NonLiteralSpan,
                    current: PlannedCurrent::Declared(req),
                    ..
                }] if req.as_str() == "4.12"
            );
        }

        /// Issue #1517 (the P0 this fix addresses): OSV flagged the registry's "latest" as
        /// malicious — `collect_update_candidates` (shared by the LSP code lens and
        /// `deps-cli update`'s default mode) must never plan writing it into the manifest.
        #[test]
        fn test_collect_update_candidates_osv_flagged_latest_is_unplannable() {
            let content = "feed-widget-helper = \"1.0.4\"\n";
            let pr = parse_result(vec![dep(
                "feed-widget-helper",
                "1.0.4",
                range(0, 22, 0, 29),
            )]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("feed-widget-helper"),
                PackageVersions::latest_only("1.0.8"),
            );
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let mut latest_status = crate::osv::LatestStatusMap::new();
            latest_status.insert(
                crate::test_util::vuln_key("feed-widget-helper"),
                crate::osv::UpgradeStatus::CandidateVulnerable {
                    version: ConcreteVersion::new("1.0.8"),
                    advisory_ids: crate::osv::Capped::new(
                        vec![crate::test_util::osv_id("MAL-2026-16332")],
                        1,
                    ),
                    worst_severity: Some(crate::osv::VulnSeverity::Malicious),
                    via_sibling_tags: None,
                },
            );
            let versions = VersionData::new(&cached, &resolved).with_latest_status(&latest_status);

            let candidates = collect_update_candidates(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );
            assert_eq!(candidates.len(), 1, "{candidates:?}");
            assert_matches!(
                candidates[0],
                UpdateCandidate::Unplannable {
                    reason: UnplannableReason::LatestFlaggedByOsv,
                    ..
                }
            );
            assert!(
                planned_updates(&pr, content, versions).is_empty(),
                "a flagged latest must never reach the writable subset"
            );
        }

        /// Issue #1517 AC4: a `latest_status` map with no entry for this dependency (the
        /// pre-phase-B window, or a transient skip) must fail closed, never be planned as if
        /// verified safe.
        #[test]
        fn test_collect_update_candidates_unverified_latest_is_unplannable() {
            let content = "pkg = \"1.0.0\"\n";
            let pr = parse_result(vec![dep("pkg", "1.0.0", range(0, 6, 0, 13))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("pkg"),
                PackageVersions::latest_only("2.0.0"),
            );
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            // Empty map, not `None`: the pre-phase-B window attaches `Some(&empty_map)`.
            let latest_status = crate::osv::LatestStatusMap::new();
            let versions = VersionData::new(&cached, &resolved).with_latest_status(&latest_status);

            let candidates = collect_update_candidates(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );
            assert_eq!(candidates.len(), 1, "{candidates:?}");
            assert_matches!(
                candidates[0],
                UpdateCandidate::Unplannable {
                    reason: UnplannableReason::LatestUnverified,
                    ..
                }
            );
        }

        #[test]
        fn test_collect_update_candidates_no_op_rewrite_is_unplannable() {
            struct NoOpFormatter;
            impl crate::lsp_helpers::PackageNaming for NoOpFormatter {}
            impl crate::lsp_helpers::PackageRendering for NoOpFormatter {
                fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                    version.to_string()
                }
                fn package_url(&self, name: &PackageName) -> String {
                    name.as_str().to_string()
                }
                fn format_version_replacing(
                    &self,
                    _version: &ConcreteVersion,
                    current: RecognisedRequirement<'_>,
                ) -> String {
                    current.as_str().to_string()
                }
            }
            impl crate::lsp_helpers::RequirementResolution for NoOpFormatter {
                fn is_bounded_requirement_up_to_date(
                    &self,
                    _requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
                    _latest: &ConcreteVersion,
                ) -> bool {
                    false
                }
            }
            impl crate::lsp_helpers::DiagnosticMessages for NoOpFormatter {}
            impl crate::lsp_helpers::DiagnosticPolicy for NoOpFormatter {}
            impl crate::lsp_helpers::SourcePolicy for NoOpFormatter {}
            impl crate::lsp_helpers::OsvNaming for NoOpFormatter {}
            impl crate::lsp_helpers::DependencyFormatter for NoOpFormatter {
                type Dep = MockDep;
            }

            let content = "pkg = \"1.0.0\"\n";
            let pr = parse_result(vec![dep("pkg", "1.0.0", range(0, 7, 0, 12))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("pkg"),
                PackageVersions::latest_only("1.2.0"),
            );
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let candidates = collect_update_candidates(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &NoOpFormatter,
            );
            assert_eq!(candidates.len(), 1);
            assert_matches!(
                candidates[0],
                UpdateCandidate::Unplannable {
                    reason: UnplannableReason::NoOpRewrite,
                    ..
                }
            );
        }

        #[test]
        fn test_collect_update_candidates_unsafe_latest_is_unplannable() {
            let content = "serde = \"1.0.0\"\n";
            let pr = parse_result(vec![dep("serde", "1.0.0", range(0, 8, 0, 15))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.2.0\", \"evil\": \"true"),
            );
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let candidates = collect_update_candidates(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );
            assert_eq!(candidates.len(), 1);
            assert_matches!(
                candidates[0],
                UpdateCandidate::Unplannable {
                    reason: UnplannableReason::UnsafeLatestVersion,
                    ..
                }
            );
        }

        #[test]
        fn test_collect_update_candidates_up_to_date_dependency_produces_no_candidate() {
            // A dependency that is not `Outdated` at all must produce no entry — reporting
            // every up-to-date dependency as a "candidate" would be noise, not signal.
            let content = "serde = \"^1.0\"\n";
            let pr = parse_result(vec![dep("serde", "^1.0", range(0, 8, 0, 14))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.2.0"),
            );
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let candidates = collect_update_candidates(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER,
            );
            assert!(candidates.is_empty());
        }

        /// #1556 N3 (review): `current` in `collect_update_candidates` — the value
        /// `deps-cli update --update-types` feeds into `classify_update` — now flows through
        /// `resolve_in_use_version`, so a GitHub Actions SHA pin whose `resolved_pin_version`
        /// hook resolves to a full-semver tag now classifies as a real `UpdateKind` instead of
        /// `Unknown`. This is a genuine, user-visible CLI behavior change introduced by this
        /// PR's core fix that had zero coverage before: `test_classify_update_github_actions_
        /// sha_pin_is_unknown` only calls `classify_update` directly on two raw SHA strings and
        /// never goes through `resolve_in_use_version`/`resolved_pin_version` at all — that test
        /// still covers the unresolved case (the hook returning nothing) and must keep passing
        /// unchanged.
        #[test]
        fn test_collect_update_candidates_github_actions_sha_pin_current_resolves_via_hook() {
            struct ShaPinResolvedFormatter;
            impl crate::lsp_helpers::PackageNaming for ShaPinResolvedFormatter {}
            impl crate::lsp_helpers::PackageRendering for ShaPinResolvedFormatter {
                fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                    version.to_string()
                }
                fn package_url(&self, name: &PackageName) -> String {
                    name.as_str().to_string()
                }
            }
            impl crate::lsp_helpers::RequirementResolution for ShaPinResolvedFormatter {
                fn recognises_bounded_requirement(
                    &self,
                    requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
                ) -> bool {
                    crate::lsp_helpers::is_git_ref_name(requirement.as_str())
                }
                fn is_bounded_requirement_up_to_date(
                    &self,
                    _requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
                    _latest: &ConcreteVersion,
                ) -> bool {
                    false
                }
            }
            impl crate::lsp_helpers::DiagnosticMessages for ShaPinResolvedFormatter {}
            impl crate::lsp_helpers::DiagnosticPolicy for ShaPinResolvedFormatter {}
            impl crate::lsp_helpers::SourcePolicy for ShaPinResolvedFormatter {}
            impl crate::lsp_helpers::OsvNaming for ShaPinResolvedFormatter {}
            impl crate::lsp_helpers::DependencyFormatter for ShaPinResolvedFormatter {
                type Dep = MockDep;

                fn resolved_pin_version(
                    &self,
                    _dep: &MockDep,
                ) -> crate::lsp_helpers::PinResolution {
                    crate::lsp_helpers::PinResolution::Resolved {
                        pin: crate::lsp_helpers::ResolvedPin::most_specific(ConcreteVersion::new(
                            "v1.3.0",
                        )),
                        sibling_coverage: crate::pagination::ListCoverage::Complete,
                    }
                }
            }

            let sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
            let content = format!("actions/checkout = \"{sha}\"\n");
            let sha_start = u32::try_from(content.find(sha).unwrap()).unwrap();
            let sha_end = sha_start + u32::try_from(sha.len()).unwrap();
            let pr = parse_result(vec![dep(
                "actions/checkout",
                sha,
                range(0, sha_start, 0, sha_end),
            )]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("actions/checkout"),
                PackageVersions::latest_only("v1.4.0"),
            );
            let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
            let versions =
                VersionData::new(&cached, &resolved).with_ecosystem(EcosystemId::GithubActions);

            let candidates = collect_update_candidates(
                &pr,
                &content,
                versions,
                crate::FreshnessSettings::Disabled,
                &ShaPinResolvedFormatter,
            );

            assert_eq!(candidates.len(), 1, "{candidates:?}");
            let UpdateCandidate::Planned(planned) = &candidates[0] else {
                panic!("expected a planned update, got {:?}", candidates[0]);
            };
            assert_eq!(
                planned.current,
                PlannedCurrent::Resolved(ConcreteVersion::from("v1.3.0"))
            );
            assert_eq!(
                classify_update(
                    planned.current.resolved().unwrap().as_str(),
                    planned.target.as_str()
                ),
                UpdateKind::Minor
            );
        }

        /// Issue #1833: a pin the registry never published (`PinResolution::Unpublished`)
        /// is never `Resolved` (it must not reach OSV/yank as a fabricated version) but
        /// carries the declared text for display, case preserved (`V4.2.2`); a SHA-shaped,
        /// moving-major or partial requirement carries nothing.
        #[test]
        fn test_collect_update_candidates_unpublished_pin_carries_declared_for_display() {
            struct UnpublishedFormatter;
            impl crate::lsp_helpers::PackageNaming for UnpublishedFormatter {}
            impl crate::lsp_helpers::PackageRendering for UnpublishedFormatter {
                fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                    version.to_string()
                }
                fn package_url(&self, name: &PackageName) -> String {
                    name.as_str().to_string()
                }
            }
            impl crate::lsp_helpers::RequirementResolution for UnpublishedFormatter {
                fn recognises_bounded_requirement(
                    &self,
                    requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
                ) -> bool {
                    crate::lsp_helpers::is_git_ref_name(requirement.as_str())
                }
                fn is_bounded_requirement_up_to_date(
                    &self,
                    _requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
                    _latest: &ConcreteVersion,
                ) -> bool {
                    false
                }
            }
            impl crate::lsp_helpers::DiagnosticMessages for UnpublishedFormatter {}
            impl crate::lsp_helpers::DiagnosticPolicy for UnpublishedFormatter {}
            impl crate::lsp_helpers::SourcePolicy for UnpublishedFormatter {}
            impl crate::lsp_helpers::OsvNaming for UnpublishedFormatter {}
            impl crate::lsp_helpers::DependencyFormatter for UnpublishedFormatter {
                type Dep = MockDep;

                fn resolved_pin_version(
                    &self,
                    _dep: &MockDep,
                ) -> crate::lsp_helpers::PinResolution {
                    crate::lsp_helpers::PinResolution::Unpublished
                }
            }

            let declared = |text: &str| PlannedCurrent::Declared(VersionReq::new(text));
            let cases = [
                ("4.2.2", declared("4.2.2")),
                ("V4.2.2", declared("V4.2.2")),
                ("v4", PlannedCurrent::Unresolved),
                ("v4.2", PlannedCurrent::Unresolved),
                (
                    "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
                    PlannedCurrent::Unresolved,
                ),
            ];
            for (requirement, expected) in cases {
                let content = format!("actions/checkout = \"{requirement}\"\n");
                let start = u32::try_from(content.find(requirement).unwrap()).unwrap();
                let end = start + u32::try_from(requirement.len()).unwrap();
                let pr = parse_result(vec![dep(
                    "actions/checkout",
                    requirement,
                    range(0, start, 0, end),
                )]);
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("actions/checkout"),
                    PackageVersions::latest_only("v7.0.1"),
                );
                let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
                let versions =
                    VersionData::new(&cached, &resolved).with_ecosystem(EcosystemId::GithubActions);

                let candidates = collect_update_candidates(
                    &pr,
                    &content,
                    versions,
                    crate::FreshnessSettings::Disabled,
                    &UnpublishedFormatter,
                );

                let [UpdateCandidate::Planned(planned)] = candidates.as_slice() else {
                    panic!("expected one planned update for {requirement}, got {candidates:?}");
                };
                assert_eq!(planned.current, expected, "{requirement}");
            }
        }
    }

    // --- #1832: steering a deprecated fix target to the next fresh release ---

    mod steer_past_deprecated_tests {
        use super::*;
        use crate::RemovalStatus;
        use crate::lsp_helpers::PackageVersions;
        use crate::lsp_helpers::test_support::MOCK_FORMATTER;
        use crate::osv::{Advisory, Capped, DependencyVulnerabilities, OsvVersion, VulnSeverity};
        use std::sync::Arc;

        fn dv_fixed_in(version: &str) -> DependencyVulnerabilities {
            let advisory = Arc::new(
                Advisory::new(
                    "RUSTSEC-2024-0001".to_string(),
                    "2024-01-01T00:00:00Z".to_string(),
                    VulnSeverity::High,
                )
                .expect("valid osv id")
                .with_fixed_versions(vec![OsvVersion::new(version)]),
            );
            DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
        }

        fn registry(available: &[&str], flagged: &[(&str, RemovalStatus)]) -> PackageVersions {
            let available: Vec<ConcreteVersion> =
                available.iter().map(|v| ConcreteVersion::new(*v)).collect();
            let yanked: Vec<(ConcreteVersion, RemovalStatus)> = flagged
                .iter()
                .map(|(v, s)| (ConcreteVersion::new(*v), *s))
                .collect();
            PackageVersions::new(available[0].clone(), Arc::from(available))
                .with_yanked(Arc::from(yanked))
        }

        fn resolved(registry: Option<&PackageVersions>) -> String {
            let ctx = FixTargetContext::default().with_registry(registry);
            let (fix, native) =
                resolve_recommended_fix(&dv_fixed_in("4.18.0"), ctx, &MOCK_FORMATTER)
                    .expect("fix resolves");
            assert_eq!(
                fix.version.as_str(),
                native,
                "OSV spelling follows the target"
            );
            native
        }

        #[test]
        fn deprecated_target_steers_to_next_release() {
            let pv = registry(
                &["4.18.1", "4.18.0", "4.17.21"],
                &[("4.18.0", RemovalStatus::AdvisoryDeprecated)],
            );
            assert_eq!(resolved(Some(&pv)), "4.18.1");
        }

        #[test]
        fn healthy_target_is_unchanged() {
            let pv = registry(&["4.18.1", "4.18.0"], &[]);
            assert_eq!(resolved(Some(&pv)), "4.18.0");
        }

        #[test]
        fn missing_registry_is_unchanged() {
            assert_eq!(resolved(None), "4.18.0");
        }

        #[test]
        fn every_newer_version_flagged_keeps_target() {
            let pv = registry(
                &["4.18.2", "4.18.1", "4.18.0"],
                &[
                    ("4.18.0", RemovalStatus::AdvisoryDeprecated),
                    ("4.18.1", RemovalStatus::AdvisoryDeprecated),
                    ("4.18.2", RemovalStatus::Yanked),
                ],
            );
            assert_eq!(resolved(Some(&pv)), "4.18.0");
        }

        #[test]
        fn yanked_target_is_not_steered() {
            let pv = registry(&["4.18.1", "4.18.0"], &[("4.18.0", RemovalStatus::Yanked)]);
            assert_eq!(resolved(Some(&pv)), "4.18.0");
        }

        #[test]
        fn prerelease_candidates_are_skipped() {
            let pv = registry(
                &["4.18.1", "4.18.1-next.0", "4.18.0"],
                &[("4.18.0", RemovalStatus::AdvisoryDeprecated)],
            );
            assert_eq!(resolved(Some(&pv)), "4.18.1");
            let only_pre = registry(
                &["4.18.1-next.0", "4.18.0"],
                &[("4.18.0", RemovalStatus::AdvisoryDeprecated)],
            );
            assert_eq!(resolved(Some(&only_pre)), "4.18.0");
        }

        #[test]
        fn minimum_newer_release_wins() {
            let pv = registry(
                &["4.20.0", "4.19.0", "4.18.1", "4.18.0"],
                &[("4.18.0", RemovalStatus::AdvisoryDeprecated)],
            );
            assert_eq!(resolved(Some(&pv)), "4.18.1");
        }

        #[test]
        fn plain_release_check() {
            assert!(is_plain_release("1.2.3"));
            assert!(is_plain_release("v1.2.3"));
            assert!(!is_plain_release("1.2.3-next.0"));
            assert!(!is_plain_release("1.2.3rc1"));
            assert!(!is_plain_release(""));
            assert!(!is_plain_release("4.18.0.0"));
            assert!(!is_plain_release("4.18"));
            assert!(!is_plain_release("4..3"));
        }

        fn resolved_for(fixed: &str, registry: &PackageVersions) -> String {
            let ctx = FixTargetContext::default().with_registry(Some(registry));
            resolve_recommended_fix(&dv_fixed_in(fixed), ctx, &MOCK_FORMATTER)
                .expect("fix resolves")
                .1
        }

        fn deprecated<'a>(versions: &[&'a str]) -> Vec<(&'a str, RemovalStatus)> {
            versions
                .iter()
                .map(|v| (*v, RemovalStatus::AdvisoryDeprecated))
                .collect()
        }

        #[test]
        fn gossip_excluded_version_is_never_chosen() {
            let pv = registry(
                &["4.18.2", "4.18.1", "4.18.0"],
                &[("4.18.0", RemovalStatus::AdvisoryDeprecated)],
            )
            .with_gossip_excluded_version(ConcreteVersion::new("4.18.1"));
            assert_eq!(resolved_for("4.18.0", &pv), "4.18.2");

            let only_excluded = registry(
                &["4.18.1", "4.18.0"],
                &[("4.18.0", RemovalStatus::AdvisoryDeprecated)],
            )
            .with_gossip_excluded_version(ConcreteVersion::new("4.18.1"));
            assert_eq!(resolved_for("4.18.0", &only_excluded), "4.18.0");
        }

        #[test]
        fn latest_inside_the_cooldown_window_is_never_chosen() {
            let flagged = [("4.18.0", RemovalStatus::AdvisoryDeprecated)];
            let now = crate::PublishTime::now().as_unix_secs();
            let fresh = registry(&["4.18.1", "4.18.0"], &flagged)
                .with_published_at(crate::PublishTime::from_unix_secs(now - 3_600));
            assert_eq!(resolved_for("4.18.0", &fresh), "4.18.0");

            let aged = registry(&["4.18.1", "4.18.0"], &flagged)
                .with_published_at(crate::PublishTime::from_unix_secs(now - 10 * 86_400));
            assert_eq!(resolved_for("4.18.0", &aged), "4.18.1");
        }

        #[test]
        fn large_flagged_lists_are_filtered_in_linear_time() {
            use crate::test_util::scaling::{ExpectedGrowth, assert_scaling};

            let resolved = assert_scaling(
                "every newer version flagged",
                ExpectedGrowth::Linear,
                300_000,
                |count| {
                    let names: Vec<String> = (0..count).map(|i| format!("4.19.{i}")).collect();
                    let mut flagged: Vec<(&str, RemovalStatus)> = names
                        .iter()
                        .map(|v| (v.as_str(), RemovalStatus::AdvisoryDeprecated))
                        .collect();
                    flagged.push(("4.18.0", RemovalStatus::AdvisoryDeprecated));
                    let mut available: Vec<&str> = names.iter().map(String::as_str).collect();
                    available.push("4.18.0");
                    registry(&available, &flagged)
                },
                |pv| resolved_for("4.18.0", pv),
            );
            assert_eq!(resolved, "4.18.0");
        }

        #[test]
        fn steer_never_crosses_the_targets_major_line() {
            let pv = registry(
                &["7.4.3", "4.4.19", "4.4.18"],
                &deprecated(&["4.4.18", "4.4.19"]),
            );
            assert_eq!(resolved_for("4.4.18", &pv), "4.4.18");

            let with_clean_patch = registry(
                &["7.4.3", "4.4.20", "4.4.19", "4.4.18"],
                &deprecated(&["4.4.18", "4.4.19"]),
            );
            assert_eq!(resolved_for("4.4.18", &with_clean_patch), "4.4.20");
        }

        #[test]
        fn steer_for_a_zero_major_stays_on_the_minor_line() {
            let pv = registry(
                &["0.6.0", "0.5.2", "0.5.1"],
                &deprecated(&["0.5.1", "0.5.2"]),
            );
            assert_eq!(resolved_for("0.5.1", &pv), "0.5.1");
        }

        #[test]
        fn steer_never_exceeds_registry_latest() {
            let available: Arc<[ConcreteVersion]> = Arc::from(
                ["4.18.3", "4.18.2", "4.18.1", "4.18.0"]
                    .map(ConcreteVersion::new)
                    .to_vec(),
            );
            let pv = PackageVersions::new(ConcreteVersion::new("4.18.1"), available).with_yanked(
                Arc::from(vec![(
                    ConcreteVersion::new("4.18.0"),
                    RemovalStatus::AdvisoryDeprecated,
                )]),
            );
            assert_eq!(resolved_for("4.18.0", &pv), "4.18.1");

            let latest_deprecated = PackageVersions::new(
                ConcreteVersion::new("4.18.0"),
                Arc::from(vec![
                    ConcreteVersion::new("4.18.3"),
                    ConcreteVersion::new("4.18.0"),
                ]),
            )
            .with_yanked(Arc::from(vec![(
                ConcreteVersion::new("4.18.0"),
                RemovalStatus::AdvisoryDeprecated,
            )]));
            assert_eq!(resolved_for("4.18.0", &latest_deprecated), "4.18.0");
        }

        /// Every candidate is judged by its own age, not only `latest` (#2228).
        #[test]
        fn steer_skips_a_lost_or_too_young_candidate_below_latest() {
            let now = crate::PublishTime::now();
            let days_ago = |days: i64| {
                crate::ReleaseAge::Dated(crate::PublishTime::from_unix_secs(
                    now.as_unix_secs() - days * 86_400,
                ))
            };
            let lost = crate::ReleaseAge::Missing(crate::MissingPublishTime::LookupCut);
            for young_or_lost in [lost, days_ago(1)] {
                let pv = registry(
                    &["4.18.2", "4.18.1", "4.18.0"],
                    &[("4.18.0", RemovalStatus::AdvisoryDeprecated)],
                )
                .with_release_ages(Arc::from(vec![
                    days_ago(30),
                    young_or_lost,
                    days_ago(60),
                ]));
                assert_eq!(resolved_for("4.18.0", &pv), "4.18.2", "{young_or_lost:?}");
            }
        }

        #[test]
        fn four_segment_candidates_are_not_plain_releases() {
            let pv = registry(
                &["4.18.0.1", "4.18.0"],
                &[("4.18.0", RemovalStatus::AdvisoryDeprecated)],
            );
            assert_eq!(resolved_for("4.18.0", &pv), "4.18.0");
        }
    }

    /// The base bounds candidates by `latest` without lifting any other rule (#2664).
    #[test]
    fn candidates_bounded_by_base_still_skip_flagged_and_young_releases() {
        use std::sync::Arc;

        let now = crate::PublishTime::now();
        let days_ago = |days: i64| {
            crate::ReleaseAge::Dated(crate::PublishTime::from_unix_secs(
                now.as_unix_secs() - days * 86_400,
            ))
        };
        let releases: Arc<[ConcreteVersion]> =
            ["1.1.0-b", "1.0.0-a", "1.0.0-b", "1.0.0-c", "1.0.0-d"]
                .into_iter()
                .map(ConcreteVersion::new)
                .collect();
        let pv = PackageVersions::new(ConcreteVersion::new("1.0.0-a"), releases)
            .with_yanked(Arc::from(vec![(
                ConcreteVersion::new("1.0.0-c"),
                RemovalStatus::AdvisoryDeprecated,
            )]))
            .with_release_ages(Arc::from(vec![
                days_ago(30),
                days_ago(30),
                days_ago(30),
                days_ago(30),
                days_ago(1),
            ]));
        let candidates = FixCandidates::new(&pv, now);
        let base: fn(&str) -> &str =
            |version| version.split_once('-').map_or(version, |(base, _)| base);

        let picked: Vec<&str> = candidates
            .on_line_of_by_base("1.0.0", base)
            .map(ConcreteVersion::as_str)
            .collect();

        assert_eq!(picked, ["1.0.0-a", "1.0.0-b"]);
    }

    // --- plan_vulnerability_fix: #1344 requirement-already-admits-fix gate, #1347
    // requirement_is_unresolved hardening ---

    mod plan_vulnerability_fix_tests {
        use super::*;
        use crate::PackageName;
        use crate::VersionReq;
        use crate::lsp_helpers::RecognisedRequirement;
        use crate::lsp_helpers::test_support::{
            MOCK_FORMATTER, MockDep, StrictSemverFormatter, pkg,
        };
        use crate::lsp_helpers::{
            DiagnosticMessages, DiagnosticPolicy, OsvNaming, PackageNaming, PackageRendering,
            RequirementMatcher, RequirementResolution, SourcePolicy,
        };
        use crate::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };

        fn dep(name: &str, req: &str, version_range: crate::position::Range) -> MockDep {
            MockDep {
                name: PackageName::new(name),
                version_req: crate::VersionReq::new(req),
                version_range,
                name_range: crate::position::Range::default(),
            }
        }

        fn verified_dv(fixed_version: &str) -> DependencyVulnerabilities {
            let advisory = std::sync::Arc::new(
                Advisory::new(
                    "RUSTSEC-2024-0001".to_string(),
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

        /// Reproduces `GithubActionsFormatter`'s real semantics: `requirement_is_unresolved`
        /// is `true` for a full-SHA pin (it means "not decidable from text alone", not
        /// "unexpanded placeholder"), yet `format_version_replacing_for` still produces a
        /// legitimate SHA-preserving rewrite for it. Guards against reintroducing #1347's C1
        /// regression (gating `plan_vulnerability_fix` on `requirement_is_unresolved`, which
        /// would silently drop this ecosystem's working vulnerability remediation) — a real
        /// cross-crate `GithubActionsFormatter` can't be used here (`deps-core` cannot depend
        /// on `deps-github-actions`), so this mock reproduces its documented override shape
        /// instead.
        struct ShaPinFormatter;
        impl PackageNaming for ShaPinFormatter {}
        impl PackageRendering for ShaPinFormatter {
            fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                version.to_string()
            }
            fn package_url(&self, name: &crate::PackageName) -> String {
                name.as_str().to_string()
            }
            fn format_version_replacing(
                &self,
                version: &ConcreteVersion,
                _current: RecognisedRequirement<'_>,
            ) -> String {
                format!("{version} # v-resolved")
            }
        }
        impl RequirementResolution for ShaPinFormatter {
            fn recognises_bounded_requirement(
                &self,
                requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
            ) -> bool {
                crate::lsp_helpers::is_git_ref_name(requirement.as_str())
            }
            fn bounded_requirement_is_unresolved(
                &self,
                _requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
            ) -> bool {
                true
            }
        }
        impl DiagnosticMessages for ShaPinFormatter {}
        impl DiagnosticPolicy for ShaPinFormatter {}
        impl SourcePolicy for ShaPinFormatter {}
        impl OsvNaming for ShaPinFormatter {}
        impl crate::lsp_helpers::DependencyFormatter for ShaPinFormatter {
            type Dep = MockDep;
        }

        /// A caret range ("^1" is what Cargo/npm-shaped bare "1" compiles to) that already
        /// admits the fix target must suppress the edit — the declared requirement needs no
        /// manifest change, only a lock-file update.
        #[test]
        fn test_requirement_already_admitting_fix_returns_none() {
            let d = dep("serde", "1", range(0, 8, 0, 9));
            let dv = verified_dv("1.0.2");

            let planned = plan_vulnerability_fix(
                &d,
                d.version_range,
                "1",
                &dv,
                FixTargetContext::default(),
                &StrictSemverFormatter,
            );
            assert_eq!(planned, Err(VulnFixSkip::RequirementAlreadyResolves));
        }

        /// A fix target must keep the requirement's floor at the fixed version: a formatter whose
        /// plain rewrite lowers the floor (npm's bare partial `3` -> `4`) must not have that
        /// rendering reach `plan_verified_fix`.
        #[test]
        fn test_plan_verified_fix_uses_floor_safe_rendering() {
            struct PartialMajorFormatter;
            impl crate::lsp_helpers::PackageNaming for PartialMajorFormatter {}
            impl crate::lsp_helpers::PackageRendering for PartialMajorFormatter {
                fn format_version_for_text_edit(&self, v: &ConcreteVersion) -> String {
                    v.to_string()
                }
                fn format_version_replacing(
                    &self,
                    v: &ConcreteVersion,
                    _current: RecognisedRequirement<'_>,
                ) -> String {
                    v.as_str().split('.').next().unwrap_or_default().to_owned()
                }
                fn package_url(&self, name: &PackageName) -> String {
                    name.as_str().to_string()
                }
            }
            impl crate::lsp_helpers::RequirementResolution for PartialMajorFormatter {
                fn compile_bounded_requirement(
                    &self,
                    requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
                ) -> Option<Box<dyn crate::lsp_helpers::RequirementMatcher>> {
                    crate::lsp_helpers::compile_semver_requirement(requirement.get())
                }
            }
            impl crate::lsp_helpers::DiagnosticMessages for PartialMajorFormatter {}
            impl crate::lsp_helpers::DiagnosticPolicy for PartialMajorFormatter {}
            impl crate::lsp_helpers::SourcePolicy for PartialMajorFormatter {}
            impl crate::lsp_helpers::OsvNaming for PartialMajorFormatter {}
            impl crate::lsp_helpers::DependencyFormatter for PartialMajorFormatter {
                type Dep = MockDep;

                fn format_version_replacing_floor_for(
                    &self,
                    _dep: &MockDep,
                    v: &ConcreteVersion,
                    _current: RecognisedRequirement<'_>,
                ) -> String {
                    v.to_string()
                }
            }

            let d = dep("lodash", "3", range(0, 8, 0, 9));
            let planned =
                plan_verified_fix(&d, d.version_range, "3", "4.17.21", &PartialMajorFormatter)
                    .unwrap();
            assert_eq!(planned.edit.new_text, "4.17.21");
        }

        /// #1472 defense-in-depth: an oversized requirement must not trip
        /// `RequirementAlreadyResolves`, even when `bounded_requirement_already_resolves_to` would
        /// otherwise report `true` — proven via `ExactMatchFormatter`'s exact string-equality
        /// matcher, so an oversized requirement identical to the fix target trivially "already
        /// resolves" without the gate. With the gate, planning stops earlier with the distinct
        /// `OversizedRequirement` skip (#1665) — not `UnresolvedPlaceholder`, which the
        /// placeholder gate's fail-closed `true` for oversized text would otherwise report; the
        /// at-cap control proves the size check is a strict `>`, not `>=`.
        #[test]
        fn test_oversized_requirement_does_not_report_already_resolves() {
            use crate::lsp_helpers::MAX_REQUIREMENT_LEN;
            use crate::lsp_helpers::test_support::ExactMatchFormatter;

            let at_cap = "1".repeat(MAX_REQUIREMENT_LEN);
            let d = dep(
                "serde",
                &at_cap,
                range(0, 8, 0, 8 + u32::try_from(at_cap.len()).unwrap()),
            );
            assert_eq!(
                plan_verified_fix(&d, d.version_range, &at_cap, &at_cap, &ExactMatchFormatter),
                Err(VulnFixSkip::RequirementAlreadyResolves)
            );

            let oversized = "1".repeat(MAX_REQUIREMENT_LEN + 1);
            let d = dep(
                "serde",
                &oversized,
                range(0, 8, 0, 8 + u32::try_from(oversized.len()).unwrap()),
            );

            let planned = plan_verified_fix(
                &d,
                d.version_range,
                &oversized,
                &oversized,
                &ExactMatchFormatter,
            );

            assert_eq!(planned, Err(VulnFixSkip::OversizedRequirement));
        }

        /// #1665: the oversized check also covers the dependency's own requirement and version
        /// literal, not only the `current` text a caller passes in — each arm alone must yield
        /// `OversizedRequirement` rather than a placeholder or rewrite verdict.
        #[test]
        fn test_oversized_dependency_requirement_or_literal_is_oversized_skip() {
            use crate::lsp_helpers::MAX_REQUIREMENT_LEN;
            use crate::lsp_helpers::test_support::ExactMatchFormatter;

            struct LiteralDep {
                inner: MockDep,
                literal: String,
            }
            crate::impl_unprobed_dependency!(LiteralDep);
            impl Dependency for LiteralDep {
                fn name(&self) -> &PackageName {
                    self.inner.name()
                }
                fn name_range(&self) -> crate::position::Range {
                    self.inner.name_range()
                }
                fn version_requirement(&self) -> Option<&VersionReq> {
                    self.inner.version_requirement()
                }
                fn version_range(&self) -> Option<crate::position::Range> {
                    self.inner.version_range()
                }
                fn version_literal(&self) -> Option<&str> {
                    Some(&self.literal)
                }
                fn source(&self) -> crate::parser::DependencySource {
                    self.inner.source()
                }
            }

            let oversized = "1".repeat(MAX_REQUIREMENT_LEN + 1);

            let oversized_requirement = dep("serde", &oversized, range(0, 8, 0, 9));
            assert_eq!(
                plan_verified_fix(
                    &oversized_requirement,
                    oversized_requirement.version_range,
                    "1",
                    "2",
                    &ExactMatchFormatter,
                ),
                Err(VulnFixSkip::OversizedRequirement)
            );

            let oversized_literal = LiteralDep {
                inner: dep("serde", "1", range(0, 8, 0, 9)),
                literal: oversized,
            };
            assert_eq!(
                plan_verified_fix(
                    &oversized_literal,
                    range(0, 8, 0, 9),
                    "1",
                    "2",
                    &crate::lsp_helpers::test_support::MOCK_FORMATTER.for_dependency(),
                ),
                Err(VulnFixSkip::OversizedRequirement)
            );
        }

        /// A requirement the comparator confirms does NOT admit the fix target must still
        /// produce a rewrite — the #1344 gate must not suppress legitimate fixes.
        #[test]
        fn test_requirement_not_admitting_fix_returns_planned_edit() {
            let d = dep("serde", "0.9", range(0, 8, 0, 11));
            let dv = verified_dv("1.0.2");

            let planned = plan_vulnerability_fix(
                &d,
                d.version_range,
                "0.9",
                &dv,
                FixTargetContext::default(),
                &StrictSemverFormatter,
            )
            .expect("0.9 does not admit 1.0.2, so an edit must be planned");
            assert_eq!(planned.edit.new_text, "1.0.2");
            assert_eq!(planned.target.as_str(), "1.0.2");
        }

        /// An ecosystem with no `compile_bounded_requirement` override (e.g. GitHub Actions/GitLab CI)
        /// has no comparator to consult, so the gate is inert and the textual no-op guard is
        /// the only available signal — a genuinely different target must still be planned.
        #[test]
        fn test_no_compile_requirement_override_falls_back_to_no_op_guard() {
            let d = dep("serde", "1", range(0, 8, 0, 9));
            let dv = verified_dv("1.0.2");

            let planned = plan_vulnerability_fix(
                &d,
                d.version_range,
                "1",
                &dv,
                FixTargetContext::default(),
                &MOCK_FORMATTER,
            )
            .unwrap();
            assert_eq!(planned.edit.new_text, "\"1.0.2\"");
        }

        /// A malformed `fixed_versions` entry (as if it somehow reached this dependency's
        /// `advisories` despite OSV's own wire-boundary validation) must be rejected before
        /// any other gate runs — `VulnFixSkip::UnsafeVersion`, not a planned edit.
        #[test]
        fn test_unsafe_fix_version_is_rejected() {
            let d = dep("serde", "0.9", range(0, 8, 0, 11));
            // A space is not in `is_safe_version_string`'s allowlist.
            let dv = verified_dv("1.2.0 evil");

            let planned = plan_vulnerability_fix(
                &d,
                d.version_range,
                "0.9",
                &dv,
                FixTargetContext::default(),
                &MOCK_FORMATTER,
            );
            assert_eq!(planned, Err(VulnFixSkip::UnsafeVersion));
        }

        /// A genuine textual no-op — the formatter's rewrite is byte-identical to the literal
        /// fallback `current` text — must be `VulnFixSkip::NoOpRewrite`, distinct from
        /// `RequirementAlreadyResolves` above (no `compile_bounded_requirement` override here, so that
        /// gate never fires; this is the plain textual guard alone).
        #[test]
        fn test_true_no_op_rewrite_is_rejected() {
            let d = dep("serde", "1", range(0, 8, 0, 9));
            let dv = verified_dv("1.0.2");

            // `MOCK_FORMATTER.format_version_for_text_edit` quotes its input, so the
            // already-quoted literal fallback below is byte-identical to the planned rewrite.
            let planned = plan_vulnerability_fix(
                &d,
                d.version_range,
                "\"1.0.2\"",
                &dv,
                FixTargetContext::default(),
                &MOCK_FORMATTER.with_every_requirement_recognised(),
            );
            assert_eq!(planned, Err(VulnFixSkip::NoOpRewrite));
        }

        /// #1422 regression: a dependency with more than `ADVISORY_DISPLAY_CAP` advisories must
        /// still resolve and verify a fix computed from an advisory beyond that display cap —
        /// `resolve_recommended_fix`/`fix_target_is_verified` must read the full
        /// `MAX_ADVISORY_RECORDS`-capped `advisories` set, not the render-only
        /// `advisories_for_display` truncation.
        #[test]
        fn test_plan_vulnerability_fix_uses_advisory_beyond_display_cap() {
            use crate::osv::ADVISORY_DISPLAY_CAP;

            let mut advisories: Vec<std::sync::Arc<Advisory>> = (0..ADVISORY_DISPLAY_CAP + 3)
                .map(|i| {
                    std::sync::Arc::new(
                        Advisory::new(
                            format!("ADV-{i}"),
                            "2024-01-01T00:00:00Z".to_string(),
                            VulnSeverity::High,
                        )
                        .expect("valid osv id")
                        .with_fixed_versions(vec![OsvVersion::new("1.0.0")]),
                    )
                })
                .collect();
            // The true highest fix sits past ADVISORY_DISPLAY_CAP; every other advisory fixes
            // at a lower version.
            let beyond_cap_index = ADVISORY_DISPLAY_CAP + 1;
            advisories[beyond_cap_index] = std::sync::Arc::new(
                Advisory::new(
                    format!("ADV-{beyond_cap_index}"),
                    "2024-01-01T00:00:00Z".to_string(),
                    VulnSeverity::High,
                )
                .expect("valid osv id")
                .with_fixed_versions(vec![OsvVersion::new("2.0.0")]),
            );
            let total = advisories.len();
            let dv = DependencyVulnerabilities::new(Capped::new(advisories, total))
                .with_fix_target_status(UpgradeStatus::CandidateClean {
                    version: ConcreteVersion::new("2.0.0"),
                });

            let d = dep("serde", "0.9", range(0, 8, 0, 11));
            let planned = plan_vulnerability_fix(
                &d,
                d.version_range,
                "0.9",
                &dv,
                FixTargetContext::default(),
                &MOCK_FORMATTER,
            )
            .expect("fix beyond the display cap must still be recommended and verified");
            assert_eq!(planned.edit.new_text, "\"2.0.0\"");
            assert_eq!(planned.target.as_str(), "2.0.0");
        }

        /// A synthetic formatter mimicking a resolver that pins a bare requirement to its
        /// *lowest* admissible member (NuGet's bare `Version="1.0.0"` floor, #1344 C1) rather
        /// than following forward to the newest one. Its raw `compile_bounded_requirement` matcher is
        /// deliberately permissive (matches any version at or above the floor, exactly like
        /// NuGet's lower-bound-only shape) so this test proves `plan_vulnerability_fix` consults
        /// `bounded_requirement_already_resolves_to`'s override — which correctly refuses to
        /// suppress — rather than the raw matcher alone.
        struct FloorFormatter;

        struct FloorMatcher(String);
        impl RequirementMatcher for FloorMatcher {
            fn matches(&self, version: &ConcreteVersion) -> Option<bool> {
                Some(version.as_str() >= self.0.as_str())
            }

            fn strict_prerelease_exclusion(&self) -> bool {
                false
            }
        }

        impl PackageNaming for FloorFormatter {}
        impl PackageRendering for FloorFormatter {
            fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                version.to_string()
            }
            fn package_url(&self, name: &PackageName) -> String {
                name.as_str().to_string()
            }
        }
        impl RequirementResolution for FloorFormatter {
            fn compile_bounded_requirement(
                &self,
                requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
            ) -> Option<Box<dyn RequirementMatcher>> {
                Some(Box::new(FloorMatcher(requirement.as_str().to_string())))
            }

            fn bounded_requirement_already_resolves_to(
                &self,
                _requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
                _target: &ConcreteVersion,
            ) -> bool {
                // A floor never auto-follows forward — leaving it unedited always keeps
                // resolving to the floor itself, never to a higher target.
                false
            }
        }
        impl DiagnosticMessages for FloorFormatter {}
        impl DiagnosticPolicy for FloorFormatter {}
        impl SourcePolicy for FloorFormatter {}
        impl OsvNaming for FloorFormatter {}
        impl crate::lsp_helpers::DependencyFormatter for FloorFormatter {
            type Dep = MockDep;
        }

        /// #1344 C1 regression: a floor-shaped requirement must NOT be suppressed just
        /// because `compile_bounded_requirement`'s raw matcher admits the fix target — the resolver
        /// keeps pinning to the floor, so an edit is still the only way to actually apply the
        /// fix. See `deps-nuget`'s real `bounded_requirement_already_resolves_to` override for the
        /// concrete regression this mirrors.
        #[test]
        fn test_floor_shaped_requirement_still_returns_planned_edit() {
            let d = dep("nuget.pkg", "1.0.0", range(0, 8, 0, 15));
            let dv = verified_dv("1.0.2");

            // Sanity: the raw matcher alone would wrongly admit the fix, if the gate used it
            // directly instead of `bounded_requirement_already_resolves_to`.
            assert_eq!(
                FloorFormatter
                    .compile_requirement(&crate::VersionReq::new("1.0.0"))
                    .unwrap()
                    .matches(&ConcreteVersion::new("1.0.2")),
                Some(true)
            );

            let planned = plan_vulnerability_fix(
                &d,
                d.version_range,
                "1.0.0",
                &dv,
                FixTargetContext::default(),
                &FloorFormatter,
            )
            .expect("a floor-shaped requirement must not suppress the fix");
            assert_eq!(planned.edit.new_text, "1.0.2");
        }

        #[test]
        fn test_plan_vulnerability_fix_ignores_requirement_is_unresolved() {
            let action_dep = MockDep {
                name: pkg("some-action"),
                version_req: VersionReq::new("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                version_range: range(0, 9, 0, 49),
                name_range: crate::position::Range::default(),
            };
            let dv = verified_dv("1.2.0");

            let planned = plan_vulnerability_fix(
                &action_dep,
                action_dep.version_range,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &dv,
                FixTargetContext::default(),
                &ShaPinFormatter,
            );

            assert_eq!(
                planned.expect("fix must still be planned").edit.new_text,
                "1.2.0 # v-resolved"
            );
        }
    }
}
