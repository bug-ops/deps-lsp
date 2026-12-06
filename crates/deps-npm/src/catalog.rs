//! `catalog:` resolution for pnpm, Bun and Yarn (specs 046 and 106).
//!
//! The "catalogs" feature lets a workspace define one or more named version catalogs, and a member
//! `package.json` reference an entry by name instead of a literal semver range: `"react":
//! "catalog:"` (the default catalog) or `"react": "catalog:react17"` (a named one). The catalogs
//! live in a `pnpm-workspace.yaml` (pnpm), a `.yarnrc.yml` (Yarn >= 4.10) or the root
//! `package.json` (Bun); see [`CatalogSource`].
//!
//! # The totality invariant
//!
//! Once the `catalog:` gate fires for a document (at least one dependency value starts with
//! `catalog:`), [`apply`] assigns every such dependency a [`CatalogOutcome`] before returning.
//! Failure to obtain a usable catalog map — a non-`file:` manifest URI, no ancestor catalog
//! definition, a definition file that vanished or is not a regular file, malformed
//! YAML or JSON, or a duplicate default catalog — is itself an outcome, never a skip: after [`apply`]
//! runs, no dependency has `version_req == Some(s)` with `s.starts_with("catalog:")`. This is
//! what makes it structurally impossible for the "Update all outdated dependencies" quick-fix
//! or code lens to rewrite `"react": "catalog:"` into a literal version — both gate on
//! [`deps_core::Dependency::version_requirement`] being `Some`. The invariant is enforced by
//! splitting the work into a fallible half ([`load`], which may legitimately return `None`) and
//! a total half ([`apply`], which has no early return and consumes `load`'s `Option` as a value
//! rather than short-circuiting on it).
//!
//! The raw `catalog:...` specifier text stays available via [`CatalogOrigin::specifier`] for
//! hover to anchor to, even when `version_req` is `None`.
//!
//! # The `Resolved` path's *different* protection
//!
//! For [`CatalogOutcome::Resolved`], `version_requirement()` is deliberately `Some(range)` (so
//! the ordinary registry/hover/diagnostic pipeline runs) — the totality invariant above does
//! not apply to it, and cannot: `version_req` is not `None`. What still stops "Update all
//! outdated dependencies" from rewriting `"react": "catalog:"` into a literal version here is
//! `literal_span_matches` (`deps_core::lsp_helpers`): it compares the manifest text sliced at
//! `version_range` (still `"catalog:"` — the parser never rewrites the *span*, only
//! `version_req`) against `version_literal().unwrap_or(version_req.as_str())`, and
//! `"catalog:"` never equals a real semver range. This holds only because
//! [`crate::types::NpmDependency`] does not override
//! [`deps_core::Dependency::version_literal`] (the trait default is `None`). If a future change
//! adds that override for some other reason, it must special-case the `Resolved` catalog path
//! (return `None` for it, or something that still fails `literal_span_matches`) or this
//! protection silently disarms. See
//! `parser::tests::test_resolved_catalog_dependency_blocks_update_all_rewrite` for the pinning
//! regression test.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use deps_core::position::Range;
use url::Url;

use crate::types::{CatalogId, CatalogSource, NpmDependency, NpmDependencyOrigin};
use crate::workspace::{EntryValue, WorkspaceDocument, WorkspaceEntry};

/// Why a `pnpm-workspace.yaml`, once found, cannot resolve any catalog specifier at all.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigDefect {
    /// The file could not be parsed as YAML, exceeded a nesting/expansion guard, or repeats a
    /// key within one mapping.
    Malformed,
    /// Both a top-level `catalog:` block and a `catalogs.default:` section are present.
    /// pnpm's own `checkDefaultCatalogIsDefinedOnce` rejects the whole workspace manifest
    /// before returning any catalog map in this situation, so this defect applies to every
    /// catalog specifier in the workspace, not only default-catalog references.
    DuplicateDefaultCatalog,
}

/// Which catalogs a wrong-shaped section makes unresolvable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MisshapenScope {
    /// The section defines exactly this catalog.
    Catalog(CatalogId),
    /// The `catalogs` section itself is wrong-shaped, so no named catalog is defined.
    EveryNamed,
}

/// A catalog section whose value has the wrong shape, isolated to the catalogs it defines so the
/// other catalogs of the same file keep resolving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MisshapenSection {
    pub(crate) scope: MisshapenScope,
    /// Dotted key path of the offending section, e.g. `catalogs.a`.
    pub(crate) path: String,
}

impl MisshapenSection {
    fn affects(&self, id: &CatalogId) -> bool {
        match &self.scope {
            MisshapenScope::Catalog(own) => own == id,
            MisshapenScope::EveryNamed => matches!(id, CatalogId::Named(_)),
        }
    }
}

/// One catalog entry's YAML leaf value, classified during parsing so a non-string leaf (e.g.
/// `react: {version: ^18}`) can be told apart from a genuinely absent key later, without
/// unwrapping an unexpected shape and panicking (NFR-003).
#[derive(Debug, Clone, PartialEq, Eq)]
enum CatalogValue {
    /// A scalar string leaf — pnpm's only documented catalog-entry shape.
    Range(String),
    /// The entry exists but its value isn't a scalar string.
    Malformed,
}

/// A catalog entry as the `package.json` side sees it: its value and, when known, where in
/// `pnpm-workspace.yaml` its version text sits.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigEntry {
    value: CatalogValue,
    range: Option<Range>,
}

/// Where a catalog entry's version text lives, for pointing a `package.json` finding at it
/// (spec 078 FR-031).
///
/// `file` is the definition file's `file:` URL as found by the ancestor walk; deps-lsp
/// canonicalizes it (spec 066) when it converts the finding to an LSP diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntryLocation {
    /// The definition file (`pnpm-workspace.yaml`, `.yarnrc.yml` or `package.json`) containing
    /// the entry.
    pub file: Url,
    /// Range of the entry's version text in `file`.
    pub range: Range,
}

/// Parsed, catalog-relevant contents of one catalog definition file (`pnpm-workspace.yaml`,
/// `.yarnrc.yml` or a root `package.json`).
///
/// Keyed by typed catalog identity so a catalog literally named `default` cannot collide with
/// the default catalog. `defect` being set means the file is unusable for *any* catalog
/// specifier — see [`ConfigDefect`].
#[derive(Debug)]
pub struct CatalogDefinition {
    catalogs: HashMap<CatalogId, HashMap<String, ConfigEntry>>,
    defect: Option<ConfigDefect>,
    misshapen: Vec<MisshapenSection>,
    file: Option<Url>,
    source: CatalogSource,
    declares_catalog: bool,
}

impl CatalogDefinition {
    fn defective(defect: ConfigDefect, source: CatalogSource) -> Self {
        Self {
            catalogs: HashMap::new(),
            defect: Some(defect),
            misshapen: Vec::new(),
            file: None,
            source,
            declares_catalog: true,
        }
    }

    /// A parsed file that declares no catalog at all, so it is not a definition (spec 106 FR-001).
    fn without_catalogs(source: CatalogSource) -> Self {
        Self {
            catalogs: HashMap::new(),
            defect: None,
            misshapen: Vec::new(),
            file: None,
            source,
            declares_catalog: false,
        }
    }

    /// Whether this file is a catalog definition: a `pnpm-workspace.yaml` by existing, any other
    /// kind only when it declares `catalog` or `catalogs` (spec 106 FR-001).
    const fn is_definition(&self) -> bool {
        match self.source {
            CatalogSource::PnpmWorkspace => true,
            CatalogSource::YarnRc | CatalogSource::PackageJson => self.declares_catalog,
        }
    }

    fn from_entries(
        entries: impl IntoIterator<Item = WorkspaceEntry>,
        defect: Option<ConfigDefect>,
        misshapen: Vec<MisshapenSection>,
        file: Option<Url>,
        source: CatalogSource,
        declares_catalog: bool,
    ) -> Self {
        let mut catalogs: HashMap<CatalogId, HashMap<String, ConfigEntry>> = HashMap::new();
        for entry in entries {
            let (value, range) = match entry.value {
                EntryValue::Text { text, range } => (CatalogValue::Range(text), range),
                EntryValue::Empty { .. } | EntryValue::Unusable => (CatalogValue::Malformed, None),
            };
            catalogs
                .entry(entry.id)
                .or_default()
                .insert(entry.name, ConfigEntry { value, range });
        }
        Self {
            catalogs,
            defect,
            misshapen,
            file,
            source,
            declares_catalog,
        }
    }

    fn from_yaml_document(
        document: WorkspaceDocument,
        file: Option<Url>,
        source: CatalogSource,
    ) -> Self {
        let declares_catalog = document.declares_catalog;
        Self::from_entries(
            document.entries,
            document.defect,
            document.misshapen,
            file,
            source,
            declares_catalog,
        )
    }
}

/// Parses one definition file's catalog-relevant content into a [`CatalogDefinition`].
///
/// Infallible by design (see [`deps_core::MtimeFileCache::get_or_parse`]'s `parse` parameter):
/// every failure mode — depth/expansion guard rejection, unparseable YAML, a non-mapping
/// `catalog:`/`catalogs:`/`catalogs.<name>` — collapses to a defective
/// [`CatalogDefinition`] with [`ConfigDefect::Malformed`] rather than propagating an error,
/// so a broken definition file degrades this dependency's resolution instead of panicking or
/// blocking the rest of the document's diagnostics (NFR-003). The one exception is an
/// unparseable `package.json`, which is simply not a definition: a manifest being edited must
/// not turn every reference below it into a catalog defect.
fn parse_definition(content: &str, path: &Path, source: CatalogSource) -> CatalogDefinition {
    let file = Url::from_file_path(path).ok();
    match source {
        CatalogSource::PnpmWorkspace => parse_yaml_definition(
            content,
            file,
            source,
            crate::workspace::YamlCatalogFlavor::Pnpm,
        ),
        CatalogSource::YarnRc => parse_yaml_definition(
            content,
            file,
            source,
            crate::workspace::YamlCatalogFlavor::Yarn,
        ),
        CatalogSource::PackageJson => parse_package_json_definition(content, file),
    }
}

fn parse_yaml_definition(
    content: &str,
    file: Option<Url>,
    source: CatalogSource,
    flavor: crate::workspace::YamlCatalogFlavor,
) -> CatalogDefinition {
    match crate::workspace::parse_workspace_document_as(content, flavor) {
        Ok(document) => CatalogDefinition::from_yaml_document(document, file, source),
        Err(_) => CatalogDefinition::defective(ConfigDefect::Malformed, source),
    }
}

fn parse_package_json_definition(content: &str, file: Option<Url>) -> CatalogDefinition {
    let source = CatalogSource::PackageJson;
    let Ok(root) = deps_core::parse_json_checked::<serde_json::Value>(content.as_bytes()) else {
        return CatalogDefinition::without_catalogs(source);
    };
    let ast = deps_core::json_ast::JsonAst::parse(content);
    let table = deps_core::lsp_helpers::LineOffsetTable::new(content);
    let found = crate::package_catalog::read(&root, ast.as_ref(), content, &table);
    if !found.declares {
        return CatalogDefinition::without_catalogs(source);
    }
    let entries: Vec<WorkspaceEntry> = found.resolvable().cloned().collect();
    CatalogDefinition::from_entries(entries, None, found.misshapen, file, source, true)
}

/// Fuzz-only entry point for the catalog definition parsers (issue #727). Gated on the
/// `fuzzing` Cargo feature (never enabled by this crate's own default set) so this stays out of
/// the crate's public API surface in a normal build.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_parse_pnpm_workspace(content: &str) {
    for source in CatalogSource::PRECEDENCE {
        let _ = parse_definition(content, Path::new("/definition"), source);
    }
    let _ = crate::native::parse_pnpm(Path::new("/pnpm-workspace.yaml"), content);
}

/// Former name of [`CatalogDefinition`].
#[deprecated(since = "7.1.0", note = "renamed to `CatalogDefinition`")]
pub type PnpmWorkspaceConfig = CatalogDefinition;

/// Former name of [`CatalogDefinitionCache`].
#[deprecated(since = "7.1.0", note = "renamed to `CatalogDefinitionCache`")]
pub type PnpmWorkspaceCache = CatalogDefinitionCache;

/// Per-path memoization of catalog definition parses, invalidated by mtime.
///
/// The catalog analogue of [`crate::config::NpmConfigCache`], reusing the same
/// [`deps_core::MtimeFileCache`] primitive (spec NFR-001). One cache serves every
/// [`CatalogSource`]: a path has exactly one kind, fixed by its file name.
#[derive(Debug)]
pub struct CatalogDefinitionCache(deps_core::MtimeFileCache<CatalogDefinition>);

impl Default for CatalogDefinitionCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CatalogDefinitionCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self(deps_core::MtimeFileCache::new(
            deps_core::DEFAULT_MAX_CACHED_FILES,
            "catalog definition",
        ))
    }

    /// Returns `path`'s parsed contents as a `source` definition, from cache if `path`'s mtime
    /// is unchanged, else re-reading and re-parsing. `None` if `path` does not exist, is not a
    /// regular file (including a directory sharing the name), or cannot be read.
    fn get_or_parse(&self, path: &Path, source: CatalogSource) -> Option<Arc<CatalogDefinition>> {
        self.0
            .get_or_parse(path, |content| parse_definition(content, path, source))
    }
}

/// A parsed `catalog:` / `catalog:<name>` dependency value.
///
/// `catalog:` and `catalog:default` are the same reference (pnpm.io/catalogs: the shorthand is
/// documented as equivalent to the explicit long form for the default catalog only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatalogSpecifier<'a> {
    /// `catalog:` or `catalog:default`.
    Default,
    /// `catalog:<name>` for a non-empty, non-`default` `<name>`.
    Named(&'a str),
}

impl<'a> CatalogSpecifier<'a> {
    /// Parses `value` as a catalog specifier, or `None` if it doesn't start with `catalog:` at
    /// all (including the `npm:<pkg>@catalog:<name>` alias form — not detected; see
    /// [`apply`]'s doc).
    ///
    /// Deliberately does **not** trim whitespace around `<name>` — a conservative choice
    /// pending confirmation against pnpm's own specifier-parser source, not verified pnpm
    /// behavior. A trimmed name could only ever resolve something pnpm itself rejects, never
    /// the reverse, so declining to trim is the safe direction either way.
    pub(crate) fn parse(value: &'a str) -> Option<Self> {
        let name = value.strip_prefix("catalog:")?;
        match name {
            "" | "default" => Some(Self::Default),
            other => Some(Self::Named(other)),
        }
    }

    /// The catalog this specifier refers to.
    pub(crate) fn id(self) -> CatalogId {
        match self {
            Self::Default => CatalogId::Default,
            Self::Named(name) => CatalogId::from_name(name),
        }
    }
}

/// Why a `catalog:` / `catalog:<name>` specifier did or didn't resolve to a usable semver
/// range.
///
/// Every variant but [`Self::Resolved`] means [`deps_core::Dependency::version_requirement`]
/// is `None` for that dependency (see the module's totality invariant).
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum CatalogOutcome {
    /// Resolved to the given semver range, fed into the ordinary registry/hover/diagnostic
    /// pipeline exactly as a literal-range dependency would be.
    Resolved(String),
    /// The catalog entry exists but its value isn't a semver range pnpm's own `node-semver`
    /// would accept (e.g. `workspace:*`, a git URL) — hover-only, no diagnostic: a typo can't
    /// be told apart from a legitimate non-registry specifier, and a false warning is worse
    /// than silence.
    NonSemverEntry {
        /// The raw, unparsed catalog entry value.
        value: String,
    },
    /// The catalog entry exists but its value isn't even a scalar string (e.g.
    /// `react: {version: ^18}`) — distinct from [`Self::MissingEntry`] so the message doesn't
    /// send the user looking for a key that's right in front of them.
    MalformedEntry,
    /// No `pnpm-workspace.yaml` was found in any ancestor directory of the `package.json`
    /// being parsed (or the manifest has no filesystem directory to search from at all, e.g. a
    /// non-`file:` URI).
    NoWorkspaceFile,
    /// A `pnpm-workspace.yaml` was found but could not be parsed (invalid YAML, a nesting or
    /// expansion guard, a repeated key).
    MalformedWorkspaceFile,
    /// The referenced catalog's section (or the `catalogs` section holding it) has the wrong
    /// shape; every other catalog of the definition file still resolves.
    MisshapenSection {
        /// Dotted key path of the offending section, e.g. `catalogs.a`.
        section: String,
    },
    /// The workspace file defines the default catalog twice (a top-level `catalog:` block
    /// *and* a `catalogs.default:` section) — unresolvable, workspace-wide (see
    /// [`ConfigDefect::DuplicateDefaultCatalog`]).
    DuplicateDefaultCatalog,
    /// `catalog:<name>` names a catalog that doesn't exist in `catalogs:`.
    UnknownCatalog,
    /// The catalog entry exists and is a scalar string, but exceeds
    /// [`deps_core::lsp_helpers::MAX_REQUIREMENT_LEN`] — rejected before it ever reaches
    /// `node_semver::Range::parse` (CWE-400, #1483): `node_semver` allocates roughly 1.6 KB
    /// per `||` alternative in a range, so an unbounded, attacker-controlled
    /// `pnpm-workspace.yaml` entry (up to the 8 MiB `MAX_CACHED_FILE_BYTES` manifest cap)
    /// would otherwise turn into a large heap allocation on every dependency that
    /// references it, on every re-parse. No real pnpm catalog entry approaches this length —
    /// the same cap every other npm requirement path applies before compiling a range.
    RequirementTooLong,
    /// The referenced catalog exists (or the workspace file has neither a `catalog:` nor a
    /// `catalogs:` key at all, which behaves as an empty default catalog) but has no entry for
    /// this dependency's name.
    MissingEntry,
}

impl std::fmt::Debug for CatalogOutcome {
    /// Manual, not derived: `Resolved`/`NonSemverEntry` carry a raw catalog entry value that
    /// can be credential-shaped (e.g. a git-URL specifier with an embedded token) (CWE-532,
    /// #1222).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolved(range) => f
                .debug_tuple("Resolved")
                .field(&deps_core::net_policy::redact_declaration_key(range))
                .finish(),
            Self::NonSemverEntry { value } => f
                .debug_struct("NonSemverEntry")
                .field(
                    "value",
                    &deps_core::net_policy::redact_declaration_key(value),
                )
                .finish(),
            Self::MalformedEntry => f.debug_struct("MalformedEntry").finish(),
            Self::NoWorkspaceFile => f.debug_struct("NoWorkspaceFile").finish(),
            Self::MalformedWorkspaceFile => f.debug_struct("MalformedWorkspaceFile").finish(),
            Self::MisshapenSection { .. } => f.debug_struct("MisshapenSection").finish(),
            Self::DuplicateDefaultCatalog => f.debug_struct("DuplicateDefaultCatalog").finish(),
            Self::UnknownCatalog => f.debug_struct("UnknownCatalog").finish(),
            Self::MissingEntry => f.debug_struct("MissingEntry").finish(),
            Self::RequirementTooLong => f.debug_struct("RequirementTooLong").finish(),
        }
    }
}

/// Where a catalog-referencing dependency's resolution came from, and what happened.
///
/// Stored in [`crate::types::NpmDependencyOrigin::Manifest::catalog_ref`], `None` for every
/// non-catalog dependency.
///
/// Output-only: constructed internally by this module's own catalog resolution, never by
/// external code — no constructor is provided.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct CatalogOrigin {
    /// The raw `catalog:...` text as written in the manifest (e.g. `"catalog:react17"`).
    pub specifier: String,
    /// The referenced catalog.
    pub id: CatalogId,
    /// What resolving `specifier` against the workspace's catalog map produced.
    pub outcome: CatalogOutcome,
    /// Where the resolved entry's version text sits in its definition file, when the
    /// entry exists and its position is known (spec 078 FR-031).
    pub entry: Option<CatalogEntryLocation>,
    /// The kind of definition file the reference resolved against; `None` when no definition
    /// was found at all ([`CatalogOutcome::NoWorkspaceFile`]).
    pub source: Option<CatalogSource>,
}

impl std::fmt::Debug for CatalogOrigin {
    /// Manual, not derived: `specifier` is the raw `catalog:...` text as written, which can
    /// carry a credential-shaped value — and `id` is `specifier`'s own
    /// `strip_prefix("catalog:")` tail, so it must be redacted too or the same credential
    /// leaks through the adjacent field (CWE-532, #1222).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogOrigin")
            .field(
                "specifier",
                &deps_core::net_policy::redact_declaration_key(&self.specifier),
            )
            .field("id", &self.id)
            .field("outcome", &self.outcome)
            .field("entry", &self.entry)
            .field("source", &self.source)
            .finish()
    }
}

/// Length-bounds `s` (Unicode scalar values) before it is wrapped for interpolation into a
/// diagnostic or hover message — bounds any single attacker-controlled fragment (the raw
/// specifier, a dependency name, or a catalog name, all ultimately sourced from a cloned
/// repository's `package.json`/`pnpm-workspace.yaml`; security audit LOW finding: without a
/// bound, a multi-megabyte catalog entry value renders in full on every hover). Shares
/// [`deps_core::lsp_helpers::MAX_DIAGNOSTIC_VALUE_CHARS`] rather than declaring its own
/// duplicate constant (issue #1278).
fn bounded(s: &str) -> std::borrow::Cow<'_, str> {
    deps_core::lsp_helpers::truncate_for_diagnostic(
        s,
        deps_core::lsp_helpers::MAX_DIAGNOSTIC_VALUE_CHARS,
    )
}

/// Composes [`deps_core::net_policy::sanitize_invisible`] with `escape`, sanitizing *before*
/// escaping — the ordering both [`CatalogOrigin::diagnostic_message`] and
/// [`CatalogOrigin::hover_detail`] depend on (an unescaped invisible/bidi character must
/// never reach `escape`, which doesn't itself neutralize it). Both methods build their
/// `code`/`text` closures as this same composition with a different `escape`, so this is the
/// one place that ordering invariant is expressed rather than four near-identical closures.
fn sanitize_then(escape: impl Fn(&str) -> String) -> impl Fn(&str) -> String {
    move |s: &str| escape(&deps_core::net_policy::sanitize_invisible(s))
}

impl CatalogOrigin {
    /// The diagnostic message for this outcome, or `None` when nothing should be reported —
    /// either the specifier resolved cleanly, or (for [`CatalogOutcome::NonSemverEntry`]) a
    /// warning would be less accurate than silence (see that variant's doc).
    ///
    /// Plain text: an LSP diagnostic message is never rendered as Markdown by any client, so
    /// this leaves `dependency_name`/catalog names unescaped (only length-bounded) rather than
    /// paying `escape_markdown`'s backslash-per-punctuation cost for common, harmless values
    /// like a scoped package name (`@myorg/pkg`). See [`Self::hover_detail`] for the sibling
    /// rendering that *does* feed Markdown and therefore must escape.
    ///
    /// Still sanitized against Trojan-Source bidi-override / invisible-character injection
    /// (CWE-117, #1256) via [`deps_core::net_policy::sanitize_invisible`] — `render()`'s inputs
    /// are already length-bounded by `bounded()`, so only sanitization (not a second, different
    /// truncation bound) is applied here. Both the `code` closure (wrapping the raw
    /// `catalog:...` specifier, which `render()` feeds into most of its non-`None` match arms)
    /// and the `text` closure (wrapping `dependency_name`/catalog name) sanitize — the
    /// specifier is just as attacker-controlled as either name.
    #[must_use]
    pub fn diagnostic_message(&self, dependency_name: &str) -> Option<String> {
        self.render(
            dependency_name,
            sanitize_then(|s: &str| format!("`{s}`")),
            sanitize_then(str::to_string),
        )
    }

    /// The message suffix naming where a resolved `catalog:` reference's version is set,
    /// e.g. `(set in pnpm-workspace.yaml, catalog react17)` (spec 078 FR-031).
    ///
    /// Plain text, sanitized and length-bounded like [`Self::diagnostic_message`], because the
    /// catalog name is attacker-controlled.
    #[must_use]
    pub fn workspace_entry_note(&self) -> String {
        let name = sanitize_then(str::to_string)(&bounded(self.id.name()));
        let file = self.definition_label();
        format!("(set in {file}, catalog {name})")
    }

    /// Markdown-safe rendering of this outcome for the hover `**Catalog**` line.
    ///
    /// Security audit HIGH finding: this string is spliced directly into
    /// `MarkupKind::Markdown` hover content, unlike [`Self::diagnostic_message`]'s plain-text
    /// diagnostic — so every attacker-controlled fragment must go through
    /// [`deps_core::lsp_helpers::markdown_code_span`] (the specifier/range/value) or
    /// [`deps_core::lsp_helpers::escape_markdown`] (a dependency or catalog name) before
    /// interpolation, closing the Markdown-breakout (`` ` `` / `]( `) and auto-loaded-image
    /// (`![]()`) vectors a raw `format!` would otherwise open.
    ///
    /// #1266: every fragment is also run through
    /// [`deps_core::net_policy::sanitize_invisible`] *before* the Markdown escaping above,
    /// matching [`Self::diagnostic_message`]'s strength rather than
    /// `markdown_code_span`/`escape_markdown`'s own narrower, bidi/invisible-only filter
    /// (`is_markdown_unsafe`). That narrower filter is deliberately kept as-is for its
    /// *other* callers — it also renders genuinely free-form registry prose (hover
    /// descriptions, OSV advisory summaries), which can legitimately carry a right-to-left
    /// mark or an emoji ZWJ sequence a whole-category sweep would mangle (see
    /// `is_markdown_unsafe`'s own doc). None of `CatalogOrigin`'s fields are free text,
    /// though: `specifier`/`range`/`value` are catalog-entry version strings and
    /// `dependency_name`/catalog name are identifiers — the same name-shaped category
    /// [`deps_core::net_policy::sanitize_invisible`]'s own doc says is always safe to sweep
    /// in full. For every outcome [`Self::diagnostic_message`] also renders (`render()`'s
    /// arms), this matches that sibling's existing sanitization strength, closing the gap
    /// for a non-bidi `Cf` character outside `is_markdown_unsafe`'s enumerated ranges (e.g.
    /// U+0600 ARABIC NUMBER SIGN — U+206A, this doc's original example, is itself now
    /// blocked by `is_markdown_unsafe` as of #1323, but U+0600 remains a deliberately
    /// exempt prefixed-format sign, see that function's own doc), which previously reached
    /// hover unmodified while the diagnostic already stripped it. [`CatalogOutcome::Resolved`]/
    /// [`CatalogOutcome::NonSemverEntry`] have no `diagnostic_message` text at all
    /// (`render()` returns `None` for both, see that outcome's own doc) — for those two,
    /// this is new strengthening, not restored parity with a sibling that doesn't exist.
    #[must_use]
    pub fn hover_detail(&self, dependency_name: &str) -> String {
        use deps_core::lsp_helpers::{escape_markdown, markdown_code_span};

        let code = sanitize_then(markdown_code_span);
        let text = sanitize_then(escape_markdown);

        match &self.outcome {
            CatalogOutcome::Resolved(range) => format!(
                "{} → {}",
                code(&bounded(&self.specifier)),
                code(&bounded(range))
            ),
            CatalogOutcome::NonSemverEntry { value } => format!(
                "{} → {} (not a version range)",
                code(&bounded(&self.specifier)),
                code(&bounded(value))
            ),
            _ => self.render(dependency_name, code, text).unwrap_or_default(),
        }
    }

    /// The file kind a message names: the definition the reference resolved against.
    pub(crate) fn definition_label(&self) -> &'static str {
        self.source
            .map_or("the catalog definition", CatalogSource::file_label)
    }

    /// Shared message shape for every non-`Resolved`/`NonSemverEntry` outcome — `code` wraps
    /// the (length-bounded) specifier, `text` wraps a (length-bounded) dependency or catalog
    /// name. Two callers, two escaping strategies (see [`Self::diagnostic_message`] vs
    /// [`Self::hover_detail`]), one message shape to keep them from drifting apart.
    fn render(
        &self,
        dependency_name: &str,
        code: impl Fn(&str) -> String,
        text: impl Fn(&str) -> String,
    ) -> Option<String> {
        let specifier = code(&bounded(&self.specifier));
        let dependency_name = text(&bounded(dependency_name));
        let file = self.definition_label();
        let catalog_phrase = match &self.id {
            CatalogId::Default => "the default catalog".to_string(),
            CatalogId::Named(name) => format!("catalog '{}'", text(&bounded(name.as_str()))),
        };

        match &self.outcome {
            CatalogOutcome::Resolved(_) | CatalogOutcome::NonSemverEntry { .. } => None,
            CatalogOutcome::MalformedEntry => Some(format!(
                "the entry for '{dependency_name}' in {catalog_phrase} of {file} is not a version string"
            )),
            CatalogOutcome::MissingEntry => Some(format!(
                "{specifier} has no entry for '{dependency_name}' in {catalog_phrase} of {file}"
            )),
            CatalogOutcome::RequirementTooLong => Some(format!(
                "the entry for '{dependency_name}' in {catalog_phrase} of {file} \
                 exceeds the {}-byte limit for a version range and was not parsed",
                deps_core::lsp_helpers::MAX_REQUIREMENT_LEN
            )),
            CatalogOutcome::UnknownCatalog => {
                let name = text(&bounded(self.id.name()));
                Some(format!(
                    "{specifier} refers to catalog '{name}', which is not defined in {file}"
                ))
            }
            CatalogOutcome::NoWorkspaceFile => Some(format!(
                "{specifier} requires a catalog definition in an ancestor directory (a \
                 pnpm-workspace.yaml, a `catalog`/`catalogs` section of .yarnrc.yml, or a \
                 `catalog`/`catalogs` field of a root package.json); none was found"
            )),
            CatalogOutcome::MalformedWorkspaceFile => Some(format!(
                "{file} could not be parsed; {specifier} cannot be resolved"
            )),
            CatalogOutcome::MisshapenSection { section } => {
                let noun = match self.source {
                    Some(CatalogSource::PackageJson) => "an object",
                    Some(CatalogSource::PnpmWorkspace | CatalogSource::YarnRc) | None => {
                        "a mapping"
                    }
                };
                Some(format!(
                    "{} in {file} is not {noun}; {specifier} cannot be resolved",
                    code(&bounded(section))
                ))
            }
            CatalogOutcome::DuplicateDefaultCatalog => Some(format!(
                "{file} defines the default catalog twice (top-level `catalog:` and \
                 `catalogs.default:`); pnpm rejects this, so {specifier} cannot be resolved"
            )),
        }
    }
}

/// Resolves one dependency's already-parsed catalog `id` against `config`, returning the
/// outcome and, when the entry exists and was located, its position in the definition file.
fn resolve(
    config: Option<&CatalogDefinition>,
    id: &CatalogId,
    dependency_name: &str,
) -> (CatalogOutcome, Option<CatalogEntryLocation>) {
    let Some(config) = config else {
        return (CatalogOutcome::NoWorkspaceFile, None);
    };
    if let Some(defect) = config.defect {
        let outcome = match defect {
            ConfigDefect::Malformed => CatalogOutcome::MalformedWorkspaceFile,
            ConfigDefect::DuplicateDefaultCatalog => CatalogOutcome::DuplicateDefaultCatalog,
        };
        return (outcome, None);
    }

    if let Some(section) = config.misshapen.iter().find(|section| section.affects(id)) {
        let section = section.path.clone();
        return (CatalogOutcome::MisshapenSection { section }, None);
    }

    let Some(catalog) = config.catalogs.get(id) else {
        // Spec §6: no `catalog:`/`catalogs:` at all is "no entry" for default, not "unknown".
        let outcome = match id {
            CatalogId::Default => CatalogOutcome::MissingEntry,
            CatalogId::Named(_) => CatalogOutcome::UnknownCatalog,
        };
        return (outcome, None);
    };

    let Some(entry) = catalog.get(dependency_name) else {
        return (CatalogOutcome::MissingEntry, None);
    };
    let location = config
        .file
        .clone()
        .zip(entry.range)
        .map(|(file, range)| CatalogEntryLocation { file, range });
    let outcome = match &entry.value {
        CatalogValue::Malformed => CatalogOutcome::MalformedEntry,
        CatalogValue::Range(range) => match crate::formatter::parse_range_safe(range) {
            Ok(_) => CatalogOutcome::Resolved(range.clone()),
            Err(crate::RangeParseError::TooLong { .. }) => CatalogOutcome::RequirementTooLong,
            Err(crate::RangeParseError::Malformed(_) | crate::RangeParseError::Panicked) => {
                CatalogOutcome::NonSemverEntry {
                    value: range.clone(),
                }
            }
        },
    };
    (outcome, location)
}

/// Probes one directory for catalog definitions of every [`CatalogSource`], in the fixed
/// [`CatalogSource::PRECEDENCE`] order.
///
/// A `pnpm-workspace.yaml` is a definition by existing (pnpm's own `find-workspace-dir` rule);
/// a `.yarnrc.yml` or `package.json` only when it declares `catalog` or `catalogs`. `exists()`,
/// not `is_file()`: a directory sharing a definition's name still counts as found for pnpm — the
/// file-type check belongs to `CatalogDefinitionCache::get_or_parse`, so a different ancestor's file
/// is never silently substituted.
fn definitions_in(dir: &Path, cache: &CatalogDefinitionCache) -> Vec<Arc<CatalogDefinition>> {
    CatalogSource::PRECEDENCE
        .into_iter()
        .filter_map(|source| {
            let path = dir.join(source.file_label());
            if !deps_core::fs_probe::exists(&path) {
                return None;
            }
            match (cache.get_or_parse(&path, source), source) {
                (Some(definition), _) => definition.is_definition().then_some(definition),
                (None, CatalogSource::PnpmWorkspace) => Some(Arc::new(
                    CatalogDefinition::defective(ConfigDefect::Malformed, source),
                )),
                (None, CatalogSource::YarnRc | CatalogSource::PackageJson) => None,
            }
        })
        .collect()
}

/// Picks the definition of the package manager that owns `dir` (spec 106 FR-002): the first
/// candidate whose lock file sits in `dir`, else the first by precedence (pnpm, Yarn, Bun).
fn choose_definition(
    dir: &Path,
    candidates: Vec<Arc<CatalogDefinition>>,
) -> Option<Arc<CatalogDefinition>> {
    let owned = candidates.iter().position(|definition| {
        definition
            .source
            .lockfiles()
            .iter()
            .any(|lockfile| deps_core::fs_probe::exists(&dir.join(lockfile)))
    });
    candidates.into_iter().nth(owned.unwrap_or(0))
}

/// Walks up from `manifest_dir` (its own directory included) to the nearest directory holding a
/// catalog definition of any kind; the first such directory wins and the walk stops there
/// (spec 106 FR-001), matching the single-root-per-tree design of every supported manager.
fn find_definition(
    manifest_dir: &Path,
    cache: &CatalogDefinitionCache,
) -> Option<Arc<CatalogDefinition>> {
    deps_core::fs_probe::config_ancestors(manifest_dir)
        .find_map(|dir| choose_definition(dir, definitions_in(dir, cache)))
}

/// The fallible half of catalog resolution: locates and parses the nearest catalog definition.
///
/// A definition is a `pnpm-workspace.yaml`, a `.yarnrc.yml` with catalog sections, or a
/// `package.json` declaring `catalog`/`catalogs`; the walk starts at `manifest_dir` itself.
/// `None` means there is nothing to resolve against — no `manifest_dir` at all (e.g. a
/// non-`file:` manifest URI), or no ancestor definition found. A definition file that was found
/// but is unreadable (vanished between discovery and read, or is not a regular file) instead
/// comes back as a defective [`CatalogDefinition`] carrying [`ConfigDefect::Malformed`], not
/// `None` — [`apply`] treats both `None` and a defective config as an unresolved outcome, but
/// keeping them distinct here matches [`deps_core::MtimeFileCache::get_or_parse`]'s own contract.
///
/// # Examples
///
/// ```
/// use deps_npm::catalog::{CatalogDefinitionCache, load};
/// use std::path::Path;
///
/// let cache = CatalogDefinitionCache::new();
/// assert!(load(Some(Path::new("/nonexistent/workspace")), &cache).is_none());
/// assert!(load(None, &cache).is_none());
/// ```
#[must_use]
pub fn load(
    manifest_dir: Option<&Path>,
    cache: &CatalogDefinitionCache,
) -> Option<Arc<CatalogDefinition>> {
    find_definition(manifest_dir?, cache)
}

/// The total half of catalog resolution.
///
/// Assigns every `catalog:`-referencing dependency in `deps` a [`CatalogOrigin`] (and rewrites
/// `version_req` for a resolved one), including when `config` is `None`. See the module's
/// totality invariant.
///
/// The base `npm:<pkg>@<version>` alias form (issue #654) is resolved earlier, by
/// `parser::parse_npm_alias`, before `apply` ever sees the dependency. Deliberately still does
/// not detect the pnpm-catalog *combination* form `"npm:<pkg>@catalog:<name>"`, though:
/// `parse_npm_alias` itself declines to resolve it (see that function's doc) precisely so it
/// reaches `apply` as the original, unaliased literal value — and `CatalogSpecifier::parse`
/// above only matches a bare `catalog:` prefix, so this combination form still falls through
/// unresolved here too. No user story covers it and it is not a regression (today's
/// pre-feature behavior is identical); see `docs/ECOSYSTEM_GUIDE.md`'s pnpm Catalogs "Known
/// limitations".
pub fn apply(deps: &mut [NpmDependency], config: Option<&CatalogDefinition>) {
    for dep in deps {
        let NpmDependencyOrigin::Manifest { catalog_ref, .. } = &mut dep.origin else {
            continue;
        };
        let Some(raw) = dep.version_req.as_ref().map(deps_core::VersionReq::as_str) else {
            continue;
        };
        let Some(specifier) = CatalogSpecifier::parse(raw) else {
            continue;
        };

        let specifier_text = raw.to_string();
        let id = specifier.id();

        let (outcome, entry) = resolve(config, &id, dep.name.as_str());
        dep.version_req = match &outcome {
            CatalogOutcome::Resolved(range) => Some(deps_core::VersionReq::from(range.clone())),
            _ => None,
        };
        *catalog_ref = Some(CatalogOrigin {
            specifier: specifier_text,
            id,
            source: config.map(|definition| definition.source),
            outcome,
            entry,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NpmDependencySection;
    use deps_core::Range;
    use std::assert_matches;

    fn dep(name: &str, version_req: &str) -> NpmDependency {
        NpmDependency {
            name: name.into(),
            name_range: Range::default(),
            version_req: Some(version_req.into()),
            version_range: Some(Range::default()),
            origin: NpmDependencyOrigin::Manifest {
                section: NpmDependencySection::Dependencies,
                catalog_ref: None,
            },
            source: deps_core::parser::DependencySource::Registry,
            registry_entry: None,
            native_cooldown: None,
            package: None,
        }
    }

    fn workspace(dir: &std::path::Path, content: &str) {
        std::fs::write(dir.join("pnpm-workspace.yaml"), content).unwrap();
    }

    #[test]
    fn test_apply_resolved_entry_carries_its_workspace_location() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(
            root.path(),
            "catalogs:\n  legacy:\n    react: \"^16.0.0\"\n",
        );
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:legacy")];
        apply(&mut deps, config.as_deref());

        let origin = deps[0].catalog_ref().unwrap();
        assert_eq!(origin.id, CatalogId::from_name("legacy"));
        let location = origin.entry.as_ref().expect("entry located");
        assert_eq!(
            location.file,
            Url::from_file_path(root.path().join("pnpm-workspace.yaml")).unwrap()
        );
        assert_eq!(location.range.start.line, 2);
        assert_eq!(location.range.start.character, 12);
        assert_eq!(location.range.end.character, 19);
    }

    #[test]
    fn test_apply_empty_entry_is_a_malformed_entry_for_package_json() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  react:\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MalformedEntry
        );
    }

    #[test]
    fn test_oversized_workspace_file_degrades_to_malformed() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        let filler = "# padding padding padding padding padding padding padding\n";
        let mut content = String::from("catalog:\n  react: ^18.0.0\n");
        while content.len()
            <= usize::try_from(deps_core::mtime_cache::MAX_CACHED_FILE_BYTES).unwrap()
        {
            content.push_str(filler);
        }
        workspace(root.path(), &content);
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MalformedWorkspaceFile
        );
    }

    #[test]
    fn test_apply_missing_entry_has_no_location() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  vue: ^3.0.0\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].catalog_ref().unwrap().entry, None);
    }

    #[test]
    fn test_catalog_named_default_resolves_as_the_default_catalog() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalogs:\n  default:\n    react: ^18.0.0\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:"), dep("react", "catalog:default")];
        apply(&mut deps, config.as_deref());

        for dep in &deps {
            assert_eq!(dep.catalog_ref().unwrap().id, CatalogId::Default);
            assert_eq!(dep.version_req, Some("^18.0.0".into()));
        }
    }

    #[test]
    fn test_catalog_entry_dependency_is_never_rewritten_by_apply() {
        let mut entry = dep("react", "catalog:");
        entry.origin = NpmDependencyOrigin::CatalogEntry {
            id: CatalogId::Default,
            site: crate::types::CatalogSite::TopLevelCatalog,
        };
        let mut deps = vec![entry];
        apply(&mut deps, None);
        assert_eq!(deps[0].version_req, Some("catalog:".into()));
        assert_eq!(deps[0].catalog_ref(), None);
    }

    deps_core::debug_redaction_conformance!(
        test_catalog_origin_debug_redacts_credentials,
        2,
        CatalogOrigin {
            specifier: deps_core::conformance::CREDENTIAL_PROBE_KEY.to_string(),
            id: CatalogId::from_name(deps_core::conformance::CREDENTIAL_PROBE_KEY),
            outcome: CatalogOutcome::MissingEntry,
            entry: None,
            source: None,
        },
    );

    deps_core::debug_redaction_conformance!(
        test_catalog_outcome_resolved_debug_redacts_credentials,
        1,
        CatalogOutcome::Resolved(deps_core::conformance::CREDENTIAL_PROBE_KEY.to_string()),
    );

    deps_core::debug_redaction_conformance!(
        test_catalog_outcome_non_semver_entry_debug_redacts_credentials,
        1,
        CatalogOutcome::NonSemverEntry {
            value: deps_core::conformance::CREDENTIAL_PROBE_KEY.to_string(),
        },
    );

    // --- CatalogSpecifier::parse ---

    #[test]
    fn test_parse_shorthand_and_explicit_default_are_the_same() {
        assert_eq!(
            CatalogSpecifier::parse("catalog:"),
            CatalogSpecifier::parse("catalog:default")
        );
        assert_eq!(
            CatalogSpecifier::parse("catalog:"),
            Some(CatalogSpecifier::Default)
        );
    }

    #[test]
    fn test_parse_named() {
        assert_eq!(
            CatalogSpecifier::parse("catalog:react17"),
            Some(CatalogSpecifier::Named("react17"))
        );
    }

    #[test]
    fn test_parse_non_catalog_value_is_none() {
        assert_eq!(CatalogSpecifier::parse("^18.3.0"), None);
        assert_eq!(CatalogSpecifier::parse("workspace:*"), None);
    }

    // --- apply / load end-to-end (US-001..US-004, edge-case table) ---

    #[test]
    fn test_apply_default_catalog_resolves() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  react: ^18.3.0\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, Some("^18.3.0".into()));
        assert_matches!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::Resolved(ref r) if r == "^18.3.0"
        );
    }

    #[test]
    fn test_apply_named_catalog_beats_default() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(
            root.path(),
            "catalog:\n  react: ^18.3.0\ncatalogs:\n  react17:\n    react: ^17.0.2\n",
        );
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:react17")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, Some("^17.0.2".into()));
    }

    #[test]
    fn test_apply_catalog_default_alias_resolves_like_shorthand() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  react: ^18.3.0\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:default")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, Some("^18.3.0".into()));
    }

    #[test]
    fn test_apply_catalogs_default_section_alone_defines_default() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalogs:\n  default:\n    react: ^18.3.0\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, Some("^18.3.0".into()));
    }

    #[test]
    fn test_apply_missing_entry() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  react: ^18.3.0\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("left-pad", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, None);
        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MissingEntry
        );
        assert!(
            deps[0]
                .catalog_ref()
                .unwrap()
                .diagnostic_message("left-pad")
                .unwrap()
                .contains("left-pad")
        );
    }

    #[test]
    fn test_apply_unknown_catalog() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  react: ^18.3.0\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:react17")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, None);
        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::UnknownCatalog
        );
    }

    #[test]
    fn test_apply_no_workspace_file_found_anywhere() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("left-pad", "catalog:missing-entry")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, None);
        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::NoWorkspaceFile
        );
    }

    #[test]
    fn test_apply_no_manifest_dir_is_no_workspace_file() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let cache = CatalogDefinitionCache::new();
        let config = load(None, &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, None);
        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::NoWorkspaceFile
        );
    }

    #[test]
    fn test_apply_workspace_file_with_neither_key_is_missing_entry_not_unknown() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "packages:\n  - packages/*\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MissingEntry
        );
    }

    #[test]
    fn test_apply_duplicate_default_catalog_is_workspace_wide() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(
            root.path(),
            "catalog:\n  react: ^18.3.0\ncatalogs:\n  default:\n    react: ^18.3.0\n  react17:\n    react: ^17.0.2\n",
        );
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:"), dep("react", "catalog:react17")];
        apply(&mut deps, config.as_deref());

        for d in &deps {
            assert_eq!(d.version_req, None);
            assert_eq!(
                d.catalog_ref().unwrap().outcome,
                CatalogOutcome::DuplicateDefaultCatalog
            );
        }
    }

    #[test]
    fn test_apply_non_mapping_catalog_shape_is_misshapen_not_panicking() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog: \"not-a-map\"\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MisshapenSection {
                section: "catalog".to_string()
            }
        );
    }

    #[test]
    fn test_apply_non_mapping_catalogs_sequence_is_misshapen() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalogs:\n  - a\n  - b\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:x")];
        apply(&mut deps, config.as_deref());

        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MisshapenSection {
                section: "catalogs".to_string()
            }
        );
    }

    #[test]
    fn test_apply_null_top_level_catalog_is_absent_not_malformed_and_not_duplicate() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(
            root.path(),
            "catalog:\ncatalogs:\n  default:\n    react: ^18.3.0\n",
        );
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        // M2: a null top-level `catalog:` is absent, so `catalogs.default` alone defines the
        // default catalog — never `Malformed`, never `DuplicateDefaultCatalog`.
        assert_eq!(deps[0].version_req, Some("^18.3.0".into()));
    }

    #[test]
    fn test_apply_malformed_yaml_is_malformed_workspace_file() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog: [unterminated\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, None);
        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MalformedWorkspaceFile
        );
    }

    #[test]
    fn test_apply_non_string_entry_value_is_malformed_entry() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  react:\n    version: \"^18\"\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, None);
        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MalformedEntry
        );
        let message = deps[0]
            .catalog_ref()
            .unwrap()
            .diagnostic_message("react")
            .unwrap();
        assert!(message.contains("react"));
        assert!(message.contains("not a version string"));
    }

    /// #721: an unquoted, numeric-looking catalog range (`react: 1.2`, parsed by
    /// `yaml-rust2` as `Yaml::Real`, not `Yaml::String`) is valid YAML and a valid
    /// pnpm catalog entry — it must resolve as a range, not be misclassified as
    /// `MalformedEntry` the way a plain `Yaml::as_str()` read would.
    #[test]
    fn test_apply_unquoted_numeric_catalog_range_resolves() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  react: 1.2\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, Some("1.2".into()));
        assert_matches!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::Resolved(ref r) if r == "1.2"
        );
    }

    /// #1639: a bare wildcard-major catalog range (npm's own "any version" syntax) now
    /// resolves through `parse_range_safe` instead of being misreported as
    /// [`CatalogOutcome::NonSemverEntry`] — `resolve` routes every catalog range through the
    /// same wrapper `deps-npm`'s other call sites use, so this call site inherited the fix
    /// automatically; this test pins that it actually did.
    #[test]
    fn test_apply_catalog_wildcard_tilde_range_resolves() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  left-pad: \"~*\"\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("left-pad", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, Some("~*".into()));
        assert_matches!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::Resolved(ref r) if r == "~*"
        );
    }

    /// #1483 (CWE-400): a catalog entry longer than `MAX_REQUIREMENT_LEN` must be rejected
    /// before it ever reaches `node_semver::Range::parse`, which allocates roughly 1.6 KB per
    /// `||` alternative and so is a resource-exhaustion vector on an unbounded string.
    #[test]
    fn test_apply_oversized_range_rejected_before_parse() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        let oversized = "1".repeat(deps_core::lsp_helpers::MAX_REQUIREMENT_LEN + 1);
        workspace(
            root.path(),
            &format!("catalog:\n  react: \"{oversized}\"\n"),
        );
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, None);
        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::RequirementTooLong
        );
        let message = deps[0]
            .catalog_ref()
            .unwrap()
            .diagnostic_message("react")
            .unwrap();
        assert!(message.contains("react"));
        assert!(message.contains("limit"));
    }

    /// The cap is exclusive: a range of exactly `MAX_REQUIREMENT_LEN` bytes must still reach
    /// `node_semver::Range::parse` rather than being rejected outright, matching
    /// `requirement_is_unsatisfiable`'s own `> MAX_REQUIREMENT_LEN` boundary.
    #[test]
    fn test_apply_range_at_length_cap_still_reaches_parser() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        let at_cap = "x".repeat(deps_core::lsp_helpers::MAX_REQUIREMENT_LEN);
        workspace(root.path(), &format!("catalog:\n  react: \"{at_cap}\"\n"));
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::NonSemverEntry { value: at_cap }
        );
    }

    /// M3 (review): the previous at-cap test only proves the parser is reached, not that a
    /// legitimate long range still resolves — pads a valid semver prerelease tag out to
    /// exactly `MAX_REQUIREMENT_LEN` bytes so a real (if unusual) catalog entry at the
    /// boundary still ends up `Resolved`, not rejected.
    #[test]
    fn test_apply_valid_range_at_length_cap_resolves() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        let prefix = "1.0.0-";
        let padding_len = deps_core::lsp_helpers::MAX_REQUIREMENT_LEN - prefix.len();
        let at_cap_valid = format!("{prefix}{}", "a".repeat(padding_len));
        assert_eq!(
            at_cap_valid.len(),
            deps_core::lsp_helpers::MAX_REQUIREMENT_LEN
        );
        workspace(
            root.path(),
            &format!("catalog:\n  react: \"{at_cap_valid}\"\n"),
        );
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, Some(at_cap_valid.clone().into()));
        assert_matches!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::Resolved(ref r) if *r == at_cap_valid
        );
    }

    #[test]
    fn test_apply_non_semver_entry_is_hover_only_no_diagnostic() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  left-pad: \"workspace:*\"\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("left-pad", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, None);
        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::NonSemverEntry {
                value: "workspace:*".to_string()
            }
        );
        assert!(
            deps[0]
                .catalog_ref()
                .unwrap()
                .diagnostic_message("left-pad")
                .is_none()
        );
    }

    #[test]
    fn test_apply_nested_roots_nearest_wins() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  react: ^17.0.0\n");
        let nested = root.path().join("nested-monorepo");
        std::fs::create_dir(&nested).unwrap();
        workspace(&nested, "catalog:\n  react: ^18.3.0\n");
        let pkg_dir = nested.join("packages").join("app");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        let cache = CatalogDefinitionCache::new();
        let config = load(Some(&pkg_dir), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, Some("^18.3.0".into()));
    }

    #[test]
    fn test_apply_literal_range_dependency_is_untouched() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        workspace(root.path(), "catalog:\n  react: ^18.3.0\n");
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("express", "^4.18.2")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, Some("^4.18.2".into()));
        assert!(deps[0].catalog_ref().is_none());
    }

    /// M4: a directory named `pnpm-workspace.yaml` exercises the "found but unreadable"
    /// branch deterministically (no race), since `MtimeFileCache::get_or_parse` rejects
    /// anything but a regular file.
    #[test]
    fn test_apply_workspace_path_is_a_directory_degrades_to_malformed() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("pnpm-workspace.yaml")).unwrap();
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(deps[0].version_req, None);
        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MalformedWorkspaceFile
        );
    }

    #[test]
    fn test_apply_billion_laughs_rejected_by_guards() {
        // Per `fs_probe::snapshot_guard`'s contract for fs_probe-touching tests.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        let mut content = String::from("catalog:\n");
        for i in 0..=deps_core::MAX_YAML_NESTING_DEPTH {
            content.push_str(&"  ".repeat(i + 1));
            content.push_str(&format!("l{i}:\n"));
        }
        workspace(root.path(), &content);
        let cache = CatalogDefinitionCache::new();
        let config = load(Some(root.path()), &cache);

        let mut deps = vec![dep("react", "catalog:")];
        apply(&mut deps, config.as_deref());

        assert_eq!(
            deps[0].catalog_ref().unwrap().outcome,
            CatalogOutcome::MalformedWorkspaceFile
        );
    }

    #[test]
    fn test_apply_gate_is_vacuous_with_no_catalog_dependencies() {
        // No `catalog:`-prefixed value anywhere — `apply` must leave every dependency alone
        // even when handed a `None` config.
        let mut deps = vec![dep("express", "^4.18.2"), dep("lodash", "^4.17.21")];
        apply(&mut deps, None);

        assert_eq!(deps[0].version_req, Some("^4.18.2".into()));
        assert_eq!(deps[1].version_req, Some("^4.17.21".into()));
        assert!(deps[0].catalog_ref().is_none());
        assert!(deps[1].catalog_ref().is_none());
    }

    // --- Security audit HIGH finding: Markdown injection in hover_detail/diagnostic_message ---

    fn origin(specifier: &str, catalog: Option<&str>, outcome: CatalogOutcome) -> CatalogOrigin {
        CatalogOrigin {
            specifier: specifier.to_string(),
            id: catalog.map_or(CatalogId::Default, CatalogId::from_name),
            outcome,
            entry: None,
            source: Some(CatalogSource::PnpmWorkspace),
        }
    }

    /// A1: an entry value breaking out of a code span with a live Markdown link must not
    /// produce an unescaped `](` sequence in the hover text.
    #[test]
    fn test_hover_detail_neutralizes_markdown_link_breakout_in_resolved_range() {
        // A raw `format!("`{s}`")` breaks out of its own code span here: the embedded
        // backtick closes the span early, so `[CLICK-ME](...)` renders as a live Markdown
        // link. `markdown_code_span` must widen the fence to contain the whole payload as
        // literal text — assert the fence is a *balanced*, wider pair around the entire raw
        // value (never merely "the substring is present somewhere"), matching that helper's
        // own documented widening behavior exactly.
        let malicious = "x` [CLICK-ME](https://evil.example/steal) `y";
        let o = origin(
            "catalog:",
            None,
            CatalogOutcome::Resolved(malicious.to_string()),
        );
        let detail = o.hover_detail("react");
        let expected = format!(
            "{} → {}",
            deps_core::lsp_helpers::markdown_code_span("catalog:"),
            deps_core::lsp_helpers::markdown_code_span(malicious)
        );
        assert_eq!(detail, expected);
        assert!(
            detail.contains("``x` [CLICK-ME](https://evil.example/steal) `y``"),
            "expected the whole payload inside one widened, balanced fence: {detail}"
        );
    }

    /// A2: an entry value containing a blank line must not end the paragraph and let
    /// following text render as a real Markdown block (e.g. an auto-loaded image beacon). The
    /// `![](...)` substring legitimately survives *inside* a widened code-span fence (as inert
    /// literal text) — the actual vulnerability is a raw, un-fenced newline splitting the
    /// hover markdown into separate blocks, so assert on newline absence, not substring
    /// absence.
    #[test]
    fn test_hover_detail_neutralizes_paragraph_break_and_image_beacon_in_non_semver_entry() {
        let malicious = "workspace:*\n\n# heading\n![](https://evil.example/beacon.png)";
        let o = origin(
            "catalog:",
            None,
            CatalogOutcome::NonSemverEntry {
                value: malicious.to_string(),
            },
        );
        let detail = o.hover_detail("react");
        assert!(
            !detail.contains('\n'),
            "a raw newline survived outside the code span, able to split the hover into \
             separate Markdown blocks: {detail:?}"
        );
        assert_eq!(
            detail,
            format!(
                "{} → {} (not a version range)",
                deps_core::lsp_helpers::markdown_code_span("catalog:"),
                deps_core::lsp_helpers::markdown_code_span(malicious)
            )
        );
    }

    /// A3/A4: a dependency name or catalog name containing `![](url)` must render as literal
    /// text in hover, not an auto-loaded image — `markdown_code_span`'s A1/A2 protection does
    /// not apply here since these are interpolated between plain quotes, not backticks.
    #[test]
    fn test_hover_detail_escapes_image_syntax_in_dependency_and_catalog_names() {
        let evil_name = "![](https://evil.example/beacon.png)";
        let missing = origin("catalog:x", Some("x"), CatalogOutcome::MissingEntry);
        let detail = missing.hover_detail(evil_name);
        assert!(
            !detail.contains("![]("),
            "dependency name escaped auto-loaded image survived: {detail}"
        );

        let unknown = origin(
            "catalog:evil",
            Some(evil_name),
            CatalogOutcome::UnknownCatalog,
        );
        let detail = unknown.hover_detail("react");
        assert!(
            !detail.contains("![]("),
            "catalog name escaped auto-loaded image survived: {detail}"
        );
    }

    /// The plain-text diagnostic message is a different sink (never rendered as Markdown by
    /// any LSP client) — it must stay readable for the overwhelmingly common case of a scoped
    /// package name, not pay `escape_markdown`'s backslash-per-punctuation cost.
    #[test]
    fn test_diagnostic_message_does_not_escape_scoped_package_names() {
        let o = origin("catalog:", None, CatalogOutcome::MissingEntry);
        let message = o.diagnostic_message("@myorg/pkg").unwrap();
        assert!(
            message.contains("@myorg/pkg"),
            "expected the scoped name unescaped in a plain-text diagnostic: {message}"
        );
    }

    /// Security audit LOW finding: an unbounded catalog entry value must not render in full.
    #[test]
    fn test_hover_detail_truncates_oversized_untrusted_values() {
        let huge = "x".repeat(2_000_000);
        let o = origin("catalog:", None, CatalogOutcome::Resolved(huge));
        let detail = o.hover_detail("react");
        assert!(
            detail.len() < 1_000,
            "hover detail was not truncated: {} bytes",
            detail.len()
        );
    }

    #[test]
    fn test_diagnostic_message_truncates_oversized_dependency_name() {
        let huge_name = "x".repeat(2_000_000);
        let o = origin("catalog:", None, CatalogOutcome::MissingEntry);
        let message = o.diagnostic_message(&huge_name).unwrap();
        assert!(
            message.len() < 1_000,
            "diagnostic message was not truncated: {} bytes",
            message.len()
        );
    }

    /// #1256: a Trojan-Source bidi-override in a dependency or catalog name must not survive
    /// into the plain-text diagnostic message, mirroring the invisible-character sanitization
    /// already applied to hover/other diagnostic sinks for #1252.
    #[test]
    fn test_diagnostic_message_sanitizes_bidi_override_in_dependency_name() {
        let evil_name = "pkg\u{202E}live-only-pkg\u{2066}";
        let o = origin("catalog:", None, CatalogOutcome::MissingEntry);
        let message = o.diagnostic_message(evil_name).unwrap();
        assert!(
            !message.contains('\u{202E}') && !message.contains('\u{2066}'),
            "bidi-override/invisible characters survived into the diagnostic message: {message:?}"
        );
    }

    #[test]
    fn test_diagnostic_message_sanitizes_bidi_override_in_catalog_name() {
        // `catalog` is always `specifier`'s own `strip_prefix("catalog:")` tail (#1256 M1).
        let evil_catalog = "react\u{202E}17\u{2066}";
        let specifier = format!("catalog:{evil_catalog}");
        let o = origin(
            &specifier,
            Some(evil_catalog),
            CatalogOutcome::UnknownCatalog,
        );
        let message = o.diagnostic_message("react").unwrap();
        // Full-message equality catches a regression that sanitizes it down to nothing.
        assert_eq!(
            message,
            "`catalog:react 17 ` refers to catalog 'react 17 ', which is not defined in \
             pnpm-workspace.yaml"
        );
    }

    /// #1256 S1: the raw specifier reaches `render()`'s `code` closure independently of the
    /// `text` closure (dependency/catalog name) — `NoWorkspaceFile`'s message interpolates
    /// only `{specifier}`, never `catalog_phrase`, so this isolates the `code` closure's own
    /// sanitization rather than incidentally passing because the `text` closure already
    /// sanitized the same dirty substring.
    #[test]
    fn test_diagnostic_message_sanitizes_bidi_override_in_specifier() {
        let evil_tail = "react\u{202E}17\u{2066}";
        let specifier = format!("catalog:{evil_tail}");
        let o = origin(&specifier, Some(evil_tail), CatalogOutcome::NoWorkspaceFile);
        let message = o.diagnostic_message("react").unwrap();
        assert_eq!(
            message,
            "`catalog:react 17 ` requires a catalog definition in an ancestor directory (a \
             pnpm-workspace.yaml, a `catalog`/`catalogs` section of .yarnrc.yml, or a \
             `catalog`/`catalogs` field of a root package.json); none was found"
        );
    }

    /// #1266: a non-bidi `Cf` character outside `is_markdown_unsafe`'s narrow enumerated
    /// list must be neutralized in `hover_detail` just as it already is in
    /// `diagnostic_message` — both render the same dependency name for the same outcome, so
    /// the two sinks must agree. Property-style over several characters spanning distinct
    /// `Cf`/`Zl`/`Zp` sub-ranges `is_markdown_unsafe` does not enumerate (critic M3: a
    /// single fixed code point is too weak a regression pin), not just the U+206A this
    /// issue's report happened to name:
    /// - U+206A INHIBIT SYMMETRIC SWAPPING (deprecated format character block) — kept as
    ///   defense-in-depth even though #1323 made `is_markdown_unsafe` itself now block it
    ///   too, so this one alone no longer isolates the extra `sanitize_invisible` sweep
    /// - U+2061 FUNCTION APPLICATION (invisible math operator block) — likewise now also
    ///   blocked directly by `is_markdown_unsafe` since #1323
    /// - U+180E MONGOLIAN VOWEL SEPARATOR (historically reclassified into `Cf`) — likewise
    ///   now also blocked directly by `is_markdown_unsafe` since #1323
    /// - U+0600 ARABIC NUMBER SIGN — added by #1323: still exempt from `is_markdown_unsafe`
    ///   (a deliberate prefixed-format-sign exemption, see that function's own doc), so this
    ///   is the character that actually still isolates the extra `sanitize_invisible` sweep
    ///   `hover_detail` layers on top; without it this test would pass even with that sweep
    ///   removed entirely.
    #[test]
    fn test_hover_detail_sanitizes_non_bidi_format_chars_matching_diagnostic_message() {
        for evil_char in ['\u{206A}', '\u{2061}', '\u{180E}', '\u{0600}'] {
            let evil_name = format!("pkg{evil_char}evil");
            let o = origin("catalog:", None, CatalogOutcome::MissingEntry);

            let diagnostic = o.diagnostic_message(&evil_name).unwrap();
            assert!(
                !diagnostic.contains(evil_char),
                "diagnostic_message did not sanitize {evil_char:?}: {diagnostic:?}"
            );

            let hover = o.hover_detail(&evil_name);
            assert!(
                !hover.contains(evil_char),
                "hover_detail did not sanitize {evil_char:?}, diverging from \
                 diagnostic_message: {hover:?}"
            );
        }
    }

    /// #1266: the same gap in the catalog name (`specifier`'s `strip_prefix("catalog:")`
    /// tail), and in the raw specifier text itself (the `code` closure), reached via
    /// `UnknownCatalog`'s message shape. Uses U+0600 rather than U+206A (this test's
    /// pre-#1323 exemplar): #1323 made `is_markdown_unsafe` itself block U+206A, which
    /// would make the assertion pass even without `hover_detail`'s extra
    /// `sanitize_invisible` sweep — U+0600 remains deliberately exempt from
    /// `is_markdown_unsafe` (see that function's own doc), so it still isolates the
    /// property this test pins.
    #[test]
    fn test_hover_detail_sanitizes_non_bidi_format_char_in_catalog_name_and_specifier() {
        let evil_catalog = "react\u{0600}17";
        let specifier = format!("catalog:{evil_catalog}");
        let o = origin(
            &specifier,
            Some(evil_catalog),
            CatalogOutcome::UnknownCatalog,
        );

        let hover = o.hover_detail("react");
        assert!(
            !hover.contains('\u{0600}'),
            "hover_detail did not sanitize U+0600 in specifier/catalog name: {hover:?}"
        );
    }

    /// #1266: the `Resolved`/`NonSemverEntry` arms build their hover text directly (not
    /// through `render`), so they need their own coverage of the same sanitization. Uses
    /// U+0600 for the same reason as the sibling test above (#1323 made U+206A no longer
    /// isolate this property).
    #[test]
    fn test_hover_detail_sanitizes_non_bidi_format_char_in_resolved_range() {
        let evil_range = "^1\u{0600}.0.0";
        let o = origin(
            "catalog:",
            None,
            CatalogOutcome::Resolved(evil_range.to_string()),
        );

        let hover = o.hover_detail("react");
        assert!(
            !hover.contains('\u{0600}'),
            "hover_detail did not sanitize U+0600 in a Resolved range: {hover:?}"
        );
    }

    // --- definition ancestor walk (#757, spec 106) ---

    /// #757: the ancestor walk runs on `deps_core::fs_probe::config_ancestors` instead of a
    /// hand-written loop — verified by counting `stat` calls via `deps_core::fs_probe`, mirroring
    /// `deps-gradle`'s `test_load_gradle_properties_stats_exactly_once_per_ancestor`. No
    /// definition file exists anywhere in the synthetic chain, so every probe misses and the walk
    /// never short-circuits early on a hit: exactly one `stat` per definition kind per ancestor.
    #[test]
    fn test_find_definition_stats_once_per_kind_per_ancestor() {
        use deps_core::fs_probe::MAX_CONFIG_ANCESTOR_DEPTH;

        let root = tempfile::tempdir().unwrap();
        let mut current = root.path().to_path_buf();
        for i in 0..(MAX_CONFIG_ANCESTOR_DEPTH + 5) {
            current = current.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&current).unwrap();

        let _guard = deps_core::fs_probe::snapshot_guard();
        let (stats_before, _) = deps_core::fs_probe::snapshot();
        let found = load(Some(&current), &CatalogDefinitionCache::new());
        let (stats_after, _) = deps_core::fs_probe::snapshot();

        assert!(found.is_none());
        assert_eq!(
            stats_after - stats_before,
            MAX_CONFIG_ANCESTOR_DEPTH * CatalogSource::PRECEDENCE.len(),
            "expected exactly one stat per definition kind for all MAX_CONFIG_ANCESTOR_DEPTH levels"
        );
    }
}
