//! npm ecosystem implementation for deps-lsp.
//!
//! This module implements the `Ecosystem` trait for npm/JavaScript projects,
//! providing LSP functionality for `package.json` files and for the catalog entries of
//! `pnpm-workspace.yaml` (spec 078).

#[cfg(feature = "lsp-responses")]
use deps_core::completion::Completions;
#[cfg(feature = "lsp-responses")]
use deps_core::ecosystem::HoverDecorator;
use deps_core::{
    ConfigReach, EcosystemBase, ParsedView, Registry, Result, TypedEcosystem, WatchedConfig,
    WatchedConfigEffect,
    diagnostic::{Diagnostic, DiagnosticKind, Severity},
    lsp_helpers::DiagnosticSeverities,
};
use std::sync::Arc;
#[cfg(feature = "lsp-responses")]
use tower_lsp_server::ls_types::{CompletionItem, Range};
use url::Url;

use crate::config::NpmParseContext;
use crate::formatter::NpmFormatter;
use crate::parser::NpmParseResult;
use crate::registry::NpmRegistry;
use crate::types::{NpmDependency, NpmManifestKind};

#[cfg(feature = "lsp-responses")]
mod lsp;
#[cfg(feature = "lsp-responses")]
use lsp::{
    CATALOG_USAGE_WAIT_BUDGET, VERSION_OPERATOR_CHARS, catalog_hover_line, catalog_usage_line,
    override_hover_line,
};

/// npm ecosystem implementation.
///
/// Provides LSP functionality for package.json files, including:
/// - Dependency parsing with position tracking
/// - Version information from npm registry
/// - Inlay hints for latest versions
/// - Hover tooltips with package metadata
/// - Code actions for version updates
/// - Diagnostics for unknown/deprecated packages
pub struct NpmEcosystem {
    registry: Arc<NpmRegistry>,
    formatter: NpmFormatter,
    /// The reachability policy and `.npmrc` memoization cache (spec FR-012) every
    /// `parse_manifest` call threads through to
    /// [`crate::parser::parse_package_json_with_context`]. Defaulted by [`Self::new`]; set
    /// explicitly by [`Self::with_context`] so `deps_engine::setup::register_ecosystems` can share
    /// one process-wide policy handle with `ServerState` (mirrors
    /// `deps_cargo::ecosystem::CargoEcosystem`'s identical `context` field).
    context: NpmParseContext,
    /// Memoized catalog reference counts for the hover "Used by" line (pnpm, Bun, Yarn).
    #[cfg(feature = "lsp-responses")]
    catalog_usage: crate::catalog_usage::CatalogUsageCache,
}

impl NpmEcosystem {
    /// Creates a new npm ecosystem with the given HTTP cache, using a fresh, default
    /// [`NpmParseContext`] — an all-`PublicOnly`-policy, empty-cache context private to this
    /// ecosystem instance. Production use goes through [`Self::with_context`] instead.
    pub fn new(cache: Arc<deps_core::HttpCache>) -> Self {
        Self::with_context(
            Arc::new(NpmRegistry::new(cache)),
            NpmParseContext::default(),
        )
    }

    /// Creates a new npm ecosystem around an existing [`NpmRegistry`] instance (#312), using
    /// a fresh, default [`NpmParseContext`].
    ///
    /// Used only by tests that need a shared `NpmRegistry` but no live `.npmrc` policy of
    /// their own; production registration goes through [`Self::with_context`].
    #[must_use]
    pub fn with_registry(registry: Arc<NpmRegistry>) -> Self {
        Self::with_context(registry, NpmParseContext::default())
    }

    /// Creates a new npm ecosystem sharing `ctx`'s reachability policy and `.npmrc`
    /// memoization cache, around an existing [`NpmRegistry`] instance (#312) — the production
    /// constructor, used by `deps_engine::setup::register_ecosystems` so
    /// `initialize`/`workspace/didChangeConfiguration` can update the same
    /// `Arc<RegistryAccessPolicy>` this ecosystem's every parse reads, and so `deps-deno` can
    /// share one `NpmRegistry` (and thus one freshness-path publish-time cache) with this
    /// ecosystem via its own `DenoRegistry::with_npm`.
    #[must_use]
    pub fn with_context(registry: Arc<NpmRegistry>, ctx: NpmParseContext) -> Self {
        Self {
            registry,
            formatter: NpmFormatter,
            context: ctx,
            #[cfg(feature = "lsp-responses")]
            catalog_usage: crate::catalog_usage::CatalogUsageCache::default(),
        }
    }

    /// Completes package names by searching the npm registry.
    ///
    /// Requires at least 2 characters for search. Returns up to 20 results.
    ///
    /// Deliberately source-blind (spec FR-011): the string here is a prefix the user typed
    /// into the name field, not a resolved private dependency name, so it is safe to send to
    /// the public registry unconditionally — unlike version completion, which gates on
    /// `can_resolve_source` before ever reaching the registry (see
    /// [`TypedEcosystem::complete_version`]'s default implementation).
    #[cfg(feature = "lsp-responses")]
    async fn complete_package_names(&self, prefix: &str, range: Range) -> Vec<CompletionItem> {
        deps_core::completion::complete_package_names_generic(
            self.registry.as_ref(),
            prefix,
            20,
            range,
        )
        .await
    }
}

impl deps_core::ecosystem::private::Sealed for NpmEcosystem {}

const WATCHED_CONFIGS: [WatchedConfig; 4] = [
    WatchedConfig::new(
        "pnpm-workspace.yaml",
        WatchedConfigEffect::RewritesRequirements,
        ConfigReach::Subtree,
    ),
    WatchedConfig::new(
        NpmManifestKind::YARN_RC_FILENAME,
        WatchedConfigEffect::RewritesRequirements,
        ConfigReach::Subtree,
    ),
    WatchedConfig::new(
        ".npmrc",
        WatchedConfigEffect::ChangesRouting,
        ConfigReach::Subtree,
    ),
    // A Bun window that appears is covered by the demand-rise refetch; one that changes or
    // goes away needs no refetch, the stored publish times are window-independent.
    WatchedConfig::new(
        "bunfig.toml",
        WatchedConfigEffect::RewritesRequirements,
        ConfigReach::Subtree,
    ),
];

impl EcosystemBase for NpmEcosystem {
    fn ecosystem_id(&self) -> deps_core::EcosystemId {
        deps_core::EcosystemId::Npm
    }

    fn display_name(&self) -> &'static str {
        "npm (JavaScript)"
    }

    fn manifest_filenames(&self) -> &[&'static str] {
        &[
            "package.json",
            NpmManifestKind::PNPM_WORKSPACE_FILENAME,
            NpmManifestKind::YARN_RC_FILENAME,
        ]
    }

    fn lockfile_filenames(&self) -> &[&'static str] {
        crate::lockfile::NpmLockParser::LOCKFILE_NAMES
    }

    fn watched_configs(&self) -> &[WatchedConfig] {
        &WATCHED_CONFIGS
    }

    fn registry(&self) -> Arc<dyn Registry> {
        self.registry.clone() as Arc<dyn Registry>
    }

    fn lockfile_provider(&self) -> Option<Arc<dyn deps_core::lockfile::LockFileProvider>> {
        Some(Arc::new(crate::lockfile::NpmLockParser))
    }

    fn fallback_completion_prefix<'a>(
        &self,
        content: &'a str,
        position: deps_core::position::Position,
    ) -> Option<&'a str> {
        let line = deps_core::fallback_completion::line_at(content, position)?;
        if !is_in_dependencies_section(content, position.line as usize) {
            return None;
        }
        let (prefix, _) = extract_prefix(line, position.character);
        // A closed key or open value (see `extract_prefix`) both yield an empty prefix — no
        // safe text to offer, so suppress entirely rather than rely on the caller's guard (#729).
        if prefix.is_empty() {
            return None;
        }
        Some(prefix)
    }

    fn fallback_completion_is_bare(
        &self,
        content: &str,
        position: deps_core::position::Position,
    ) -> bool {
        let Some(line) = deps_core::fallback_completion::line_at(content, position) else {
            return false;
        };
        extract_prefix(line, position.character).1
    }

    fn completion_insert_text(&self, metadata: &dyn deps_core::Metadata) -> Option<String> {
        let name = metadata.name();
        let latest = metadata.latest_version().as_str();
        Some(format!("\"{}\": \"^{latest}\"", name.as_str()))
    }
}

impl TypedEcosystem for NpmEcosystem {
    type Parsed = NpmParseResult;
    type Formatter = NpmFormatter;

    fn own_formatter(&self) -> &NpmFormatter {
        &self.formatter
    }

    fn parse<'a>(
        &'a self,
        content: &'a str,
        uri: &'a Url,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<NpmParseResult>> {
        Box::pin(async move {
            let result = match NpmManifestKind::from_uri(uri) {
                NpmManifestKind::PackageJson => {
                    crate::parser::parse_package_json_with_context(content, uri, &self.context)?
                }
                NpmManifestKind::PnpmWorkspace => {
                    crate::workspace::parse_pnpm_workspace_manifest(content, uri, &self.context)?
                }
                NpmManifestKind::YarnRc => {
                    crate::workspace::parse_yarn_rc_manifest(content, uri, &self.context)?
                }
            };
            // Registers every `.npmrc`-resolved alternate index (FR-002–004) into the shared
            // router. See `NpmParseResult::resolved_registries`.
            for index in result.resolved_registries.clone() {
                self.registry.register_alternate(index);
            }
            Ok(result)
        })
    }

    #[cfg(feature = "lsp-responses")]
    fn complete_package_name<'a>(
        &'a self,
        _request: deps_core::completion::CompletionRequest<'a, Self::Parsed>,
        prefix: String,
        range: Range,
    ) -> deps_core::ecosystem::BoxFuture<'a, Completions> {
        Box::pin(async move { self.complete_package_names(&prefix, range).await.into() })
    }

    #[cfg(feature = "lsp-responses")]
    fn version_operator_chars(&self) -> &'static [char] {
        VERSION_OPERATOR_CHARS
    }

    /// Appends a `**Catalog**` line (spec 046) for a `catalog:`/`catalog:<name>`-referencing
    /// dependency — the shared hover already renders everything else identically to a
    /// literal-range dependency (FR-004), since a resolved catalog entry rewrites `version_req`
    /// in place before hover ever runs.
    #[cfg(feature = "lsp-responses")]
    fn decorate_hover<'a>(
        &'a self,
        parsed: ParsedView<'a, Self::Parsed>,
        hovered: &'a NpmDependency,
        _versions: deps_core::VersionData<'a>,
    ) -> deps_core::ecosystem::BoxFuture<'a, HoverDecorator<'a>> {
        Box::pin(async move {
            let spec = match &hovered.origin {
                crate::types::NpmDependencyOrigin::CatalogEntry { site, .. } => {
                    let typed = parsed.typed();
                    if site.is_top_level_package_json() && typed.top_level_catalog_shadowed {
                        None
                    } else {
                        match NpmManifestKind::from_uri(&typed.uri) {
                            NpmManifestKind::PackageJson => {
                                typed.workspace_members.as_ref().map(|members| {
                                    crate::catalog_usage::WorkspaceUsageSpec::Direct {
                                        source: crate::types::CatalogSource::PackageJson,
                                        members: members.clone(),
                                    }
                                })
                            }
                            NpmManifestKind::PnpmWorkspace => {
                                typed.workspace_members.as_ref().map(|members| {
                                    crate::catalog_usage::WorkspaceUsageSpec::Direct {
                                        source: crate::types::CatalogSource::PnpmWorkspace,
                                        members: members.clone(),
                                    }
                                })
                            }
                            NpmManifestKind::YarnRc => {
                                crate::parser::manifest_directory(&typed.uri).map(|root| {
                                    crate::catalog_usage::WorkspaceUsageSpec::SiblingPackageJson {
                                        root,
                                    }
                                })
                            }
                        }
                    }
                }
                crate::types::NpmDependencyOrigin::Manifest { .. }
                | crate::types::NpmDependencyOrigin::Override { .. } => None,
            };
            let usage_line = match spec {
                Some(spec) => self
                    .catalog_usage
                    .usage(&spec, CATALOG_USAGE_WAIT_BUDGET)
                    .await
                    .as_deref()
                    .and_then(|index| catalog_usage_line(hovered, index)),
                None => None,
            };
            let lines = [
                catalog_hover_line(hovered),
                override_hover_line(hovered),
                usage_line,
            ];
            let decorator: HoverDecorator<'a> = Box::new(move |hover| {
                for line in lines.into_iter().flatten() {
                    hover.push_markdown(&line);
                }
            });
            decorator
        })
    }

    /// Appends one diagnostic per unresolved `catalog:`-referencing dependency (spec 046
    /// FR-005/FR-006) — additive, since the shared pass never evaluates a catalog dependency's
    /// outdated/unsatisfiable/yanked status once `version_req` is `None` (the module's totality
    /// invariant closes that off structurally).
    fn decorate_diagnostics<'a>(
        &'a self,
        parsed: ParsedView<'a, Self::Parsed>,
        severities: DiagnosticSeverities,
        out: &'a mut Vec<Diagnostic>,
    ) -> deps_core::ecosystem::BoxFuture<'a, ()> {
        let dependencies = parsed.dependencies_slice();
        annotate_catalog_references(dependencies, out);
        out.extend(catalog_diagnostics(dependencies, severities.unknown));
        out.extend(duplicate_default_catalog_diagnostic(parsed.typed()));
        Box::pin(std::future::ready(()))
    }
}

/// npm's `package.json` dependency-like section keys.
pub(crate) const DEPENDENCY_KEYS: &[&str] = &[
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
];

/// Checks if `line_number` of `content` is inside one of npm's dependency-like
/// sections, for `deps-lsp`'s raw-text fallback completion (parse-failure path).
fn is_in_dependencies_section(content: &str, line_number: usize) -> bool {
    deps_core::fallback_completion::is_in_json_dependencies(content, line_number, DEPENDENCY_KEYS)
}

/// Extracts the fallback-completion prefix on `line` up to `character`, together with
/// whether the cursor sits inside a genuinely still-open key string (see
/// [`deps_core::fallback_completion::strip_open_json_key`]) — used by both
/// [`NpmEcosystem::fallback_completion_prefix`] and
/// [`NpmEcosystem::fallback_completion_is_bare`].
///
/// A surviving `"` (leading, when the cursor sits before the closing quote of a
/// still-typed key, or trailing, when it sits right after one) proves the key's own
/// quotes are already open around the cursor — the same shape as NuGet's
/// open-attribute case — so [`NpmEcosystem::completion_insert_text`]'s full
/// `"{name}": "^{latest}"` pair would duplicate that quote and produce invalid JSON if
/// inserted there. `strip_open_json_key` only reports an open key when quote parity
/// (escape-aware) proves the string is genuinely still open and precedes a key
/// position, not a closed key or an open value; the closed/ambiguous/value cases
/// return an empty prefix, which `deps-lsp`'s fallback-completion caller's
/// `prefix.is_empty()` guard rejects before any registry search fires — suppressing
/// rather than guessing, matching Maven's non-`artifactId`-tag discipline (#729).
fn extract_prefix(line: &str, character: u32) -> (&str, bool) {
    deps_core::fallback_completion::strip_open_json_key(deps_core::fallback_completion::raw_prefix(
        line, character,
    ))
}

/// One diagnostic per catalog-referencing dependency whose outcome carries a message (spec 046
/// FR-005/FR-006) — `None` from [`crate::catalog::CatalogOrigin::diagnostic_message`] (resolved,
/// or a non-semver entry) contributes nothing.
///
/// The `npm_dep.version_range?` skip is not a catalog-specific gap in FR-005's "no silent
/// omission" guarantee: every diagnostic rule in this codebase anchors on `version_range` and
/// skips the same way when it's absent (`crates/deps-core/src/lsp_helpers/diagnostics.rs`'s
/// own `let Some(version_range) = dep.version_range() else { continue };` gate) — there is
/// simply nowhere in the document to place a diagnostic squiggle without a span, catalog or
/// otherwise.
fn catalog_diagnostics(dependencies: &[NpmDependency], severity: Severity) -> Vec<Diagnostic> {
    dependencies
        .iter()
        .filter_map(|npm_dep| {
            let origin = npm_dep.catalog_ref()?;
            let range = npm_dep.version_range?;
            let message = origin.diagnostic_message(npm_dep.name.as_str())?;
            Some(Diagnostic::new(DiagnosticKind::Notice, range, message).with_severity(severity))
        })
        .collect()
}

/// Marks every finding anchored on a `catalog:` reference whose entry was located in its
/// definition file with a `(set in <file>, catalog <id>)` message suffix and a related location
/// pointing at that entry (spec 078 FR-031, spec 106 FR-016). The finding itself stays on the
/// reference; no rewrite is offered there.
fn annotate_catalog_references(dependencies: &[NpmDependency], diagnostics: &mut [Diagnostic]) {
    for npm_dep in dependencies {
        let (Some(origin), Some(range)) = (npm_dep.catalog_ref(), npm_dep.version_range) else {
            continue;
        };
        let Some(location) = origin.entry.as_ref() else {
            continue;
        };
        let suffix = origin.workspace_entry_note();
        for diagnostic in diagnostics.iter_mut().filter(|d| d.range == range) {
            let mut annotated = Diagnostic::new(
                diagnostic.kind().clone(),
                diagnostic.range,
                format!("{} {suffix}", diagnostic.message()),
            );
            annotated.severity = diagnostic.severity;
            annotated
                .code_description
                .clone_from(&diagnostic.code_description);
            let mut related = diagnostic.related_information.take().unwrap_or_default();
            related.push(deps_core::diagnostic::RelatedInformation::new(
                location.file.clone(),
                location.range,
                format!("catalog entry in {}", origin.definition_label()),
            ));
            annotated.related_information = Some(related);
            *diagnostic = annotated;
        }
    }
}

/// The single Error finding for a `pnpm-workspace.yaml` defining the default catalog twice
/// (spec 078 FR-030), anchored on the `catalogs.default` key.
fn duplicate_default_catalog_diagnostic(parsed: &NpmParseResult) -> Option<Diagnostic> {
    let range = parsed.duplicate_default_catalog?;
    Some(
        Diagnostic::new(
            DiagnosticKind::DuplicateDefaultCatalog,
            range,
            "pnpm-workspace.yaml defines the default catalog twice (top-level `catalog:` and \
             `catalogs.default:`); pnpm rejects the whole workspace",
        )
        .with_severity(Severity::Error),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::VersionData;
    use std::collections::HashMap;
    #[cfg(feature = "lsp-responses")]
    use tower_lsp_server::ls_types::Position;

    fn pkg(s: &str) -> deps_core::PackageName {
        deps_core::PackageName::new(s)
    }

    /// Spec 076 FR-026/SC-018 (T005): `fallback_edit_excludes_newer` against npm's REAL
    /// formatter and a real `EcosystemReparse`. npm's default rendering keeps the written
    /// operator (#1885), so a caret or tilde requirement rewritten to the fallback still admits
    /// the withheld newer version and is rejected, while a bare exact requirement stays
    /// writable. Fixture: `^1.0.0` with 2.0.0 cooled/fallback, 2.1.0 fresh.
    #[test]
    fn test_fallback_edit_excludes_newer_pins_writable_bare_exact_rendering() {
        deps_core::test_util::block_on_guarded(async {
            let ecosystem: Arc<dyn deps_core::Ecosystem> =
                Arc::new(NpmEcosystem::new(Arc::new(deps_core::HttpCache::new())));
            let uri = deps_core::test_util::test_uri("/test/package.json");
            for (requirement, expected) in [
                (
                    "1.0.0",
                    deps_core::lsp_helpers::FallbackEditVerdict::Writable,
                ),
                // #1885: the caret is kept, so the rewritten `^2.0.0` admits the withheld 2.1.0.
                (
                    "^1.0.0",
                    deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                        deps_core::lsp_helpers::FallbackEditRejection::EditedAdmitsNewer,
                    ),
                ),
            ] {
                let content = format!(r#"{{"dependencies": {{"pkg": "{requirement}"}}}}"#);
                let verdict = deps_core::test_util::fallback_edit_outcome(
                    &ecosystem,
                    &NpmFormatter,
                    &uri,
                    &content,
                    "pkg",
                    "2.0.0",
                    &["2.1.0", "2.0.0", "1.0.0"],
                )
                .await;
                assert_eq!(verdict, expected, "{requirement}");
            }
        });
    }

    /// #1601: `fallback` sits in the gap between two `||`-branches (`>=1.0.0 <1.5.0` and
    /// `>1.5.0 <2.0.0`) — neither branch covers it, and `2.0.0` also fails both branches'
    /// ceilings, so the extensional "something newer also matches" scan is vacuous. Only
    /// `NodeSemverGrammar::explicitly_excludes`'s OR-gap probe catches this.
    #[test]
    fn test_fallback_edit_excludes_newer_rejects_or_alternation_gap_vacuous_case() {
        deps_core::test_util::block_on_guarded(async {
            let ecosystem: Arc<dyn deps_core::Ecosystem> =
                Arc::new(NpmEcosystem::new(Arc::new(deps_core::HttpCache::new())));
            let content =
                r#"{"dependencies": {"pkg": ">=1.0.0 <1.5.0 || >1.5.0 <2.0.0"}}"#.to_string();
            let uri = deps_core::test_util::test_uri("/test/package.json");
            let verdict = deps_core::test_util::fallback_edit_outcome(
                &ecosystem,
                &NpmFormatter,
                &uri,
                &content,
                "pkg",
                "1.5.0",
                &["2.0.0", "1.5.0", "1.0.0"],
            )
            .await;
            assert_eq!(
                verdict,
                deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                    deps_core::lsp_helpers::FallbackEditRejection::OriginalExcludesFallback
                )
            );
        });
    }

    /// #1601: the same gap shape with caret alternatives — `deps-composer` cannot model this
    /// (a caret clause has no literal bound it can derive), but npm's probe-based approach
    /// (via `Range::allows_any`) needs no literal bound and catches it regardless.
    #[test]
    fn test_fallback_edit_excludes_newer_rejects_or_alternation_gap_caret_branches() {
        deps_core::test_util::block_on_guarded(async {
            let ecosystem: Arc<dyn deps_core::Ecosystem> =
                Arc::new(NpmEcosystem::new(Arc::new(deps_core::HttpCache::new())));
            let content = r#"{"dependencies": {"pkg": "^1.0.0 || ^3.0.0"}}"#.to_string();
            let uri = deps_core::test_util::test_uri("/test/package.json");
            let verdict = deps_core::test_util::fallback_edit_outcome(
                &ecosystem,
                &NpmFormatter,
                &uri,
                &content,
                "pkg",
                "2.5.0",
                &["2.5.0", "1.0.0"],
            )
            .await;
            assert_eq!(
                verdict,
                deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                    deps_core::lsp_helpers::FallbackEditRejection::OriginalExcludesFallback
                )
            );
        });
    }

    // #758: exact-value `Ecosystem` conformance, replacing several hand-written tests.
    deps_core::ecosystem_conformance! {
        mod npm_ecosystem_conformance;
        build: NpmEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        ty: NpmEcosystem;
        id: "npm";
        display_name: "npm (JavaScript)";
        manifest_filenames: &["package.json", "pnpm-workspace.yaml", ".yarnrc.yml"];
        lockfile_filenames: &["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"];
        non_registry_fixture: "package.json" => r#"{"dependencies": {"acme-internal-secret": "git+ssh://git@github.com/acme/internal-secret.git"}}"#;
    }

    // #1354 security audit: `"catalog:"` with no resolvable `pnpm-workspace.yaml` on disk
    // (the fixture's synthetic URI has no real workspace file backing it) leaves the
    // dependency's `version_requirement` unresolved (`None`) before either
    // `plan_vulnerability_fix` or `format_version_replacing_for` is ever reached.
    deps_core::unresolved_requirement_conformance! {
        mod npm_unresolved_requirement_conformance;
        build: NpmEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: false;
        fixture: "package.json" =>
            r#"{"dependencies": {"acme-widgets": "catalog:", "known-good-control": "1.0.0"}}"#;
    }

    // #1374/#1379/#1391: an unresolved external-templating placeholder (`$VAR`/`${VAR}`,
    // `{{ }}`, `@VAR@`, `%VAR%`, `<%= %>` — `envsubst`, CI templating, Yeoman-style
    // generators) in a plain string version value is not special-cased by
    // `string_valued_entries`/`classify_non_registry_specifier`, so it stays a normal
    // registry-sourced `Some(version_requirement)` — unlike `catalog:` above, this reaches
    // `deps_core::edit::plan_vulnerability_fix` directly and depends on
    // `RequirementResolution::bounded_requirement_is_placeholder`'s shared default (`NpmFormatter`
    // has no override), consulted via `deps_core::edit::requirement_is_placeholder_for`.
    deps_core::unresolved_requirement_conformance! {
        mod npm_dollar_placeholder_conformance;
        build: NpmEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: true;
        fixture: "package.json" =>
            r#"{"dependencies": {
                "react": "${REACT_VERSION}",
                "vue": "$VUE",
                "svelte": "{{ SVELTE_VERSION }}",
                "solid": "@SOLID_VERSION@",
                "preact": "%PREACT_VERSION%",
                "lit": "<%= LIT_VERSION %>",
                "lodash": "$(LODASH_VERSION)",
                "chalk": "$(CHALK-VERSION)"
            }}"#;
    }

    #[test]
    fn test_ecosystem_watched_configs() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = NpmEcosystem::new(cache);
        let configs: Vec<_> = ecosystem
            .watched_configs()
            .iter()
            .map(|c| {
                assert_eq!(c.reach(), ConfigReach::Subtree);
                (c.path_suffix(), c.effect())
            })
            .collect();
        assert_eq!(
            configs,
            [
                (
                    "pnpm-workspace.yaml",
                    WatchedConfigEffect::RewritesRequirements
                ),
                (".yarnrc.yml", WatchedConfigEffect::RewritesRequirements),
                (".npmrc", WatchedConfigEffect::ChangesRouting),
                ("bunfig.toml", WatchedConfigEffect::RewritesRequirements),
            ]
        );
    }

    #[tokio::test]
    async fn test_parse_manifest_valid_json() {
        // See the comment in `test_package_name_completion_context_has_real_range` on why
        // this guard is needed here.
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = NpmEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/package.json");

        let content = r#"{"dependencies": {"express": "^4.18.0"}}"#;

        let result = ecosystem.parse(content, &uri).await;
        assert!(result.is_ok());

        let parse_result = result.unwrap();
        assert!(!parse_result.dependencies.is_empty());
    }

    #[tokio::test]
    async fn test_parse_manifest_invalid_json() {
        // See the comment in `test_package_name_completion_context_has_real_range` on why
        // this guard is needed here.
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = NpmEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/package.json");

        let invalid_content = r#"{"dependencies": invalid json"#;

        let result = ecosystem.parse(invalid_content, &uri).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_parse_manifest_empty_dependencies() {
        // See the comment in `test_package_name_completion_context_has_real_range` on why
        // this guard is needed here.
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = NpmEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/package.json");

        let content = r#"{"dependencies": {}}"#;

        let result = ecosystem.parse(content, &uri).await;
        assert!(result.is_ok());

        let parse_result = result.unwrap();
        assert!(parse_result.dependencies.is_empty());
    }

    #[tokio::test]
    async fn test_lockfile_provider_returns_some() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = NpmEcosystem::new(cache);

        let provider = ecosystem.lockfile_provider();
        assert!(provider.is_some());
    }

    #[tokio::test]
    async fn test_generate_diagnostics_no_dependencies() {
        // See the comment in `test_package_name_completion_context_has_real_range` on why
        // this guard is needed here.
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = NpmEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/package.json");

        let content = r#"{"dependencies": {}}"#;

        let parse_result = ecosystem.parse(content, &uri).await.unwrap();
        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = deps_core::ecosystem::diagnostics(
            &ecosystem,
            ParsedView::new(&parse_result),
            VersionData::new(&cached_versions, &resolved_versions),
            &uri,
            deps_core::FreshnessSettings::default(),
            deps_core::DiagnosticSeverities::default(),
        )
        .await;

        assert!(diagnostics.is_empty());
    }

    /// Issue #1437 security-review regression: this override previously called
    /// `deps_core::lsp_helpers::generate_diagnostics_from_cache` directly while the
    /// typosquat diagnostic lived behind `Ecosystem::generate_diagnostics`'s default-impl
    /// wrapper, so this override silently never fired it — npm is the flagship ecosystem
    /// for this feature (every empirical pair in spec 071's plan.md evidence table is npm).
    /// Now that the diagnostic is evaluated directly inside `generate_diagnostics_from_cache`
    /// from `VersionData::typosquat_prefetch` (NFR-002: no inline deps.dev `.await` on this
    /// path), this proves it fires end-to-end through npm's *real* `generate_diagnostics`
    /// override given a pre-resolved signal, exactly the shape
    /// `deps-lsp::document::typosquat::run_typosquat_prefetch` hands every ecosystem.
    #[tokio::test]
    async fn test_generate_diagnostics_typosquat_signal_fires_through_npm_override() {
        // See the comment in `test_package_name_completion_context_has_real_range` on why
        // this guard is needed here.
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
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
            .with_body(r#"{"versions": [{"versionKey": {"version": "1.0.0"}, "isDefault": true}]}"#)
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
            .with_body(r#"{"versions": [{"versionKey": {"version": "7.0.0"}, "isDefault": true}]}"#)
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

        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = NpmEcosystem::new(Arc::clone(&cache));
        let uri = deps_core::test_util::test_uri("/test/package.json");
        let content = r#"{"dependencies": {"crossenv": "1.0.0"}}"#;
        let parse_result = ecosystem.parse(content, &uri).await.unwrap();

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            deps_core::NormalizedName::for_test("crossenv"),
            deps_core::lsp_helpers::PackageVersions::latest_only("1.0.0"),
        );
        let resolved_versions = HashMap::new();

        // Resolves the map the same way `deps-lsp::document::typosquat::run_typosquat_prefetch`
        // does in production (issue #1437 NFR-002: a background pre-fetch, not an inline
        // await on this test's own `generate_diagnostics` call below).
        let deps_dev = Arc::new(deps_core::DepsDevClient::for_test(cache, server.url()));
        let typosquat_outcome = deps_core::lsp_helpers::fetch_typosquat_signals(
            deps_core::EcosystemId::Npm,
            &parse_result,
            ecosystem.own_formatter(),
            deps_core::NetworkMode::Online,
            Some(&deps_dev),
        )
        .await;
        assert!(
            !typosquat_outcome.signals.is_empty(),
            "pre-fetch must have resolved a signal"
        );

        let versions = VersionData::new(&cached_versions, &resolved_versions)
            .with_ecosystem(deps_core::EcosystemId::Npm)
            .with_typosquat_prefetch(&typosquat_outcome.signals);

        let diagnostics = deps_core::ecosystem::diagnostics(
            &ecosystem,
            ParsedView::new(&parse_result),
            versions,
            &uri,
            deps_core::FreshnessSettings::default(),
            deps_core::DiagnosticSeverities::default(),
        )
        .await;

        assert!(
            diagnostics
                .iter()
                .any(|d| d.code() == Some(deps_core::lsp_helpers::TYPOSQUAT_DIAGNOSTIC_CODE)),
            "expected a typosquat diagnostic through npm's real generate_diagnostics \
             override, got: {diagnostics:?}"
        );
    }

    #[tokio::test]
    async fn test_generate_diagnostics_reports_missing_catalog_entry() {
        // See the comment in `test_package_name_completion_context_has_real_range` on why
        // this guard is needed here.
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("pnpm-workspace.yaml"),
            "catalog:\n  react: ^18.3.0\n",
        )
        .unwrap();
        let manifest_path = root.path().join("package.json");
        let uri = Url::from_file_path(&manifest_path).unwrap();

        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = NpmEcosystem::new(cache);
        let content = r#"{"dependencies": {"left-pad": "catalog:"}}"#;
        let parse_result = ecosystem.parse(content, &uri).await.unwrap();

        // Cached entry for "left-pad" so the base pass doesn't also fire its own
        // "unknown package" rule, independent of the catalog outcome under test.
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            deps_core::NormalizedName::for_test("left-pad"),
            deps_core::lsp_helpers::PackageVersions::latest_only("1.3.0"),
        );
        let resolved_versions = HashMap::new();
        let diagnostics = deps_core::ecosystem::diagnostics(
            &ecosystem,
            ParsedView::new(&parse_result),
            VersionData::new(&cached_versions, &resolved_versions),
            &uri,
            deps_core::FreshnessSettings::default(),
            deps_core::DiagnosticSeverities::default(),
        )
        .await;

        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message().contains("left-pad"));
        assert_eq!(diagnostics[0].severity, Some(Severity::Warning));
    }

    #[test]
    fn test_is_in_dependencies_section_basic() {
        let content = "{\n  \"name\": \"test\",\n  \"dependencies\": {\n    \"express\"\n  }\n}";
        assert!(is_in_dependencies_section(content, 3));
        assert!(!is_in_dependencies_section(content, 1));
    }

    #[test]
    fn test_is_in_dependencies_section_dev_deps() {
        let content = "{\n  \"devDependencies\": {\n    \"jest\": \"^29.0.0\"\n  }\n}";
        assert!(is_in_dependencies_section(content, 2));
    }

    #[test]
    fn test_extract_prefix_strips_leading_quote() {
        let line = "    \"expr";
        assert_eq!(extract_prefix(line, line.len() as u32), ("expr", true));
    }

    #[test]
    fn test_extract_prefix_closed_key_is_suppressed_not_reopened() {
        // #729 critic S1: a fully-closed key (quote parity even) is NOT an open string —
        // bare-inserting would duplicate the quote (`"express"express`). Suppressed, not guessed.
        let line = "    \"express\"";
        assert_eq!(extract_prefix(line, line.len() as u32), ("", false));
    }

    /// #729: `NpmEcosystem` has no `fallback_bare_insert_text` override — the default
    /// (bare `metadata.name()`) is exactly right here, since npm's open-key case has
    /// no group/artifact split the way Maven's does.
    #[test]
    fn test_fallback_bare_insert_text_default_is_bare_name() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NpmEcosystem::new(cache);
        let meta = MockMetadata {
            name: deps_core::PackageName::new("express"),
            latest_version: "4.19.2".into(),
        };
        assert_eq!(
            eco.fallback_bare_insert_text(&meta),
            Some("express".to_string())
        );
    }

    struct MockMetadata {
        name: deps_core::PackageName,
        latest_version: deps_core::ConcreteVersion,
    }
    impl deps_core::Metadata for MockMetadata {
        fn name(&self) -> &deps_core::PackageName {
            &self.name
        }
        fn description(&self) -> Option<&str> {
            None
        }
        fn repository(&self) -> Option<&str> {
            None
        }
        fn documentation(&self) -> Option<&str> {
            None
        }
        fn latest_version(&self) -> &deps_core::ConcreteVersion {
            &self.latest_version
        }
    }

    #[test]
    fn test_completion_insert_text() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = NpmEcosystem::new(cache);
        let meta = MockMetadata {
            name: pkg("express"),
            latest_version: "4.18.2".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("\"express\": \"^4.18.2\"".to_string())
        );
    }

    #[cfg(feature = "lsp-responses")]
    mod lsp_tests {
        use super::*;

        use deps_core::EcosystemConfig;

        use deps_core::parser::DependencySource;

        deps_core::complete_versions_test_shim!(NpmEcosystem);

        fn parse_result_of(dependencies: Vec<crate::types::NpmDependency>) -> NpmParseResult {
            NpmParseResult {
                dependencies,
                uri: deps_core::test_util::test_uri("/test/package.json"),
                resolved_registries: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                duplicate_default_catalog: None,
                workspace_members: None,
                top_level_catalog_shadowed: false,
            }
        }

        /// Builds an `NpmDependency` with a `version_range` at `line`, whose start position is
        /// what `complete_versions` (position-based, issue #599) looks up `parse_result` by.
        fn dep_with_source(
            name: &str,
            source: DependencySource,
            line: u32,
        ) -> crate::types::NpmDependency {
            crate::types::NpmDependency {
                name: pkg(name),
                name_range: Range::default().into(),
                version_req: None,
                version_range: Some(
                    Range::new(Position::new(line, 0), Position::new(line, 10)).into(),
                ),
                origin: crate::types::NpmDependencyOrigin::Manifest {
                    section: crate::types::NpmDependencySection::Dependencies,
                    catalog_ref: None,
                },
                source,
                registry_entry: None,
                native_cooldown: None,
                package: None,
            }
        }

        // #758: the shared completion-prefix-length guard, replacing two hand-written tests.
        deps_core::completion_guard_conformance! {
            mod npm_completion_guard_conformance;
            complete: |registry: &dyn deps_core::Registry, prefix: String| -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Vec<tower_lsp_server::ls_types::CompletionItem>> + Send + '_>,
            > {
                Box::pin(async move {
                    deps_core::completion::complete_package_names_generic(
                        registry,
                        &prefix,
                        20,
                        Range::default(),
                    )
                    .await
                })
            };
        }

        // #1137: regression guard, not independent parser verification (see
        // `operator_chars_conformance!`'s doc) — `required` mirrors `VERSION_OPERATOR_CHARS`'s
        // own doc comment (`node-semver`'s operator set), so an edit to one without the other
        // fails loudly instead of silently degrading completion.
        deps_core::operator_chars_conformance! {
            mod npm_operator_chars_conformance;
            ecosystem: "npm";
            operator_chars: VERSION_OPERATOR_CHARS;
            required: &['^', '~', '=', '<', '>', '*'];
        }

        #[tokio::test]
        async fn test_package_name_completion_context_has_real_range() {
            // Regression test for #232: the textEdit range for a package-name completion
            // must be the real name token span, not the (0,0)-(0,0) placeholder.
            //
            // `parse_manifest` transitively touches fs_probe (via `catalog::load`); see
            // `fs_probe::snapshot_guard`'s doc.
            let _guard = deps_core::fs_probe::snapshot_guard_async().await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let content = "{\n  \"dependencies\": {\n    \"express\": \"^4.18.2\"\n  }\n}";
            let uri = deps_core::test_util::test_uri("/test/package.json");

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position::new(2, 8); // cursor after "exp" in "express"

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);

            match context {
                deps_core::completion::CompletionContext::PackageName { prefix, range } => {
                    assert_eq!(prefix, "exp");
                    assert_ne!(range, Range::default());
                    assert_eq!(range, Range::new(Position::new(2, 5), Position::new(2, 12)));
                }
                other => panic!("Expected PackageName context, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_package_name_completion_context_one_past_name_end_does_not_consume_closing_quote()
         {
            // Regression test for a bug introduced by an earlier #232 fix attempt: a cursor one
            // column past "express"'s name_range (byte/char 12, i.e. sitting right at/after the
            // closing quote of `"express"`) must never produce a PackageName textEdit range that
            // extends into the closing quote — applying such an edit would delete the quote and
            // corrupt the JSON.
            //
            // See the comment in `test_package_name_completion_context_has_real_range` on why
            // this guard is needed here.
            let _guard = deps_core::fs_probe::snapshot_guard_async().await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let content = "{\n  \"dependencies\": {\n    \"express\": \"^4.18.2\"\n  }\n}";
            let uri = deps_core::test_util::test_uri("/test/package.json");

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position::new(2, 13); // one column past name_range.end (12)

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);

            if let deps_core::completion::CompletionContext::PackageName { range, .. } = context {
                panic!(
                    "expected this position not to match PackageName context (it is past the \
                 name's own span and the range must not be widened to reach it), got {range:?}"
                );
            }
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_package_names_real_search() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);

            let results = ecosystem
                .complete_package_names("expre", Range::default())
                .await;
            // #1283: npm's `-/v1/search` tokenizes rather than prefix-matches, so "express" is
            // not guaranteed among the results for a partial prefix — verified live against
            // "expre", "expr", "exp", and "expres": none surface "express" itself, only the
            // full name does. Assert the shape every live result must have instead of pinning
            // to one package name (the production symptom of this drift is tracked separately
            // in #1282; this only fixes the test's assertion).
            assert!(!results.is_empty(), "expected non-empty search results");
            // Query relevance, without re-pinning to one exact package: a regression where the
            // search endpoint ignores the query entirely (wrong endpoint, dropped query param)
            // would return arbitrary well-formed packages sharing none of the query's letters —
            // vanishingly unlikely across 20 real results if the query is actually honored.
            assert!(
                results
                    .iter()
                    .any(|r| r.label.to_lowercase().contains("expr")),
                "expected at least one result related to query 'expre', got: {:?}",
                results.iter().map(|r| &r.label).collect::<Vec<_>>()
            );
            for item in &results {
                // `detail` is `None` only when the registry's `latest_version` came back empty
                // (`build_package_completion`), so this genuinely catches npm search-response
                // version-field drift — unlike `label`/`documentation`, which the shared
                // completion builder already guarantees non-empty/`Some` for every item
                // reaching here, regardless of what the live response contains.
                assert!(
                    item.detail.is_some(),
                    "completion item '{}' is missing a version detail",
                    item.label
                );
            }
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_versions_real() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let dep = dep_with_source("express", DependencySource::Registry, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "4.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.label.starts_with("4.")));
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_versions_with_operator() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let dep = dep_with_source("express", DependencySource::Registry, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "^4.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.label.starts_with("4.")));
        }

        /// Sentinel package name for a package that does not exist in the registry (#1038): every
        /// "unknown package" completion test below shares it, resolved against a mockito 404 via
        /// [`mock_unknown_package_ecosystem`] rather than the live registry.
        const UNKNOWN_PACKAGE: &str = "this-package-does-not-exist-12345";

        /// Builds an [`NpmEcosystem`] wired to a mockito server that 404s [`UNKNOWN_PACKAGE`]
        /// (#1038), plus the `Mock`/`ServerGuard` handles the caller must keep alive and assert
        /// on — shared by every "unknown package" completion test below to avoid repeating the
        /// same live-registry-avoiding wiring per test. A regression that makes zero requests
        /// (and so also produces an empty result) can no longer pass vacuously, since
        /// `mock.assert_async()` requires the request to actually have been made.
        async fn mock_unknown_package_ecosystem()
        -> (mockito::ServerGuard, mockito::Mock, NpmEcosystem) {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", format!("/{UNKNOWN_PACKAGE}").as_str())
                .with_status(404)
                .create_async()
                .await;
            let registry = NpmRegistry::with_public_base_for_test(
                Arc::new(deps_core::HttpCache::new()),
                server.url(),
            );
            (
                server,
                mock,
                NpmEcosystem::with_registry(Arc::new(registry)),
            )
        }

        #[tokio::test]
        async fn test_complete_versions_unknown_package() {
            let (_server, mock, ecosystem) = mock_unknown_package_ecosystem().await;
            let dep = dep_with_source(UNKNOWN_PACKAGE, DependencySource::Registry, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "1.0",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert!(results.is_empty());
        }

        #[tokio::test]
        async fn test_complete_package_names_special_characters() {
            // #1055: was a live, unmocked search that asserted the tautology
            // `results.is_empty() || !results.is_empty()`. Mock the search endpoint and assert on
            // the actual returned completion (issue #1038's mocking pattern).
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/-/v1/search")
                .match_query(mockito::Matcher::Any)
                .with_status(200)
                .with_body(
                    r#"{"objects": [{"package": {"name": "@types/node", "version": "20.0.0"}}]}"#,
                )
                .create_async()
                .await;
            let registry = NpmRegistry::with_public_base_for_test(
                Arc::new(deps_core::HttpCache::new()),
                server.url(),
            );
            let ecosystem = NpmEcosystem::with_registry(Arc::new(registry));

            let results = ecosystem
                .complete_package_names("@type", Range::default())
                .await;
            mock.assert_async().await;
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].label, "@types/node");
        }

        /// #1066: was `assert!(results.len() <= 20)` against a live registry — a tautology given
        /// the actual display cap (`MAX_COMPLETION_VERSIONS`, `deps-core`) is 5, not 20, so it
        /// passed vacuously (even for 0 results) and could never catch a cap regression. Mocks 8
        /// matching versions and asserts the count is exactly the real cap.
        ///
        /// Freshness is explicitly disabled: `NpmRegistry::get_versions_with` issues a second,
        /// differently-`Accept`-headered request to the same packument URL when it's enabled,
        /// which `mockito`'s default path-only matching would double-count against this single
        /// mock — orthogonal to what this test verifies.
        #[tokio::test]
        async fn test_complete_versions_capped_at_max_completion_versions() {
            let mut server = mockito::Server::new_async().await;
            let versions_body = format!(
                r#"{{"versions": {{{}}}}}"#,
                (0..8)
                    .map(|i| format!(r#""4.0.{i}": {{}}"#))
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let mock = server
                .mock("GET", "/express")
                .with_status(200)
                .with_body(versions_body)
                .create_async()
                .await;

            let registry = NpmRegistry::with_public_base_for_test(
                Arc::new(deps_core::HttpCache::new()),
                server.url(),
            );
            let ecosystem = NpmEcosystem::with_registry(Arc::new(registry));
            let dep = dep_with_source("express", DependencySource::Registry, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);

            // Test that we respect the display cap, not just some loose upper bound.
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "4",
                    deps_core::FreshnessSettings::Disabled,
                )
                .await;
            mock.assert_async().await;
            assert_eq!(results.len(), 5);
        }

        #[tokio::test]
        async fn test_generate_inlay_hints_empty_dependencies() {
            // See the comment in `test_package_name_completion_context_has_real_range` on why
            // this guard is needed here.
            let _guard = deps_core::fs_probe::snapshot_guard_async().await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/package.json");

            let content = r#"{"dependencies": {}}"#;

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();
            let config = EcosystemConfig::default();

            let hints = ecosystem
                .inlay_hints(
                    ParsedView::new(&parse_result),
                    VersionData::new(&cached_versions, &resolved_versions),
                    deps_core::FreshnessSettings::Disabled,
                    deps_core::LoadingState::Loaded,
                    &config,
                )
                .await;

            assert!(hints.is_empty());
        }

        #[tokio::test]
        async fn test_generate_completions_no_context() {
            // See the comment in `test_package_name_completion_context_has_real_range` on why
            // this guard is needed here.
            let _guard = deps_core::fs_probe::snapshot_guard_async().await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/package.json");

            let content = r#"{"name": "test"}"#;

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position {
                line: 0,
                character: 0,
            };

            let completions = ecosystem
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    deps_core::FreshnessSettings::default(),
                )
                .await;

            assert!(completions.items.is_empty());
        }

        #[tokio::test]
        async fn test_generate_completions_version_context_returns_versions() {
            // See the comment in `test_package_name_completion_context_has_real_range` on why
            // this guard is needed here.
            let _guard = deps_core::fs_probe::snapshot_guard_async().await;

            // #1055: position 30 lands inside the `"4.0.0"` version literal — a `Version` context,
            // not "feature" (npm has none) as this test's old name claimed. Mocks the `express`
            // packument instead of the old unmocked, tautological assertion.
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/express")
                .with_status(200)
                .with_body(r#"{"versions": {"4.0.0": {}, "4.1.0": {}}}"#)
                .expect_at_least(1)
                .create_async()
                .await;
            let registry = NpmRegistry::with_public_base_for_test(
                Arc::new(deps_core::HttpCache::new()),
                server.url(),
            );
            let ecosystem = NpmEcosystem::with_registry(Arc::new(registry));

            let content = r#"{"dependencies": {"express": "4.0.0"}}"#;
            let uri = deps_core::test_util::test_uri("/test/package.json");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();

            let position = Position {
                line: 0,
                character: 30,
            };

            let completions = ecosystem
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    deps_core::FreshnessSettings::default(),
                )
                .await;

            mock.assert_async().await;
            let labels: Vec<&str> = completions.items.iter().map(|i| i.label.as_str()).collect();
            assert_eq!(
                labels,
                ["4.1.0 (latest)", "4.0.0"],
                "newest-first, per the mocked packument"
            );
        }

        #[tokio::test]
        async fn test_generate_hover_no_dependency_at_position() {
            // See the comment in `test_package_name_completion_context_has_real_range` on why
            // this guard is needed here.
            let _guard = deps_core::fs_probe::snapshot_guard_async().await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/package.json");

            let content = r#"{"name": "test"}"#;

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position {
                line: 0,
                character: 0,
            };
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();

            let hover = deps_core::ecosystem::hover(
                &ecosystem,
                ParsedView::new(&parse_result),
                position,
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::default(),
            )
            .await;

            assert!(hover.is_none());
        }

        #[tokio::test]
        async fn test_generate_code_actions_no_actions() {
            // See the comment in `test_package_name_completion_context_has_real_range` on why
            // this guard is needed here.
            let _guard = deps_core::fs_probe::snapshot_guard_async().await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/package.json");

            let content = r#"{"name": "test"}"#;

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position {
                line: 0,
                character: 0,
            };
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();
            let actions = deps_core::ecosystem::code_actions(
                &ecosystem,
                ParsedView::new(&parse_result),
                position,
                &uri,
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                content,
            )
            .await;

            assert!(actions.is_empty());
        }

        /// Critique M3: code actions/lens are deliberately suppressed for an `npm:`-aliased
        /// dependency, not just untested. `version_range` still spans the whole literal
        /// (`"npm:react@^17.0.0"`), but `version_requirement()` is only the real range
        /// (`"^17.0.0"`) — `literal_span_matches` (`deps-core`'s shared code-action guard)
        /// compares the two, sees a mismatch, and refuses to build a fix/refactor edit. This is
        /// the safe outcome: a naive edit would write `"my-react": "18.2.0"`, destroying the
        /// alias. Pinning this here so a future change to `version_literal()`/`version_range`
        /// doesn't silently re-enable a destructive edit (see `NpmDependency`'s doc and
        /// `deps_core::lsp_helpers::code_actions::generate_code_actions`'s guard).
        #[tokio::test]
        async fn test_generate_code_actions_suppressed_for_npm_alias() {
            // See the comment in `test_package_name_completion_context_has_real_range` on why
            // this guard is needed here.
            let _guard = deps_core::fs_probe::snapshot_guard_async().await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/package.json");

            let content = r#"{
  "dependencies": {
    "my-react": "npm:react@^17.0.0"
  }
}"#;
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                deps_core::NormalizedName::for_test("react"),
                deps_core::lsp_helpers::PackageVersions::latest_only("18.2.0"),
            );
            let resolved_versions = HashMap::new();

            // Inside the version literal's text on its line.
            let position = Position::new(2, 20);
            let actions = deps_core::ecosystem::code_actions(
                &ecosystem,
                ParsedView::new(&parse_result),
                position,
                &uri,
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                content,
            )
            .await;

            assert!(
                actions.is_empty(),
                "expected no fix/refactor action for an npm: alias, got {actions:?}"
            );
        }

        /// #1038: was a live-registry round-trip against [`UNKNOWN_PACKAGE`] asserting only
        /// `results.is_empty()` — vacuous under a dead network, since a regression that made zero
        /// requests would produce the same empty result. Now mocked, with `mock.assert_async()`
        /// requiring the request to actually have been made.
        #[tokio::test]
        async fn test_complete_versions_empty_prefix() {
            let (_server, mock, ecosystem) = mock_unknown_package_ecosystem().await;
            let dep = dep_with_source(UNKNOWN_PACKAGE, DependencySource::Registry, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);

            // Empty prefix should show non-deprecated versions (up to 20)
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert!(results.is_empty());
        }

        /// #1038: see [`test_complete_versions_empty_prefix`]'s doc for why this is now mocked.
        #[tokio::test]
        async fn test_complete_versions_with_tilde_operator() {
            let (_server, mock, ecosystem) = mock_unknown_package_ecosystem().await;
            let dep = dep_with_source(UNKNOWN_PACKAGE, DependencySource::Registry, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "~4.0",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert!(results.is_empty());
        }

        /// #1038: see [`test_complete_versions_empty_prefix`]'s doc for why this is now mocked.
        #[tokio::test]
        async fn test_complete_versions_with_wildcard() {
            let (_server, mock, ecosystem) = mock_unknown_package_ecosystem().await;
            let dep = dep_with_source(UNKNOWN_PACKAGE, DependencySource::Registry, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "*",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert!(results.is_empty());
        }

        /// #1038: see [`test_complete_versions_empty_prefix`]'s doc for why this is now mocked.
        #[tokio::test]
        async fn test_complete_versions_with_less_than_operator() {
            let (_server, mock, ecosystem) = mock_unknown_package_ecosystem().await;
            let dep = dep_with_source(UNKNOWN_PACKAGE, DependencySource::Registry, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "<2.0",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert!(results.is_empty());
        }

        // --- issue #599: position-based version-completion source routing ---

        /// Issue #599: two dependencies sharing one `PackageName` but resolving to different
        /// sources no longer collapse into the old name-based "offer nothing for either" result
        /// — cursor position now identifies exactly one dependency, so each occurrence routes
        /// independently. Mirrors `deps_cargo::ecosystem`'s identical
        /// `test_complete_versions_same_name_different_sources_routes_by_position` (issue #593).
        ///
        /// Both halves are required to discriminate pre-fix from post-fix behavior (impl-critic
        /// finding C1): the alternate-occurrence assertion alone is empty under *both* the old
        /// name-based `Ambiguous` collapse and the new position-based routing (an unregistered
        /// alternate index fails closed either way), so it cannot fail on unfixed code by itself.
        /// The registry-occurrence assertion is the discriminating half — pre-fix it also
        /// collapsed to `Ambiguous` and returned empty; post-fix, cursor position resolves it
        /// independently of the co-occurring `AlternateRegistry` entry and it reaches the (mocked)
        /// public registry.
        #[tokio::test]
        async fn test_complete_versions_same_name_different_sources_routes_by_position() {
            let mut public_server = mockito::Server::new_async().await;
            public_server
                .mock("GET", "/@myorg/pkg")
                .with_status(200)
                .with_body(r#"{"versions": {"1.0.0": {}, "1.5.0": {}}}"#)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = NpmRegistry::with_public_base_for_test(cache, public_server.url());
            let ecosystem = NpmEcosystem::with_registry(Arc::new(registry));

            let registry_dep = dep_with_source("@myorg/pkg", DependencySource::Registry, 0);
            let registry_position = registry_dep.version_range.unwrap().start.into();
            let alternate_dep = dep_with_source(
                "@myorg/pkg",
                DependencySource::AlternateRegistry {
                    index: "https://npm.pkg.github.com".to_string(),
                    mirrors_public_registry: false,
                },
                1,
            );
            let alternate_position = alternate_dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![registry_dep, alternate_dep]);

            // Resolves deterministically without network: the unregistered index fails closed
            // with `PackageNotFound` before any HTTP call, proving its own source drove routing.
            let alternate_results = ecosystem
                .complete_versions(
                    &parse_result,
                    alternate_position,
                    "1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                alternate_results.is_empty(),
                "unregistered alternate index must offer no completions"
            );

            // Discriminating assertion: the co-occurring `Registry`-sourced entry must still
            // resolve via the mocked public registry, proving position (not the old name-based
            // ambiguity) drives routing.
            let registry_results = ecosystem
                .complete_versions(
                    &parse_result,
                    registry_position,
                    "1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                !registry_results.is_empty(),
                "the Registry-sourced occurrence must resolve despite a co-occurring, \
             differently-sourced entry sharing its name"
            );
        }

        /// FR-006 interaction: a `CustomRegistry`-resolved name (the fail-closed state) offers no
        /// completions either.
        ///
        /// SC-004 requires *no public-registry request at all*, not merely an empty result — a
        /// real, unmocked `registry.npmjs.org` client would pass this test's old
        /// `results.is_empty()`-only assertion even if the fail-closed dispatch regressed and
        /// fell through to `complete_versions_generic`, since that helper returns `vec![]` on
        /// *any* `Err` (including a 404 from a nonexistent package name), not only on the
        /// intended fail-closed arm. A mocked public registry with `.expect(0)` makes the
        /// dispatch regression itself fail the test, not just its result shape.
        #[tokio::test]
        async fn test_complete_versions_custom_registry_source_offers_nothing() {
            let mut public_server = mockito::Server::new_async().await;
            let public_mock = public_server
                .mock("GET", mockito::Matcher::Any)
                .with_status(200)
                .with_body(r#"{"versions": {"9.9.9": {}}}"#)
                .expect(0)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = NpmRegistry::with_public_base_for_test(cache, public_server.url());
            let ecosystem = NpmEcosystem::with_registry(Arc::new(registry));
            let dep = dep_with_source(
                "@myorg/pkg",
                DependencySource::CustomRegistry {
                    url: "not-a-valid-url".to_string(),
                },
                0,
            );
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(results.is_empty());
            public_mock.assert_async().await;
        }

        /// An `AlternateRegistry` source whose index has no registered client offers no
        /// completions — never a fall back to the public registry.
        ///
        /// Same SC-004 rationale as
        /// `test_complete_versions_custom_registry_source_offers_nothing` above: a mocked public
        /// registry with `.expect(0)` proves no request reaches it, which `results.is_empty()`
        /// alone cannot.
        #[tokio::test]
        async fn test_complete_versions_unregistered_alternate_offers_nothing() {
            let mut public_server = mockito::Server::new_async().await;
            let public_mock = public_server
                .mock("GET", mockito::Matcher::Any)
                .with_status(200)
                .with_body(r#"{"versions": {"9.9.9": {}}}"#)
                .expect(0)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = NpmRegistry::with_public_base_for_test(cache, public_server.url());
            let ecosystem = NpmEcosystem::with_registry(Arc::new(registry));
            let dep = dep_with_source(
                "@myorg/pkg",
                DependencySource::AlternateRegistry {
                    index: "https://never-registered.example".to_string(),
                    mirrors_public_registry: false,
                },
                0,
            );
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(results.is_empty());
            public_mock.assert_async().await;
        }

        /// Issue #599 end-to-end: a registered alternate client's version completion routes there.
        #[tokio::test]
        async fn test_complete_versions_routes_to_registered_alternate_client() {
            let mut alt_server = mockito::Server::new_async().await;
            alt_server
                .mock("GET", "/@myorg/pkg")
                .with_status(200)
                .with_body(r#"{"versions": {"1.0.0": {}, "1.5.0": {}}}"#)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            cache.set_registry_policy(deps_core::net_policy::WorkspaceRegistryAccess::All);
            let registry = Arc::new(NpmRegistry::new(Arc::clone(&cache)));
            let ecosystem = NpmEcosystem::with_registry(Arc::clone(&registry));

            let policy = deps_core::net_policy::RegistryAccessPolicy::new(
                deps_core::net_policy::WorkspaceRegistryAccess::All,
            );
            let index = deps_core::net_policy::OperatorRegistries::default()
                .classify::<crate::config::NpmRegistryIndexKind>(
                    &alt_server.url(),
                    &alt_server.url(),
                    &policy,
                )
                .unwrap();
            registry.register_alternate(index.clone());

            let dep = dep_with_source(
                "@myorg/pkg",
                DependencySource::AlternateRegistry {
                    index: index.as_str().to_string(),
                    mirrors_public_registry: false,
                },
                0,
            );
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result_of(vec![dep]);
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
        }

        // --- pnpm catalogs (spec 046): generate_hover/generate_diagnostics overrides ---

        #[tokio::test]
        async fn test_generate_hover_appends_catalog_line_for_resolved_dependency() {
            // See the comment in `test_package_name_completion_context_has_real_range` on why
            // this guard is needed here.
            let _guard = deps_core::fs_probe::snapshot_guard_async().await;
            let root = tempfile::tempdir().unwrap();
            std::fs::write(
                root.path().join("pnpm-workspace.yaml"),
                "catalog:\n  react: ^18.3.0\n",
            )
            .unwrap();
            let manifest_path = root.path().join("package.json");
            let uri = Url::from_file_path(&manifest_path).unwrap();

            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let content = r#"{"dependencies": {"react": "catalog:"}}"#;
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();

            let position = Position::new(0, 20); // inside "react"'s name
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();
            let hover = deps_core::ecosystem::hover(
                &ecosystem,
                ParsedView::new(&parse_result),
                position,
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::default(),
            )
            .await
            .expect("hover must fire for a catalog-resolved dependency");

            let content = hover.markdown();
            assert!(content.contains("**Requirement**"), "{content}");
            assert!(content.contains("^18.3.0"), "{content}");
            assert!(content.contains("**Catalog**"), "{content}");
            assert!(content.contains("catalog:"), "{content}");
        }

        /// Composition regression guard (#390/#282 bug class): proves `line_at` +
        /// `is_in_json_dependencies` + quote-stripping compose correctly through the real
        /// trait method on realistic multi-line content.
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = NpmEcosystem::new(cache);
            let content = "{\n  \"name\": \"test\",\n  \"dependencies\": {\n    \"expr";
            let line = content.lines().nth(3).unwrap();
            let position = Position::new(3, line.chars().count() as u32);
            assert_eq!(
                ecosystem.fallback_completion_prefix(content, position.into()),
                Some("expr")
            );
        }

        /// #729: a closed key (`"express"`, cursor past both quotes) must suppress the
        /// completion entirely — the same "no safe text to offer" outcome as Maven's
        /// non-`artifactId` open tag — which this trait method achieves by returning
        /// `None`, same as "no completable position at all".
        #[test]
        fn test_fallback_completion_prefix_closed_key_is_suppressed() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NpmEcosystem::new(cache);
            let content = "{\n  \"dependencies\": {\n    \"express\"";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert_eq!(
                eco.fallback_completion_prefix(content, position.into()),
                None
            );
        }

        #[test]
        fn test_fallback_completion_is_bare_inside_open_key() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NpmEcosystem::new(cache);
            let content = "{\n  \"dependencies\": {\n    \"expr";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert!(eco.fallback_completion_is_bare(content, position.into()));
        }

        #[test]
        fn test_fallback_completion_is_bare_false_with_no_open_key() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NpmEcosystem::new(cache);
            let content = "{\n  \"dependencies\": {\n    expr";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert!(!eco.fallback_completion_is_bare(content, position.into()));
        }
    }
}

/// Spec 078: `pnpm-workspace.yaml` catalog entries as dependencies, end to end through the
/// ecosystem's `parse_manifest` / `generate_*` surface.
#[cfg(test)]
#[cfg(feature = "lsp-responses")]
mod pnpm_workspace_tests {
    use super::*;
    use deps_core::VersionData;
    use deps_core::lsp_helpers::PackageVersions;
    use std::assert_matches;
    use std::collections::HashMap;
    use std::path::Path;
    use tower_lsp_server::ls_types::Position;

    fn ecosystem() -> NpmEcosystem {
        NpmEcosystem::new(Arc::new(deps_core::HttpCache::new()))
    }

    fn latest(name: &str, version: &str) -> HashMap<deps_core::NormalizedName, PackageVersions> {
        HashMap::from([(
            deps_core::NormalizedName::for_test(name),
            PackageVersions::latest_only(version),
        )])
    }

    async fn diagnostics_for(
        ecosystem: &NpmEcosystem,
        content: &str,
        uri: &Url,
        cached: &HashMap<deps_core::NormalizedName, PackageVersions>,
    ) -> Vec<Diagnostic> {
        let parse_result = ecosystem.parse(content, uri).await.unwrap();
        let resolved = HashMap::new();
        deps_core::ecosystem::diagnostics(
            ecosystem,
            ParsedView::new(&parse_result),
            VersionData::new(cached, &resolved),
            uri,
            deps_core::FreshnessSettings::default(),
            deps_core::DiagnosticSeverities::default(),
        )
        .await
    }

    fn workspace_uri(dir: &Path) -> Url {
        Url::from_file_path(dir.join("pnpm-workspace.yaml")).unwrap()
    }

    async fn hover_at(
        ecosystem: &NpmEcosystem,
        content: &str,
        uri: &Url,
        position: Position,
    ) -> String {
        let parse_result = ecosystem.parse(content, uri).await.unwrap();
        let cached = HashMap::new();
        let resolved = HashMap::new();
        deps_core::ecosystem::hover(
            ecosystem,
            ParsedView::new(&parse_result),
            position,
            VersionData::new(&cached, &resolved),
            deps_core::FreshnessSettings::default(),
        )
        .await
        .expect("hover on a catalog entry")
        .markdown()
        .to_string()
    }

    #[tokio::test]
    async fn test_catalog_entry_hover_reports_workspace_usage() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        for (dir, deps) in [
            ("packages/a", r#"{"dependencies":{"react":"catalog:"}}"#),
            (
                "packages/b",
                r#"{"devDependencies":{"react":"catalog:default"}}"#,
            ),
            ("packages/c", r#"{"dependencies":{"react":"^18"}}"#),
        ] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
            std::fs::write(root.path().join(dir).join("package.json"), deps).unwrap();
        }
        let content = "packages:\n  - packages/*\ncatalog:\n  react: ^18.0.0\n  vue: ^3.0.0\n";
        let uri = workspace_uri(root.path());
        let ecosystem = ecosystem();

        let used = hover_at(&ecosystem, content, &uri, Position::new(3, 4)).await;
        assert!(used.contains("**Used by** 2 workspace packages"), "{used}");

        let unused = hover_at(&ecosystem, content, &uri, Position::new(4, 4)).await;
        assert!(
            unused.contains("Not referenced by any workspace package"),
            "{unused}"
        );
    }

    #[tokio::test]
    async fn test_override_entry_hover_names_its_scope() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let content = "overrides:\n  \"bar>foo@<2\": ^2.0.0\n  plain: ^1.0.0\n";
        let uri = workspace_uri(root.path());
        let ecosystem = ecosystem();

        let scoped = hover_at(&ecosystem, content, &uri, Position::new(1, 4)).await;
        assert!(scoped.contains("**Override**"), "{scoped}");
        assert!(scoped.contains("bar > foo@<2"), "{scoped}");

        let plain = hover_at(&ecosystem, content, &uri, Position::new(2, 4)).await;
        assert!(plain.contains("**Override**"), "{plain}");
    }

    #[tokio::test]
    async fn test_catalog_entry_hover_never_walks_outside_the_workspace_root() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("ws");
        std::fs::create_dir_all(outer.path().join("sibling")).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            outer.path().join("sibling/package.json"),
            r#"{"dependencies":{"react":"catalog:"}}"#,
        )
        .unwrap();
        let content = "packages:\n  - ../sibling\n  - ../*\ncatalog:\n  react: ^18.0.0\n";
        let hover = hover_at(
            &ecosystem(),
            content,
            &workspace_uri(&root),
            Position::new(4, 4),
        )
        .await;
        assert!(
            hover.contains("Not referenced by any workspace package"),
            "{hover}"
        );
    }

    #[test]
    fn test_lockfile_is_located_from_the_workspace_file() {
        use deps_core::lockfile::LockFileProvider;

        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        let lock = root.path().join("pnpm-lock.yaml");
        std::fs::write(&lock, "lockfileVersion: '9.0'\n").unwrap();
        assert_eq!(
            crate::lockfile::NpmLockParser.locate_lockfile(&workspace_uri(root.path())),
            Some(lock)
        );
    }

    #[test]
    fn test_manifest_filenames_include_the_workspace_file() {
        assert!(
            ecosystem()
                .manifest_filenames()
                .contains(&"pnpm-workspace.yaml")
        );
    }

    #[tokio::test]
    async fn test_workspace_file_is_not_parsed_as_json() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = workspace_uri(root.path());
        let result = ecosystem()
            .parse("catalog:\n  react: ^16.0.0\n", &uri)
            .await
            .unwrap();
        assert_eq!(result.dependencies.len(), 1);
    }

    #[tokio::test]
    async fn test_package_json_is_not_parsed_as_yaml() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = Url::from_file_path(root.path().join("package.json")).unwrap();
        let result = ecosystem()
            .parse(r#"{"dependencies": {"react": "^16.0.0"}}"#, &uri)
            .await
            .unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert!(
            ecosystem()
                .parse("catalog:\n  react: ^16.0.0\n", &uri)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_outdated_entry_is_flagged_on_its_own_version_text() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = workspace_uri(root.path());
        let content = "catalog:\n  react: ^16.0.0\n";
        let diagnostics =
            diagnostics_for(&ecosystem(), content, &uri, &latest("react", "19.3.0")).await;
        let outdated = diagnostics
            .iter()
            .find(|d| d.message().contains("19.3.0"))
            .unwrap_or_else(|| panic!("expected a version finding, got {diagnostics:?}"));
        assert_eq!(outdated.range.start.line, 1);
        assert_eq!(outdated.range.start.character, 9);
        assert_eq!(outdated.range.end.character, 16);
        assert!(
            outdated.related_information.is_none(),
            "a catalog entry itself carries no workspace-entry suffix"
        );
        assert!(!outdated.message().contains("set in pnpm-workspace.yaml"));
    }

    #[tokio::test]
    async fn test_update_action_replaces_only_the_scalar_and_keeps_quotes() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = workspace_uri(root.path());
        let ecosystem = ecosystem();
        for (content, expected) in [
            (
                "catalog:\n  react: ^16.0.0\n",
                "catalog:\n  react: ^19.3.0\n",
            ),
            (
                "catalog:\n  react: \"^16.0.0\"\n",
                "catalog:\n  react: \"^19.3.0\"\n",
            ),
            (
                "catalog:\n  react: '^16.0.0'\n",
                "catalog:\n  react: '^19.3.0'\n",
            ),
        ] {
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let cached = latest("react", "19.3.0");
            let resolved = HashMap::new();
            let actions = deps_core::ecosystem::code_actions(
                &ecosystem,
                ParsedView::new(&parse_result),
                Position::new(1, 12),
                &uri,
                VersionData::new(&cached, &resolved),
                deps_core::FreshnessSettings::Disabled,
                content,
            )
            .await;
            let edits: Vec<_> = actions
                .iter()
                .filter_map(|a| a.edit.as_ref())
                .filter_map(|e| e.changes.as_ref())
                .flat_map(|changes| changes.values().flatten())
                .collect();
            assert!(!edits.is_empty(), "no update edit for {content:?}");
            let edit = edits[0];
            let line = content
                .split('\n')
                .nth(edit.range.start.line as usize)
                .unwrap();
            let rewritten = format!(
                "{}{}{}",
                line.get(..edit.range.start.character as usize).unwrap(),
                edit.new_text,
                line.get(edit.range.end.character as usize..).unwrap()
            );
            assert_eq!(
                content.replacen(line, &rewritten, 1),
                expected,
                "only the scalar may change"
            );
            let reparsed = ecosystem.parse(expected, &uri).await.unwrap();
            assert_eq!(
                reparsed.dependencies[0]
                    .version_req
                    .as_ref()
                    .map(deps_core::VersionReq::as_str),
                Some("^19.3.0")
            );
            let again = deps_core::ecosystem::code_actions(
                &ecosystem,
                ParsedView::new(&reparsed),
                Position::new(1, 12),
                &uri,
                VersionData::new(&cached, &resolved),
                deps_core::FreshnessSettings::Disabled,
                expected,
            )
            .await;
            assert!(
                again
                    .iter()
                    .filter(|a| a.kind == Some(tower_lsp_server::ls_types::CodeActionKind::QUICKFIX))
                    .filter_map(|a| a.edit.as_ref())
                    .filter_map(|e| e.changes.as_ref())
                    .all(|changes| changes.values().flatten().next().is_none()),
                "a second update quickfix on the rewritten file must be a no-op: {again:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_version_completion_is_offered_on_an_empty_catalog_entry() {
        use deps_core::completion::{CompletionContext, detect_completion_context};

        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = workspace_uri(root.path());
        let content = "catalog:\n  lodash: \n";
        let parse_result = ecosystem().parse(content, &uri).await.unwrap();

        let value = detect_completion_context(&parse_result, Position::new(1, 10), content);
        assert_matches!(
            &value,
            CompletionContext::Version { package_name, prefix }
                if package_name.as_str() == "lodash" && prefix.is_empty(),
            "{value:?}"
        );
        let key = detect_completion_context(&parse_result, Position::new(1, 4), content);
        assert_matches!(
            &key,
            CompletionContext::PackageName { prefix, .. } if prefix == "lo",
            "{key:?}"
        );
    }

    #[tokio::test]
    async fn test_empty_catalog_entry_has_no_findings_and_no_edit() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = workspace_uri(root.path());
        let ecosystem = ecosystem();
        let content = "catalog:\n  lodash: \n";
        let cached = latest("lodash", "4.17.21");
        let diagnostics = diagnostics_for(&ecosystem, content, &uri, &cached).await;
        assert!(diagnostics.is_empty(), "{diagnostics:?}");

        let parse_result = ecosystem.parse(content, &uri).await.unwrap();
        let resolved = HashMap::new();
        let actions = deps_core::ecosystem::code_actions(
            &ecosystem,
            ParsedView::new(&parse_result),
            Position::new(1, 10),
            &uri,
            VersionData::new(&cached, &resolved),
            deps_core::FreshnessSettings::Disabled,
            content,
        )
        .await;
        assert!(actions.is_empty(), "{actions:?}");
    }

    #[tokio::test]
    async fn test_block_scalar_entry_gets_findings_on_its_indicator_but_no_rewrite() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = workspace_uri(root.path());
        let ecosystem = ecosystem();
        let content = "catalog:\n  semver: >-\n    ^5.0.0\n";
        let cached = latest("semver", "7.6.0");

        let diagnostics = diagnostics_for(&ecosystem, content, &uri, &cached).await;
        let finding = diagnostics
            .iter()
            .find(|d| d.message().contains("7.6.0"))
            .unwrap_or_else(|| panic!("expected a version finding, got {diagnostics:?}"));
        assert_eq!(finding.range.start.line, 1);
        assert_eq!(
            (finding.range.start.character, finding.range.end.character),
            (10, 12)
        );

        let parse_result = ecosystem.parse(content, &uri).await.unwrap();
        let resolved = HashMap::new();
        let actions = deps_core::ecosystem::code_actions(
            &ecosystem,
            ParsedView::new(&parse_result),
            Position::new(1, 11),
            &uri,
            VersionData::new(&cached, &resolved),
            deps_core::FreshnessSettings::Disabled,
            content,
        )
        .await;
        assert!(
            actions
                .iter()
                .filter(|a| a.kind == Some(tower_lsp_server::ls_types::CodeActionKind::QUICKFIX))
                .all(|a| a.edit.is_none()),
            "{actions:?}"
        );
    }

    #[tokio::test]
    async fn test_alias_entry_gets_findings_but_no_rewrite() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = workspace_uri(root.path());
        let ecosystem = ecosystem();
        let content = "catalog:\n  react: &r ^16.0.0\n  preact: *r\n";
        let parse_result = ecosystem.parse(content, &uri).await.unwrap();
        let cached = latest("preact", "10.0.0");
        let resolved = HashMap::new();
        let actions = deps_core::ecosystem::code_actions(
            &ecosystem,
            ParsedView::new(&parse_result),
            Position::new(2, 11),
            &uri,
            VersionData::new(&cached, &resolved),
            deps_core::FreshnessSettings::Disabled,
            content,
        )
        .await;
        assert!(actions.is_empty(), "alias must offer no edit: {actions:?}");
    }

    #[tokio::test]
    async fn test_duplicate_default_catalog_is_one_error_on_the_catalogs_default_key() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = workspace_uri(root.path());
        let content = "catalog:\n  react: ^18.0.0\ncatalogs:\n  default:\n    vue: ^3.0.0\n";
        let mut cached = latest("react", "18.0.0");
        cached.extend(latest("vue", "3.0.0"));
        let diagnostics = diagnostics_for(&ecosystem(), content, &uri, &cached).await;
        let duplicates: Vec<_> = diagnostics
            .iter()
            .filter(|d| matches!(d.kind(), DiagnosticKind::DuplicateDefaultCatalog))
            .collect();
        assert_eq!(duplicates.len(), 1, "{diagnostics:?}");
        assert_eq!(duplicates[0].severity, Some(Severity::Error));
        assert_eq!(duplicates[0].code(), Some("pnpm-duplicate-default-catalog"));
        assert_eq!(duplicates[0].range.start.line, 3);
    }

    #[tokio::test]
    async fn test_package_json_finding_points_at_the_catalog_entry() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("pnpm-workspace.yaml"),
            "catalogs:\n  legacy:\n    react: ^16.0.0\n",
        )
        .unwrap();
        let uri = Url::from_file_path(root.path().join("package.json")).unwrap();
        let content = "{\n  \"dependencies\": {\n    \"react\": \"catalog:legacy\"\n  }\n}\n";
        let diagnostics =
            diagnostics_for(&ecosystem(), content, &uri, &latest("react", "19.3.0")).await;
        let outdated = diagnostics
            .iter()
            .find(|d| d.message().contains("19.3.0"))
            .unwrap_or_else(|| panic!("expected a version finding, got {diagnostics:?}"));
        assert_eq!(
            outdated.range.start.line, 2,
            "finding stays on the reference"
        );
        assert!(
            outdated
                .message()
                .ends_with("(set in pnpm-workspace.yaml, catalog legacy)"),
            "{}",
            outdated.message()
        );
        let related = outdated
            .related_information
            .as_ref()
            .expect("related entry");
        assert_eq!(related.len(), 1);
        assert_eq!(related[0].uri, workspace_uri(root.path()));
        assert_eq!(related[0].range.start.line, 2);
        assert_eq!(related[0].range.start.character, 11);
    }

    #[tokio::test]
    async fn test_package_json_finding_has_no_suffix_without_a_located_entry() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();
        let uri = Url::from_file_path(root.path().join("package.json")).unwrap();
        let content = r#"{"dependencies": {"react": "^16.0.0"}}"#;
        let diagnostics =
            diagnostics_for(&ecosystem(), content, &uri, &latest("react", "19.3.0")).await;
        assert!(
            diagnostics
                .iter()
                .all(|d| !d.message().contains("pnpm-workspace.yaml"))
        );
        assert!(diagnostics.iter().all(|d| d.related_information.is_none()));
    }
}
